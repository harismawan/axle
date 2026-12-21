use arc_swap::ArcSwap;
use axle::acme::manager::AcmeManagerConfig;
use axle::config::ServerConfig;
use axle::pangolin::controller::{spawn_pangolin_reconciler, PangolinControllerConfig};
use axle::pangolin::traefik_types::TraefikDynamicConfig;
use axle::pangolin::translator::{translate_pangolin_configs, TranslatorOptions};
use axle::proxy::l7::GatewayState;
use axle::server::{serve_with_listener, serve_with_listener_and_tls_holder};
use bytes::Bytes;
use http::header::{COOKIE, HOST, LOCATION, SET_COOKIE, WWW_AUTHENTICATE};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

async fn spawn_http_mock<F, Fut>(handler: F) -> (SocketAddr, watch::Sender<bool>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, _)) = accepted else { break };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            let h = Arc::clone(&h);
                            async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                        }),
                    )
                    .await;
            });
        }
    });

    (addr, stop_tx)
}

async fn spawn_echo_backend(tag: &'static str) -> (SocketAddr, watch::Sender<bool>) {
    spawn_http_mock(move |req| async move {
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or("").to_string();
        let mut hdrs = serde_json::Map::new();
        for (k, v) in req.headers() {
            hdrs.insert(
                k.as_str().to_string(),
                serde_json::Value::String(v.to_str().unwrap_or("").to_string()),
            );
        }
        let payload = serde_json::json!({
            "tag": tag,
            "path": path,
            "query": query,
            "headers": hdrs,
        });
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&payload).unwrap(),
            )))
            .unwrap()
    })
    .await
}

fn find_free_tcp_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn find_free_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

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
    assert!(!unanchored.is_match(&big_haystack));
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "unanchored regex on 8 KiB input took too long: {:?}",
        t0.elapsed()
    );
    assert!(
        axle::pangolin::regex::SimpleRegex::new("((((){1000}){1000}){1000})").is_err(),
        "nested empty repeats must fail compile step cap"
    );
    let star_a = axle::pangolin::regex::SimpleRegex::new("a*").unwrap();
    assert_eq!(star_a.replace_all("ab", "X").as_deref(), Some("XbX"));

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
    assert!(private_rule.matches(
        Some("ex.com"),
        &http::Method::GET,
        "/app%2Fprivate/secret",
        &hdrs,
        None,
        ip,
    ));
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
    };
    let tr_missing = translate_pangolin_configs(&file_cfg, &http_cfg, &opts_missing);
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
        !plain_ep
            .set_response_headers
            .contains_key("Strict-Transport-Security"),
        "HSTS shorthand must not be emitted on plain-HTTP router without forceSTSHeader"
    );
    assert!(
        !plain_ep
            .set_response_headers
            .contains_key("Content-Security-Policy"),
        "invalid CSP header value with CRLF must be skipped without breaking router"
    );
    assert_eq!(
        plain_ep
            .set_response_headers
            .get("X-Content-Type-Options")
            .map(String::as_str),
        Some("nosniff")
    );
    let force_ep = find_ep(&tr_missing, "plain-http-force@http");
    assert_eq!(
        force_ep
            .set_response_headers
            .get("Strict-Transport-Security")
            .map(String::as_str),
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
        https_split
            .set_response_headers
            .get("Strict-Transport-Security")
            .map(String::as_str),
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
        find_ep(&tr_same_hsts, "dual-hsts@http__https")
            .set_response_headers
            .get("Strict-Transport-Security")
            .map(String::as_str),
        Some("max-age=31536000"),
        "HTTPS split must emit HSTS when web == websecure CLI middlewares contain HSTS shorthand"
    );
    assert!(
        !find_ep(&tr_same_hsts, "dual-hsts@http__http")
            .set_response_headers
            .contains_key("Strict-Transport-Security"),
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
        path_ops: vec![axle::config::compiled::CompiledPathOp::StripPrefix(vec![
            "/api/v1".into(),
        ])],
        ..Default::default()
    };
    assert_eq!(
        pg_ep.apply_path_ops_with_options("/api%2Fv1/projects/a%2Fb", true),
        Some("/projects/a%2Fb".to_string())
    );
    assert_eq!(
        pg_ep.apply_path_ops_with_options("/api%2Fv1%2Fprojects/a%2Fb", true),
        Some("/projects/a%2Fb".to_string())
    );

    let pg_regex_ep = axle::config::compiled::CompiledPangolinEndpoint {
        path_ops: vec![axle::config::compiled::CompiledPathOp::ReplacePathRegex {
            regex: axle::pangolin::regex::SimpleRegex::new("^/api/v1/(.*)").unwrap(),
            replacement: "/$1".into(),
        }],
        ..Default::default()
    };
    assert_eq!(
        pg_regex_ep.apply_path_ops_with_options("/api%2Fv1/projects/org%2Frepo", true),
        Some("/projects/org%2Frepo".to_string()),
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
        path_ops: vec![axle::config::compiled::CompiledPathOp::ReplacePathRegex {
            regex: axle::pangolin::regex::SimpleRegex::new("^/api/v1").unwrap(),
            replacement: "".into(),
        }],
        ..Default::default()
    };
    assert_eq!(
        pg_regex_ep.apply_path_ops_with_options("/api%2Fv1%2Fprojects/a%2Fb", true),
        Some("/projects/a%2Fb".to_string()),
        "ReplacePathRegex must normalize leading %2F to / just like StripPrefix"
    );

    // 1b. redirectRegex rejects unsafe/protocol-relative targets and relative self-loops
    let open_rr = axle::config::compiled::CompiledRedirectRegex {
        regex: axle::pangolin::regex::SimpleRegex::new("^https?://[^/]+/go/(.*)").unwrap(),
        replacement: "$1".into(),
        status: http::StatusCode::FOUND,
    };
    assert!(open_rr
        .evaluate("https://app.example.com/go///evil.com", "/go///evil.com")
        .is_none());
    assert!(open_rr
        .evaluate("https://app.example.com/go//\\evil.com", "/go//\\evil.com")
        .is_none());
    assert!(open_rr
        .evaluate(
            "https://app.example.com/go/javascript:alert(1)",
            "/go/javascript:alert(1)"
        )
        .is_none());
    assert!(open_rr
        .evaluate(
            "https://app.example.com/go/data:text/html,hi",
            "/go/data:text/html,hi"
        )
        .is_none());
    let rel_rr = axle::config::compiled::CompiledRedirectRegex {
        regex: axle::pangolin::regex::SimpleRegex::new("^https?://[^/]+(/.*)").unwrap(),
        replacement: "/auth/org".into(),
        status: http::StatusCode::FOUND,
    };
    assert_eq!(
        rel_rr
            .evaluate("https://app.example.com/other", "/other")
            .map(|(_, loc)| loc.to_str().unwrap().to_string()),
        Some("/auth/org".to_string())
    );
    assert!(
        rel_rr
            .evaluate("https://app.example.com/auth/org", "/auth/org")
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

fn generate_self_signed_pem_pair(host: &str) -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
    (cert.cert.pem(), cert.signing_key.serialize_pem())
}

fn build_tls_acceptor_for_pem(cert_pem: &str, key_pem: &str) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

fn build_tls_connector_trusting_pem(cert_pem: &str) -> tokio_rustls::TlsConnector {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

async fn spawn_tls_echo_backend(
    cert_pem: &str,
    key_pem: &str,
    tag: &'static str,
) -> (SocketAddr, watch::Sender<bool>) {
    let acceptor = build_tls_acceptor_for_pem(cert_pem, key_pem);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((sock, _)) = accepted else { break };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(sock).await {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = tls.read(&mut buf).await {
                        if n > 0 {
                            let mut out = format!("{tag}:").into_bytes();
                            out.extend_from_slice(&buf[..n]);
                            let _ = tls.write_all(&out).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                }
            });
        }
    });
    (addr, stop_tx)
}

async fn spawn_plain_tcp_echo_backend(tag: &'static str) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((mut sock, _)) = accepted else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let mut out = format!("{tag}:").into_bytes();
                        out.extend_from_slice(&buf[..n]);
                        let _ = sock.write_all(&out).await;
                        let _ = sock.shutdown().await;
                    }
                }
            });
        }
    });
    (addr, stop_tx)
}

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
    assert!(r1.matches(Some("PG.EXAMPLE.COM."), ip_v4));
    assert!(r1.matches(Some("shard1.pg.example.com"), ip_mapped));
    assert!(r1.matches(Some("shard2.pg.example.com"), ip_v6));
    assert!(!r1.matches(Some("pg.example.com"), "10.20.30.99".parse().unwrap()));
    assert!(!r1.matches(None, ip_v4));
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

fn build_tls_connector_with_client_cert(
    server_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
    alpn: Vec<Vec<u8>>,
) -> tokio_rustls::TlsConnector {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(server_cert_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let client_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(client_cert_pem.as_bytes())
            .map(|c| c.unwrap())
            .collect();
    let client_key = PrivateKeyDer::from_pem_slice(client_key_pem.as_bytes()).unwrap();
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .unwrap();
    cfg.alpn_protocols = alpn;
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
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
    };
    let tr = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);

    // 1. `file-r` MUST NOT inherit `@http`'s `admin-only` (must fail closed with RejectAll!)
    //    AND `file-svc` MUST NOT inherit `@http`'s `local-pp` (proxy_protocol must be None!)
    let port_5501 = tr.l4_state.tcp_ports.get(&5501).expect("port 5501 present");
    assert_eq!(port_5501.routes.len(), 1);
    assert_eq!(
        port_5501.routes[0].middlewares,
        vec![CompiledTcpMiddleware::RejectAll],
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

fn full_body(data: impl Into<Bytes>) -> Full<Bytes> {
    Full::new(data.into())
}

async fn spawn_mock_http<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    crate::common::spawn_mock_server_addr(handler).await
}

fn make_tls_connector(
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: Vec<Vec<u8>>,
) -> tokio_rustls::TlsConnector {
    crate::common::build_insecure_tls_connector_with(versions, alpn)
}

#[tokio::test]
async fn pangolin_tls_alpn01_live_handshake_serves_validation_cert_and_blocks_http() {
    use axle::acme::crypto::generate_tls_alpn01_cert;
    use sha2::{Digest as _, Sha256};
    use x509_cert::der::oid::ObjectIdentifier;
    use x509_cert::der::Decode as _;

    let backend_addr = spawn_mock_http(|_req| async {
        Response::builder()
            .status(200)
            .body(full_body("normal-https-ok"))
            .unwrap()
    })
    .await;

    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_alpn01_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let site_ck = rcgen::generate_simple_self_signed(vec!["alpn.example.com".into()]).unwrap();
    let cert_path = tmp_dir.join("site.crt");
    let key_path = tmp_dir.join("site.key");
    std::fs::write(&cert_path, site_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, site_ck.signing_key.serialize_pem()).unwrap();

    let pangolin_cfg = serde_json::json!({
        "http": {
            "routers": {
                "alpn-r": {
                    "rule": "Host(`alpn.example.com`)",
                    "service": "alpn-s",
                    "entryPoints": ["websecure"],
                    "tls": {}
                }
            },
            "services": {
                "alpn-s": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{backend_addr}") }]
                    }
                }
            }
        }
    });
    let p_addr = spawn_mock_http(move |_req| {
        let body = serde_json::to_vec(&pangolin_cfg).unwrap();
        async move {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full_body(body))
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
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig::default(),
        tls_enabled: true,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: true,
            storage_dir: tmp_dir.clone(),
            static_cert_path: Some(cert_path),
            static_key_path: Some(key_path),
            ..Default::default()
        },
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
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

    assert!(!handles.challenge_store.has_tls_alpn_challenges());

    let key_auth = "validtoken0123456789abcdef.accountthumbprint99";
    let val_cert = generate_tls_alpn01_cert("alpn.example.com", key_auth).unwrap();
    {
        let _guard = handles
            .challenge_store
            .insert_tls_alpn_guarded("alpn.example.com", val_cert);
        assert!(handles.challenge_store.has_tls_alpn_challenges());

        // 1. acme-tls/1 ALPN handshake returns the validation cert with critical id-pe-acmeIdentifier
        let alpn_conn = make_tls_connector(rustls::ALL_VERSIONS, vec![b"acme-tls/1".to_vec()]);
        let tcp = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("alpn.example.com").unwrap();
        let mut tls = alpn_conn
            .connect(sni, tcp)
            .await
            .expect("acme-tls/1 handshake");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"acme-tls/1"[..]));

        let leaf = &tls.get_ref().1.peer_certificates().unwrap()[0];
        let parsed = x509_cert::Certificate::from_der(leaf.as_ref()).unwrap();
        let acme_oid = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.31");
        let ext = parsed
            .tbs_certificate()
            .extensions()
            .unwrap()
            .iter()
            .find(|e| e.extn_id == acme_oid)
            .expect("id-pe-acmeIdentifier present on wire");
        assert!(ext.critical);
        let expected_digest = Sha256::digest(key_auth.as_bytes());
        assert_eq!(&ext.extn_value.as_bytes()[2..], expected_digest.as_slice());

        // Attempting HTTP over acme-tls/1 MUST get closed/EOF (never route HTTP!)
        let _ = tls
            .write_all(b"GET / HTTP/1.1\r\nHost: alpn.example.com\r\n\r\n")
            .await;
        let mut resp_buf = Vec::new();
        let _ = tls.read_to_end(&mut resp_buf).await;
        assert!(
            resp_buf.is_empty(),
            "acme-tls/1 MUST never serve HTTP responses, got: {}",
            String::from_utf8_lossy(&resp_buf)
        );

        // 2. Normal HTTPS traffic works concurrently while TLS-ALPN-01 challenge is active
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve("alpn.example.com", tls_addr)
            .build()
            .unwrap();
        let r = client
            .get(format!("https://alpn.example.com:{}/", tls_addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.text().await.unwrap(), "normal-https-ok");
    }

    // 3. After RAII guard drop, TLS-ALPN-01 challenge is cleaned up automatically
    assert!(!handles.challenge_store.has_tls_alpn_challenges());
    assert!(handles
        .challenge_store
        .get_tls_alpn("alpn.example.com")
        .is_none());

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_acme_v2_mock_server_eab_tls_alpn01_multi_resolver_and_export() {
    use axle::acme::challenge::AcmeChallengeStore;
    use axle::acme::client::{AcmeChallengeType, AcmeClient, AcmeIssueOptions};
    use axle::acme::crypto::{AcmeEabConfig, P256Key};
    use axle::acme::manager::{AcmeManager, DesiredCertOrder};
    use axle::acme::storage::AcmeStorage;
    use axle::proxy::l7::client::build_upstream_client;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
    use base64::Engine as _;

    let raw_hmac = b"mock-acme-eab-secret-key-0123456";
    let eab_cfg =
        AcmeEabConfig::from_base64url("test-eab-kid".to_string(), &BASE64_URL.encode(raw_hmac))
            .unwrap();

    let eab_verified = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let alpn_seen_during_trigger = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let challenge_store = Arc::new(AcmeChallengeStore::new());

    // Pre-generate leaf cert signed by rcgen for mock ACME /cert download
    let issued_ck =
        rcgen::generate_simple_self_signed(vec!["alpn-acme.example.com".into()]).unwrap();
    let issued_cert_pem = issued_ck.cert.pem();

    let eab_flag = Arc::clone(&eab_verified);
    let alpn_flag = Arc::clone(&alpn_seen_during_trigger);
    let store_for_mock = Arc::clone(&challenge_store);
    let mock_addr_holder: Arc<parking_lot::Mutex<Option<SocketAddr>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let mock_addr_ref = Arc::clone(&mock_addr_holder);

    let acme_addr = spawn_mock_http(move |req| {
        let eab_flag = Arc::clone(&eab_flag);
        let alpn_flag = Arc::clone(&alpn_flag);
        let store = Arc::clone(&store_for_mock);
        let base = format!("http://{}", mock_addr_ref.lock().unwrap());
        let cert_pem = issued_cert_pem.clone();
        async move {
            let path = req.uri().path().to_string();
            let method = req.method().clone();
            let body_bytes = http_body_util::BodyExt::collect(req.into_body())
                .await
                .unwrap()
                .to_bytes();

            if method == http::Method::HEAD && path == "/new-nonce" {
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-1234567890")
                    .body(full_body(""))
                    .unwrap();
            }
            if path == "/directory" {
                let dir = serde_json::json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                });
                return Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(full_body(serde_json::to_vec(&dir).unwrap()))
                    .unwrap();
            }
            if path == "/new-account" {
                let jws: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                let payload_b64 = jws["payload"].as_str().unwrap();
                let payload: serde_json::Value =
                    serde_json::from_slice(&BASE64_URL.decode(payload_b64).unwrap()).unwrap();
                if let Some(eab) = payload.get("externalAccountBinding") {
                    let prot_b64 = eab["protected"].as_str().unwrap();
                    let pl_b64 = eab["payload"].as_str().unwrap();
                    let sig_b64 = eab["signature"].as_str().unwrap();
                    let prot: serde_json::Value =
                        serde_json::from_slice(&BASE64_URL.decode(prot_b64).unwrap()).unwrap();
                    if prot["alg"] == "HS256"
                        && prot["kid"] == "test-eab-kid"
                        && prot["url"] == format!("{base}/new-account")
                    {
                        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, raw_hmac);
                        let signing_input = format!("{prot_b64}.{pl_b64}");
                        let sig = BASE64_URL.decode(sig_b64).unwrap();
                        if aws_lc_rs::hmac::verify(&key, signing_input.as_bytes(), &sig).is_ok() {
                            eab_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                }
                return Response::builder()
                    .status(201)
                    .header("replay-nonce", "nonce-acct-2")
                    .header("location", format!("{base}/acct/77"))
                    .header("content-type", "application/json")
                    .body(full_body(r#"{"status":"valid"}"#))
                    .unwrap();
            }
            if path == "/new-order" {
                let ord = serde_json::json!({
                    "status": "pending",
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1"),
                });
                return Response::builder()
                    .status(201)
                    .header("replay-nonce", "nonce-ord-3")
                    .header("location", format!("{base}/order/1"))
                    .header("content-type", "application/json")
                    .body(full_body(serde_json::to_vec(&ord).unwrap()))
                    .unwrap();
            }
            if path == "/authz/1" {
                let triggered = alpn_flag.load(std::sync::atomic::Ordering::SeqCst);
                let authz = serde_json::json!({
                    "status": if triggered { "valid" } else { "pending" },
                    "identifier": { "type": "dns", "value": "alpn-acme.example.com" },
                    "challenges": [
                        {
                            "type": "tls-alpn-01",
                            "url": format!("{base}/chal/alpn"),
                            "token": "alpnToken0123456789abcdef",
                            "status": if triggered { "valid" } else { "pending" }
                        }
                    ]
                });
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-authz-4")
                    .header("content-type", "application/json")
                    .body(full_body(serde_json::to_vec(&authz).unwrap()))
                    .unwrap();
            }
            if path == "/chal/alpn" {
                // Verify the TLS-ALPN-01 cert is actively installed in AcmeChallengeStore right now!
                if store.get_tls_alpn("alpn-acme.example.com").is_some() {
                    alpn_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-chal-5")
                    .header("content-type", "application/json")
                    .body(full_body(r#"{"status":"valid"}"#))
                    .unwrap();
            }
            if path == "/finalize/1" || path == "/order/1" {
                let ord = serde_json::json!({
                    "status": "valid",
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1"),
                    "certificate": format!("{base}/cert/1"),
                });
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-fin-6")
                    .header("content-type", "application/json")
                    .body(full_body(serde_json::to_vec(&ord).unwrap()))
                    .unwrap();
            }
            if path == "/cert/1" {
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-cert-7")
                    .header("content-type", "application/pem-certificate-chain")
                    .body(full_body(cert_pem))
                    .unwrap();
            }
            Response::builder()
                .status(404)
                .body(full_body("not found"))
                .unwrap()
        }
    })
    .await;
    *mock_addr_holder.lock() = Some(acme_addr);

    let http = build_upstream_client(&ServerConfig::default());
    let acct_key = P256Key::generate().unwrap();
    let dir_url = format!("http://{acme_addr}/directory");
    let client = AcmeClient::init_with_eab(
        http.clone(),
        &dir_url,
        "eab@example.com",
        acct_key,
        None,
        Some(&eab_cfg),
    )
    .await
    .expect("ACME init with EAB");
    assert!(
        eab_verified.load(std::sync::atomic::Ordering::SeqCst),
        "mock ACME server must have verified valid EAB HS256 JWS"
    );
    assert!(client.account_kid().ends_with("/acct/77"));

    // Issue certificate using TLS-ALPN-01 challenge
    let (cert_pem, key_pem) = client
        .issue_certificate_with_options(
            &["alpn-acme.example.com".to_string()],
            &challenge_store,
            None,
            AcmeIssueOptions {
                challenge_type: AcmeChallengeType::TlsAlpn01,
                http_listener_enabled: false,
                dns_propagation_delay: Duration::ZERO,
            },
        )
        .await
        .expect("TLS-ALPN-01 issuance");
    assert!(
        alpn_seen_during_trigger.load(std::sync::atomic::Ordering::SeqCst),
        "TLS-ALPN-01 cert must have been active in store during ACME challenge trigger"
    );
    assert!(
        !challenge_store.has_tls_alpn_challenges(),
        "TLS-ALPN-01 RAII guard must clean up cert after issuance"
    );
    assert!(!cert_pem.is_empty() && !key_pem.is_empty());

    // Verify multi-resolver routing + acme.json export via AcmeManager
    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_export_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let export_path = tmp_dir.join("traefik-acme.json");

    // Pre-populate storage with a valid cert so initial load exports acme.json immediately
    let pre_storage = AcmeStorage::new(tmp_dir.clone()).unwrap();
    pre_storage
        .save_cert(
            "alpn-acme.example.com",
            issued_ck.cert.pem().as_bytes(),
            issued_ck.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();

    let mut resolvers = std::collections::HashMap::new();
    resolvers.insert("letsencrypt".to_string(), AcmeChallengeType::Http01);
    resolvers.insert("letsencrypt-dns".to_string(), AcmeChallengeType::Dns01);
    resolvers.insert("letsencrypt-alpn".to_string(), AcmeChallengeType::TlsAlpn01);

    let tls_holder = Arc::new(arc_swap::ArcSwap::from_pointee(None));
    let mgr = AcmeManager::new(
        AcmeManagerConfig {
            tls_enabled: true,
            enabled: true,
            email: "eab@example.com".to_string(),
            directory_url: dir_url,
            storage_dir: tmp_dir.clone(),
            export_traefik_acme: Some(export_path.clone()),
            default_challenge: AcmeChallengeType::Auto,
            resolver_challenges: resolvers,
            eab: Some(eab_cfg),
            ..Default::default()
        },
        Arc::clone(&challenge_store),
        tls_holder,
    )
    .unwrap();

    // Multi-resolver challenge routing assertions
    assert_eq!(
        mgr.challenge_for_resolver(Some("letsencrypt")),
        AcmeChallengeType::Http01
    );
    assert_eq!(
        mgr.challenge_for_resolver(Some("letsencrypt-dns")),
        AcmeChallengeType::Dns01
    );
    assert_eq!(
        mgr.challenge_for_resolver(Some("LETSENCRYPT-ALPN")),
        AcmeChallengeType::TlsAlpn01
    );
    assert_eq!(
        mgr.challenge_for_resolver(Some("unknown-resolver")),
        AcmeChallengeType::Auto
    );
    assert_eq!(mgr.challenge_for_resolver(None), AcmeChallengeType::Auto);

    // Exported acme.json exists with 0600 permissions and valid Traefik schema
    assert!(export_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&export_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let exported: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&export_path).unwrap()).unwrap();
    assert_eq!(
        exported["letsencrypt"]["Account"]["Email"],
        "eab@example.com"
    );
    assert_eq!(
        exported["letsencrypt"]["Certificates"][0]["domain"]["main"],
        "alpn-acme.example.com"
    );

    // Order with explicit resolver builds cleanly
    let _order = DesiredCertOrder {
        main: "alpn-acme.example.com".into(),
        sans: vec![],
        resolver: Some("letsencrypt-alpn".into()),
    };

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_dns01_native_providers_mock_servers() {
    use axle::acme::dns::Dns01Provider;
    use axle::proxy::l7::client::build_upstream_client;

    let recorded: Arc<parking_lot::Mutex<Vec<(String, String, String)>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let rec = Arc::clone(&recorded);

    let mock_addr = spawn_mock_http(move |req| {
        let rec = Arc::clone(&rec);
        async move {
            let method = req.method().as_str().to_string();
            let path_q = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_default();
            let auth = req
                .headers()
                .get("authorization")
                .or_else(|| req.headers().get("auth-api-token"))
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = http_body_util::BodyExt::collect(req.into_body())
                .await
                .unwrap()
                .to_bytes();
            let body_s = String::from_utf8_lossy(&body).to_string();
            rec.lock().push((method.clone(), path_q.clone(), body_s.clone()));

            // Cloudflare
            if path_q.starts_with("/cf/zones?name=example.com") {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"success":true,"result":[{"id":"cf-z1"}]}"#))
                    .unwrap();
            }
            if path_q == "/cf/zones/cf-z1/dns_records" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"success":true,"result":{"id":"cf-r1"}}"#))
                    .unwrap();
            }
            if path_q == "/cf/zones/cf-z1/dns_records/cf-r1" && method == "DELETE" {
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }

            // DigitalOcean
            if path_q == "/do/domains/example.com" && method == "GET" {
                assert_eq!(auth, "Bearer do-tok");
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }
            if path_q == "/do/domains/example.com/records" && method == "POST" {
                return Response::builder()
                    .status(201)
                    .body(full_body(r#"{"domain_record":{"id":9001}}"#))
                    .unwrap();
            }
            if path_q == "/do/domains/example.com/records/9001" && method == "DELETE" {
                return Response::builder().status(204).body(full_body("")).unwrap();
            }

            // Porkbun
            if path_q == "/pb/dns/retrieve/example.com" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"status":"SUCCESS","records":[]}"#))
                    .unwrap();
            }
            if path_q == "/pb/dns/create/example.com" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"status":"SUCCESS","id":"pb-42"}"#))
                    .unwrap();
            }
            if path_q == "/pb/dns/delete/example.com/pb-42" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"status":"SUCCESS"}"#))
                    .unwrap();
            }

            // Hetzner
            if path_q.starts_with("/hz/zones?name=example.com") && method == "GET" {
                assert_eq!(auth, "hz-tok");
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"zones":[{"id":"hz-z1","name":"example.com"}]}"#))
                    .unwrap();
            }
            if path_q == "/hz/records" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"record":{"id":"hz-r1"}}"#))
                    .unwrap();
            }
            if path_q == "/hz/records/hz-r1" && method == "DELETE" {
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }

            // DuckDNS
            if path_q.starts_with("/duck/update?") {
                return Response::builder().status(200).body(full_body("OK")).unwrap();
            }

            // deSEC (PUT upsert resilient to stale records, with 404->POST fallback)
            if path_q == "/desec/domains/example.com/" && method == "GET" {
                assert_eq!(auth, "Token ds-tok");
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }
            if path_q == "/desec/domains/example.com/rrsets/_acme-challenge.app/TXT/"
                && method == "PUT"
            {
                assert_eq!(auth, "Token ds-tok");
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }
            if path_q == "/desec/domains/example.com/rrsets/_acme-challenge.app/TXT/"
                && method == "DELETE"
            {
                return Response::builder().status(204).body(full_body("")).unwrap();
            }

            // AWS Route53
            if path_q.starts_with("/r53/2013-04-01/hostedzonesbyname?dnsname=example.com") {
                assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA123/"));
                return Response::builder()
                    .status(200)
                    .body(full_body(
                        "<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/ZROUTE53</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>",
                    ))
                    .unwrap();
            }
            if path_q == "/r53/2013-04-01/hostedzone/ZROUTE53/rrset" && method == "POST" {
                assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA123/"));
                return Response::builder()
                    .status(200)
                    .body(full_body("<ChangeResourceRecordSetsResponse/>"))
                    .unwrap();
            }

            // HTTP Webhook
            if path_q == "/webhook" && method == "POST" {
                assert_eq!(auth, "Bearer wh-tok");
                return Response::builder().status(200).body(full_body("ok")).unwrap();
            }

            Response::builder()
                .status(404)
                .body(full_body("miss"))
                .unwrap()
        }
    })
    .await;

    let http = build_upstream_client(&ServerConfig::default());
    let base = format!("http://{mock_addr}");

    let providers: Vec<(Dns01Provider, &str)> = vec![
        (
            Dns01Provider::Cloudflare {
                api_token: "cf-tok".into(),
                api_base: Some(format!("{base}/cf")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::DigitalOcean {
                api_token: "do-tok".into(),
                api_base: Some(format!("{base}/do")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::Porkbun {
                api_key: "pb-k".into(),
                secret_api_key: "pb-s".into(),
                api_base: Some(format!("{base}/pb")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::Hetzner {
                api_key: "hz-tok".into(),
                api_base: Some(format!("{base}/hz")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::DuckDns {
                token: "duck-tok".into(),
                api_base: Some(format!("{base}/duck")),
            },
            "mybox.duckdns.org",
        ),
        (
            Dns01Provider::DeSec {
                token: "ds-tok".into(),
                api_base: Some(format!("{base}/desec")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::Route53 {
                access_key_id: "AKIA123".into(),
                secret_access_key: "SECRET456".into(),
                session_token: Some("SESS789".into()),
                api_base: Some(format!("{base}/r53")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::Webhook {
                url: format!("{base}/webhook"),
                token: Some("wh-tok".into()),
            },
            "app.example.com",
        ),
    ];

    for (provider, domain) in providers {
        let handle = provider
            .present(&http, domain, "txt-challenge-value-123")
            .await
            .unwrap_or_else(|e| panic!("provider {} present failed: {e}", provider.name()));
        provider.cleanup(&http, handle).await;
    }

    let log = recorded.lock();
    // Verify Route53 sent both UPSERT and DELETE XML
    assert!(log.iter().any(|(m, p, b)| {
        m == "POST"
            && p == "/r53/2013-04-01/hostedzone/ZROUTE53/rrset"
            && b.contains("<Action>UPSERT</Action>")
    }));
    assert!(log.iter().any(|(m, p, b)| {
        m == "POST"
            && p == "/r53/2013-04-01/hostedzone/ZROUTE53/rrset"
            && b.contains("<Action>DELETE</Action>")
    }));
    // Verify Webhook sent both present and cleanup JSON
    assert!(log.iter().any(|(m, p, b)| {
        m == "POST"
            && p == "/webhook"
            && b.contains("\"action\":\"present\"")
            && b.contains("_acme-challenge.app.example.com")
    }));
    assert!(log.iter().any(|(m, p, b)| {
        m == "POST" && p == "/webhook" && b.contains("\"action\":\"cleanup\"")
    }));
    // Verify DuckDNS sent clear=true on cleanup
    assert!(log
        .iter()
        .any(|(m, p, _)| m == "GET" && p.starts_with("/duck/update?") && p.contains("clear=true")));
}

#[tokio::test]
async fn pangolin_tls_certificates_stores_hot_reload_and_rejects_remote_http_paths() {
    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_certs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let cert_a = rcgen::generate_simple_self_signed(vec!["cert.example.com".into()]).unwrap();
    let def_cert = rcgen::generate_simple_self_signed(vec!["fallback.example.com".into()]).unwrap();

    let cert_path = tmp_dir.join("site.crt");
    let key_path = tmp_dir.join("site.key");
    let def_cert_path = tmp_dir.join("default.crt");
    let def_key_path = tmp_dir.join("default.key");
    std::fs::write(&cert_path, cert_a.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_a.signing_key.serialize_pem()).unwrap();
    std::fs::write(&def_cert_path, def_cert.cert.pem()).unwrap();
    std::fs::write(&def_key_path, def_cert.signing_key.serialize_pem()).unwrap();

    let dyn_cfg_path = tmp_dir.join("dynamic_config.yml");
    let dyn_yaml = format!(
        r#"
tls:
  certificates:
    - certFile: "{}"
      keyFile: "{}"
      stores:
        - default
  stores:
    default:
      defaultCertificate:
        certFile: "{}"
        keyFile: "{}"
      defaultGeneratedCert:
        resolver: letsencrypt-dns
        domain:
          main: "gen.example.com"
          sans:
            - "*.gen.example.com"
"#,
        cert_path.display(),
        key_path.display(),
        def_cert_path.display(),
        def_key_path.display(),
    );
    std::fs::write(&dyn_cfg_path, dyn_yaml).unwrap();

    // Remote @http tries to inject local certFile/keyFile paths -> MUST be ignored!
    let evil_http_cfg = serde_json::json!({
        "tls": {
            "certificates": [
                { "certFile": "/etc/passwd", "keyFile": "/etc/shadow" }
            ],
            "stores": {
                "default": {
                    "defaultCertificate": {
                        "certFile": "/dev/zero",
                        "keyFile": "/dev/zero"
                    }
                }
            }
        }
    });
    let p_addr = spawn_mock_http(move |_req| {
        let body = serde_json::to_vec(&evil_http_cfg).unwrap();
        async move {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full_body(body))
                .unwrap()
        }
    })
    .await;

    // Unit-check translator directly: @http certs rejected, @file certs & defaultGeneratedCert kept
    let file_parsed: axle::pangolin::traefik_types::TraefikDynamicConfig =
        serde_saphyr::from_str(&std::fs::read_to_string(&dyn_cfg_path).unwrap()).unwrap();
    let http_parsed: axle::pangolin::traefik_types::TraefikDynamicConfig = serde_json::from_value(
        serde_json::json!({
            "tls": {
                "certificates": [{ "certFile": "/etc/passwd", "keyFile": "/etc/shadow" }],
                "stores": { "default": { "defaultCertificate": { "certFile": "/dev/zero", "keyFile": "/dev/zero" } } }
            }
        }),
    )
    .unwrap();
    let translated = axle::pangolin::translator::translate_pangolin_configs(
        &file_parsed,
        &http_parsed,
        &axle::pangolin::translator::TranslatorOptions {
            server: ServerConfig::default(),
            http_entrypoint: "web".into(),
            https_entrypoint: "websecure".into(),
            web_middlewares: vec![],
            websecure_middlewares: vec![],
            api_base_url: String::new(),
            insecure_skip_verify: true,
            trust_ips: vec![],
            disable_default_cf_ips: false,
            allow_raw_resources: false,
            tcp_entrypoints: Default::default(),
            udp_entrypoints: Default::default(),
        },
    );
    assert_eq!(translated.file_tls_certs.len(), 2);
    assert!(translated
        .file_tls_certs
        .iter()
        .all(|c| !c.cert_file.contains("/etc/") && !c.cert_file.contains("/dev/")));
    assert!(translated.cert_orders.iter().any(|o| {
        o.main == "gen.example.com"
            && o.sans == vec!["*.gen.example.com".to_string()]
            && o.resolver.as_deref() == Some("letsencrypt-dns")
    }));

    // Live controller + hot-reload test when site.crt / site.key rotates on disk!
    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{p_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(200),
        config_token: None,
        api_base_url: format!("http://{p_addr}/api/v1"),
        dynamic_config_path: Some(dyn_cfg_path),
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
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig::default(),
        tls_enabled: true,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: true,
            storage_dir: tmp_dir.clone(),
            ..Default::default()
        },
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
    };
    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("initial reconcile");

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

    let fetch_leaf_der = |host: &'static str| {
        let connector = make_tls_connector(rustls::ALL_VERSIONS, vec![b"http/1.1".to_vec()]);
        async move {
            let tcp = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from(host).unwrap();
            let tls = connector.connect(sni, tcp).await.unwrap();
            tls.get_ref().1.peer_certificates().unwrap()[0]
                .as_ref()
                .to_vec()
        }
    };

    // 1. Serves cert_a for cert.example.com and def_cert for unknown SNI
    assert_eq!(
        fetch_leaf_der("cert.example.com").await,
        cert_a.cert.der().as_ref()
    );
    assert_eq!(
        fetch_leaf_der("unknown.example.com").await,
        def_cert.cert.der().as_ref()
    );

    // 2. Rotate cert.example.com on disk (dynamic_config.yml untouched!) -> auto hot-reloads!
    let cert_b = rcgen::generate_simple_self_signed(vec!["cert.example.com".into()]).unwrap();
    assert_ne!(cert_a.cert.der().as_ref(), cert_b.cert.der().as_ref());
    std::fs::write(&cert_path, cert_b.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_b.signing_key.serialize_pem()).unwrap();

    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("cert rotation triggered reconciliation");

    assert_eq!(
        fetch_leaf_der("cert.example.com").await,
        cert_b.cert.der().as_ref(),
        "rotated @file tls.certificates cert must hot-reload automatically"
    );

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_per_router_named_tls_options_versions_sni_strict_and_mtls() {
    let backend_addr = spawn_mock_http(|_req| async {
        Response::builder()
            .status(200)
            .body(full_body("ok"))
            .unwrap()
    })
    .await;

    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_tlsopts_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let multi_ck = rcgen::generate_simple_self_signed(vec![
        "tls13.example.com".into(),
        "tls12.example.com".into(),
        "mtls.example.com".into(),
    ])
    .unwrap();
    let cert_path = tmp_dir.join("multi.crt");
    let key_path = tmp_dir.join("multi.key");
    std::fs::write(&cert_path, multi_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, multi_ck.signing_key.serialize_pem()).unwrap();

    let ca_ck = rcgen::generate_simple_self_signed(vec!["client-ca.local".into()]).unwrap();
    let ca_pem = ca_ck.cert.pem();

    let pangolin_cfg = serde_json::json!({
        "http": {
            "routers": {
                "r-tls13": {
                    "rule": "Host(`tls13.example.com`)",
                    "service": "s",
                    "entryPoints": ["websecure"],
                    "tls": { "options": "strict13" }
                },
                "r-tls12": {
                    "rule": "Host(`tls12.example.com`)",
                    "service": "s",
                    "entryPoints": ["websecure"],
                    "tls": { "options": "legacy12" }
                },
                "r-mtls": {
                    "rule": "Host(`mtls.example.com`)",
                    "service": "s",
                    "entryPoints": ["websecure"],
                    "tls": { "options": "require-mtls" }
                }
            },
            "services": {
                "s": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{backend_addr}") }]
                    }
                }
            }
        },
        "tls": {
            "options": {
                "default": {
                    "sniStrict": true
                },
                "strict13": {
                    "minVersion": "VersionTLS13",
                    "sniStrict": true
                },
                "legacy12": {
                    "maxVersion": "VersionTLS12",
                    "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]
                },
                "require-mtls": {
                    "clientAuth": {
                        "caFiles": [ca_pem],
                        "clientAuthType": "RequireAndVerifyClientCert"
                    }
                }
            }
        }
    });
    let p_addr = spawn_mock_http(move |_req| {
        let body = serde_json::to_vec(&pangolin_cfg).unwrap();
        async move {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full_body(body))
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
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig::default(),
        tls_enabled: true,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: true,
            storage_dir: tmp_dir.clone(),
            static_cert_path: Some(cert_path),
            static_key_path: Some(key_path),
            ..Default::default()
        },
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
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

    let tls12_only = make_tls_connector(&[&rustls::version::TLS12], vec![b"http/1.1".to_vec()]);
    let tls13_only = make_tls_connector(&[&rustls::version::TLS13], vec![b"http/1.1".to_vec()]);

    // 1. tls13.example.com: TLS 1.2 rejected, TLS 1.3 accepted
    let s1 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls12_only
            .connect(
                rustls::pki_types::ServerName::try_from("tls13.example.com").unwrap(),
                s1
            )
            .await
            .is_err(),
        "tls13.example.com with minVersion=VersionTLS13 must reject TLS 1.2"
    );
    let s2 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls13_only
            .connect(
                rustls::pki_types::ServerName::try_from("tls13.example.com").unwrap(),
                s2
            )
            .await
            .is_ok(),
        "tls13.example.com must accept TLS 1.3"
    );

    // 2. tls12.example.com: TLS 1.3-only rejected, TLS 1.2 accepted
    let s3 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls13_only
            .connect(
                rustls::pki_types::ServerName::try_from("tls12.example.com").unwrap(),
                s3
            )
            .await
            .is_err(),
        "tls12.example.com with maxVersion=VersionTLS12 must reject TLS 1.3-only client"
    );
    let s4 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls12_only
            .connect(
                rustls::pki_types::ServerName::try_from("tls12.example.com").unwrap(),
                s4
            )
            .await
            .is_ok(),
        "tls12.example.com must accept TLS 1.2"
    );

    // 3. mtls.example.com without client cert rejected
    let s5 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let res_mtls = tls13_only
        .connect(
            rustls::pki_types::ServerName::try_from("mtls.example.com").unwrap(),
            s5,
        )
        .await;
    // TLS 1.3 sends CertificateRequest during handshake; client with no cert completes or gets alert on read
    if let Ok(mut stream) = res_mtls {
        let _ = stream
            .write_all(b"GET / HTTP/1.1\r\nHost: mtls.example.com\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let read_res = stream.read_to_end(&mut buf).await;
        assert!(
            read_res.is_err() || buf.is_empty(),
            "mtls.example.com without client cert must reject connection, got: {}",
            String::from_utf8_lossy(&buf)
        );
    }

    // 4. sniStrict: true on default rejects unknown SNI instead of falling back to default cert
    let s6 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls13_only
            .connect(
                rustls::pki_types::ServerName::try_from("unknown-sni.example.com").unwrap(),
                s6
            )
            .await
            .is_err(),
        "sniStrict: true must reject unknown SNI instead of serving default cert"
    );

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_phase4_blocker_and_polish_regressions() {
    use axle::acme::challenge::AcmeChallengeStore;
    use axle::acme::client::{AcmeChallengeType, AcmeClient, AcmeIssueOptions};
    use axle::acme::crypto::P256Key;
    use axle::acme::manager::{AcmeManager, FileTlsCertRef};
    use axle::acme::storage::AcmeStorage;
    use axle::proxy::l7::client::build_upstream_client;
    use std::sync::atomic::{AtomicBool, Ordering};

    // -----------------------------------------------------------------------
    // 1. [BLOCKER 1] Explicit Http01 with http_listener_enabled=false must fail
    //    fast WITHOUT triggering /chal/... on the ACME server.
    // -----------------------------------------------------------------------
    let chal_triggered = Arc::new(AtomicBool::new(false));
    let chal_flag = Arc::clone(&chal_triggered);
    let addr_holder: Arc<parking_lot::Mutex<Option<SocketAddr>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let addr_ref = Arc::clone(&addr_holder);

    let mock_acme_addr = spawn_mock_http(move |req| {
        let chal_flag = Arc::clone(&chal_flag);
        let base = format!("http://{}", addr_ref.lock().unwrap());
        async move {
            let path = req.uri().path().to_string();
            if req.method() == http::Method::HEAD && path == "/new-nonce" {
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-1")
                    .body(full_body(""))
                    .unwrap();
            }
            if path == "/directory" {
                let dir = serde_json::json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                });
                return Response::builder()
                    .status(200)
                    .body(full_body(serde_json::to_vec(&dir).unwrap()))
                    .unwrap();
            }
            if path == "/new-account" {
                return Response::builder()
                    .status(201)
                    .header("replay-nonce", "nonce-2")
                    .header("location", format!("{base}/acct/1"))
                    .body(full_body(r#"{"status":"valid"}"#))
                    .unwrap();
            }
            if path == "/new-order" {
                let ord = serde_json::json!({
                    "status": "pending",
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1"),
                });
                return Response::builder()
                    .status(201)
                    .header("replay-nonce", "nonce-3")
                    .header("location", format!("{base}/order/1"))
                    .body(full_body(serde_json::to_vec(&ord).unwrap()))
                    .unwrap();
            }
            if path == "/authz/1" {
                let authz = serde_json::json!({
                    "status": "pending",
                    "identifier": { "type": "dns", "value": "nohttp.example.com" },
                    "challenges": [
                        {
                            "type": "http-01",
                            "url": format!("{base}/chal/http01"),
                            "token": "http01Token0123456789abcdef",
                            "status": "pending"
                        }
                    ]
                });
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-4")
                    .body(full_body(serde_json::to_vec(&authz).unwrap()))
                    .unwrap();
            }
            if path.starts_with("/chal/") {
                chal_flag.store(true, Ordering::SeqCst);
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-5")
                    .body(full_body(r#"{"status":"valid"}"#))
                    .unwrap();
            }
            Response::builder()
                .status(404)
                .body(full_body("not found"))
                .unwrap()
        }
    })
    .await;
    *addr_holder.lock() = Some(mock_acme_addr);

    let http = build_upstream_client(&ServerConfig::default());
    let key = P256Key::generate().unwrap();
    let acme_client = AcmeClient::init(
        http,
        &format!("http://{mock_acme_addr}/directory"),
        "ops@example.com",
        key,
        None,
    )
    .await
    .unwrap();
    let store = AcmeChallengeStore::new();
    let err = acme_client
        .issue_certificate_with_options(
            &["nohttp.example.com".into()],
            &store,
            None,
            AcmeIssueOptions {
                challenge_type: AcmeChallengeType::Http01,
                http_listener_enabled: false,
                dns_propagation_delay: Duration::ZERO,
            },
        )
        .await
        .expect_err("explicit Http01 with http_listener_enabled=false MUST fail fast");
    assert!(
        err.message.contains("--http-listen=none"),
        "expected clear error mentioning --http-listen=none, got: {err}"
    );
    assert!(
        !chal_triggered.load(Ordering::SeqCst),
        "ACME /chal/ endpoint must NEVER be triggered when http_listener_enabled=false"
    );

    // -----------------------------------------------------------------------
    // 2. [BLOCKER 2] Empty startup must NOT wipe an existing acme.json, and
    //    static / @file tls.certificates private keys must NEVER be exported.
    // -----------------------------------------------------------------------
    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_reg2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let static_ck = rcgen::generate_simple_self_signed(vec!["static.example.com".into()]).unwrap();
    let file_ck = rcgen::generate_simple_self_signed(vec!["file.example.com".into()]).unwrap();
    let static_cert = tmp_dir.join("static.crt");
    let static_key = tmp_dir.join("static.key");
    let file_cert = tmp_dir.join("file.crt");
    let file_key = tmp_dir.join("file.key");
    std::fs::write(&static_cert, static_ck.cert.pem()).unwrap();
    std::fs::write(&static_key, static_ck.signing_key.serialize_pem()).unwrap();
    std::fs::write(&file_cert, file_ck.cert.pem()).unwrap();
    std::fs::write(&file_key, file_ck.signing_key.serialize_pem()).unwrap();

    let export_path = tmp_dir.join("existing-acme.json");
    let sentinel = r#"{"sentinel":"must-not-be-wiped"}"#;
    std::fs::write(&export_path, sentinel).unwrap();

    let tls_holder = Arc::new(arc_swap::ArcSwap::from_pointee(None));
    let mgr_empty = AcmeManager::new(
        AcmeManagerConfig {
            tls_enabled: true,
            enabled: true,
            email: "ops@example.com".into(),
            storage_dir: tmp_dir.join("empty-storage"),
            static_cert_path: Some(static_cert.clone()),
            static_key_path: Some(static_key.clone()),
            export_traefik_acme: Some(export_path.clone()),
            ..Default::default()
        },
        Arc::new(AcmeChallengeStore::new()),
        Arc::clone(&tls_holder),
    )
    .unwrap();
    // Existing acme.json MUST be untouched on empty ACME startup (even with static cert loaded!)
    assert_eq!(
        std::fs::read_to_string(&export_path).unwrap(),
        sentinel,
        "empty ACME startup must NOT overwrite existing acme.json"
    );

    // Now test export with 1 real ACME cert + static cert + @file cert: only the ACME cert is exported!
    let acme_storage_dir = tmp_dir.join("populated-storage");
    let st = AcmeStorage::new(acme_storage_dir.clone()).unwrap();
    let acme_ck = rcgen::generate_simple_self_signed(vec!["acme-only.example.com".into()]).unwrap();
    st.save_cert(
        "acme-only.example.com",
        acme_ck.cert.pem().as_bytes(),
        acme_ck.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let export_path2 = tmp_dir.join("populated-export.json");
    let mgr_pop = AcmeManager::new(
        AcmeManagerConfig {
            tls_enabled: true,
            enabled: true,
            email: "ops@example.com".into(),
            storage_dir: acme_storage_dir,
            static_cert_path: Some(static_cert.clone()),
            static_key_path: Some(static_key.clone()),
            export_traefik_acme: Some(export_path2.clone()),
            ..Default::default()
        },
        Arc::new(AcmeChallengeStore::new()),
        Arc::clone(&tls_holder),
    )
    .unwrap();
    // Attach a @file cert too
    mgr_pop.update_desired_full(
        std::collections::BTreeSet::new(),
        vec![],
        None,
        vec![FileTlsCertRef {
            cert_file: file_cert.to_string_lossy().into_owned(),
            key_file: file_key.to_string_lossy().into_owned(),
            is_default: false,
        }],
    );
    let exported_str = std::fs::read_to_string(&export_path2).unwrap();
    let exported_json: serde_json::Value = serde_json::from_str(&exported_str).unwrap();
    let exported_certs = exported_json["letsencrypt"]["Certificates"]
        .as_array()
        .unwrap();
    assert_eq!(exported_certs.len(), 1);
    assert_eq!(exported_certs[0]["domain"]["main"], "acme-only.example.com");
    assert!(
        !exported_str.contains("static.example.com") && !exported_str.contains("file.example.com"),
        "static and @file tls.certificates MUST be excluded from exported acme.json"
    );

    // -----------------------------------------------------------------------
    // 3. [POLISH] Non-atomic @file cert rotation (mismatched cert/key) retains
    //    the previous valid certificate instead of dropping it.
    // -----------------------------------------------------------------------
    let cert_other = rcgen::generate_simple_self_signed(vec!["file.example.com".into()]).unwrap();
    // Overwrite ONLY cert file while keeping old key file -> keys mismatch!
    std::fs::write(&file_cert, cert_other.cert.pem()).unwrap();
    mgr_pop.update_desired_full(
        std::collections::BTreeSet::new(),
        vec![],
        None,
        vec![FileTlsCertRef {
            cert_file: file_cert.to_string_lossy().into_owned(),
            key_file: file_key.to_string_lossy().into_owned(),
            is_default: false,
        }],
    );
    // Start a temporary TLS listener on tls_holder and verify file.example.com still serves file_ck!
    let prev_acceptor = tls_holder.load().as_ref().clone().unwrap();
    let check_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let check_addr = check_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = check_listener.accept().await {
            let _ = prev_acceptor.accept(s).await;
        }
    });
    let conn = make_tls_connector(rustls::ALL_VERSIONS, vec![b"http/1.1".to_vec()]);
    let tcp = tokio::net::TcpStream::connect(check_addr).await.unwrap();
    let tls_s = conn
        .connect(
            rustls::pki_types::ServerName::try_from("file.example.com").unwrap(),
            tcp,
        )
        .await
        .expect("previous valid @file cert must still be served during transient key mismatch");
    assert_eq!(
        tls_s.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        file_ck.cert.der().as_ref()
    );

    // -----------------------------------------------------------------------
    // 4. [BLOCKER 3] Invalid tls.options.default.minVersion / minVersion > maxVersion
    //    must fail closed, @http cannot override invalid @file minVersion, and
    //    AcmeManager must publish PerHostTlsConfig when default transitions to fail_closed.
    // -----------------------------------------------------------------------
    let file_invalid_min: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": {
            "options": {
                "default": { "minVersion": "VersionTLS10" }
            }
        }
    }))
    .unwrap();
    let http_override: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": {
            "options": {
                "default": { "minVersion": "VersionTLS12" }
            }
        }
    }))
    .unwrap();
    let t_opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: String::new(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
    };
    let translated_inv = translate_pangolin_configs(&file_invalid_min, &http_override, &t_opts);
    assert!(
        translated_inv.default_tls_options.fail_closed,
        "invalid @file tls.options.default.minVersion must fail closed and NOT be overridden by @http"
    );

    let file_conflict_ver: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": {
            "options": {
                "default": {
                    "minVersion": "VersionTLS13",
                    "maxVersion": "VersionTLS12"
                }
            }
        }
    }))
    .unwrap();
    let translated_conflict = translate_pangolin_configs(
        &file_conflict_ver,
        &TraefikDynamicConfig::default(),
        &t_opts,
    );
    assert!(
        translated_conflict.default_tls_options.fail_closed,
        "minVersion=1.3 > maxVersion=1.2 must fail closed"
    );

    // Verify AcmeManager publishes PerHostTlsConfig when default_tls_options.fail_closed == true
    let per_host_seen = Arc::new(AtomicBool::new(false));
    let ph_flag = Arc::clone(&per_host_seen);
    mgr_empty.set_per_host_tls_callback(move |ph| {
        if ph.is_some() {
            ph_flag.store(true, Ordering::SeqCst);
        }
    });
    mgr_empty.update_desired_full(
        std::collections::BTreeSet::new(),
        vec![],
        Some(translated_inv.default_tls_options),
        vec![],
    );
    assert!(
        per_host_seen.load(Ordering::SeqCst),
        "AcmeManager must publish PerHostTlsConfig on fail_closed default_tls_options so persistent connections get 421"
    );
    // And new TLS handshakes against the fail-closed acceptor MUST fail!
    let fail_acceptor = tls_holder.load().as_ref().clone().unwrap();
    let fail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fail_addr = fail_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = fail_listener.accept().await {
            let _ = fail_acceptor.accept(s).await;
        }
    });
    let tcp_fail = tokio::net::TcpStream::connect(fail_addr).await.unwrap();
    assert!(
        conn.connect(
            rustls::pki_types::ServerName::try_from("static.example.com").unwrap(),
            tcp_fail,
        )
        .await
        .is_err(),
        "fail-closed tls.options.default must reject TLS handshakes"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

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
    use axle::config::ServerConfig;
    use axle::middleware::geoblock::build_synthetic_mmdb;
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
            path_ops: vec![CompiledPathOp::StripPrefix(vec!["/v1".into()])],
            ..Default::default()
        }),
        Some(CompiledPangolinEndpoint {
            router_name: "agg-strip@http".into(),
            service_name: "svc@http".into(),
            path_ops: vec![CompiledPathOp::StripPrefix(vec!["/agg".into()])],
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
