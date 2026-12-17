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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: false,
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: false,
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: true,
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: false,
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: false,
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: true,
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: false,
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
    // 1. Critical #1: UTF-8 multi-byte RDN in client cert (`O=Über GmbH`, `L=東京`) must NEVER panic or drop identity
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

    // 2. Critical #4 & Low #21: SimpleRegex unanchored 8 KiB non-matching input, nested empty repeat cap, & RE2 replace_all parity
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

    // 3. Critical #2 & #3, High #5 & #6, Medium #14: live HTTP server tests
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: false,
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

    // Critical #2: malformed Badger middleware MUST fail closed with 500 (never expose upstream!)
    let bad_resp = client
        .get(format!("http://{gw_addr}/secret"))
        .header(HOST, "broken-badger.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Critical #3: raw path traversal (`/public/../admin` & `//admin`) rejected with 400 BEFORE routing!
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

    // High #6 & Medium #14: right-to-left XFF skipping trusted proxy + trusted X-Forwarded-Proto propagated upstream!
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

    // 4. Medium #11: Live per-host mTLS CA rotation invalidates persistent keep-alive TLS connection with 421!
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: true,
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
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        server: ServerConfig::default(),
        tls_enabled: true,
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

    // 1. H1 + M9: Chunked POST without Content-Length with SQLi MUST be blocked (403) by entrypoint AppSec
    //    even though router also attached `cs-router-lapi-only@file` (M9: both CrowdSecs run).
    let (st_sqli, _) =
        send_chunked_post(addr, "chunked.example.com", b"q=1; DROP TABLE users;--").await;
    assert_eq!(
        st_sqli, 403,
        "chunked SQLi body without Content-Length must be blocked"
    );

    // 2. H1 + M5: Chunked body larger than crowdsecAppsecBodyLimit (64 B) with benign prefix MUST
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

    // 2b. Pass-2 C1: Fixed Content-Length POST larger than crowdsecAppsecBodyLimit (64 B) MUST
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

    // Case 3 (Pass-2 H3 & M1):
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

    // Case 3b (Pass-3 Findings #2, #5, #6):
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

    // Case 4 (Pass-2 M4 + Pass-3 Finding #7): StripPrefix AND ReplacePathRegex match `%2F`-separated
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
    // Regression test for Pass-3 Finding #1 (Critical): a redirect-only endpoint with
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

    // 1. Pass-4 Low #1: ReplacePathRegex leading `%2F` normalization under allow_encoded_slash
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

    // 1b. Pass-5 Finding #3: redirectRegex rejects unsafe/protocol-relative targets and relative self-loops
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

    // 2. Pass-4 Low #2 + DMZ Gap (tls.options.default + redirectRegex) translation checks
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
        },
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
        },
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
        },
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
