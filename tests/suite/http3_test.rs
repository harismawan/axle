use arc_swap::ArcSwap;
use axle::config::GatewayConfig;
use axle::proxy::l7::GatewayState;
use axle::server::{build_tls_acceptor, run_server_with_tls_holder, TlsAcceptorHolder};
use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub(crate) fn make_self_signed_cert(host: &str) -> (String, String, CertificateDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
    let cert_pem = ck.cert.pem();
    let key_pem = ck.signing_key.serialize_pem();
    let cert_der = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    (cert_pem, key_pem, cert_der)
}

async fn start_echo_upstream() -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let method = req.method().to_string();
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let reply = format!("{method} {path} body={}", String::from_utf8_lossy(&body));
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/plain")
                                    .header("x-upstream", "echo")
                                    .body(Full::new(Bytes::from(reply)))
                                    .unwrap(),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    (addr, tx)
}

pub(crate) fn build_h3_client_endpoint(trusted_cert: CertificateDer<'static>) -> quinn::Endpoint {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trusted_cert).unwrap();

    let mut tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));

    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_cfg);
    endpoint
}

pub(crate) async fn send_h3_request(
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    sni: &str,
    method: &str,
    path: &str,
    body: Option<Bytes>,
) -> (StatusCode, http::HeaderMap, String) {
    let conn = endpoint.connect(addr, sni).unwrap().await.unwrap();
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let mut req_builder = Request::builder()
        .method(method)
        .uri(format!("https://{sni}{path}"));
    if let Some(ref b) = body {
        req_builder = req_builder.header("content-length", b.len().to_string());
    }
    let req = req_builder.body(()).unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    if let Some(b) = body {
        stream.send_data(b).await.unwrap();
    }
    stream.finish().await.unwrap();

    let resp = stream.recv_response().await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let mut out = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        out.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    drop(send_req);
    driver_task.abort();
    (status, headers, String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn test_http3_end_to_end_get_post_alt_svc_and_live_cert_rotation() {
    let (up_addr, _up_stop) = start_echo_upstream().await;
    let tmp = std::env::temp_dir().join(format!(
        "axle-h3-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let (cert1_pem, key1_pem, cert1_der) = make_self_signed_cert("h3.example.com");
    let cert1_path = tmp.join("c1.crt");
    let key1_path = tmp.join("c1.key");
    std::fs::write(&cert1_path, &cert1_pem).unwrap();
    std::fs::write(&key1_path, &key1_pem).unwrap();

    // Bind UDP first on port 0, check TCP can also bind the same port, then drop both cleanly.
    let listen_addr: SocketAddr = {
        let mut chosen = None;
        for _ in 0..16 {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = udp.local_addr().unwrap();
            if TcpListener::bind(addr).await.is_ok() {
                drop(udp);
                chosen = Some(addr);
                break;
            }
        }
        chosen.expect("find free TCP+UDP port")
    };
    let port = listen_addr.port();

    let yaml = format!(
        r#"
version: 1
name: h3-test
server:
  listen: "{listen_addr}"
  timeout: "5s"
  tls:
    cert_path: "{}"
    key_path: "{}"
    http3: true
endpoints:
  - path: "/"
    path_type: "prefix"
    method: "ANY"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
"#,
        cert1_path.display(),
        key1_path.display()
    );

    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let initial_tls = build_tls_acceptor(cfg.server.tls.as_ref().unwrap()).unwrap();
    let tls_holder: TlsAcceptorHolder = Arc::new(ArcSwap::from_pointee(Some(initial_tls)));
    let state_holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg).unwrap(),
    ));

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_state = Arc::clone(&state_holder);
    let srv_tls = Arc::clone(&tls_holder);
    let server_task = tokio::spawn(async move {
        let _ = run_server_with_tls_holder(srv_state, srv_tls, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    // Poll until TCP+UDP listener is accepting connections (avoid fixed sleep flakiness).
    let http_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("h3.example.com", listen_addr)
        .build()
        .unwrap();
    let mut h2_resp = None;
    for _ in 0..50 {
        if let Ok(r) = http_client
            .get(format!("https://h3.example.com:{port}/from-tcp"))
            .send()
            .await
        {
            h2_resp = Some(r);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let h2_resp = h2_resp.expect("HTTPS TCP listener became ready");
    assert_eq!(h2_resp.status(), StatusCode::OK);
    let alt_svc = h2_resp
        .headers()
        .get("alt-svc")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        alt_svc,
        format!("h3=\":{port}\"; ma=86400"),
        "expected Alt-Svc header on HTTPS TCP response"
    );
    assert_eq!(h2_resp.text().await.unwrap(), "GET /from-tcp body=");

    // 2. Real HTTP/3 (QUIC) GET + streaming POST over UDP
    let ep1 = build_h3_client_endpoint(cert1_der);
    let (status, headers, body) = send_h3_request(
        &ep1,
        listen_addr,
        "h3.example.com",
        "GET",
        "/hello-h3",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "GET /hello-h3 body=");
    assert!(
        headers.get("alt-svc").is_none(),
        "HTTP/3 responses must not emit redundant Alt-Svc header"
    );
    assert_eq!(
        headers.get("x-upstream").and_then(|v| v.to_str().ok()),
        Some("echo")
    );

    let (post_status, _, post_body) = send_h3_request(
        &ep1,
        listen_addr,
        "h3.example.com",
        "POST",
        "/upload",
        Some(Bytes::from_static(b"hello over quic!")),
    )
    .await;
    assert_eq!(post_status, StatusCode::OK);
    assert_eq!(post_body, "POST /upload body=hello over quic!");

    // 3. Hot-rotate TLS certificates repeatedly in `tls_holder` and verify every new QUIC
    //    connection picks up the newest cert (guards against pointer reuse in QUIC config cache).
    for (idx, host) in [
        (2, "rotated2.example.com"),
        (3, "rotated3.example.com"),
        (4, "rotated4.example.com"),
    ] {
        let (cert_pem, key_pem, cert_der) = make_self_signed_cert(host);
        let cert_path = tmp.join(format!("c{idx}.crt"));
        let key_path = tmp.join(format!("c{idx}.key"));
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        let rotated_acceptor = build_tls_acceptor(&axle::config::TlsConfig {
            cert_path: cert_path.display().to_string(),
            key_path: key_path.display().to_string(),
            ..Default::default()
        })
        .unwrap();
        tls_holder.store(Arc::new(Some(rotated_acceptor)));

        let ep = build_h3_client_endpoint(cert_der);
        let (rot_status, _, rot_body) =
            send_h3_request(&ep, listen_addr, host, "GET", "/after-rotate", None).await;
        assert_eq!(rot_status, StatusCode::OK);
        assert_eq!(rot_body, "GET /after-rotate body=");
    }

    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), server_task).await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn test_http3_idle_timeout_header_limit_and_graceful_shutdown() {
    // Slow echo upstream: `/slow` waits 300ms before answering so we can verify graceful drain.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let (up_stop_tx, mut up_stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut up_stop_rx => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break };
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = http1::Builder::new()
                            .serve_connection(io, service_fn(|req: Request<Incoming>| async move {
                                let path = req.uri().path().to_string();
                                if path == "/slow" {
                                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                                }
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(format!("ok:{path}"))))
                                    .unwrap();
                                Ok::<_, std::convert::Infallible>(resp)
                            }))
                            .await;
                    });
                }
            }
        }
    });

    let tmp = std::env::temp_dir().join(format!(
        "axle-h3-hardening-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let (cert_pem, key_pem, cert_der) = make_self_signed_cert("h3harden.example.com");
    let cert_path = tmp.join("c.crt");
    let key_path = tmp.join("c.key");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let listen_addr: SocketAddr = {
        let mut chosen = None;
        for _ in 0..16 {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = udp.local_addr().unwrap();
            if TcpListener::bind(addr).await.is_ok() {
                drop(udp);
                chosen = Some(addr);
                break;
            }
        }
        chosen.expect("find free TCP+UDP port")
    };

    let yaml = format!(
        r#"
version: 1
name: h3-harden
server:
  listen: "{listen_addr}"
  timeout: "5s"
  idle_timeout: "400ms"
  shutdown_timeout: "10s"
  http3: true
  http3_max_field_section_size: 2048
  tls:
    cert_path: "{}"
    key_path: "{}"
endpoints:
  - path: "/"
    path_type: "prefix"
    method: "ANY"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
"#,
        cert_path.display(),
        key_path.display()
    );

    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let tls_acceptor = build_tls_acceptor(cfg.server.tls.as_ref().unwrap()).unwrap();
    let tls_holder: TlsAcceptorHolder = Arc::new(ArcSwap::from_pointee(Some(tls_acceptor)));
    let state_holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg).unwrap(),
    ));

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_state = Arc::clone(&state_holder);
    let srv_tls = Arc::clone(&tls_holder);
    let server_task = tokio::spawn(async move {
        let _ = run_server_with_tls_holder(srv_state, srv_tls, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    // Wait for server readiness via HTTP/3 connect retry loop
    let ep = build_h3_client_endpoint(cert_der.clone());
    let mut idle_conn = None;
    for _ in 0..50 {
        if let Ok(connecting) = ep.connect(listen_addr, "h3harden.example.com") {
            if let Ok(c) = connecting.await {
                idle_conn = Some(c);
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let idle_conn = idle_conn.expect("connect to H3 server");

    // 1. H4: Idle H3 connection MUST time out and close (no server keep-alive defeating idle_timeout).
    let closed_in_time =
        tokio::time::timeout(std::time::Duration::from_secs(2), idle_conn.closed()).await;
    assert!(
        closed_in_time.is_ok(),
        "idle HTTP/3 connection must close after idle_timeout"
    );

    // 2. M1: Oversized HEADERS (> 2048 bytes) MUST be rejected by h3 max_field_section_size.
    let conn_hdr = ep
        .connect(listen_addr, "h3harden.example.com")
        .unwrap()
        .await
        .unwrap();
    let (mut driver_hdr, mut send_hdr) = h3::client::new(h3_quinn::Connection::new(conn_hdr))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver_hdr.poll_close(cx)).await;
    });
    let big_val = "x".repeat(4096);
    let oversized_req = Request::builder()
        .method("GET")
        .uri("https://h3harden.example.com/big-hdr")
        .header("x-big", big_val)
        .body(())
        .unwrap();
    let oversized_res = match send_hdr.send_request(oversized_req).await {
        Ok(mut s) => {
            let _ = s.finish().await;
            s.recv_response().await
        }
        Err(e) => Err(e),
    };
    let oversized_rejected = match &oversized_res {
        Err(_) => true,
        Ok(resp) => resp.status() == StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
    };
    assert!(
        oversized_rejected,
        "oversized HTTP/3 HEADERS must be rejected with error or 431, got {oversized_res:?}"
    );

    // 3. Graceful shutdown drains in-flight H3 request AND exits promptly once
    //    the in-flight stream finishes (must NOT hang for the 10s shutdown_timeout!).
    let ep_slow = build_h3_client_endpoint(cert_der);
    let slow_task = tokio::spawn(async move {
        send_h3_request(
            &ep_slow,
            listen_addr,
            "h3harden.example.com",
            "GET",
            "/slow",
            None,
        )
        .await
    });
    // Wait briefly so `/slow` is in-flight at the upstream, then trigger graceful shutdown.
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let shutdown_t0 = std::time::Instant::now();
    let _ = stop_tx.send(());

    let (slow_status, _, slow_body) =
        tokio::time::timeout(std::time::Duration::from_secs(3), slow_task)
            .await
            .expect("in-flight H3 request finished within timeout")
            .unwrap();
    assert_eq!(slow_status, StatusCode::OK);
    assert_eq!(slow_body, "ok:/slow");

    tokio::time::timeout(std::time::Duration::from_secs(3), server_task)
        .await
        .expect("server_task must finish promptly after in-flight H3 stream drains (not hang for 10s shutdown_timeout)")
        .unwrap();
    assert!(
        shutdown_t0.elapsed() < std::time::Duration::from_secs(3),
        "H3 graceful shutdown hung too long: {:?}",
        shutdown_t0.elapsed()
    );
    let _ = up_stop_tx.send(());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn test_http3_inline_small_body_multichunk_and_content_length_mismatch() {
    let (up_addr, _up_stop) = start_echo_upstream().await;
    let tmp = std::env::temp_dir().join(format!(
        "axle_h3_inline_body_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let (cert_pem, key_pem, cert_der) = make_self_signed_cert("h3inline.example.com");
    let cert_path = tmp.join("c.crt");
    let key_path = tmp.join("c.key");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let listen_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:{port}"
  tls:
    cert_path: "{}"
    key_path: "{}"
    http3: true
endpoints:
  - path: "/{{*rest}}"
    method: "ANY"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/{{rest}}"
"#,
        cert_path.display(),
        key_path.display()
    );
    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let acceptor = build_tls_acceptor(cfg.server.tls.as_ref().unwrap()).unwrap();
    let state_holder = Arc::new(ArcSwap::from_pointee(state));
    let tls_holder = Arc::new(ArcSwap::from_pointee(Some(acceptor)));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();

    let sh = Arc::clone(&state_holder);
    let th = Arc::clone(&tls_holder);
    let server_task = tokio::spawn(async move {
        run_server_with_tls_holder(sh, th, async move {
            let _ = stop_rx.await;
        })
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let ep = build_h3_client_endpoint(cert_der);
    let conn = ep
        .connect(listen_addr, "h3inline.example.com")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // 1. Multi-chunk small POST with matching Content-Length must reassemble cleanly via inline path.
    let req_ok = Request::builder()
        .method("POST")
        .uri("https://h3inline.example.com/multi")
        .header("content-length", "11")
        .body(())
        .unwrap();
    let mut s_ok = send_req.send_request(req_ok).await.unwrap();
    s_ok.send_data(Bytes::from_static(b"hello ")).await.unwrap();
    s_ok.send_data(Bytes::from_static(b"world")).await.unwrap();
    s_ok.finish().await.unwrap();
    let resp_ok = s_ok.recv_response().await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let mut out = Vec::new();
    while let Some(mut chunk) = s_ok.recv_data().await.unwrap() {
        out.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "POST /multi body=hello world"
    );

    // 2. Truncated body (shorter than declared Content-Length) must be rejected at H3 layer.
    let req_short = Request::builder()
        .method("POST")
        .uri("https://h3inline.example.com/short")
        .header("content-length", "20")
        .body(())
        .unwrap();
    let mut s_short = send_req.send_request(req_short).await.unwrap();
    s_short
        .send_data(Bytes::from_static(b"short"))
        .await
        .unwrap();
    s_short.finish().await.unwrap();
    assert!(
        s_short.recv_response().await.is_err(),
        "HTTP/3 request body shorter than Content-Length must be rejected"
    );

    // 3. Oversized body (longer than declared Content-Length) must be rejected at H3 layer.
    let req_long = Request::builder()
        .method("POST")
        .uri("https://h3inline.example.com/long")
        .header("content-length", "3")
        .body(())
        .unwrap();
    let mut s_long = send_req.send_request(req_long).await.unwrap();
    let _ = s_long.send_data(Bytes::from_static(b"123456")).await;
    let _ = s_long.finish().await;
    assert!(
        s_long.recv_response().await.is_err(),
        "HTTP/3 request body exceeding Content-Length must be rejected"
    );

    drop(send_req);
    driver_task.abort();
    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), server_task).await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn test_http3_disabled_with_proxy_protocol_and_empty_data_frame_flood_rejected() {
    // 1. Combining UDP-based HTTP/3 with TCP-only inbound PROXY protocol must suppress `Alt-Svc`
    //    and skip binding the UDP QUIC listener at runtime (so raw UDP peers cannot skew ClientIP).
    let tmp = std::env::temp_dir().join(format!(
        "axle-h3-empty-frames-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let (cert_pem, key_pem, cert_der) = make_self_signed_cert("h3empty.example.com");
    let cert_path = tmp.join("c.crt");
    let key_path = tmp.join("c.key");
    std::fs::write(&cert_path, &cert_pem).unwrap();
    std::fs::write(&key_path, &key_pem).unwrap();

    let pp_addr: SocketAddr = {
        let mut chosen = None;
        for _ in 0..16 {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = udp.local_addr().unwrap();
            if TcpListener::bind(addr).await.is_ok() {
                drop(udp);
                chosen = Some(addr);
                break;
            }
        }
        chosen.expect("find free TCP+UDP port for proxy_protocol test")
    };
    let pp_yaml = format!(
        r#"
version: 1
server:
  listen: "{pp_addr}"
  http3: true
  proxy_protocol: true
  trusted_proxies: ["127.0.0.1/32"]
  tls:
    cert_path: "{}"
    key_path: "{}"
endpoints:
  - path: "/ok"
    method: "GET"
    static_status: 503
"#,
        cert_path.display(),
        key_path.display()
    );
    let pp_cfg = GatewayConfig::from_yaml_str(&pp_yaml).expect("valid config with http3+pp");
    let pp_state = GatewayState::from_config(&pp_cfg).expect("compile http3+pp state");
    assert!(
        pp_state.config.alt_svc_header.is_none(),
        "Alt-Svc header must be suppressed when server.proxy_protocol is enabled"
    );
    let pp_tls = build_tls_acceptor(pp_cfg.server.tls.as_ref().unwrap()).unwrap();
    let (pp_stop_tx, pp_stop_rx) = oneshot::channel::<()>();
    let pp_task = tokio::spawn(async move {
        let _ = run_server_with_tls_holder(
            Arc::new(ArcSwap::from_pointee(pp_state)),
            Arc::new(ArcSwap::from_pointee(Some(pp_tls))),
            async move {
                let _ = pp_stop_rx.await;
            },
        )
        .await;
    });
    // Wait until TCP listener is listening on pp_addr, then prove UDP port was NOT bound by HTTP/3.
    let mut tcp_ready = false;
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(pp_addr).await.is_ok() {
            tcp_ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(tcp_ready, "TCP listener with proxy_protocol became ready");
    assert!(
        std::net::UdpSocket::bind(pp_addr).is_ok(),
        "HTTP/3 UDP socket must NOT be bound when server.proxy_protocol is enabled"
    );
    let _ = pp_stop_tx.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), pp_task).await;

    // 2. Empty DATA frame DoS cap on streaming HTTP/3 request body (no Content-Length)
    let (up_addr, _up_stop) = start_echo_upstream().await;

    let listen_addr: SocketAddr = {
        let mut chosen = None;
        for _ in 0..16 {
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = udp.local_addr().unwrap();
            if TcpListener::bind(addr).await.is_ok() {
                drop(udp);
                chosen = Some(addr);
                break;
            }
        }
        chosen.expect("find free TCP+UDP port")
    };

    let yaml = format!(
        r#"
version: 1
server:
  listen: "{listen_addr}"
  timeout: "5s"
  tls:
    cert_path: "{}"
    key_path: "{}"
    http3: true
endpoints:
  - path: "/stream"
    method: "POST"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
"#,
        cert_path.display(),
        key_path.display()
    );
    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let initial_tls = build_tls_acceptor(cfg.server.tls.as_ref().unwrap()).unwrap();
    let tls_holder: TlsAcceptorHolder = Arc::new(ArcSwap::from_pointee(Some(initial_tls)));
    let state_holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg).unwrap(),
    ));
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_state = Arc::clone(&state_holder);
    let srv_tls = Arc::clone(&tls_holder);
    let server_task = tokio::spawn(async move {
        let _ = run_server_with_tls_holder(srv_state, srv_tls, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    let ep = build_h3_client_endpoint(cert_der);
    let mut conn_opt = None;
    for _ in 0..40 {
        if let Ok(connecting) = ep.connect(listen_addr, "h3empty.example.com") {
            if let Ok(c) = connecting.await {
                conn_opt = Some(c);
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let conn = conn_opt.expect("QUIC connection established");
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // Send consecutive empty DATA frames (exceeding `MAX_CONSECUTIVE_EMPTY_DATA_FRAMES = 4`
    // in `src/net/http3.rs`): server must reject/abort rather than spinning forever.
    let req = Request::builder()
        .method("POST")
        .uri("https://h3empty.example.com/stream")
        .body(())
        .unwrap();
    let mut stream = send_req.send_request(req).await.unwrap();
    let mut rejected = false;
    for _ in 0..40 {
        if stream.send_data(Bytes::new()).await.is_err() {
            rejected = true;
            break;
        }
    }
    if !rejected {
        let _ = stream.finish().await;
        match stream.recv_response().await {
            Ok(resp) => {
                assert!(
                    resp.status().is_client_error() || resp.status().is_server_error(),
                    "excessive empty H3 DATA frames must not succeed, got {}",
                    resp.status()
                );
            }
            Err(_) => {
                // Stream reset / H3 error is expected rejection
            }
        }
    }

    drop(send_req);
    driver_task.abort();
    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), server_task).await;
    let _ = std::fs::remove_dir_all(&tmp);
}
