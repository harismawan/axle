use super::*;

#[tokio::test]
async fn test_item2_keepalive_sees_reload_and_does_not_pin_old_state() {
    let up_v1 = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"v":1}"#)))
            .unwrap()
    })
    .await;
    let up_v2 = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"v":2}"#)))
            .unwrap()
    })
    .await;

    let make_yaml = |up: &str| {
        format!(
            r#"
version: 1
server:
  listen: "127.0.0.1:0"
  idle_timeout: "30s"
endpoints:
  - path: "/ver"
    method: "GET"
    backends:
      - hosts: ["{up}"]
        url_pattern: "/ver"
"#
        )
    };

    let cfg1 = GatewayConfig::from_yaml_str(&make_yaml(&up_v1)).unwrap();
    let state1 = Arc::new(GatewayState::from_config(&cfg1).unwrap());
    let weak_v1 = Arc::downgrade(&state1);
    let holder = Arc::new(ArcSwap::new(state1));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let h_srv = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, h_srv, None, async {
            let _ = rx.await;
        })
        .await;
    });

    // Reuse one persistent HTTP/1.1 keep-alive connection across the reload
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(1)
        .build()
        .unwrap();
    let r1: Value = client
        .get(format!("http://{addr}/ver"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["v"], 1);

    // Reload to v2 while the keep-alive connection stays open and idle
    let cfg2 = GatewayConfig::from_yaml_str(&make_yaml(&up_v2)).unwrap();
    reload_state_from_config(&holder, &cfg2).unwrap();

    // Idle keep-alive connection must NOT pin old GatewayState v1
    assert!(
        weak_v1.upgrade().is_none(),
        "idle keep-alive connection must not pin old GatewayState after reload"
    );

    // Next request on the same keep-alive connection sees v2 immediately
    let r2: Value = client
        .get(format!("http://{addr}/ver"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["v"], 2);

    let _ = tx.send(());
}

#[tokio::test]
async fn test_item3_noop_streams_request_body_and_enforces_max_body_bytes() {
    use http_body_util::BodyExt as _;

    // Signal fired by upstream as soon as it receives the FIRST chunk, BEFORE client finishes sending.
    let (chunk1_tx, chunk1_rx) = tokio::sync::oneshot::channel::<()>();
    let chunk1_tx = Arc::new(parking_lot::Mutex::new(Some(chunk1_tx)));

    let c1_tx = Arc::clone(&chunk1_tx);
    let upstream_url = spawn_mock_server(move |req| {
        let c1_tx = Arc::clone(&c1_tx);
        async move {
            let mut body = req.into_body();
            let mut total = Vec::new();
            while let Some(frame_res) = body.frame().await {
                match frame_res {
                    Ok(frame) => {
                        if let Some(data) = frame.data_ref() {
                            if !data.is_empty() {
                                total.extend_from_slice(data);
                                if let Some(tx) = c1_tx.lock().take() {
                                    let _ = tx.send(());
                                }
                            }
                        }
                    }
                    Err(_) => {
                        return Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Full::new(Bytes::from_static(b"stream-aborted")))
                            .unwrap();
                    }
                }
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(Full::new(Bytes::from(total)))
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
  - path: "/upload"
    method: "POST"
    timeout: "5s"
    max_body_bytes: 64
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/upload"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // (a) Incremental streaming test: send chunk 1, wait for upstream to observe chunk 1 BEFORE
    // sending chunk 2 and terminating chunked encoding. If Axle buffered, this would deadlock/timeout!
    let mut sock = TcpStream::connect(gw_addr).await.unwrap();
    let head_and_c1 = format!(
        "POST /upload HTTP/1.1\r\nHost: {gw_addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"
    );
    sock.write_all(head_and_c1.as_bytes()).await.unwrap();
    sock.flush().await.unwrap();

    tokio::time::timeout(std::time::Duration::from_secs(2), chunk1_rx)
        .await
        .expect("upstream must receive first chunk before client finishes body (no buffering)")
        .unwrap();

    // Now send chunk 2 and end-of-stream
    sock.write_all(b"6\r\n world\r\n0\r\n\r\n").await.unwrap();
    sock.flush().await.unwrap();

    let mut resp_buf = Vec::new();
    sock.read_to_end(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"), "got: {resp_str}");
    assert!(resp_str.ends_with("hello world"), "got: {resp_str}");

    // (b) Streaming chunked upload exceeding max_body_bytes (64) without Content-Length -> 413
    let mut sock2 = TcpStream::connect(gw_addr).await.unwrap();
    let chunk_50 = "a".repeat(50);
    let oversized_chunked = format!(
        "POST /upload HTTP/1.1\r\nHost: {gw_addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n32\r\n{chunk_50}\r\n32\r\n{chunk_50}\r\n0\r\n\r\n"
    );
    sock2.write_all(oversized_chunked.as_bytes()).await.unwrap();
    sock2.flush().await.unwrap();

    let mut resp2_buf = Vec::new();
    sock2.read_to_end(&mut resp2_buf).await.unwrap();
    let resp2_str = String::from_utf8_lossy(&resp2_buf);
    assert!(
        resp2_str.starts_with("HTTP/1.1 413 "),
        "chunked upload exceeding max_body_bytes should return 413, got: {resp2_str}"
    );

    // (c) Upload with Content-Length > max_body_bytes -> immediate 413
    let client = reqwest::Client::new();
    let r_cl = client
        .post(format!("{gw_url}/upload"))
        .body(vec![b'z'; 100])
        .send()
        .await
        .unwrap();
    assert_eq!(r_cl.status(), 413);

    // (d) Spoofed WebSocket upgrade headers with Content-Length > max_body_bytes -> still immediate 413
    let mut sock3 = TcpStream::connect(gw_addr).await.unwrap();
    sock3
        .write_all(
            b"POST /upload HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: websocket\r\nContent-Length: 100\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp3_buf = Vec::new();
    sock3.read_to_end(&mut resp3_buf).await.unwrap();
    let resp3_str = String::from_utf8_lossy(&resp3_buf);
    assert!(
        resp3_str.starts_with("HTTP/1.1 413 "),
        "spoofed WebSocket upgrade with oversized Content-Length must return 413, got: {resp3_str}"
    );

    let _ = shutdown.send(());
}

struct MpscFrameBody {
    rx: tokio::sync::mpsc::UnboundedReceiver<hyper::body::Frame<Bytes>>,
}

impl hyper::body::Body for MpscFrameBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(frame)) => std::task::Poll::Ready(Some(Ok(frame))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[tokio::test]
async fn test_item1_grpc_bidi_and_client_streaming_over_h2c() {
    use http_body_util::BodyExt as _;
    use hyper::body::Frame;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    // Spawn a real HTTP/2-only (h2c) mock gRPC server
    let h2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = h2_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_string();
                        let te_header = req
                            .headers()
                            .get("te")
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string());

                        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Frame<Bytes>>();

                        match path.as_str() {
                            "/grpc.Echo/Bidi" => {
                                let mut in_body = req.into_body();
                                tokio::spawn(async move {
                                    let mut seen_req_trailer = String::new();
                                    while let Some(Ok(frame)) = in_body.frame().await {
                                        if let Some(data) = frame.data_ref() {
                                            let mut echoed = Vec::with_capacity(5 + data.len());
                                            echoed.extend_from_slice(b"echo:");
                                            echoed.extend_from_slice(data);
                                            let _ = tx.send(Frame::data(Bytes::from(echoed)));
                                        } else if let Some(tr) = frame.trailers_ref() {
                                            if let Some(v) = tr
                                                .get("x-req-trailer")
                                                .and_then(|v| v.to_str().ok())
                                            {
                                                seen_req_trailer = v.to_string();
                                            }
                                        }
                                    }
                                    let mut resp_tr = http::HeaderMap::new();
                                    resp_tr
                                        .insert("grpc-status", http::HeaderValue::from_static("0"));
                                    if let Ok(hv) = http::HeaderValue::from_str(&seen_req_trailer) {
                                        resp_tr.insert("x-echoed-trailer", hv);
                                    }
                                    if let Some(te) = te_header {
                                        if let Ok(hv) = http::HeaderValue::from_str(&te) {
                                            resp_tr.insert("x-saw-te", hv);
                                        }
                                    }
                                    let _ = tx.send(Frame::trailers(resp_tr));
                                });
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/grpc")
                                        .body(MpscFrameBody { rx })
                                        .unwrap(),
                                )
                            }
                            "/grpc.Echo/ClientStream" => {
                                let mut in_body = req.into_body();
                                let mut parts = Vec::new();
                                let mut cs_trailer = String::new();
                                while let Some(Ok(frame)) = in_body.frame().await {
                                    if let Some(data) = frame.data_ref() {
                                        parts.push(String::from_utf8_lossy(data).to_string());
                                    } else if let Some(tr) = frame.trailers_ref() {
                                        if let Some(v) =
                                            tr.get("x-cs-trailer").and_then(|v| v.to_str().ok())
                                        {
                                            cs_trailer = v.to_string();
                                        }
                                    }
                                }
                                let summary = format!(
                                    "{}|tr={}|te={}",
                                    parts.join(","),
                                    cs_trailer,
                                    te_header.as_deref().unwrap_or("none")
                                );
                                let _ = tx.send(Frame::data(Bytes::from(summary)));
                                let mut resp_tr = http::HeaderMap::new();
                                resp_tr.insert("grpc-status", http::HeaderValue::from_static("0"));
                                let _ = tx.send(Frame::trailers(resp_tr));
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/grpc")
                                        .body(MpscFrameBody { rx })
                                        .unwrap(),
                                )
                            }
                            _ => {
                                let body_str = te_header.unwrap_or_else(|| "none".to_string());
                                let _ = tx.send(Frame::data(Bytes::from(body_str)));
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(MpscFrameBody { rx })
                                        .unwrap(),
                                )
                            }
                        }
                    },
                );
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/{{*rest}}"
    method: "ANY"
    timeout: "5s"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["http://{h2_addr}"]
        url_pattern: "/{{rest}}"
        http2_only: true
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // Connect an HTTP/2 (h2c) client directly to Axle
    let tcp = TcpStream::connect(gw_addr).await.unwrap();
    let (mut sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // (a) Bidi gRPC streaming: verify frames are echoed incrementally BEFORE client finishes!
    let (req_tx, req_rx) = tokio::sync::mpsc::unbounded_channel::<Frame<Bytes>>();
    let bidi_req = hyper::Request::builder()
        .method("POST")
        .uri("/grpc.Echo/Bidi")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(MpscFrameBody { rx: req_rx })
        .unwrap();

    let mut bidi_resp = sender.send_request(bidi_req).await.unwrap();
    assert_eq!(bidi_resp.status(), StatusCode::OK);

    // Send frame 1 and verify echo arrives BEFORE sending frame 2
    req_tx
        .send(Frame::data(Bytes::from_static(b"msg-1")))
        .unwrap();
    let f1 = tokio::time::timeout(std::time::Duration::from_secs(2), bidi_resp.frame())
        .await
        .expect("bidi frame 1 must arrive incrementally before client finishes")
        .unwrap()
        .unwrap();
    assert_eq!(f1.into_data().unwrap(), Bytes::from_static(b"echo:msg-1"));

    // Send frame 2 and verify echo arrives BEFORE closing request stream
    req_tx
        .send(Frame::data(Bytes::from_static(b"msg-2")))
        .unwrap();
    let f2 = tokio::time::timeout(std::time::Duration::from_secs(2), bidi_resp.frame())
        .await
        .expect("bidi frame 2 must arrive incrementally")
        .unwrap()
        .unwrap();
    assert_eq!(f2.into_data().unwrap(), Bytes::from_static(b"echo:msg-2"));

    // Send request trailer and finish client stream
    let mut req_tr = http::HeaderMap::new();
    req_tr.insert("x-req-trailer", http::HeaderValue::from_static("bidi-ok"));
    req_tx.send(Frame::trailers(req_tr)).unwrap();
    drop(req_tx);

    // Receive response trailers including grpc-status and echoed request trailer
    let f_tr = tokio::time::timeout(std::time::Duration::from_secs(2), bidi_resp.frame())
        .await
        .expect("bidi response trailers must arrive")
        .unwrap()
        .unwrap();
    let tr = f_tr
        .into_trailers()
        .expect("expected response trailers frame");
    assert_eq!(tr.get("grpc-status").unwrap(), "0");
    assert_eq!(tr.get("x-echoed-trailer").unwrap(), "bidi-ok");
    assert_eq!(tr.get("x-saw-te").unwrap(), "trailers");

    // (b) Client-streaming gRPC over h2c with request trailers + response grpc-status trailer
    let (cs_tx, cs_rx) = tokio::sync::mpsc::unbounded_channel::<Frame<Bytes>>();
    let cs_req = hyper::Request::builder()
        .method("POST")
        .uri("/grpc.Echo/ClientStream")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(MpscFrameBody { rx: cs_rx })
        .unwrap();
    let cs_fut = sender.send_request(cs_req);
    cs_tx.send(Frame::data(Bytes::from_static(b"a"))).unwrap();
    cs_tx.send(Frame::data(Bytes::from_static(b"b"))).unwrap();
    let mut cs_tr = http::HeaderMap::new();
    cs_tr.insert("x-cs-trailer", http::HeaderValue::from_static("fin"));
    cs_tx.send(Frame::trailers(cs_tr)).unwrap();
    drop(cs_tx);

    let mut cs_resp = cs_fut.await.unwrap();
    assert_eq!(cs_resp.status(), StatusCode::OK);
    let mut cs_data = Vec::new();
    let mut cs_grpc_status = None;
    while let Some(Ok(frame)) = cs_resp.frame().await {
        if let Some(d) = frame.data_ref() {
            cs_data.extend_from_slice(d);
        } else if let Some(t) = frame.trailers_ref() {
            cs_grpc_status = t
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
        }
    }
    assert_eq!(
        String::from_utf8(cs_data).unwrap(),
        "a,b|tr=fin|te=trailers"
    );
    assert_eq!(cs_grpc_status.as_deref(), Some("0"));

    // (c) Non-"trailers" TE values must be stripped (even over HTTP/1.1 with input_headers: ["*"])
    let http1_client = reqwest::Client::new();
    let r_bad_te = http1_client
        .get(format!("{gw_url}/grpc.Echo/CheckTe"))
        .header("TE", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_te.text().await.unwrap(), "none");

    let r_mixed_te = http1_client
        .get(format!("{gw_url}/grpc.Echo/CheckTe"))
        .header("TE", "deflate, trailers")
        .send()
        .await
        .unwrap();
    assert_eq!(r_mixed_te.text().await.unwrap(), "none");

    let r_ok_te = http1_client
        .get(format!("{gw_url}/grpc.Echo/CheckTe"))
        .header("TE", "trailers")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok_te.text().await.unwrap(), "trailers");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_item4_upstream_tls_custom_ca_mtls_server_name_and_skip_verify() {
    use hyper_util::rt::TokioIo;
    use tokio_rustls::TlsAcceptor;

    #[allow(deprecated)]
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // 1. Generate a private CA + server/client leaf certs
    let ca = TestCa::generate("Axle Test CA");
    let (srv_cert, srv_key) = ca.sign_leaf(
        Some("upstream.internal"),
        vec!["upstream.internal".to_string()],
    );
    let (cli_cert, cli_key) = ca.sign_leaf(Some("axle-client"), vec!["axle-client".to_string()]);
    let ca_cert = ca.cert;

    // Write PEM files to temp dir
    let tmp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let ca_path = tmp_dir.join(format!("axle_up_ca_{pid}.pem"));
    let cli_cert_path = tmp_dir.join(format!("axle_up_cli_cert_{pid}.pem"));
    let cli_key_path = tmp_dir.join(format!("axle_up_cli_key_{pid}.pem"));
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();
    std::fs::write(&cli_cert_path, cli_cert.pem()).unwrap();
    std::fs::write(&cli_key_path, cli_key.serialize_pem()).unwrap();

    // Helper to spawn an HTTPS upstream server (optionally requiring client mTLS cert)
    let spawn_tls_upstream = |require_client_cert: bool| {
        let srv_cert_der = srv_cert.der().clone();
        let srv_key_der =
            rustls::pki_types::PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap();
        let ca_der = ca_cert.der().clone();

        async move {
            let mut srv_cfg = if require_client_cert {
                let mut client_roots = rustls::RootCertStore::empty();
                client_roots.add(ca_der).unwrap();
                let verifier =
                    rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots))
                        .build()
                        .unwrap();
                rustls::ServerConfig::builder()
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(vec![srv_cert_der], srv_key_der)
                    .unwrap()
            } else {
                rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(vec![srv_cert_der], srv_key_der)
                    .unwrap()
            };
            srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acc.accept(stream).await else {
                            return;
                        };
                        let io = TokioIo::new(tls_stream);
                        let svc = hyper::service::service_fn(|_req| async {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from_static(br#"{"tls":"ok"}"#)))
                                    .unwrap(),
                            )
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            });
            format!("https://{addr}")
        }
    };

    let tls_upstream = spawn_tls_upstream(false).await;
    let mtls_upstream = spawn_tls_upstream(true).await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/untrusted"
    method: "GET"
    backends:
      - hosts: ["{tls_upstream}"]
        url_pattern: "/ok"
  - path: "/custom-ca"
    method: "GET"
    backends:
      - hosts: ["{tls_upstream}"]
        url_pattern: "/ok"
        tls:
          ca_file: "{ca}"
          server_name: "upstream.internal"
  - path: "/custom-ca-dup"
    method: "GET"
    backends:
      - hosts: ["{tls_upstream}"]
        url_pattern: "/ok"
        tls:
          ca_file: "{ca}"
          server_name: "upstream.internal"
  - path: "/mtls-missing-client-cert"
    method: "GET"
    backends:
      - hosts: ["{mtls_upstream}"]
        url_pattern: "/ok"
        tls:
          ca_file: "{ca}"
          server_name: "upstream.internal"
  - path: "/mtls-ok"
    method: "GET"
    backends:
      - hosts: ["{mtls_upstream}"]
        url_pattern: "/ok"
        tls:
          ca_file: "{ca}"
          client_cert_file: "{cc}"
          client_key_file: "{ck}"
          server_name: "upstream.internal"
  - path: "/skip-verify"
    method: "GET"
    backends:
      - hosts: ["{tls_upstream}"]
        url_pattern: "/ok"
        tls:
          insecure_skip_verify: true
"#,
        ca = ca_path.display(),
        cc = cli_cert_path.display(),
        ck = cli_key_path.display(),
    );

    // Verify two backends with identical TLS config share the exact same compiled Arc<UpstreamClient>
    let cfg = GatewayConfig::from_yaml_str(&yaml).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let c1 = state.config.endpoints[1].backends[0]
        .client
        .as_ref()
        .unwrap();
    let c2 = state.config.endpoints[2].backends[0]
        .client
        .as_ref()
        .unwrap();
    assert!(
        Arc::ptr_eq(c1, c2),
        "identical backend TLS configs must reuse one compiled UpstreamClient"
    );
    drop(state);

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Default client rejects private CA cert -> 502
    assert_eq!(
        client
            .get(format!("{gw_url}/untrusted"))
            .send()
            .await
            .unwrap()
            .status(),
        502
    );

    // 2. Custom CA + server_name override succeeds -> 200
    let r_ca = client
        .get(format!("{gw_url}/custom-ca"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ca.status(), 200);
    assert_eq!(r_ca.json::<Value>().await.unwrap()["tls"], "ok");

    // 3. mTLS upstream rejects connection without client cert -> 502
    assert_eq!(
        client
            .get(format!("{gw_url}/mtls-missing-client-cert"))
            .send()
            .await
            .unwrap()
            .status(),
        502
    );

    // 4. mTLS with valid client cert + key + custom CA succeeds -> 200
    let r_mtls = client
        .get(format!("{gw_url}/mtls-ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_mtls.status(), 200);
    assert_eq!(r_mtls.json::<Value>().await.unwrap()["tls"], "ok");

    // 5. insecure_skip_verify succeeds against untrusted self-signed cert -> 200
    let r_skip = client
        .get(format!("{gw_url}/skip-verify"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_skip.status(), 200);
    assert_eq!(r_skip.json::<Value>().await.unwrap()["tls"], "ok");

    let _ = shutdown.send(());
    let _ = std::fs::remove_file(&ca_path);
    let _ = std::fs::remove_file(&cli_cert_path);
    let _ = std::fs::remove_file(&cli_key_path);
}

#[tokio::test]
async fn test_item6_backend_host_header_and_preserve_host() {
    let upstream_url = spawn_mock_server(|req| async move {
        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let payload = serde_json::json!({ "host": host });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::to_vec(&payload).unwrap(),
            )))
            .unwrap()
    })
    .await;
    let upstream_authority = upstream_url.strip_prefix("http://").unwrap().to_string();

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/default-host"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
  - path: "/fixed-host-noop"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
        host_header: "virtual.internal.example"
  - path: "/preserve-host-noop"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
        preserve_host: true
  - path: "/fixed-host-json"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
        host_header: "json-vhost.example:8443"
  - path: "/preserve-host-json"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/echo"
        preserve_host: true
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Default derives Host from upstream URL
    let r_def: Value = client
        .get(format!("{gw_url}/default-host"))
        .header("Host", "client.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_def["host"], upstream_authority);

    // 2. Fixed host_header (no-op + json)
    let r_fix_noop: Value = client
        .get(format!("{gw_url}/fixed-host-noop"))
        .header("Host", "client.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_fix_noop["host"], "virtual.internal.example");

    let r_fix_json: Value = client
        .get(format!("{gw_url}/fixed-host-json"))
        .header("Host", "client.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_fix_json["host"], "json-vhost.example:8443");

    // 3. preserve_host forwards incoming client's Host (no-op + json)
    let r_pres_noop: Value = client
        .get(format!("{gw_url}/preserve-host-noop"))
        .header("Host", "tenant-a.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_pres_noop["host"], "tenant-a.public.example");

    let r_pres_json: Value = client
        .get(format!("{gw_url}/preserve-host-json"))
        .header("Host", "tenant-b.public.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_pres_json["host"], "tenant-b.public.example");

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_item5_active_health_check_outlier_detection_metrics_and_reload_cleanup() {
    use std::sync::atomic::AtomicBool;
    let up1_health_ok = Arc::new(AtomicBool::new(true));
    let up2_health_ok = Arc::new(AtomicBool::new(true));
    let up1_probes = Arc::new(AtomicUsize::new(0));
    let up2_probes = Arc::new(AtomicUsize::new(0));

    let h1 = Arc::clone(&up1_health_ok);
    let p1 = Arc::clone(&up1_probes);
    let up1 = spawn_mock_server(move |req| {
        let h1 = Arc::clone(&h1);
        let p1 = Arc::clone(&p1);
        async move {
            if req.uri().path() == "/health" {
                p1.fetch_add(1, Ordering::Relaxed);
                let code = if h1.load(Ordering::Relaxed) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                Response::builder()
                    .status(code)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"host":"up1"}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let h2 = Arc::clone(&up2_health_ok);
    let p2 = Arc::clone(&up2_probes);
    let up2 = spawn_mock_server(move |req| {
        let h2 = Arc::clone(&h2);
        let p2 = Arc::clone(&p2);
        async move {
            if req.uri().path() == "/health" {
                p2.fetch_add(1, Ordering::Relaxed);
                let code = if h2.load(Ordering::Relaxed) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                Response::builder()
                    .status(code)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"host":"up2"}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let od_good = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"host":"good"}"#)))
            .unwrap()
    })
    .await;

    let od_bad_hits = Arc::new(AtomicUsize::new(0));
    let b_hits = Arc::clone(&od_bad_hits);
    let od_bad = spawn_mock_server(move |_req| {
        let b_hits = Arc::clone(&b_hits);
        async move {
            b_hits.fetch_add(1, Ordering::Relaxed);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from_static(b"err")))
                .unwrap()
        }
    })
    .await;

    let yaml_v1 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - path: "/active"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{up1}", "{up2}"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "35ms"
          timeout: "500ms"
          healthy_threshold: 2
          unhealthy_threshold: 2
          expected_status: 200
  - path: "/outlier"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{od_bad}", "{od_good}"]
        url_pattern: "/data"
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "2s"
          max_ejection_time: "10s"
"#
    );

    let cfg1 = GatewayConfig::from_yaml_str(&yaml_v1).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&cfg1).unwrap(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let h_srv = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, h_srv, None, async {
            let _ = rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    let gw_url = format!("http://{addr}");

    // 1. Mark up2 unhealthy via active health check -> traffic routes exclusively to up1
    up2_health_ok.store(false, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;

    let metrics_1 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_1.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /active\",backend=\"0\",host=\"{up1}\"}} 1"
        )),
        "expected up1 healthy=1 in metrics:\n{metrics_1}"
    );
    assert!(
        metrics_1.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /active\",backend=\"0\",host=\"{up2}\"}} 0"
        )),
        "expected up2 healthy=0 in metrics:\n{metrics_1}"
    );

    for _ in 0..6 {
        let v: Value = client
            .get(format!("{gw_url}/active"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["host"], "up1", "unhealthy up2 must be skipped");
    }

    // 2. Mark up1 unhealthy too -> all hosts unhealthy -> fail open still serves 200
    up1_health_ok.store(false, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;
    let r_fail_open = client.get(format!("{gw_url}/active")).send().await.unwrap();
    assert_eq!(
        r_fail_open.status(),
        200,
        "all hosts unhealthy must fail open and still try hosts"
    );

    // 3. Recover both hosts -> up2 becomes healthy again
    up1_health_ok.store(true, Ordering::Relaxed);
    up2_health_ok.store(true, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;
    let mut seen_up2 = false;
    for _ in 0..6 {
        let v: Value = client
            .get(format!("{gw_url}/active"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if v["host"] == "up2" {
            seen_up2 = true;
        }
    }
    assert!(seen_up2, "recovered up2 must re-enter round-robin");

    // 4. Passive outlier detection: 2 consecutive 5xx on od_bad ejects it
    // Trigger enough requests for od_bad to receive 2 5xx responses
    for _ in 0..4 {
        let _ = client
            .get(format!("{gw_url}/outlier"))
            .send()
            .await
            .unwrap();
    }
    assert_eq!(
        od_bad_hits.load(Ordering::Relaxed),
        2,
        "od_bad should be ejected right after 2 consecutive 5xx failures"
    );
    // Next 5 requests must ALL hit od_good (od_bad stays ejected)
    for _ in 0..5 {
        let r = client
            .get(format!("{gw_url}/outlier"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["host"], "good");
    }
    assert_eq!(od_bad_hits.load(Ordering::Relaxed), 2);

    let metrics_2 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_2.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /outlier\",backend=\"0\",host=\"{od_bad}\"}} 0"
        )),
        "ejected outlier host must report 0 in metrics:\n{metrics_2}"
    );

    // 5. Reload config removing health-checked backend -> old probe tasks MUST abort (no leak)
    let yaml_v2 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/simple"
    method: "GET"
    backends:
      - hosts: ["{od_good}"]
        url_pattern: "/data"
"#
    );
    let cfg2 = GatewayConfig::from_yaml_str(&yaml_v2).unwrap();
    reload_state_from_config(&holder, &cfg2).unwrap();
    // Wait a tick for aborted tasks to drop cleanly, then snapshot probe counts
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let p1_after = up1_probes.load(Ordering::Relaxed);
    let p2_after = up2_probes.load(Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        up1_probes.load(Ordering::Relaxed),
        p1_after,
        "old health check probe task for up1 leaked after reload"
    );
    assert_eq!(
        up2_probes.load(Ordering::Relaxed),
        p2_after,
        "old health check probe task for up2 leaked after reload"
    );

    let _ = tx.send(());
}

#[tokio::test]
async fn test_item7_dns_discovery_end_to_end() {
    use std::sync::atomic::AtomicBool;

    // Spawn mock upstream on 127.0.0.1:<port> with /health endpoint
    let health_ok = Arc::new(AtomicBool::new(true));
    let h_flag = Arc::clone(&health_ok);
    let up_url = spawn_mock_server(move |req| {
        let h_flag = Arc::clone(&h_flag);
        async move {
            if req.uri().path() == "/health" {
                let code = if h_flag.load(Ordering::Relaxed) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                Response::builder()
                    .status(code)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"discovered":true}"#)))
                    .unwrap()
            }
        }
    })
    .await;
    let up_port: u16 = up_url.rsplit(':').next().unwrap().parse().unwrap();

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - path: "/dns-ok"
    method: "GET"
    output_encoding: "json"
    backends:
      - discovery:
          dns: "127.0.0.1"
          port: {up_port}
          scheme: "http"
          refresh_interval: "100ms"
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "40ms"
          timeout: "500ms"
          healthy_threshold: 1
          unhealthy_threshold: 1
          expected_status: 200
        outlier_detection:
          consecutive_failures: 3
          base_ejection_time: "1s"
          max_ejection_time: "5s"
  - path: "/dns-fail"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - discovery:
          dns: "does-not-exist.invalid"
          port: 9999
          scheme: "http"
          refresh_interval: "5s"
        url_pattern: "/data"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Wait briefly for initial background DNS discovery & health check tick
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    // 1. Discovered host resolves and serves 200
    let r_ok = client.get(format!("{gw_url}/dns-ok")).send().await.unwrap();
    assert_eq!(r_ok.status(), 200);
    let body_ok: Value = r_ok.json().await.unwrap();
    assert_eq!(body_ok["discovered"], true);

    // 2. Active health check applies to discovered host and exposes gauge in /__metrics
    let m1 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        m1.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /dns-ok\",backend=\"0\",host=\"http://127.0.0.1:{up_port}\"}} 1"
        )),
        "discovered host should appear healthy in /__metrics:\n{m1}"
    );

    health_ok.store(false, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let m2 = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        m2.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"GET /dns-ok\",backend=\"0\",host=\"http://127.0.0.1:{up_port}\"}} 0"
        )),
        "health check must mark unhealthy discovered host as 0 in /__metrics:\n{m2}"
    );

    // 3. Initial DNS resolution failure returns 503 with a clear error message
    let r_503 = client
        .get(format!("{gw_url}/dns-fail"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_503.status(), 503);
    let body_503: Value = r_503.json().await.unwrap();
    assert!(
        body_503["error"]
            .as_str()
            .unwrap_or("")
            .contains("no upstream hosts available"),
        "expected clear 503 discovery error, got: {body_503}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_review_client_aborted_upload_does_not_trip_breaker_or_outlier() {
    use http_body_util::BodyExt as _;

    let upstream_url = spawn_mock_server(|req| async move {
        let mut body = req.into_body();
        let mut total = 0usize;
        while let Some(frame_res) = body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(d) = frame.data_ref() {
                        total += d.len();
                    }
                }
                Err(_) => {
                    return Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::from_static(b"client-aborted")))
                        .unwrap();
                }
            }
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(format!(r#"{{"bytes":{total}}}"#))))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - path: "/upload"
    method: "POST"
    timeout: "3s"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/upload"
        circuit_breaker:
          max_errors: 2
          timeout: "10s"
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "10s"
          max_ejection_time: "30s"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap();

    // Send 3 aborted uploads: Content-Length: 100, only 10 bytes sent, then shutdown write side.
    for i in 0..3 {
        let mut sock = TcpStream::connect(gw_addr).await.unwrap();
        let partial = format!(
            "POST /upload HTTP/1.1\r\nHost: {gw_addr}\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789"
        );
        sock.write_all(partial.as_bytes()).await.unwrap();
        sock.shutdown().await.unwrap();

        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 "),
            "aborted upload #{i} must return 400 (not 502/503), got: {resp_str}"
        );
    }

    // Normal upload right after must return 200 (breaker NOT open, host NOT ejected)
    let client = reqwest::Client::new();
    let ok_resp = client
        .post(format!("{gw_url}/upload"))
        .body("hello-world")
        .send()
        .await
        .unwrap();
    assert_eq!(
        ok_resp.status(),
        200,
        "client-aborted uploads must not open circuit breaker"
    );
    let ok_json: Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_json["bytes"], 11);

    let metrics = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("axle_backend_errors_total 0"),
        "client-aborted uploads must not increment backend_errors:\n{metrics}"
    );
    assert!(
        metrics.contains("axle_circuit_open_total 0"),
        "client-aborted uploads must not open circuit breaker:\n{metrics}"
    );
    assert!(
        metrics.contains(&format!(
            "axle_backend_host_healthy{{endpoint=\"POST /upload\",backend=\"0\",host=\"{upstream_url}\"}} 1"
        )),
        "client-aborted uploads must not eject host:\n{metrics}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_review_health_probes_run_concurrently_not_sequentially() {
    let spawn_hanging = || async {
        spawn_mock_server(|_req| async move {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()))
                .unwrap()
        })
        .await
    };
    let h1 = spawn_hanging().await;
    let h2 = spawn_hanging().await;
    let h3 = spawn_hanging().await;

    let fast_probes = Arc::new(AtomicUsize::new(0));
    let fp = Arc::clone(&fast_probes);
    let fast = spawn_mock_server(move |_req| {
        let fp = Arc::clone(&fp);
        async move {
            fp.fetch_add(1, Ordering::Relaxed);
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    // 3 hanging hosts (timeout=180ms each) + 1 fast host; unhealthy_threshold=2, interval=100ms.
    // Sequentially, 2 probe rounds would take >= 2 * (3 * 180ms) = 1080ms.
    // Concurrently, 2 probe rounds complete in ~360ms (< 650ms).
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  metrics_enabled: true
endpoints:
  - path: "/pool"
    method: "GET"
    backends:
      - hosts: ["{h1}", "{h2}", "{h3}", "{fast}"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "100ms"
          timeout: "180ms"
          healthy_threshold: 1
          unhealthy_threshold: 2
          expected_status: 200
"#
    );

    let t0 = std::time::Instant::now();
    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();

    // Poll until all 3 hanging hosts are marked unhealthy (0)
    let mut all_marked = false;
    while t0.elapsed() < std::time::Duration::from_millis(700) {
        let m = client
            .get(format!("{gw_url}/__metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let h1_down = m.contains(&format!("host=\"{h1}\"}} 0"));
        let h2_down = m.contains(&format!("host=\"{h2}\"}} 0"));
        let h3_down = m.contains(&format!("host=\"{h3}\"}} 0"));
        let fast_up = m.contains(&format!("host=\"{fast}\"}} 1"));
        if h1_down && h2_down && h3_down && fast_up {
            all_marked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }

    assert!(
        all_marked,
        "concurrent probes must mark all 3 hanging hosts unhealthy within 700ms (elapsed={:?})",
        t0.elapsed()
    );
    assert!(
        fast_probes.load(Ordering::Relaxed) >= 2,
        "fast host must be probed promptly without waiting behind hanging hosts"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_review_https_discovery_defaults_tls_server_name_to_dns() {
    use hyper_util::rt::TokioIo;
    use tokio_rustls::TlsAcceptor;

    #[allow(deprecated)]
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Generate CA + server cert whose SAN is ONLY "localhost" (NOT 127.0.0.1 or ::1!)
    let ca = TestCa::generate("Axle Disc CA");
    let (srv_cert, srv_key) = ca.sign_leaf(None, vec!["localhost".to_string()]);
    let ca_cert = ca.cert;

    let tmp_dir = std::env::temp_dir();
    let ca_path = tmp_dir.join(format!("axle_disc_https_ca_{}.pem", std::process::id()));
    std::fs::write(&ca_path, ca_cert.pem()).unwrap();

    let mut srv_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![srv_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(srv_key.serialize_der()).unwrap(),
        )
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    // Bind on 127.0.0.1:<port> AND (if available) [::1]:<same_port> so `localhost` resolves cleanly on IPv4/IPv6
    let v4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = v4_listener.local_addr().unwrap().port();
    let v6_listener = TcpListener::bind(format!("[::1]:{port}")).await.ok();

    let spawn_accept = |listener: TcpListener, acc: TlsAcceptor| {
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acc = acc.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acc.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = hyper::service::service_fn(|_req| async {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from_static(br#"{"https_disc":"ok"}"#)))
                                .unwrap(),
                        )
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
    };
    spawn_accept(v4_listener, acceptor.clone());
    if let Some(l6) = v6_listener {
        spawn_accept(l6, acceptor);
    }

    // Notice: discovery.scheme = "https", tls.ca_file set, NO explicit tls.server_name!
    // Must automatically default TLS server_name to discovery.dns ("localhost") so cert verification passes.
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/disc-https"
    method: "GET"
    backends:
      - discovery:
          dns: "localhost"
          port: {port}
          scheme: "https"
          refresh_interval: "100ms"
        url_pattern: "/ok"
        tls:
          ca_file: "{}"
"#,
        ca_path.display()
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{gw_url}/disc-https"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "HTTPS discovery must default TLS server_name to discovery.dns ('localhost')"
    );
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["https_disc"], "ok");

    let _ = shutdown.send(());
    let _ = std::fs::remove_file(&ca_path);
}

#[tokio::test]
async fn test_slow_reader_disconnected_by_write_timeout_and_releases_permit() {
    // Raw HTTP/1.1 upstream serving:
    // - GET /stream: large chunked stream (up to 32 MiB in 64 KiB chunks) to fill loopback TCP buffers
    // - GET /ok: tiny JSON 200 response
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let payload = vec![b'x'; 64 * 1024];
        let chunk_header = format!("{:x}\r\n", payload.len());
        while let Ok((mut sock, _)) = up_listener.accept().await {
            let payload = payload.clone();
            let chunk_header = chunk_header.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let n = match sock.read(&mut req_buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.starts_with("GET /ok ") {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                for _ in 0..512 {
                    if sock.write_all(chunk_header.as_bytes()).await.is_err()
                        || sock.write_all(&payload).await.is_err()
                        || sock.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            });
        }
    });

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  max_connections: 1
  write_timeout: "250ms"
  idle_timeout: "30s"
  header_read_timeout: "5s"
endpoints:
  - path: "/stream"
    method: "GET"
    timeout: "30s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/stream"
  - path: "/ok"
    method: "GET"
    timeout: "5s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/ok"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();

    // Slow reader holds the single max_connections=1 slot, sends GET /stream, and never reads
    let mut slow_sock = TcpStream::connect(&gw_addr).await.unwrap();
    let req = format!("GET /stream HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n");
    slow_sock.write_all(req.as_bytes()).await.unwrap();

    // Give the gateway a moment to start streaming and fill the client socket buffer
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    // A second client requesting /ok must succeed once write_timeout (~250ms) hard-closes the
    // slow reader and releases its max_connections permit (far before idle_timeout=30s).
    let t0 = std::time::Instant::now();
    let status = tokio::time::timeout(
        std::time::Duration::from_millis(2000),
        raw_http_get_status(&gw_addr, "/ok"),
    )
    .await
    .expect("slow reader was not disconnected by write_timeout to release max_connections permit");
    let elapsed = t0.elapsed();
    assert_eq!(status, 200);
    assert!(
        elapsed >= std::time::Duration::from_millis(150),
        "expected write_timeout delay before permit release, elapsed={elapsed:?}"
    );

    drop(slow_sock);
    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_quiet_sse_stream_exceeding_write_timeout_not_disconnected() {
    // Raw chunked SSE upstream emitting 4 events spaced 400ms apart (~1.2s total).
    // With server.write_timeout = 200ms, each quiet interval is 2x write_timeout while the
    // client is actively reading; Poll::Pending must NOT trigger write_timeout.
    let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sse_addr = sse_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = sse_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let head = "HTTP/1.1 200 OK\r\n\
                            Content-Type: text/event-stream\r\n\
                            Cache-Control: no-cache\r\n\
                            Transfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                for i in 1..=4 {
                    let event = format!("data: quiet-event-{i}\n\n");
                    let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                    if sock.write_all(chunk.as_bytes()).await.is_err() {
                        return;
                    }
                    if i < 4 {
                        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            });
        }
    });

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  write_timeout: "200ms"
  idle_timeout: "30s"
  header_read_timeout: "5s"
endpoints:
  - path: "/quiet-sse"
    method: "GET"
    timeout: "10s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{sse_addr}"]
        url_pattern: "/events"
"#
    );

    let (gw_url, shutdown) = start_gateway(&yaml).await;
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{gw_url}/quiet-sse"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let full_text = resp
        .text()
        .await
        .expect("quiet SSE stream must complete cleanly without write_timeout disconnect");
    for i in 1..=4 {
        let expected = format!("data: quiet-event-{i}\n\n");
        assert!(
            full_text.contains(&expected),
            "missing event {i} in quiet SSE stream; got:\n{full_text}"
        );
    }

    let _ = shutdown.send(());
}

/// Spawn a raw HTTP/1.1 upstream for HTTP/2 `write_timeout` tests:
/// - `GET /stream`: streams 32 MiB in 64 KiB chunks and notifies `stream_dropped` if aborted early
/// - `GET /sse`: emits 4 chunked SSE events spaced 350ms apart
/// - `GET /ok`: returns tiny `{"ok":true}` JSON response
async fn spawn_h2_write_timeout_upstream() -> (std::net::SocketAddr, Arc<tokio::sync::Notify>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stream_dropped = Arc::new(tokio::sync::Notify::new());
    let dropped_tx = Arc::clone(&stream_dropped);

    tokio::spawn(async move {
        let payload = vec![b'z'; 64 * 1024];
        let chunk_header = format!("{:x}\r\n", payload.len());
        while let Ok((mut sock, _)) = listener.accept().await {
            let payload = payload.clone();
            let chunk_header = chunk_header.clone();
            let dropped_tx = Arc::clone(&dropped_tx);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let n = match sock.read(&mut req_buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.starts_with("GET /ok ") {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                if req_str.starts_with("GET /sse ") {
                    let head = "HTTP/1.1 200 OK\r\n\
                                Content-Type: text/event-stream\r\n\
                                Cache-Control: no-cache\r\n\
                                Transfer-Encoding: chunked\r\n\r\n";
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for i in 1..=4 {
                        let event = format!("data: h2-event-{i}\n\n");
                        let chunk = format!("{:x}\r\n{event}\r\n", event.len());
                        if sock.write_all(chunk.as_bytes()).await.is_err() {
                            return;
                        }
                        if i < 4 {
                            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                        }
                    }
                    let _ = sock.write_all(b"0\r\n\r\n").await;
                    return;
                }
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                if sock.write_all(head.as_bytes()).await.is_err() {
                    dropped_tx.notify_waiters();
                    return;
                }
                for _ in 0..512 {
                    if sock.write_all(chunk_header.as_bytes()).await.is_err()
                        || sock.write_all(&payload).await.is_err()
                        || sock.write_all(b"\r\n").await.is_err()
                    {
                        dropped_tx.notify_waiters();
                        return;
                    }
                }
                let _ = sock.write_all(b"0\r\n\r\n").await;
            });
        }
    });

    (addr, stream_dropped)
}

async fn connect_h2_small_window(
    gw_addr: &str,
) -> (
    hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    tokio::task::JoinHandle<()>,
) {
    let tcp = TcpStream::connect(gw_addr).await.unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .initial_stream_window_size(16 * 1024)
            .initial_connection_window_size(1024 * 1024)
            .handshake(TokioIo::new(tcp))
            .await
            .unwrap();
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (sender, task)
}

fn h2_write_timeout_yaml(up_addr: std::net::SocketAddr) -> String {
    format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  write_timeout: "250ms"
  idle_timeout: "30s"
  header_read_timeout: "5s"
endpoints:
  - path: "/stream"
    method: "GET"
    timeout: "30s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/stream"
  - path: "/sse"
    method: "GET"
    timeout: "10s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/sse"
  - path: "/ok"
    method: "GET"
    timeout: "5s"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://{up_addr}"]
        url_pattern: "/ok"
"#
    )
}

#[tokio::test]
async fn test_h2_stalled_stream_reset_without_killing_quiet_sse_stream() {
    use http_body_util::BodyExt;
    let (up_addr, stream_dropped) = spawn_h2_write_timeout_upstream().await;
    let (gw_url, shutdown) = start_gateway(&h2_write_timeout_yaml(up_addr)).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();

    let (mut sender, h2_task) = connect_h2_small_window(&gw_addr).await;

    // Stream 1: large response left unread -> stalls on 16 KiB stream flow-control window
    let req1 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let stalled_resp = sender.send_request(req1).await.unwrap();
    assert_eq!(stalled_resp.status(), StatusCode::OK);

    // Stream 2: quiet SSE stream on the SAME HTTP/2 connection (350ms gaps > 250ms write_timeout)
    let req2 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/sse"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let sse_resp = sender.send_request(req2).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // Wait for Stream 1 to be reset while Stream 2 reads all 4 SSE events cleanly
    let dropped_fut = tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        stream_dropped.notified(),
    );
    let sse_fut = sse_resp.into_body().collect();
    let (drop_res, sse_res) = tokio::join!(dropped_fut, sse_fut);

    drop_res.expect("stalled HTTP/2 stream must be reset within write_timeout");
    let sse_bytes = sse_res
        .expect("quiet SSE stream on same HTTP/2 connection must not be killed")
        .to_bytes();
    let sse_text = String::from_utf8(sse_bytes.to_vec()).unwrap();
    for i in 1..=4 {
        let expected = format!("data: h2-event-{i}\n\n");
        assert!(
            sse_text.contains(&expected),
            "missing event {i} on HTTP/2 SSE stream; got:\n{sse_text}"
        );
    }

    // Stalled stream must report a stream reset error when drained (not the full 32 MiB stream)
    let stalled_res = stalled_resp.into_body().collect().await;
    assert!(
        stalled_res.is_err(),
        "stalled HTTP/2 stream should have been reset with RST_STREAM"
    );

    // Connection itself must still be open and serve a fresh request
    let req3 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/ok"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_resp = sender.send_request(req3).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let _ = ok_resp.into_body().collect().await.unwrap();

    drop(sender);
    let _ = h2_task.await;
    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_h2_sole_stalled_stream_reset_within_write_timeout_and_releases_slot() {
    use http_body_util::BodyExt;
    let (up_addr, stream_dropped) = spawn_h2_write_timeout_upstream().await;
    let (gw_url, shutdown) = start_gateway(&h2_write_timeout_yaml(up_addr)).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();

    let (mut sender, h2_task) = connect_h2_small_window(&gw_addr).await;

    // Only one stream on the HTTP/2 connection, left unread -> stalls on stream window
    let t0 = std::time::Instant::now();
    let req1 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let stalled_resp = sender.send_request(req1).await.unwrap();
    assert_eq!(stalled_resp.status(), StatusCode::OK);

    // Stream must be reset within ~write_timeout (250ms), far before idle_timeout (30s)
    tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        stream_dropped.notified(),
    )
    .await
    .expect("sole stalled HTTP/2 stream was not reset within write_timeout");
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= std::time::Duration::from_millis(150),
        "expected write_timeout delay before reset, elapsed={elapsed:?}"
    );

    // Draining the stalled response yields RST_STREAM error
    let stalled_res = stalled_resp.into_body().collect().await;
    assert!(
        stalled_res.is_err(),
        "sole stalled HTTP/2 stream must terminate with RST_STREAM error"
    );

    // In-flight slot is released and a new stream on the same connection succeeds immediately
    let req2 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/ok"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_resp = sender.send_request(req2).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let _ = ok_resp.into_body().collect().await.unwrap();

    // Verify gateway in-flight gauge returned to 0
    let metrics = reqwest::Client::new()
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("axle_http_in_flight_requests 0"),
        "in-flight slot should be released after H2 stream reset; metrics:\n{metrics}"
    );

    drop(sender);
    let _ = h2_task.await;
    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_h2_busy_sibling_stream_does_not_mask_stalled_stream() {
    use http_body_util::BodyExt;
    let (up_addr, stream_dropped) = spawn_h2_write_timeout_upstream().await;
    let (gw_url, shutdown) = start_gateway(&h2_write_timeout_yaml(up_addr)).await;
    let gw_addr = gw_url.strip_prefix("http://").unwrap().to_string();

    let (mut sender, h2_task) = connect_h2_small_window(&gw_addr).await;

    // Stream 1: stalled unread stream
    let req1 = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/stream"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let stalled_resp = sender.send_request(req1).await.unwrap();
    assert_eq!(stalled_resp.status(), StatusCode::OK);

    // Concurrently send busy /ok requests every 25ms on the SAME HTTP/2 connection.
    // Under the old shared connection marker, these would continuously clear pending_write_since_ms
    // and mask Stream 1's stall forever.
    let mut busy_ok_count = 0usize;
    let mut detected = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1500);
    let notified = stream_dropped.notified();
    tokio::pin!(notified);

    while tokio::time::Instant::now() < deadline {
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://{gw_addr}/ok"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        busy_ok_count += 1;

        tokio::select! {
            _ = &mut notified => {
                detected = true;
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
        }
    }

    assert!(
        detected,
        "stalled HTTP/2 stream was masked by {busy_ok_count} busy sibling requests"
    );
    assert!(
        busy_ok_count >= 4,
        "expected multiple busy requests to overlap with stall detection, got {busy_ok_count}"
    );

    // Stalled stream must report RST_STREAM error, while connection keeps serving
    assert!(
        stalled_resp.into_body().collect().await.is_err(),
        "stalled HTTP/2 stream must be reset even with busy sibling streams"
    );
    let req_after = Request::builder()
        .method("GET")
        .uri(format!("http://{gw_addr}/ok"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_after = sender.send_request(req_after).await.unwrap();
    assert_eq!(ok_after.status(), StatusCode::OK);
    let _ = ok_after.into_body().collect().await.unwrap();

    drop(sender);
    let _ = h2_task.await;
    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_reload_preserves_state_and_upstream_connection_pool() {
    // Counting upstream that keeps HTTP/1.1 keep-alive connections open and counts TCP accepts
    let accepts = Arc::new(AtomicUsize::new(0));
    let pool_hits = Arc::new(AtomicUsize::new(0));
    let cache_hits_upstream = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let keepalive_addr = listener.local_addr().unwrap();
    let acc = Arc::clone(&accepts);
    let ph = Arc::clone(&pool_hits);
    let ch = Arc::clone(&cache_hits_upstream);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            acc.fetch_add(1, Ordering::Relaxed);
            let ph = Arc::clone(&ph);
            let ch = Arc::clone(&ch);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ph = Arc::clone(&ph);
                    let ch = Arc::clone(&ch);
                    async move {
                        let body = if req.uri().path() == "/cached" {
                            let n = ch.fetch_add(1, Ordering::Relaxed) + 1;
                            format!(r#"{{"cached_seq":{n}}}"#)
                        } else {
                            let n = ph.fetch_add(1, Ordering::Relaxed) + 1;
                            format!(r#"{{"pool_seq":{n}}}"#)
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // Failing upstream (for circuit breaker + outlier ejection) and good upstream (for failover)
    let fail_hits = Arc::new(AtomicUsize::new(0));
    let fh = Arc::clone(&fail_hits);
    let failing_url = spawn_mock_server(move |_req| {
        let fh = Arc::clone(&fh);
        async move {
            fh.fetch_add(1, Ordering::Relaxed);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from_static(b"err")))
                .unwrap()
        }
    })
    .await;

    let good_url = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"host":"good"}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  pool_max_idle_per_host: 16
  pool_idle_timeout: "60s"
rate_limit:
  per_second: 0.05
  burst: 1
  strategy: "global"
endpoints:
  - path: "/global-rl"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{good_url}"]
        url_pattern: "/ok"
  - path: "/ep-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 1
      strategy: "ip"
    backends:
      - hosts: ["{good_url}"]
        url_pattern: "/ok"
  - path: "/cached"
    method: "GET"
    output_encoding: "json"
    rate_limit:
      disabled: true
    cache_ttl: "30s"
    backends:
      - hosts: ["http://{keepalive_addr}"]
        url_pattern: "/cached"
  - path: "/breaker"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      disabled: true
    backends:
      - hosts: ["{failing_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 2
          timeout: "30s"
  - path: "/outlier"
    method: "GET"
    output_encoding: "json"
    rate_limit:
      disabled: true
    backends:
      - hosts: ["{failing_url}", "{good_url}"]
        url_pattern: "/data"
        retries: 1
        retry_backoff: "0ms"
        outlier_detection:
          consecutive_failures: 1
          base_ejection_time: "30s"
          max_ejection_time: "60s"
  - path: "/pool"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      disabled: true
    backends:
      - hosts: ["http://{keepalive_addr}"]
        url_pattern: "/pool"
"#
    );

    let (gw_url, holder, shutdown) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // 1. Exhaust global and per-endpoint rate limits
    assert_eq!(
        client
            .get(format!("{gw_url}/global-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/global-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/ep-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/ep-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    // 2. Warm response cache and keep-alive upstream pool (reuses 1 TCP socket)
    let c1 = client.get(format!("{gw_url}/cached")).send().await.unwrap();
    assert_eq!(c1.status(), 200);
    assert_eq!(c1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert_eq!(c1.json::<Value>().await.unwrap()["cached_seq"], 1);
    let c2 = client.get(format!("{gw_url}/cached")).send().await.unwrap();
    assert_eq!(c2.headers().get("x-axle-cache").unwrap(), "HIT");

    assert_eq!(
        client
            .get(format!("{gw_url}/pool"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let accepts_before = accepts.load(Ordering::Relaxed);
    assert_eq!(
        accepts_before, 1,
        "keep-alive pool should open only 1 upstream TCP connection"
    );

    // 3. Trip circuit breaker OPEN
    assert_eq!(
        client
            .get(format!("{gw_url}/breaker"))
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/breaker"))
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/breaker"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );

    // 4. Eject failing_url via outlier detection (retries=1 fails over to good_url)
    for _ in 0..2 {
        let r = client
            .get(format!("{gw_url}/outlier"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.json::<Value>().await.unwrap()["host"], "good");
    }
    let fail_hits_after_ejection = fail_hits.load(Ordering::Relaxed);

    // Perform no-op reload with identical config
    let cfg_same = GatewayConfig::from_yaml_str(&yaml).unwrap();
    reload_state_from_config(&holder, &cfg_same).unwrap();

    // Verify ALL state and the upstream TCP pool were preserved across reload
    assert_eq!(
        client
            .get(format!("{gw_url}/global-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429,
        "global rate limiter must stay exhausted after no-op reload"
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/ep-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429,
        "per-endpoint rate limiter must stay exhausted after no-op reload"
    );
    let c3 = client.get(format!("{gw_url}/cached")).send().await.unwrap();
    assert_eq!(c3.status(), 200);
    assert_eq!(
        c3.headers().get("x-axle-cache").unwrap(),
        "HIT",
        "response cache must remain warm after no-op reload"
    );
    assert_eq!(cache_hits_upstream.load(Ordering::Relaxed), 1);
    assert_eq!(
        client
            .get(format!("{gw_url}/breaker"))
            .send()
            .await
            .unwrap()
            .status(),
        503,
        "OPEN circuit breaker must stay OPEN after no-op reload"
    );
    for _ in 0..3 {
        let r = client
            .get(format!("{gw_url}/outlier"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.json::<Value>().await.unwrap()["host"], "good");
    }
    assert_eq!(
        fail_hits.load(Ordering::Relaxed),
        fail_hits_after_ejection,
        "ejected outlier host must remain ejected after no-op reload"
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/pool"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        accepts_before,
        "upstream TCP connection pool must be reused across no-op reload"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn test_reload_changing_one_endpoint_resets_only_that_endpoint() {
    let ok_url = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"id":1,"name":"alice","extra":"visible"}"#,
            )))
            .unwrap()
    })
    .await;

    let fail_url = spawn_mock_server(|_req| async {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::from_static(b"fail")))
            .unwrap()
    })
    .await;

    let yaml_v1 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/a-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 1
      strategy: "global"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
  - path: "/b-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 1
      strategy: "global"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
  - path: "/a-cache"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
        allow: ["id", "name"]
  - path: "/b-cache"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
        allow: ["id", "name"]
  - path: "/a-cb"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{fail_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 1
          timeout: "30s"
  - path: "/b-cb"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{fail_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 1
          timeout: "30s"
"#
    );

    let (gw_url, holder, shutdown) = start_gateway_with_holder(&yaml_v1).await;
    let client = reqwest::Client::new();

    // Exhaust both rate limiters
    assert_eq!(
        client
            .get(format!("{gw_url}/a-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/a-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/b-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/b-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    // Warm both caches
    let a1 = client
        .get(format!("{gw_url}/a-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(a1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert!(a1.json::<Value>().await.unwrap().get("extra").is_none());
    let b1 = client
        .get(format!("{gw_url}/b-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(b1.headers().get("x-axle-cache").unwrap(), "MISS");
    assert!(b1.json::<Value>().await.unwrap().get("extra").is_none());

    // Open both circuit breakers
    assert_eq!(
        client
            .get(format!("{gw_url}/a-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/a-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/b-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        500
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/b-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );

    // Reload: keep /a-* identical, modify ONLY /b-* (burst=2, allow includes "extra", max_errors=2)
    let yaml_v2 = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/a-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 1
      strategy: "global"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
  - path: "/b-rl"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 0.05
      burst: 2
      strategy: "global"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
  - path: "/a-cache"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
        allow: ["id", "name"]
  - path: "/b-cache"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "30s"
    backends:
      - hosts: ["{ok_url}"]
        url_pattern: "/ok"
        allow: ["id", "name", "extra"]
  - path: "/a-cb"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{fail_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 1
          timeout: "30s"
  - path: "/b-cb"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{fail_url}"]
        url_pattern: "/fail"
        circuit_breaker:
          max_errors: 2
          timeout: "30s"
"#
    );

    let cfg_v2 = GatewayConfig::from_yaml_str(&yaml_v2).unwrap();
    reload_state_from_config(&holder, &cfg_v2).unwrap();

    // /a-* preserved
    assert_eq!(
        client
            .get(format!("{gw_url}/a-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        429,
        "unchanged /a-rl must keep exhausted rate limit"
    );
    let a2 = client
        .get(format!("{gw_url}/a-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        a2.headers().get("x-axle-cache").unwrap(),
        "HIT",
        "unchanged /a-cache must remain cached"
    );
    assert_eq!(
        client
            .get(format!("{gw_url}/a-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        503,
        "unchanged /a-cb must remain OPEN"
    );

    // /b-* reset because its config changed
    assert_eq!(
        client
            .get(format!("{gw_url}/b-rl"))
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "changed /b-rl must reset rate limiter"
    );
    let b2 = client
        .get(format!("{gw_url}/b-cache"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        b2.headers().get("x-axle-cache").unwrap(),
        "MISS",
        "changed /b-cache transform must invalidate old cache"
    );
    assert_eq!(b2.json::<Value>().await.unwrap()["extra"], "visible");
    assert_eq!(
        client
            .get(format!("{gw_url}/b-cb"))
            .send()
            .await
            .unwrap()
            .status(),
        500,
        "changed /b-cb must reset circuit breaker to CLOSED"
    );

    let _ = shutdown.send(());
}
