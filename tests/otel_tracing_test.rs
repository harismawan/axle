use arc_swap::ArcSwap;
use axle::config::{GatewayConfig, OtlpProtocol, TracingConfig};
use axle::proxy::GatewayState;
use axle::server::run_server;
use axle::telemetry::{build_tracer_provider, TelemetryGuard};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use opentelemetry::trace::{SpanId, SpanKind, TraceId, Tracer as _, TracerProvider as _};
use opentelemetry::Value as OtelValue;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SimpleSpanProcessor};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

async fn spawn_mock_server<F, Fut>(handler: F) -> String
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, Infallible>(h(req).await) }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    format!("http://{addr}")
}

async fn start_gateway(yaml: &str) -> (String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);

    let patched = yaml.replace("127.0.0.1:0", &addr.to_string());
    let cfg = GatewayConfig::from_yaml_str(&patched).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));

    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = run_server(holder, async {
            let _ = rx.await;
        })
        .await;
    });

    for _ in 0..50 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    (format!("http://{addr}"), tx)
}

fn attr_str<'a>(span: &'a opentelemetry_sdk::trace::SpanData, key: &str) -> Option<&'a str> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .and_then(|kv| match &kv.value {
            OtelValue::String(s) => Some(s.as_str()),
            _ => None,
        })
}

fn attr_i64(span: &opentelemetry_sdk::trace::SpanData, key: &str) -> Option<i64> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .and_then(|kv| match &kv.value {
            OtelValue::I64(n) => Some(*n),
            _ => None,
        })
}

#[tokio::test]
async fn test_otel_tracing_spans_attributes_retries_and_propagation() {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_span_processor(SimpleSpanProcessor::new(exporter.clone()))
        .build();
    let tracer = provider.tracer("axle-test");
    tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(tracer))
        .init();

    let attempts = Arc::new(AtomicUsize::new(0));
    let seen_traceparents = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));

    let att_c = Arc::clone(&attempts);
    let tp_c = Arc::clone(&seen_traceparents);
    let upstream_url = spawn_mock_server(move |req| {
        let att_c = Arc::clone(&att_c);
        let tp_c = Arc::clone(&tp_c);
        async move {
            let path = req.uri().path().to_string();
            let tp = req
                .headers()
                .get("traceparent")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            tp_c.lock().push((path.clone(), tp));

            if path.starts_with("/flaky/") {
                let n = att_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .body(Full::new(Bytes::from_static(b"boom")))
                        .unwrap();
                }
            }
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;
    let upstream_authority = upstream_url.trim_start_matches("http://").to_string();

    // 1. trust_incoming_trace: false (default) -> ignores untrusted client traceparent, starts fresh trace
    let yaml_untrusted = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
  trusted_proxies: ["127.0.0.1/32"]
tracing:
  enabled: true
  trust_incoming_trace: false
endpoints:
  - path: "/v1/users/{{id}}"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/flaky/{{id}}"
        retries: 1
        retry_backoff: "1ms"
  - path: "/v1/fanout/{{id}}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/svc-a/{{id}}"
        group: "a"
      - hosts: ["{upstream_url}"]
        url_pattern: "/svc-b/{{id}}"
        group: "b"
"#
    );

    let (gw_url, shutdown1) = start_gateway(&yaml_untrusted).await;
    let client = reqwest::Client::new();

    let incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let incoming_parent_id = "00f067aa0ba902b7";
    let incoming_tp = format!("00-{incoming_trace_id}-{incoming_parent_id}-01");

    let resp = client
        .get(format!("{gw_url}/v1/users/42"))
        .header("x-forwarded-for", "203.0.113.9")
        .header("x-request-id", "req-otel-1")
        .header("traceparent", &incoming_tp)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let _ = resp.bytes().await.unwrap();

    // Wait briefly for server span drop after response body finishes
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let spans = exporter.get_finished_spans().unwrap();
    assert_eq!(
        spans.len(),
        3,
        "expected 1 server span + 2 backend attempt spans, got: {spans:?}"
    );

    let server_span = spans
        .iter()
        .find(|s| s.span_kind == SpanKind::Server)
        .expect("missing server span");
    assert_eq!(server_span.name.as_ref(), "GET /v1/users/{id}");
    assert_eq!(
        server_span.parent_span_id,
        SpanId::INVALID,
        "untrusted incoming traceparent must be ignored"
    );
    assert_ne!(
        server_span.span_context.trace_id().to_string(),
        incoming_trace_id,
        "must start a fresh root trace when trust_incoming_trace is false"
    );
    assert_eq!(attr_str(server_span, "http.request.method"), Some("GET"));
    assert_eq!(attr_str(server_span, "http.route"), Some("/v1/users/{id}"));
    assert_eq!(
        attr_i64(server_span, "http.response.status_code"),
        Some(200)
    );
    assert_eq!(attr_str(server_span, "client.address"), Some("203.0.113.9"));
    assert_eq!(attr_str(server_span, "request.id"), Some("req-otel-1"));

    let mut client_spans: Vec<_> = spans
        .iter()
        .filter(|s| s.span_kind == SpanKind::Client)
        .collect();
    client_spans.sort_by_key(|s| attr_i64(s, "retry.attempt").unwrap_or(-1));
    assert_eq!(client_spans.len(), 2);

    for (idx, cs) in client_spans.iter().enumerate() {
        assert_eq!(cs.name.as_ref(), "upstream GET");
        assert_eq!(
            cs.span_context.trace_id(),
            server_span.span_context.trace_id()
        );
        assert_eq!(cs.parent_span_id, server_span.span_context.span_id());
        assert_eq!(
            attr_str(cs, "server.address"),
            Some(upstream_authority.as_str())
        );
        assert_eq!(attr_i64(cs, "retry.attempt"), Some(idx as i64));
    }
    assert_eq!(attr_str(client_spans[0], "outcome"), Some("server_error"));
    assert_eq!(
        attr_i64(client_spans[0], "http.response.status_code"),
        Some(500)
    );
    assert_eq!(attr_str(client_spans[1], "outcome"), Some("ok"));
    assert_eq!(
        attr_i64(client_spans[1], "http.response.status_code"),
        Some(200)
    );

    // Upstream received traceparent headers matching each child span's trace_id & span_id
    let captured = seen_traceparents.lock().clone();
    assert_eq!(captured.len(), 2);
    for (idx, (_, tp)) in captured.iter().enumerate() {
        let expected = format!(
            "00-{}-{}-01",
            server_span.span_context.trace_id(),
            client_spans[idx].span_context.span_id()
        );
        assert_eq!(tp.as_deref(), Some(expected.as_str()));
    }

    // 2. Fan-out (2 backends) produces 1 server span + 2 child spans linked to server span
    exporter.reset();
    seen_traceparents.lock().clear();

    let fanout_resp = client
        .get(format!("{gw_url}/v1/fanout/7"))
        .send()
        .await
        .unwrap();
    assert_eq!(fanout_resp.status(), 200);
    let _ = fanout_resp.bytes().await.unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let fanout_spans = exporter.get_finished_spans().unwrap();
    let f_server = fanout_spans
        .iter()
        .find(|s| s.span_kind == SpanKind::Server)
        .expect("missing fanout server span");
    assert_eq!(f_server.name.as_ref(), "GET /v1/fanout/{id}");
    assert_eq!(attr_str(f_server, "http.route"), Some("/v1/fanout/{id}"));
    let f_children: Vec<_> = fanout_spans
        .iter()
        .filter(|s| s.span_kind == SpanKind::Client)
        .collect();
    assert_eq!(f_children.len(), 2);
    for child in &f_children {
        assert_eq!(child.parent_span_id, f_server.span_context.span_id());
        assert_eq!(
            child.span_context.trace_id(),
            f_server.span_context.trace_id()
        );
        assert_eq!(attr_str(child, "outcome"), Some("ok"));
    }

    let _ = shutdown1.send(());

    // 3. trust_incoming_trace: true -> extracts parent trace ID and span ID from incoming traceparent
    exporter.reset();
    seen_traceparents.lock().clear();

    let yaml_trusted = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
tracing:
  enabled: true
  trust_incoming_trace: true
endpoints:
  - path: "/v1/orders/{{id}}"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/orders/{{id}}"
"#
    );

    let (gw_url2, shutdown2) = start_gateway(&yaml_trusted).await;
    let r_trusted = client
        .get(format!("{gw_url2}/v1/orders/99"))
        .header("traceparent", &incoming_tp)
        .send()
        .await
        .unwrap();
    assert_eq!(r_trusted.status(), 200);
    let _ = r_trusted.bytes().await.unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let trusted_spans = exporter.get_finished_spans().unwrap();
    let t_server = trusted_spans
        .iter()
        .find(|s| s.span_kind == SpanKind::Server)
        .expect("missing trusted server span");
    let t_child = trusted_spans
        .iter()
        .find(|s| s.span_kind == SpanKind::Client)
        .expect("missing trusted client span");

    assert_eq!(
        t_server.span_context.trace_id(),
        TraceId::from_hex(incoming_trace_id).unwrap()
    );
    assert_eq!(
        t_server.parent_span_id,
        SpanId::from_hex(incoming_parent_id).unwrap()
    );
    assert_eq!(
        t_child.span_context.trace_id(),
        TraceId::from_hex(incoming_trace_id).unwrap()
    );
    assert_eq!(t_child.parent_span_id, t_server.span_context.span_id());

    let captured_trusted = seen_traceparents.lock().clone();
    assert_eq!(captured_trusted.len(), 1);
    let expected_up_tp = format!(
        "00-{incoming_trace_id}-{}-01",
        t_child.span_context.span_id()
    );
    assert_eq!(
        captured_trusted[0].1.as_deref(),
        Some(expected_up_tp.as_str())
    );

    let _ = shutdown2.send(());
}

#[tokio::test]
async fn test_otel_otlp_http_exporter_delivers_batch_with_headers_on_shutdown() {
    struct CapturedBatch {
        path: String,
        content_type: Option<String>,
        auth_header: Option<String>,
        body_len: usize,
    }
    let received = Arc::new(Mutex::new(Vec::<CapturedBatch>::new()));
    let rec_c = Arc::clone(&received);

    let collector_url = spawn_mock_server(move |req| {
        let rec_c = Arc::clone(&rec_c);
        async move {
            let path = req.uri().path().to_string();
            let content_type = req
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let auth_header = req
                .headers()
                .get("x-otlp-auth")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = req.into_body().collect().await.unwrap().to_bytes();
            rec_c.lock().push(CapturedBatch {
                path,
                content_type,
                auth_header,
                body_len: body.len(),
            });
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let mut headers = HashMap::new();
    headers.insert("x-otlp-auth".to_string(), "secret-token".to_string());
    let cfg = TracingConfig {
        enabled: true,
        otlp_endpoint: Some(format!("{collector_url}/v1/traces")),
        protocol: Some(OtlpProtocol::Http),
        service_name: Some("axle-otlp-test".to_string()),
        sample_ratio: 1.0,
        headers,
        trust_incoming_trace: false,
    };

    let provider = build_tracer_provider(&cfg, "axle").unwrap();
    let tracer = provider.tracer("axle-otlp-test");
    tracer.in_span("test_export_span", |_cx| {});

    // Guard flushes & shuts down the BatchSpanProcessor synchronously in a blocking thread
    // so the Tokio runtime remains free to drive the mock HTTP collector.
    let guard = TelemetryGuard::enabled(provider);
    tokio::task::spawn_blocking(move || guard.shutdown())
        .await
        .unwrap();

    let batches = received.lock();
    assert_eq!(batches.len(), 1, "expected 1 OTLP/HTTP export request");
    assert_eq!(batches[0].path, "/v1/traces");
    assert_eq!(
        batches[0].content_type.as_deref(),
        Some("application/x-protobuf")
    );
    assert_eq!(batches[0].auth_header.as_deref(), Some("secret-token"));
    assert!(
        batches[0].body_len > 0,
        "protobuf payload must be non-empty"
    );
}
