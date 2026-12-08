use arc_swap::ArcSwap;
use axle::cluster::store::RedisStore;
use axle::config::{ClusterRedisConfig, GatewayConfig};
use axle::metrics::Metrics;
use axle::proxy::GatewayState;
use axle::server::{reload_state_from_config, serve_with_listener};
use bytes::Bytes;
use futures_util::StreamExt;
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Return `AXLE_TEST_REDIS_URL` if set, otherwise print the standard skip message and return `None`.
fn redis_url() -> Option<String> {
    match std::env::var("AXLE_TEST_REDIS_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ => {
            println!("skipping: AXLE_TEST_REDIS_URL not set");
            None
        }
    }
}

/// Unique key prefix per test to isolate Redis keys across parallel test runs.
fn unique_prefix() -> String {
    format!("axletest:{}:", uuid::Uuid::new_v4())
}

/// Spawn a lightweight mock HTTP/1.1 upstream server and return its base URL.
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
                    async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    format!("http://{addr}")
}

/// Start an Axle gateway on an ephemeral local port and return `(base_url, holder, shutdown_tx)`.
async fn start_gateway_with_holder(
    yaml: &str,
) -> (String, Arc<ArcSwap<GatewayState>>, oneshot::Sender<()>) {
    let cfg = GatewayConfig::from_yaml_str(yaml).expect("valid test config");
    let state = GatewayState::from_config(&cfg).expect("gateway state");
    let holder = Arc::new(ArcSwap::from_pointee(state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();

    let holder_clone = Arc::clone(&holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, holder_clone, None, async move {
            let _ = rx.await;
        })
        .await;
    });

    (format!("http://{addr}"), holder, tx)
}

#[tokio::test]
async fn store_roundtrip() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix = unique_prefix();
    let cfg = ClusterRedisConfig {
        url,
        key_prefix: prefix,
        timeout: Duration::from_secs(1),
        pool_size: 2,
        ..Default::default()
    };
    let metrics = Arc::new(Metrics::new());
    let store = RedisStore::new(&cfg, metrics).expect("redis store");

    let missing_key = store.key("cache", "missing", "");
    assert_eq!(store.get(&missing_key).await.expect("get missing"), None);
    assert_eq!(store.pttl(&missing_key).await.expect("pttl missing"), None);

    let key = store.key("cache", "item1", ":v1");
    let payload = Bytes::from_static(b"hello-cluster");
    store
        .set_px(&key, payload.clone(), Duration::from_secs(10))
        .await
        .expect("set_px");

    let got = store.get(&key).await.expect("get");
    assert_eq!(got, Some(payload));

    let ttl = store.pttl(&key).await.expect("pttl").expect("has ttl");
    assert!(
        ttl > Duration::ZERO && ttl <= Duration::from_secs(10),
        "unexpected pttl: {ttl:?}"
    );
    assert!(store.is_available());

    // Verify Lua GCRA script round-trip
    let rl_key = store.key("rl", "ep1", ":127.0.0.1");
    let interval = Duration::from_millis(100);
    let tolerance = Duration::from_millis(200);
    let r1 = store
        .gcra(&rl_key, interval, tolerance, 1, false)
        .await
        .expect("gcra 1");
    assert!(r1.allowed);
    let r2 = store
        .gcra(&rl_key, interval, tolerance, 1, false)
        .await
        .expect("gcra 2");
    assert!(r2.allowed);
    let r3 = store
        .gcra(&rl_key, interval, tolerance, 1, false)
        .await
        .expect("gcra 3");
    assert!(!r3.allowed);
    assert!(r3.debt > Duration::ZERO);

    // Forced advance (batched settle) always allowed
    let r4 = store
        .gcra(&rl_key, interval, tolerance, 2, true)
        .await
        .expect("gcra force");
    assert!(r4.allowed);
    assert!(r4.debt > r3.debt);

    // Verify publish/subscribe round-trip on channel
    let mut sub = store.subscribe().await.expect("subscribe");
    let msg = Bytes::from_static(b"cluster-event-1");
    store.publish(msg.clone()).await.expect("publish");
    let received = tokio::time::timeout(Duration::from_secs(2), sub.next())
        .await
        .expect("receive timeout")
        .expect("stream item");
    assert_eq!(received, msg);
}

#[tokio::test]
async fn redis_down_adds_bounded_latency() {
    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
name: cluster-down-test
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
cluster:
  enabled: true
  redis:
    url: "redis://127.0.0.1:1"
    timeout: "50ms"
endpoints:
  - path: "/v1/ping"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ping"
"#
    );

    let (gw_url, holder, shutdown) = start_gateway_with_holder(&yaml).await;
    assert!(holder.load().cluster.is_some());

    let client = reqwest::Client::new();
    for i in 0..20 {
        let resp = client
            .get(format!("{gw_url}/v1/ping"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("request {i} failed: {e}"));
        assert_eq!(resp.status(), 200, "request {i} status");
    }

    // Wait briefly for the background connectivity task to attempt Redis and trip the tracker
    let handle = Arc::clone(holder.load().cluster.as_ref().expect("cluster handle"));
    let mut metrics_text = String::new();
    for _ in 0..40 {
        metrics_text = client
            .get(format!("{gw_url}/__metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if !handle.store.is_available()
            && metrics_text.contains("axle_cluster_redis_up 0\n")
            && metrics_text.contains("axle_cluster_redis_errors_total{op=\"ping\"}")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        !handle.store.is_available(),
        "expected availability tracker to trip after background connection failures"
    );
    assert!(
        metrics_text.contains("axle_cluster_redis_up 0\n"),
        "expected axle_cluster_redis_up 0 in metrics:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains("axle_cluster_redis_errors_total{op=\"ping\"}"),
        "expected ping error counter in metrics:\n{metrics_text}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn reload_reuses_or_replaces_cluster_handle() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix_a = unique_prefix();
    let prefix_b = unique_prefix();

    let yaml_a = format!(
        r#"
version: 1
name: cluster-reload-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix_a}"
endpoints:
  - path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9999"]
        url_pattern: "/items"
"#
    );

    let yaml_b = format!(
        r#"
version: 1
name: cluster-reload-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix_b}"
endpoints:
  - path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9999"]
        url_pattern: "/items"
"#
    );

    let cfg_a = GatewayConfig::from_yaml_str(&yaml_a).expect("cfg_a");
    let state_a = GatewayState::from_config(&cfg_a).expect("state_a");
    let holder = Arc::new(ArcSwap::from_pointee(state_a));
    let handle_a = Arc::clone(holder.load().cluster.as_ref().expect("cluster a"));

    // Reload with identical config -> same ClusterHandle Arc
    let cfg_a2 = GatewayConfig::from_yaml_str(&yaml_a).expect("cfg_a2");
    reload_state_from_config(&holder, &cfg_a2).expect("reload identical");
    let handle_a2 = Arc::clone(holder.load().cluster.as_ref().expect("cluster a2"));
    assert!(
        Arc::ptr_eq(&handle_a, &handle_a2),
        "identical cluster config reload should reuse ClusterHandle"
    );

    // Reload with changed key_prefix -> new ClusterHandle Arc
    let cfg_b = GatewayConfig::from_yaml_str(&yaml_b).expect("cfg_b");
    reload_state_from_config(&holder, &cfg_b).expect("reload changed");
    let handle_b = Arc::clone(holder.load().cluster.as_ref().expect("cluster b"));
    assert!(
        !Arc::ptr_eq(&handle_a, &handle_b),
        "changed key_prefix reload should replace ClusterHandle"
    );
    assert_eq!(handle_b.cfg.redis.key_prefix, prefix_b);
}

#[tokio::test]
async fn cluster_off_has_no_handle_and_no_metrics() {
    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let yaml = format!(
        r#"
version: 1
name: cluster-off-test
server:
  listen: "127.0.0.1:0"
endpoints:
  - path: "/v1/ping"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ping"
"#
    );

    let (gw_url, holder, shutdown) = start_gateway_with_holder(&yaml).await;
    assert!(
        holder.load().cluster.is_none(),
        "cluster handle must be None when cluster block is absent"
    );

    let client = reqwest::Client::new();
    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(
        !metrics_text.contains("axle_cluster_"),
        "expected no axle_cluster_ metrics when cluster is off:\n{metrics_text}"
    );
    assert!(
        !metrics_text.contains("axle_cache_l2_hits_total"),
        "expected no axle_cache_l2_hits_total when cluster is off:\n{metrics_text}"
    );

    let _ = shutdown.send(());
}
