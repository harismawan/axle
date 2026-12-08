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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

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

/// Controllable TCP proxy for testing Redis disconnect/restart recovery without restarting
/// the shared Redis container.
struct FaultyTcpProxy {
    addr: SocketAddr,
    accepting: Arc<AtomicBool>,
    gen_tx: watch::Sender<u64>,
    task: tokio::task::JoinHandle<()>,
}

impl FaultyTcpProxy {
    async fn start(upstream_addr: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let addr = listener.local_addr().expect("proxy local addr");
        let accepting = Arc::new(AtomicBool::new(true));
        let (gen_tx, _gen_rx) = watch::channel(0u64);

        let accepting_bg = Arc::clone(&accepting);
        let gen_tx_bg = gen_tx.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                if !accepting_bg.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                let upstream_addr = upstream_addr.clone();
                let mut rx = gen_tx_bg.subscribe();
                tokio::spawn(async move {
                    let Ok(mut upstream) = TcpStream::connect(&upstream_addr).await else {
                        return;
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                        _ = rx.changed() => {}
                    }
                });
            }
        });

        Self {
            addr,
            accepting,
            gen_tx,
            task,
        }
    }

    fn set_accepting(&self, accepting: bool) {
        self.accepting.store(accepting, Ordering::SeqCst);
    }

    fn kill_all_connections(&self) {
        let next = *self.gen_tx.borrow() + 1;
        let _ = self.gen_tx.send(next);
    }
}

impl Drop for FaultyTcpProxy {
    fn drop(&mut self) {
        self.kill_all_connections();
        self.task.abort();
    }
}

#[tokio::test]
async fn multi_slot_pool_recovers_after_disconnect() {
    let Some(url) = redis_url() else {
        return;
    };

    let conn_info = redis::IntoConnectionInfo::into_connection_info(url.as_str())
        .expect("valid AXLE_TEST_REDIS_URL");
    let redis::ConnectionAddr::Tcp(host, port) = conn_info.addr else {
        println!("skipping: multi_slot_pool_recovers_after_disconnect requires tcp redis:// URL");
        return;
    };

    let proxy = FaultyTcpProxy::start(format!("{host}:{port}")).await;
    let prefix = unique_prefix();
    let cfg = ClusterRedisConfig {
        url: format!("redis://{}/{}", proxy.addr, conn_info.redis.db),
        username: conn_info.redis.username,
        password: conn_info.redis.password,
        key_prefix: prefix,
        timeout: Duration::from_millis(250),
        pool_size: 8,
    };
    let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).expect("redis store");

    let key = store.key("cache", "reconnect", ":v1");
    let payload = Bytes::from_static(b"alive-after-restart");
    store
        .set_px(&key, payload.clone(), Duration::from_secs(30))
        .await
        .expect("initial set_px");

    // Populate all 8 pool slots before triggering the disconnect
    for i in 0..16 {
        let got = store
            .get(&key)
            .await
            .unwrap_or_else(|_| panic!("warmup get {i} failed"));
        assert_eq!(got, Some(payload.clone()));
    }
    assert!(store.is_available());

    // Simulate Redis restart: refuse new connections and kill all 8 active sockets
    proxy.set_accepting(false);
    proxy.kill_all_connections();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 3 failures trip the tracker (1s backoff)
    for i in 0..3 {
        assert!(
            store.get(&key).await.is_err(),
            "expected failure {i} while proxy is down"
        );
    }
    assert!(!store.is_available(), "tracker must trip after 3 failures");

    // Redis comes back online before the 1s backoff expires
    proxy.set_accepting(true);
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // First 1s probe must recover immediately without cycling through dead slots
    let recovered = store
        .get(&key)
        .await
        .expect("first 1s recovery probe must succeed");
    assert_eq!(recovered, Some(payload.clone()));
    assert!(
        store.is_available(),
        "tracker must be available after probe"
    );

    // Post-recovery traffic across all 8 slots must not hit stale dead sockets or re-trip
    for i in 0..16 {
        let got = store
            .get(&key)
            .await
            .unwrap_or_else(|_| panic!("post-recovery get {i} hit stale socket or re-tripped"));
        assert_eq!(got, Some(payload.clone()));
        assert!(store.is_available(), "tracker re-tripped on request {i}");
    }
}

/// Read one RESP array command from `reader` and return its uppercase command name.
async fn read_resp_command<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Option<String> {
    let mut header = String::new();
    if reader.read_line(&mut header).await.ok()? == 0 {
        return None;
    }
    let count: usize = header.trim().strip_prefix('*')?.parse().ok()?;
    let mut cmd_name = None;
    for i in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).await.ok()?;
        let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
        let mut arg = vec![0u8; len + 2];
        reader.read_exact(&mut arg).await.ok()?;
        if i == 0 {
            cmd_name = Some(String::from_utf8_lossy(&arg[..len]).to_ascii_uppercase());
        }
    }
    cmd_name
}

#[tokio::test]
async fn non_io_error_evicts_slot_and_recovers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let server = tokio::spawn(async move {
        // First connection completes handshake (CLIENT SETINFO), then responds to GET with a
        // non-I/O Redis LOADING error and stays open so recovery only succeeds if slot 0 is evicted.
        let _s1 = if let Ok((s1, _)) = listener.accept().await {
            let mut reader = BufReader::new(s1);
            while let Some(cmd) = read_resp_command(&mut reader).await {
                if cmd == "GET" {
                    let _ = reader
                        .get_mut()
                        .write_all(b"-LOADING Redis is loading the dataset in memory\r\n")
                        .await;
                    let _ = reader.get_mut().flush().await;
                    break;
                } else {
                    let _ = reader.get_mut().write_all(b"+OK\r\n").await;
                    let _ = reader.get_mut().flush().await;
                }
            }
            Some(reader)
        } else {
            None
        };
        // Second connection completes handshake and responds normally to GET
        if let Ok((s2, _)) = listener.accept().await {
            let mut reader = BufReader::new(s2);
            while let Some(cmd) = read_resp_command(&mut reader).await {
                if cmd == "GET" {
                    let _ = reader.get_mut().write_all(b"$2\r\nok\r\n").await;
                    let _ = reader.get_mut().flush().await;
                    break;
                } else {
                    let _ = reader.get_mut().write_all(b"+OK\r\n").await;
                    let _ = reader.get_mut().flush().await;
                }
            }
        }
    });

    let cfg = ClusterRedisConfig {
        url: format!("redis://{addr}"),
        key_prefix: unique_prefix(),
        timeout: Duration::from_millis(250),
        pool_size: 1,
        ..Default::default()
    };
    let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).expect("redis store");

    let key = store.key("cache", "loading", "");
    assert!(
        store.get(&key).await.is_err(),
        "first call must fail with LOADING error"
    );
    let got = store
        .get(&key)
        .await
        .expect("slot must be evicted after non-I/O error and reconnect cleanly");
    assert_eq!(got, Some(Bytes::from_static(b"ok")));
    assert!(store.is_available());

    let _ = server.await;
}

#[tokio::test]
async fn exact_global_limit_is_cluster_wide() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-rl-global-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  rate_limit:
    enabled: true
    mode: exact
rate_limit:
  per_second: 1
  burst: 5
  strategy: global
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/data"
"#
    );

    let (gw1, _h1, s1) = start_gateway_with_holder(&yaml).await;
    let (gw2, _h2, s2) = start_gateway_with_holder(&yaml).await;

    let client = reqwest::Client::new();
    let start = std::time::Instant::now();
    let mut ok_count = 0usize;
    let mut limited_count = 0usize;

    for i in 0..10 {
        let base = if i % 2 == 0 { &gw1 } else { &gw2 };
        let resp = client
            .get(format!("{base}/v1/data"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("request {i} failed: {e}"));
        match resp.status().as_u16() {
            200 => ok_count += 1,
            429 => limited_count += 1,
            other => panic!("unexpected status {other} on request {i}"),
        }
    }

    assert!(
        start.elapsed() < Duration::from_millis(500),
        "10 requests took {:?}, expected well under 1s refill interval",
        start.elapsed()
    );
    assert_eq!(
        ok_count, 5,
        "expected exactly 5 admitted across both gateways"
    );
    assert_eq!(
        limited_count, 5,
        "expected exactly 5 rate-limited across both gateways"
    );

    let _ = s1.send(());
    let _ = s2.send(());
}

#[tokio::test]
async fn exact_ip_limit_is_per_ip_cluster_wide() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-rl-ip-test
server:
  listen: "127.0.0.1:0"
  trusted_proxies: ["127.0.0.1/32"]
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  rate_limit:
    enabled: true
    mode: exact
endpoints:
  - path: "/v1/ip"
    method: "GET"
    rate_limit:
      per_second: 1
      burst: 3
      strategy: ip
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ip"
"#
    );

    let (gw1, _h1, s1) = start_gateway_with_holder(&yaml).await;
    let (gw2, _h2, s2) = start_gateway_with_holder(&yaml).await;

    let client = reqwest::Client::new();
    let ip_a = "198.51.100.10";
    let ip_b = "198.51.100.20";

    // IP A gets 3 x 200 across both gateways, then 429 on both
    for (i, base) in [&gw1, &gw2, &gw1].iter().enumerate() {
        let resp = client
            .get(format!("{base}/v1/ip"))
            .header("X-Forwarded-For", ip_a)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "IP A request {i} should be admitted");
    }

    for (i, base) in [&gw2, &gw1].iter().enumerate() {
        let resp = client
            .get(format!("{base}/v1/ip"))
            .header("X-Forwarded-For", ip_a)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            429,
            "IP A post-burst request {i} should be rate limited"
        );
    }

    // IP B is independent and still gets 200 on both gateways
    for (i, base) in [&gw1, &gw2].iter().enumerate() {
        let resp = client
            .get(format!("{base}/v1/ip"))
            .header("X-Forwarded-For", ip_b)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "IP B request {i} should be admitted");
    }

    let _ = s1.send(());
    let _ = s2.send(());
}

#[tokio::test]
async fn endpoint_without_cluster_rate_limit_stays_local() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-rl-disabled-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  rate_limit:
    enabled: false
endpoints:
  - path: "/v1/local"
    method: "GET"
    rate_limit:
      per_second: 0.1
      burst: 2
      strategy: global
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/local"
"#
    );

    let (gw1, _h1, s1) = start_gateway_with_holder(&yaml).await;
    let (gw2, _h2, s2) = start_gateway_with_holder(&yaml).await;

    let client = reqwest::Client::new();
    let mut total_ok = 0usize;

    for (name, base) in [("gw1", &gw1), ("gw2", &gw2)] {
        for i in 0..2 {
            let resp = client.get(format!("{base}/v1/local")).send().await.unwrap();
            assert_eq!(resp.status(), 200, "{name} request {i} should be admitted");
            total_ok += 1;
        }
        let resp = client.get(format!("{base}/v1/local")).send().await.unwrap();
        assert_eq!(resp.status(), 429, "{name} 3rd request should be limited");
    }

    assert_eq!(total_ok, 4, "each gateway should admit 2 locally (4 total)");

    let _ = s1.send(());
    let _ = s2.send(());
}

#[tokio::test]
async fn exact_redis_down_adds_bounded_latency() {
    let upstream_url = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await;

    let base_yaml = format!(
        r#"
version: 1
name: rl-baseline-test
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
rate_limit:
  per_second: 1000
  burst: 1000
  strategy: global
endpoints:
  - path: "/v1/ping"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ping"
"#
    );

    let cluster_yaml = format!(
        r#"
version: 1
name: rl-cluster-down-test
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
cluster:
  enabled: true
  redis:
    url: "redis://127.0.0.1:1"
    timeout: "50ms"
  rate_limit:
    enabled: true
    mode: exact
rate_limit:
  per_second: 1000
  burst: 1000
  strategy: global
endpoints:
  - path: "/v1/ping"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ping"
"#
    );

    let (base_gw, _hb, sb) = start_gateway_with_holder(&base_yaml).await;
    let (cluster_gw, _hc, sc) = start_gateway_with_holder(&cluster_yaml).await;

    let client = reqwest::Client::new();

    // Measure baseline latency on identical gateway without cluster block
    let mut base_latencies = Vec::with_capacity(20);
    for i in 0..20 {
        let t0 = std::time::Instant::now();
        let resp = client
            .get(format!("{base_gw}/v1/ping"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("baseline request {i} failed: {e}"));
        assert_eq!(resp.status(), 200, "baseline request {i}");
        base_latencies.push(t0.elapsed());
    }
    base_latencies.sort_unstable();
    let baseline_median = base_latencies[base_latencies.len() / 2];

    // Send 20 sequential requests against cluster gateway with Redis down
    let mut cluster_latencies = Vec::with_capacity(20);
    for i in 0..20 {
        let t0 = std::time::Instant::now();
        let resp = client
            .get(format!("{cluster_gw}/v1/ping"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("cluster request {i} failed: {e}"));
        assert_eq!(
            resp.status(),
            200,
            "cluster fallback request {i} must return 200"
        );
        cluster_latencies.push(t0.elapsed());
    }

    let max_allowed = baseline_median + Duration::from_millis(40);
    for (idx, lat) in cluster_latencies.iter().enumerate().skip(3) {
        assert!(
            *lat <= max_allowed,
            "request {idx} took {lat:?}, exceeding baseline median ({baseline_median:?}) + 40ms ({max_allowed:?})"
        );
    }

    let metrics_text = client
        .get(format!("{cluster_gw}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    assert!(
        metrics_text.contains("axle_cluster_redis_up 0\n"),
        "expected axle_cluster_redis_up 0 in metrics:\n{metrics_text}"
    );

    let fallback_line = metrics_text
        .lines()
        .find(|line| line.starts_with("axle_cluster_fallback_total{component=\"rate_limit\"} "))
        .unwrap_or_else(|| {
            panic!("expected axle_cluster_fallback_total{{component=\"rate_limit\"}} in metrics:\n{metrics_text}")
        });
    let fallback_count: u64 = fallback_line
        .rsplit(' ')
        .next()
        .unwrap()
        .parse()
        .expect("numeric fallback counter");
    assert!(
        fallback_count > 0,
        "expected non-zero rate_limit fallback counter, got {fallback_count}"
    );

    let _ = sb.send(());
    let _ = sc.send(());
}
