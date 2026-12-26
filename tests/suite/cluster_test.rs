use crate::common::spawn_mock_server;
use arc_swap::ArcSwap;
use axle::cluster::store::RedisStore;
use axle::config::{ClusterRedisConfig, GatewayConfig};
use axle::metrics::Metrics;
use axle::proxy::l7::GatewayState;
use axle::server::reload_state_from_config;
use bytes::Bytes;
use futures_util::StreamExt;
use http::header::CONTENT_TYPE;
use http::{Response, StatusCode};
use http_body_util::Full;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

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
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let hi = RandomState::new().hash_one(seq);
    let lo = RandomState::new().hash_one(seq.wrapping_add(1));
    format!("axletest:{hi:016x}{lo:016x}:")
}

/// Spawn a mock upstream server that always responds `200 OK` with `{"ok":true}`.
async fn spawn_ok_upstream() -> String {
    spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap()
    })
    .await
}

/// Poll Redis until at least `min_keys` keys match `pattern`, or panic after `timeout`.
async fn wait_for_redis_keys(
    redis_url: &str,
    pattern: &str,
    min_keys: usize,
    timeout: Duration,
) -> Vec<String> {
    let raw_client = redis::Client::open(redis_url).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(pattern)
            .query_async(&mut conn)
            .await
            .expect("KEYS");
        if keys.len() >= min_keys {
            return keys;
        }
        if std::time::Instant::now() >= deadline {
            panic!(
                "timed out after {timeout:?} waiting for >= {min_keys} Redis keys matching '{pattern}' (found {keys:?})"
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

use crate::common::{start_gateway_from_config, start_gateway_with_holder};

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
    store.del(&key).await.expect("del");
    assert_eq!(store.get(&key).await.expect("get after del"), None);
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
    let upstream_url = spawn_ok_upstream().await;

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
    let upstream_url = spawn_ok_upstream().await;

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
    let redis::ConnectionAddr::Tcp(host, port) = conn_info.addr() else {
        println!("skipping: multi_slot_pool_recovers_after_disconnect requires tcp redis:// URL");
        return;
    };

    let proxy = FaultyTcpProxy::start(format!("{host}:{port}")).await;
    let prefix = unique_prefix();
    let redis_settings = conn_info.redis_settings();
    let cfg = ClusterRedisConfig {
        url: format!("redis://{}/{}", proxy.addr, redis_settings.db()),
        username: redis_settings.username().map(str::to_string),
        password: redis_settings.password().map(str::to_string),
        key_prefix: prefix,
        timeout: Duration::from_millis(250),
        pool_size: 8,
        ..Default::default()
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
    let args = read_resp_args(reader).await?;
    Some(args.first()?.to_ascii_uppercase())
}

async fn read_resp_args<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Option<Vec<String>> {
    let mut header = String::new();
    if reader.read_line(&mut header).await.ok()? == 0 {
        return None;
    }
    let count: usize = header.trim().strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::new();
    for _ in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).await.ok()?;
        let len: usize = len_line.trim().strip_prefix('$')?.parse().ok()?;
        let mut arg = vec![0u8; len + 2];
        reader.read_exact(&mut arg).await.ok()?;
        args.push(String::from_utf8_lossy(&arg[..len]).into_owned());
    }
    Some(args)
}

#[tokio::test]
async fn exact_global_limit_is_cluster_wide() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_ok_upstream().await;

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

    let upstream_url = spawn_ok_upstream().await;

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

    let upstream_url = spawn_ok_upstream().await;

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
    let upstream_url = spawn_ok_upstream().await;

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

fn make_batched_handle(
    url: &str,
    prefix: &str,
    max_batch: u32,
    settle_interval: Duration,
) -> Arc<axle::cluster::ClusterHandle> {
    let cluster_cfg = axle::config::ClusterConfig {
        enabled: true,
        redis: ClusterRedisConfig {
            url: url.to_string(),
            key_prefix: prefix.to_string(),
            timeout: Duration::from_millis(500),
            pool_size: 2,
            ..Default::default()
        },
        rate_limit: axle::config::ClusterRateLimitConfig {
            enabled: true,
            mode: axle::config::ClusterRateLimitMode::Batched,
            max_batch,
            settle_interval,
        },
        ..Default::default()
    };
    axle::cluster::ClusterHandle::start(&cluster_cfg, Arc::new(Metrics::new())).expect("handle")
}

fn attach_batched_limiter(
    handle: &Arc<axle::cluster::ClusterHandle>,
    scope_id: &str,
    rl_cfg: &axle::config::RateLimitConfig,
) -> Arc<axle::cluster::ClusterRateLimiter> {
    let local = Arc::new(axle::middleware::rate_limit::RateLimiter::from_config(
        rl_cfg,
    ));
    axle::cluster::ClusterRateLimiter::new(
        local,
        handle,
        scope_id.to_string(),
        rl_cfg,
        axle::config::ClusterRateLimitMode::Batched,
    )
}

fn make_batched_limiter(
    url: &str,
    prefix: &str,
    scope_id: &str,
    rl_cfg: &axle::config::RateLimitConfig,
    max_batch: u32,
    settle_interval: Duration,
) -> (
    Arc<axle::cluster::ClusterHandle>,
    Arc<axle::cluster::ClusterRateLimiter>,
) {
    let handle = make_batched_handle(url, prefix, max_batch, settle_interval);
    let limiter = attach_batched_limiter(&handle, scope_id, rl_cfg);
    (handle, limiter)
}

async fn make_warm_batched_limiter(
    url: &str,
    prefix: &str,
    scope_id: &str,
    rl_cfg: &axle::config::RateLimitConfig,
    max_batch: u32,
    settle_interval: Duration,
) -> (
    Arc<axle::cluster::ClusterHandle>,
    Arc<axle::cluster::ClusterRateLimiter>,
) {
    let handle = make_batched_handle(url, prefix, max_batch, settle_interval);
    // Warm every pool slot before registering the batched limiter so the periodic
    // settle interval starts cleanly after TCP connection setup.
    for _ in 0..handle.cfg.redis.pool_size.max(1) {
        handle
            .store
            .get("__axle_test_warmup__")
            .await
            .expect("warmup get");
    }
    let limiter = attach_batched_limiter(&handle, scope_id, rl_cfg);
    (handle, limiter)
}

#[tokio::test]
async fn batched_never_rejects_while_quota_remains() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix = unique_prefix();
    let rl_cfg = axle::config::RateLimitConfig {
        disabled: false,
        per_second: 10.0,
        burst: Some(10),
        strategy: axle::config::RateLimitStrategy::Global,
        header: None,
        claim: None,
        overflow_multiplier: 10,
        cluster_mode: Some(axle::config::ClusterRateLimitMode::Batched),
    };
    let sid = axle::cluster::rate_limit::scope_id("GET", Some("/v1/batched"), &rl_cfg);

    let (_h1, l1) =
        make_warm_batched_limiter(&url, &prefix, &sid, &rl_cfg, 16, Duration::from_millis(50))
            .await;
    let (_h2, l2) =
        make_warm_batched_limiter(&url, &prefix, &sid, &rl_cfg, 16, Duration::from_millis(50))
            .await;
    let (_h3, l3) =
        make_warm_batched_limiter(&url, &prefix, &sid, &rl_cfg, 16, Duration::from_millis(50))
            .await;
    let limiters = [l1, l2, l3];
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let rl_key = format!("{prefix}rl:{{{sid}}}");

    // Admit the first half of the burst (5 of 10), then confirm a periodic 50ms settle
    // actually lands in Redis mid-burst before sending the remaining 5 requests.
    for i in 0..5usize {
        let allowed = limiters[i % 3].check(ip).await;
        assert!(
            allowed,
            "request {i} (within burst=10) must be allowed before mid-burst settle"
        );
    }

    let mut settled: Option<String> = None;
    for _ in 0..50 {
        settled = redis::cmd("GET")
            .arg(&rl_key)
            .query_async(&mut conn)
            .await
            .expect("GET");
        if settled.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        settled.is_some(),
        "expected at least one mid-burst settle to write {rl_key} to Redis"
    );

    // Give the settling task a brief beat to apply the returned shared debt locally,
    // then issue the remaining 5 requests (completing burst=10).
    tokio::time::sleep(Duration::from_millis(10)).await;
    for i in 5..10usize {
        let allowed = limiters[i % 3].check(ip).await;
        assert!(
            allowed,
            "request {i} (within burst=10) must be allowed even across mid-burst settle"
        );
    }
}

#[tokio::test]
async fn batched_idle_key_settle_does_not_reject_at_steady_state() {
    let Some(url) = redis_url() else {
        return;
    };

    for strategy in [
        axle::config::RateLimitStrategy::Global,
        axle::config::RateLimitStrategy::Ip,
    ] {
        let prefix = unique_prefix();
        let rl_cfg = axle::config::RateLimitConfig {
            disabled: false,
            per_second: 5.0, // 200ms interval
            burst: Some(1),
            strategy,
            header: None,
            claim: None,
            overflow_multiplier: 10,
            cluster_mode: Some(axle::config::ClusterRateLimitMode::Batched),
        };
        let sid = axle::cluster::rate_limit::scope_id("GET", Some("/v1/steady"), &rl_cfg);
        let (_h, limiter) =
            make_warm_batched_limiter(&url, &prefix, &sid, &rl_cfg, 16, Duration::from_millis(80))
                .await;
        let ip: std::net::IpAddr = "198.51.100.55".parse().unwrap();

        // Request 1 at t=0ms admitted; settle fires around t=80ms against idle Redis key.
        assert!(
            limiter.check(ip).await,
            "{strategy:?}: request at t=0ms must be admitted"
        );
        let after_first = tokio::time::Instant::now();

        // Request 2 at t=225ms (200ms GCRA interval + 25ms slack for loaded CI runners,
        // still well below the ~280ms TAT that an unanchored 80ms settle would produce).
        tokio::time::sleep_until(after_first + Duration::from_millis(225)).await;
        assert!(
            limiter.check(ip).await,
            "{strategy:?}: request at t=225ms must not be rejected after 80ms idle-key settle"
        );
        let after_second = tokio::time::Instant::now();

        // Request 3 after another 225ms checks steady-state after a second settle against
        // the existing Redis key.
        tokio::time::sleep_until(after_second + Duration::from_millis(225)).await;
        assert!(
            limiter.check(ip).await,
            "{strategy:?}: request after second idle-key settle must not be rejected"
        );
    }
}

fn cluster_redis_op_count(metrics: &Metrics) -> u64 {
    let mut out = String::new();
    metrics.append_cluster_prometheus(&mut out);
    out.lines()
        .find_map(|line| {
            line.strip_prefix("axle_cluster_redis_latency_seconds_count ")
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

#[tokio::test]
async fn batched_per_ip_settles_over_256_keys_in_chunks() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix = unique_prefix();
    let rl_cfg = axle::config::RateLimitConfig {
        disabled: false,
        per_second: 10.0,
        burst: Some(5),
        strategy: axle::config::RateLimitStrategy::Ip,
        header: None,
        claim: None,
        overflow_multiplier: 10,
        cluster_mode: Some(axle::config::ClusterRateLimitMode::Batched),
    };
    let sid = axle::cluster::rate_limit::scope_id("GET", Some("/v1/chunked"), &rl_cfg);
    let (handle, limiter) = make_batched_limiter(
        &url,
        &prefix,
        &sid,
        &rl_cfg,
        1000,
        Duration::from_millis(40),
    );

    // Wait for initial connectivity ping so op count baseline is clean.
    for _ in 0..50 {
        if handle.metrics.is_cluster_redis_up() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ops_before = cluster_redis_op_count(&handle.metrics);

    // Admit 600 distinct IPs synchronously (<1ms, well before the 40ms settle tick).
    // With a 256-key chunk cap, settling 600 keys requires ceil(600 / 256) = 3 gcra_batch calls.
    for i in 0..600u32 {
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            10,
            20,
            (i / 250) as u8,
            ((i % 250) + 1) as u8,
        ));
        assert!(limiter.check(ip).await, "ip {i} must be admitted");
    }

    let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let pattern = format!("{prefix}rl:*");
    let mut settled_keys = 0usize;
    let mut ops_delta = 0;
    for _ in 0..40 {
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(&pattern)
            .query_async(&mut conn)
            .await
            .expect("KEYS");
        settled_keys = keys.len();
        // The last answer can still be on its way when all keys are there.
        ops_delta = cluster_redis_op_count(&handle.metrics).saturating_sub(ops_before);
        if settled_keys == 600 && ops_delta >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        settled_keys, 600,
        "all 600 dirty per-IP keys must settle across bounded 256-key chunks"
    );

    assert!(
        ops_delta >= 3,
        "expected >= 3 chunked gcra_batch calls for 600 keys (256/chunk), observed {ops_delta}"
    );
}

/// A server that answers each command with what `answer` returns for its arguments, or never if that is
/// `None`, in which case the connection answers nothing else either.
async fn spawn_fake_redis(
    answer: impl Fn(&[String]) -> Option<String> + Send + Sync + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = Arc::clone(&answer);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                while let Some(command) = read_resp_args(&mut reader).await {
                    let Some(answer) = answer(&command) else {
                        std::future::pending().await
                    };
                    let written = reader.get_mut().write_all(answer.as_bytes());
                    if written.await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

const RESP_OK: &str = "+OK\r\n";

#[tokio::test]
async fn a_failed_settle_does_not_discard_the_other_keys() {
    let keys = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&keys);
    // The first of three batches fails.
    let addr = spawn_fake_redis(move |command| {
        if !command[0].eq_ignore_ascii_case("EVALSHA") {
            return Some(RESP_OK.into());
        }
        let mut seen = seen.lock();
        seen.push(command[3].clone());
        let answer = match seen.len() <= 256 {
            true => "-ERR made to fail by a test\r\n",
            false => "*2\r\n:1\r\n:0\r\n",
        };
        Some(answer.into())
    })
    .await;
    let rl_cfg = axle::config::RateLimitConfig {
        disabled: false,
        per_second: 10.0,
        burst: Some(5),
        strategy: axle::config::RateLimitStrategy::Ip,
        header: None,
        claim: None,
        overflow_multiplier: 10,
        cluster_mode: None,
    };
    let url = format!("redis://{addr}");
    let interval = Duration::from_millis(40);
    let (handle, limiter) = make_batched_limiter(&url, "p:", "s", &rl_cfg, 1000, interval);
    for i in 0..600u32 {
        let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i);
        assert!(limiter.check(ip.into()).await);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while keys.lock().len() < 600 {
        let count = keys.lock().len();
        assert!(std::time::Instant::now() < deadline, "only {count} keys");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // What failed may have been counted, so it is not sent again.
    let mut keys = std::mem::take(&mut *keys.lock());
    assert_eq!(keys.len(), 600);
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), 600);
    assert!(handle.store.is_available());
}

fn cluster_config(url: String, timeout: Duration) -> axle::config::ClusterConfig {
    axle::config::ClusterConfig {
        enabled: true,
        redis: ClusterRedisConfig {
            url,
            key_prefix: unique_prefix(),
            timeout,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn no_request_waits_longer_than_the_timeout_for_a_connection() {
    // Accepts connections, but never says anything.
    let addr = spawn_fake_redis(|_| None).await;
    let config = cluster_config(format!("redis://{addr}"), Duration::from_millis(50));
    // Without a handle, so that no background task finds out before.
    let store = RedisStore::new(&config.redis, Arc::new(Metrics::new())).unwrap();
    let second = Duration::from_secs(1);
    for round in 0..3 {
        let calls = (0..20).map(|_| async {
            let started = std::time::Instant::now();
            assert!(store.gcra("k", second, second, 1, false).await.is_err());
            started.elapsed()
        });
        let waited = futures_util::future::join_all(calls).await;
        let longest = waited.into_iter().max().unwrap();
        assert!(longest < Duration::from_millis(150), "{round}: {longest:?}");
        // Once it is known that it takes longer, nobody waits at all.
        if round > 0 {
            assert!(longest < Duration::from_millis(30), "{round}: {longest:?}");
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    // The attempts to connect go on, and tell in the end that Redis is not available.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!store.is_available());
}

#[tokio::test]
async fn an_exact_limit_waits_no_longer_than_the_endpoint_allows() {
    let upstream_url = spawn_ok_upstream().await;
    let addr = spawn_fake_redis(|command| {
        let is_script = command[0].eq_ignore_ascii_case("EVALSHA");
        (!is_script).then(|| RESP_OK.into())
    })
    .await;
    let yaml = format!(
        r#"
version: 1
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "redis://{addr}"
    timeout: "3s"
endpoints:
  - path: "/v1/ping"
    timeout: "300ms"
    rate_limit:
      per_second: 1000
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/ping"
"#
    );
    let (gateway, holder, shutdown) = start_gateway_with_holder(&yaml).await;
    let started = std::time::Instant::now();
    let request = reqwest::Client::new().get(format!("{gateway}/v1/ping"));
    let status = request.send().await.unwrap().status();
    assert!(status == 200 || status == 504, "{status}");
    let waited = started.elapsed();
    assert!(waited < Duration::from_millis(1500), "{waited:?}");
    // That was the time of the endpoint, which says nothing about Redis.
    for _ in 0..4 {
        let request = reqwest::Client::new().get(format!("{gateway}/v1/ping"));
        request.send().await.unwrap();
    }
    assert!(holder.load().cluster.as_ref().unwrap().store.is_available());
    let _ = shutdown.send(());
}

#[tokio::test]
async fn cached_responses_do_not_keep_rate_limits_from_redis() {
    // As if large values took too long.
    let addr = spawn_fake_redis(|command| match command[0].to_uppercase().as_str() {
        "SET" | "GET" | "GETRANGE" => None,
        "EVALSHA" => Some("*2\r\n:1\r\n:0\r\n".into()),
        _ => Some(RESP_OK.into()),
    })
    .await;
    let config = cluster_config(format!("redis://{addr}"), Duration::from_millis(50));
    let metrics = Arc::new(Metrics::new());
    let handle = axle::cluster::ClusterHandle::start(&config, Arc::clone(&metrics)).unwrap();
    let cache = axle::cluster::ClusterCache::new(&handle, "endpoint", 1024 * 1024);
    let second = Duration::from_secs(1);
    let mut lookups = Duration::ZERO;
    for _ in 0..30 {
        let started = std::time::Instant::now();
        assert!(cache.get("key").await.is_none());
        lookups += started.elapsed();
        let reply = handle.store.gcra("k", second, second, 1, false).await;
        assert!(reply.expect("rate limits are not affected").allowed);
    }
    assert!(handle.store.is_available());
    assert!(metrics.is_cluster_redis_up());
    // The cache notices it on its own, and then does not wait any more.
    assert!(lookups < Duration::from_millis(1000), "{lookups:?}");
}

#[tokio::test]
async fn only_values_of_an_allowed_size_are_read() {
    let commands = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&commands);
    // Has a value that never ends, of which it sends what it is asked for.
    let addr = spawn_fake_redis(move |command| match command[0].to_uppercase().as_str() {
        "GETRANGE" => {
            seen.lock().push(command.to_vec());
            let len = command[3].parse::<usize>().unwrap() + 1;
            Some(format!("${len}\r\n{}\r\n", "x".repeat(len)))
        }
        "GET" => panic!("the size is not limited"),
        "PTTL" => Some(":1000\r\n".into()),
        _ => Some(RESP_OK.into()),
    })
    .await;
    let config = cluster_config(format!("redis://{addr}"), Duration::from_secs(1));
    let metrics = Arc::new(Metrics::new());
    let handle = axle::cluster::ClusterHandle::start(&config, Arc::clone(&metrics)).unwrap();
    let cache = axle::cluster::ClusterCache::new(&handle, "endpoint", 10_000);
    assert!(cache.get("key").await.is_none());
    let max = (10_000 + 64 * 1024).to_string();
    assert_eq!(commands.lock()[0][2..], ["0".to_string(), max]);
    // That is a miss, and no problem of Redis.
    let mut text = String::new();
    metrics.append_cluster_prometheus(&mut text);
    assert!(!text.contains("axle_cluster_fallback_total"), "{text}");

    let Some(url) = redis_url() else {
        return;
    };
    let config = cluster_config(url, Duration::from_secs(1));
    let store = RedisStore::new(&config.redis, Arc::new(Metrics::new())).unwrap();
    for (size, is_read) in [(1024 * 1024, true), (1024 * 1024 + 1, false)] {
        let value = Bytes::from(vec![b'x'; size]);
        let key = store.key("cache", "large", "");
        let written = store.set_px(&key, value.clone(), Duration::from_secs(10));
        written.await.unwrap();
        let read = store.get(&key).await.unwrap();
        assert_eq!(read == Some(value), is_read);
        assert_eq!(read.is_some(), is_read);
    }
}

#[tokio::test]
async fn redis_can_have_a_certificate_of_a_private_ca() {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca = || {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let pem = params.self_signed(&key).unwrap().pem();
        (pem, Issuer::new(params, key))
    };
    let (ca_pem, issuer) = ca();
    let (other_pem, _) = ca();
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    let certificate = certificate.signed_by(&key, &issuer).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let server = rustls::ServerConfig::builder().with_no_client_auth();
    let server = server.with_single_cert(vec![certificate.der().clone()], key);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server.unwrap()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut reader = BufReader::new(stream);
                while read_resp_args(&mut reader).await.is_some() {
                    if reader.get_mut().write_all(b"$2\r\nok\r\n").await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let dir = std::env::temp_dir().join(format!("axle-redis-ca-{port}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_file = dir.join("ca.pem");
    let write_ca = |pem: &str| std::fs::write(&ca_file, pem).unwrap();
    let load = |url: &str| {
        let yaml = format!(
            r#"
version: 1
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    ca_file: "{}"
    timeout: "1s"
endpoints:
  - path: "/a"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/a"
"#,
            ca_file.display()
        );
        GatewayConfig::from_yaml_str(&yaml)
    };
    let url = format!("rediss://127.0.0.1:{port}");
    let config = load(&url).unwrap();
    assert!(GatewayState::from_config_for_check(&config).is_err());
    write_ca(&ca_pem);
    assert!(GatewayState::from_config_for_check(&config).is_ok());
    let holder = Arc::new(ArcSwap::from_pointee(
        GatewayState::from_config(&config).unwrap(),
    ));
    let handle = || Arc::clone(holder.load().cluster.as_ref().unwrap());
    let first = handle();
    let answer = first.store.get("k").await.expect("trusts the certificate");
    assert_eq!(answer, Some(Bytes::from_static(b"ok")));
    reload_state_from_config(&holder, &config).unwrap();
    assert!(Arc::ptr_eq(&first, &handle()));

    // The file can change while its path stays the same.
    write_ca(&other_pem);
    reload_state_from_config(&holder, &config).unwrap();
    assert!(!Arc::ptr_eq(&first, &handle()));
    assert!(handle().store.get("k").await.is_err());
    for pem in [
        "",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
    ] {
        write_ca(pem);
        let errors = [
            reload_state_from_config(&holder, &config).unwrap_err(),
            // What `axle check` does.
            GatewayState::from_config_for_check(&config).err().unwrap(),
        ];
        for error in errors.map(|error| error.to_string()) {
            assert!(error.contains("cluster.redis.ca_file"), "{error}");
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    for url in ["redis://127.0.0.1:1", "rediss://127.0.0.1:1/#insecure"] {
        let error = load(url).unwrap_err().to_string();
        assert!(error.contains("cluster.redis.ca_file"), "{error}");
    }
}

#[tokio::test]
async fn very_high_limits_are_not_rounded() {
    let Some(url) = redis_url() else {
        return;
    };
    let handle = make_batched_handle(&url, &unique_prefix(), 1000, Duration::from_secs(60));
    let store = &handle.store;
    for (i, per_second) in [150_000.0, 400_000.0, 700_000.0, 1_000_000.0, 1_500_000.0]
        .into_iter()
        .enumerate()
    {
        let interval = Duration::from_nanos((1e9_f64 / per_second).round() as u64);
        let key = store.key("rl", "fast", &format!(":{i}"));
        let count = async |count, force| {
            let tolerance = Duration::from_millis(500);
            let reply = store.gcra(&key, interval, tolerance, count, force);
            reply.await.expect("gcra")
        };
        // Single requests, so that rounding each of them would add up. The time that passes is taken off.
        let started = std::time::Instant::now();
        let requests = (per_second / 2.0) as u32;
        assert!(count(requests - 1000, true).await.allowed);
        for _ in 0..1000 {
            count(1, true).await;
        }
        let reply = count(1, false).await;
        let expected = Duration::from_millis(500);
        let debt = reply.debt + started.elapsed();
        assert!(
            debt >= expected - Duration::from_millis(1),
            "{per_second}: {debt:?}"
        );
        assert!(
            reply.debt <= expected + Duration::from_millis(1),
            "{reply:?}"
        );
    }
}

#[tokio::test]
async fn single_requests_add_up_to_the_nanosecond() {
    let Some(url) = redis_url() else {
        return;
    };
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let handle = make_batched_handle(&url, &unique_prefix(), 1000, Duration::from_secs(60));
    let store = &handle.store;
    for interval_ns in [1_429, 2_500, 6_667, 1_000_000] {
        let key = store.key("rl", "single", &format!(":{interval_ns}"));
        let mut stored_ns = async || {
            let mut get = redis::cmd("GET");
            let stored: String = get.arg(&key).query_async(&mut conn).await.unwrap();
            let (us, decimals) = stored.split_once('.').unwrap_or((&stored, ""));
            format!("{us}{decimals:0<3}").parse::<u64>().unwrap()
        };
        let interval = Duration::from_nanos(interval_ns);
        // A debt that lasts longer than the test, so that the time that passes makes no difference.
        let debt = (Duration::from_secs(60).as_nanos() as u64).div_ceil(interval_ns) as u32;
        store
            .gcra(&key, interval, interval, debt, true)
            .await
            .unwrap();
        let before = stored_ns().await;
        for _ in 0..1000 {
            store.gcra(&key, interval, interval, 1, true).await.unwrap();
        }
        assert_eq!(stored_ns().await - before, 1000 * interval_ns);
    }
}

#[tokio::test]
async fn limits_are_shared_with_nodes_of_earlier_versions() {
    let Some(url) = redis_url() else {
        return;
    };
    // The script of version 0.2.
    let old_script = redis::Script::new(
        r#"
local t = redis.call('TIME'); local now = t[1]*1000000 + t[2]
local age = tonumber(ARGV[5] or 0)
if age < 0 then age = 0 elseif age > now then age = now end
local anchor = now - age
local tat = tonumber(redis.call('GET', KEYS[1]))
if not tat or tat < anchor then tat = anchor end
local new = tat + tonumber(ARGV[1])*tonumber(ARGV[3])
local allowed = 1
if ARGV[4] == '0' and new - now > tonumber(ARGV[2]) then allowed = 0; new = tat end
local debt = new - now
if debt < 0 then debt = 0 end
if allowed == 1 then
  redis.call('SET', KEYS[1], new, 'PX', math.ceil(debt/1000) + 1000)
end
return {allowed, debt}
"#,
    );
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let handle = make_batched_handle(&url, &unique_prefix(), 1000, Duration::from_secs(60));
    // Ten requests per minute, with an interval that has decimals and some without.
    let intervals = [6_000_000_123, 6_000_000_000, 6_000_000_500].map(Duration::from_nanos);
    for (round, interval) in intervals.into_iter().enumerate() {
        let key = handle.store.key("rl", "mixed", &format!(":{round}"));
        let mut allowed = Vec::new();
        for i in 0..24 {
            let is_new = i % 2 == 0;
            allowed.push(if is_new {
                let reply = handle.store.gcra(&key, interval, interval * 10, 1, false);
                reply.await.unwrap().allowed
            } else {
                let mut call = old_script.key(&key);
                let call = call.arg(interval.as_micros() as u64);
                let call = call.arg((interval * 10).as_micros() as u64);
                let reply = call.arg(1).arg("0").arg(0).invoke_async(&mut conn);
                let (allowed, _): (i64, i64) = reply.await.unwrap();
                allowed == 1
            });
        }
        let count = allowed.iter().filter(|allowed| **allowed).count();
        assert_eq!(count, 10, "{allowed:?}");
    }
}

#[tokio::test]
async fn gcra_rejected_request_does_not_rewrite_key_ttl() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix = unique_prefix();
    let cfg = ClusterRedisConfig {
        url: url.clone(),
        key_prefix: prefix,
        timeout: Duration::from_secs(1),
        pool_size: 2,
        ..Default::default()
    };
    let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).expect("redis store");
    let rl_key = store.key("rl", "reject-nowrite", ":127.0.0.1");
    let interval = Duration::from_millis(100);
    let tolerance = Duration::from_millis(200);

    assert!(
        store
            .gcra(&rl_key, interval, tolerance, 1, false)
            .await
            .unwrap()
            .allowed
    );
    assert!(
        store
            .gcra(&rl_key, interval, tolerance, 1, false)
            .await
            .unwrap()
            .allowed
    );

    // Extend TTL to 5s via raw Redis, then send a rejected GCRA call.
    // Because GCRA_LUA skips SET when allowed == 0, TTL must remain near 5s instead of being
    // overwritten down to ~1.2s.
    let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let _: bool = redis::cmd("PEXPIRE")
        .arg(&rl_key)
        .arg(5_000)
        .query_async(&mut conn)
        .await
        .expect("PEXPIRE");

    let rej = store
        .gcra(&rl_key, interval, tolerance, 1, false)
        .await
        .expect("gcra reject");
    assert!(!rej.allowed);
    assert!(rej.debt > Duration::ZERO);

    let ttl = store
        .pttl(&rl_key)
        .await
        .expect("pttl")
        .expect("key exists");
    assert!(
        ttl > Duration::from_millis(3_000),
        "rejected GCRA call must not overwrite key with SET/PX (pttl dropped to {ttl:?})"
    );

    // Rejected call on an absent key (count*interval > tolerance) must not create the key.
    let absent_key = store.key("rl", "reject-absent", ":127.0.0.1");
    let absent_rej = store
        .gcra(&absent_key, interval, tolerance, 3, false)
        .await
        .expect("absent gcra reject");
    assert!(!absent_rej.allowed);
    assert_eq!(
        store.get(&absent_key).await.expect("get absent"),
        None,
        "rejected GCRA call must not create a Redis key"
    );
}

#[tokio::test]
async fn gcra_earliest_age_anchors_idle_key_without_rewinding_active_tat() {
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
    let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).expect("redis store");
    let interval = Duration::from_millis(100);
    let tolerance = Duration::from_millis(100);

    // 1. Idle (absent) key with earliest_age = 50ms anchors at now - 50ms -> debt ~ 50ms (not 100ms).
    let idle_key = store.key("rl", "age-idle", ":127.0.0.1");
    let r1 = store
        .gcra_with_age(
            &idle_key,
            interval,
            tolerance,
            1,
            true,
            Duration::from_millis(50),
        )
        .await
        .expect("gcra idle with age");
    assert!(r1.allowed);
    assert!(
        r1.debt >= Duration::from_millis(25) && r1.debt <= Duration::from_millis(65),
        "idle key anchored 50ms in the past should have ~50ms debt, got {:?}",
        r1.debt
    );

    // 2. Active key (TAT ~50ms in the future) with a large earliest_age (80ms) must NOT rewind
    //    existing TAT backward: new debt must advance from existing TAT (~50ms + 100ms = ~150ms).
    let r2 = store
        .gcra_with_age(
            &idle_key,
            interval,
            tolerance,
            1,
            true,
            Duration::from_millis(80),
        )
        .await
        .expect("gcra active with age");
    assert!(r2.allowed);
    assert!(
        r2.debt >= Duration::from_millis(120),
        "existing future TAT must not be rewound by earliest_age, got {:?}",
        r2.debt
    );

    // 3. Very old earliest_age (500ms > count * interval = 100ms) yields new < now:
    //    Lua must clamp debt to 0 and keep PX >= 1000ms (no negative-PX Redis error).
    let old_key = store.key("rl", "age-old", ":127.0.0.1");
    let r3 = store
        .gcra_with_age(
            &old_key,
            interval,
            tolerance,
            1,
            true,
            Duration::from_millis(500),
        )
        .await
        .expect("gcra very old age must not error");
    assert!(r3.allowed);
    assert_eq!(r3.debt, Duration::ZERO);
}

#[tokio::test]
async fn gcra_batch_returns_ordered_per_key_results() {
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
    let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).expect("redis store");
    let interval = Duration::from_millis(100);
    let tolerance = Duration::from_millis(200);

    let k1 = store.key("rl", "batch-k1", ":127.0.0.1");
    let k2 = store.key("rl", "batch-k2", ":127.0.0.1");
    let k3 = store.key("rl", "batch-k3", ":127.0.0.1");

    let reqs = vec![
        axle::cluster::GcraRequest {
            key: k1.clone(),
            interval,
            tolerance,
            count: 1,
            force: false,
            earliest_age: Duration::ZERO,
        },
        axle::cluster::GcraRequest {
            key: k2.clone(),
            interval,
            tolerance,
            count: 3, // 300ms > 200ms tolerance -> rejected
            force: false,
            earliest_age: Duration::ZERO,
        },
        axle::cluster::GcraRequest {
            key: k3.clone(),
            interval,
            tolerance,
            count: 4, // 400ms forced advance -> allowed with ~400ms debt
            force: true,
            earliest_age: Duration::ZERO,
        },
    ];

    let replies = store.gcra_batch(&reqs).await.expect("gcra_batch 1");
    assert_eq!(replies.len(), 3, "expected one reply per request");
    assert!(
        replies[0].allowed,
        "k1 (count=1 <= burst=2) must be allowed"
    );
    assert!(
        replies[0].debt > Duration::ZERO && replies[0].debt <= Duration::from_millis(150),
        "k1 debt should be ~100ms, got {:?}",
        replies[0].debt
    );
    assert!(
        !replies[1].allowed,
        "k2 (count=3 > burst=2, force=false) must be rejected"
    );
    assert_eq!(
        replies[1].debt,
        Duration::ZERO,
        "rejected absent key k2 must have zero debt"
    );
    assert!(replies[2].allowed, "k3 (force=true) must be allowed");
    assert!(
        replies[2].debt >= Duration::from_millis(300),
        "k3 forced count=4 debt should be ~400ms, got {:?}",
        replies[2].debt
    );

    // Second batch in different order verifies each key retained independent state.
    let reqs2 = vec![
        axle::cluster::GcraRequest {
            key: k3.clone(),
            interval,
            tolerance,
            count: 1, // k3 already has ~400ms debt > 200ms tolerance -> rejected
            force: false,
            earliest_age: Duration::ZERO,
        },
        axle::cluster::GcraRequest {
            key: k1.clone(),
            interval,
            tolerance,
            count: 1, // k1 has ~100ms debt + 100ms = 200ms <= tolerance -> allowed
            force: false,
            earliest_age: Duration::ZERO,
        },
        axle::cluster::GcraRequest {
            key: k2.clone(),
            interval,
            tolerance,
            count: 1, // k2 was untouched on rejection -> allowed
            force: false,
            earliest_age: Duration::ZERO,
        },
    ];
    let replies2 = store.gcra_batch(&reqs2).await.expect("gcra_batch 2");
    assert_eq!(replies2.len(), 3);
    assert!(!replies2[0].allowed, "k3 over tolerance must be rejected");
    assert!(
        replies2[1].allowed,
        "k1 second burst request must be allowed"
    );
    assert!(replies2[2].allowed, "k2 fresh request must be allowed");
}

#[tokio::test]
async fn gcra_batch_reloads_script_after_script_flush() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix = unique_prefix();
    let cfg = ClusterRedisConfig {
        url: url.clone(),
        key_prefix: prefix,
        timeout: Duration::from_secs(1),
        pool_size: 2,
        ..Default::default()
    };
    let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).expect("redis store");

    // Flush the Redis Lua script cache so EVALSHA hits NOSCRIPT and triggers script reload.
    let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let _: () = redis::cmd("SCRIPT")
        .arg("FLUSH")
        .query_async(&mut conn)
        .await
        .expect("SCRIPT FLUSH");

    let k1 = store.key("rl", "noscript-k1", ":127.0.0.1");
    let k2 = store.key("rl", "noscript-k2", ":127.0.0.1");
    let reqs = vec![
        axle::cluster::GcraRequest {
            key: k1,
            interval: Duration::from_millis(100),
            tolerance: Duration::from_millis(200),
            count: 1,
            force: false,
            earliest_age: Duration::ZERO,
        },
        axle::cluster::GcraRequest {
            key: k2,
            interval: Duration::from_millis(100),
            tolerance: Duration::from_millis(200),
            count: 2,
            force: true,
            earliest_age: Duration::ZERO,
        },
    ];

    let replies = store
        .gcra_batch(&reqs)
        .await
        .expect("gcra_batch must reload Lua script after SCRIPT FLUSH");
    assert_eq!(replies.len(), 2);
    assert!(replies[0].allowed);
    assert!(replies[0].debt > Duration::ZERO);
    assert!(replies[1].allowed);
    assert!(replies[1].debt >= Duration::from_millis(150));
}

#[tokio::test]
async fn batched_over_admission_is_bounded() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix = unique_prefix();
    let rl_cfg = axle::config::RateLimitConfig {
        disabled: false,
        per_second: 10.0,
        burst: Some(10),
        strategy: axle::config::RateLimitStrategy::Global,
        header: None,
        claim: None,
        overflow_multiplier: 10,
        cluster_mode: Some(axle::config::ClusterRateLimitMode::Batched),
    };
    let sid = axle::cluster::rate_limit::scope_id("GET", Some("/v1/bounded"), &rl_cfg);

    let (_h1, l1) =
        make_batched_limiter(&url, &prefix, &sid, &rl_cfg, 4, Duration::from_millis(50));
    let (_h2, l2) =
        make_batched_limiter(&url, &prefix, &sid, &rl_cfg, 4, Duration::from_millis(50));
    let (_h3, l3) =
        make_batched_limiter(&url, &prefix, &sid, &rl_cfg, 4, Duration::from_millis(50));
    let limiters = [l1, l2, l3];
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();

    let start = tokio::time::Instant::now();
    let mut admitted = 0usize;
    for i in 0..300u64 {
        let target = start + Duration::from_micros(i * 1_000_000 / 300);
        tokio::time::sleep_until(target).await;
        if limiters[(i as usize) % 3].check(ip).await {
            admitted += 1;
        }
    }

    // Tighter bound: B + R*T + P*M = 10 + 10 + 3*4 = 32 (measured: 21; general bound with
    // non-negligible settle RTT is B + R*T + P*(M + floor(r_pod * rtt))).
    assert!(
        admitted >= 20,
        "expected at least exact quota (20) admitted over 1s, got {admitted}"
    );
    assert!(
        admitted <= 32,
        "expected bounded over-admission <= 32 over 1s, got {admitted}"
    );
}

#[tokio::test]
async fn batched_request_never_waits_on_redis() {
    let upstream_url = spawn_ok_upstream().await;

    let base_yaml = format!(
        r#"
version: 1
name: rl-batched-baseline-test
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
name: rl-batched-down-test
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
    mode: batched
    max_batch: 4
    settle_interval: "50ms"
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

    // Measure 50 baseline requests on identical gateway without cluster block
    let mut base_latencies = Vec::with_capacity(50);
    for i in 0..50 {
        let t0 = std::time::Instant::now();
        let resp = client
            .get(format!("{base_gw}/v1/ping"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("baseline request {i} failed: {e}"));
        assert_eq!(resp.status(), 200, "baseline request {i}");
        let _ = resp.bytes().await.unwrap();
        base_latencies.push(t0.elapsed());
    }
    base_latencies.sort_unstable();
    let baseline_median = base_latencies[base_latencies.len() / 2];

    // Measure 50 requests on batched gateway pointing at unreachable Redis
    let mut cluster_latencies = Vec::with_capacity(50);
    for i in 0..50 {
        let t0 = std::time::Instant::now();
        let resp = client
            .get(format!("{cluster_gw}/v1/ping"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("batched request {i} failed: {e}"));
        assert_eq!(resp.status(), 200, "batched request {i}");
        let _ = resp.bytes().await.unwrap();
        cluster_latencies.push(t0.elapsed());
    }
    cluster_latencies.sort_unstable();
    // Nearest-rank p95 of 50 samples: ceil(0.95 * 50) - 1 = 47
    let p95 = cluster_latencies[(cluster_latencies.len() * 95).div_ceil(100) - 1];
    let max_allowed = baseline_median + Duration::from_millis(10);
    assert!(
        p95 <= max_allowed,
        "batched p95 ({p95:?}) exceeded baseline median ({baseline_median:?}) + 10ms ({max_allowed:?})"
    );

    // Confirm background settle recorded rate_limit fallback when Redis was unavailable
    let mut fallback_count = 0u64;
    for _ in 0..20 {
        let metrics_text = client
            .get(format!("{cluster_gw}/__metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if let Some(line) = metrics_text
            .lines()
            .find(|l| l.starts_with("axle_cluster_fallback_total{component=\"rate_limit\"} "))
        {
            fallback_count = line.rsplit(' ').next().unwrap().parse().unwrap_or(0);
            if fallback_count > 0 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        fallback_count > 0,
        "expected non-zero rate_limit fallback counter from failed batched settles"
    );

    let _ = sb.send(());
    let _ = sc.send(());
}

#[tokio::test]
async fn endpoint_cluster_mode_overrides_global() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_ok_upstream().await;

    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-rl-override-test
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
    max_batch: 4
    settle_interval: "50ms"
endpoints:
  - path: "/v1/batched"
    method: "GET"
    rate_limit:
      per_second: 1
      burst: 3
      strategy: global
      cluster_mode: batched
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/batched"
  - path: "/v1/exact"
    method: "GET"
    rate_limit:
      per_second: 1
      burst: 3
      strategy: global
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/exact"
"#
    );

    let (gw1, h1, s1) = start_gateway_with_holder(&yaml).await;
    let (gw2, h2, s2) = start_gateway_with_holder(&yaml).await;

    let c1 = Arc::clone(h1.load().cluster.as_ref().expect("cluster 1"));
    let c2 = Arc::clone(h2.load().cluster.as_ref().expect("cluster 2"));
    assert_eq!(
        c1.batched_limiter_count(),
        1,
        "only the batched override endpoint should be registered for settling on gw1"
    );
    assert_eq!(
        c2.batched_limiter_count(),
        1,
        "only the batched override endpoint should be registered for settling on gw2"
    );

    let client = reqwest::Client::new();

    // Exact endpoint: strictly enforces burst=3 across both gateways immediately
    for (i, base) in [&gw1, &gw2, &gw1].iter().enumerate() {
        let resp = client.get(format!("{base}/v1/exact")).send().await.unwrap();
        assert_eq!(resp.status(), 200, "exact request {i} should be admitted");
    }
    let resp = client.get(format!("{gw2}/v1/exact")).send().await.unwrap();
    assert_eq!(
        resp.status(),
        429,
        "exact endpoint 4th request across gateways must be rejected immediately"
    );

    // Batched endpoint: gw1 admits 3 and settles asynchronously; once gw2 settles, gw2 sees shared debt
    for i in 0..3 {
        let resp = client
            .get(format!("{gw1}/v1/batched"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "gw1 batched request {i}");
    }

    // Wait for gw1's background settle task to flush its 3 admits to Redis
    tokio::time::sleep(Duration::from_millis(120)).await;

    // gw2 has not yet observed Redis debt -> admits 1 locally, then settles and learns shared debt
    let resp = client
        .get(format!("{gw2}/v1/batched"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "gw2 first local batched request");

    // Wait for gw2's settle task to flush and apply shared debt (> tolerance)
    tokio::time::sleep(Duration::from_millis(120)).await;

    let resp = client
        .get(format!("{gw2}/v1/batched"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        429,
        "gw2 must reject after settling and receiving shared debt from gw1"
    );

    let _ = s1.send(());
    let _ = s2.send(());
}

/// Spawn a mock JSON upstream returning `{"hit": <n>}` and incrementing `hits` on every request.
async fn spawn_counting_upstream() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let url = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(format!(r#"{{"hit":{n}}}"#))))
                .unwrap()
        }
    })
    .await;
    (url, hits)
}

#[tokio::test]
async fn l2_shared_between_gateways() {
    let Some(url) = redis_url() else {
        return;
    };

    let (upstream_url, hits) = spawn_counting_upstream().await;
    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-l2-shared-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  cache:
    enabled: true
endpoints:
  - path: "/v1/item"
    method: "GET"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/item"
"#
    );

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // Fill cache via gateway A
    let resp_a = client.get(format!("{gw_a}/v1/item")).send().await.unwrap();
    assert_eq!(resp_a.status(), 200);
    assert_eq!(
        resp_a
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let body_a = resp_a.text().await.unwrap();
    assert_eq!(body_a, r#"{"hit":1}"#);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Wait for A's detached L2 SET to land in Redis
    wait_for_redis_keys(&url, &format!("{prefix}rc:*"), 1, Duration::from_secs(2)).await;

    // Fetch via gateway B -> must hit L2 without calling upstream
    let resp_b = client.get(format!("{gw_b}/v1/item")).send().await.unwrap();
    assert_eq!(resp_b.status(), 200);
    assert_eq!(
        resp_b
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "gateway B should serve L2 cache HIT"
    );
    let body_b = resp_b.text().await.unwrap();
    assert_eq!(body_b, body_a);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "upstream must only be hit once across both gateways"
    );

    let metrics_b = client
        .get(format!("{gw_b}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_b.contains("axle_cache_l2_hits_total 1\n"),
        "expected axle_cache_l2_hits_total 1 on gateway B:\n{metrics_b}"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn l2_not_shared_across_fingerprints() {
    let Some(url) = redis_url() else {
        return;
    };

    let (upstream_url, hits) = spawn_counting_upstream().await;
    let prefix = unique_prefix();
    let make_yaml = |pattern: &str| {
        format!(
            r#"
version: 1
name: cluster-l2-fp-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  cache:
    enabled: true
endpoints:
  - path: "/v1/item"
    method: "GET"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "{pattern}"
"#
        )
    };

    let (gw_a, _ha, sa) = start_gateway_with_holder(&make_yaml("/item-v1")).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&make_yaml("/item-v2")).await;
    let client = reqwest::Client::new();

    let resp_a = client.get(format!("{gw_a}/v1/item")).send().await.unwrap();
    assert_eq!(resp_a.status(), 200);
    assert_eq!(
        resp_a
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    wait_for_redis_keys(&url, &format!("{prefix}rc:*"), 1, Duration::from_secs(2)).await;

    let resp_b = client.get(format!("{gw_b}/v1/item")).send().await.unwrap();
    assert_eq!(resp_b.status(), 200);
    assert_eq!(
        resp_b
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "gateway B with different backend url_pattern must not hit A's L2 entry"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "upstream must be hit twice when endpoint fingerprints differ"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn l2_roundtrip_binary_head_and_compression() {
    use flate2::read::GzDecoder;
    use std::io::Read;

    let Some(url) = redis_url() else {
        return;
    };

    // 4 KiB non-UTF-8 compressible binary payload
    let pattern = [0x00u8, 0xff, 0x80, 0xfe];
    let payload: Vec<u8> = pattern.iter().copied().cycle().take(4096).collect();
    assert!(std::str::from_utf8(&payload).is_err());

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let payload_srv = Bytes::from(payload.clone());
    let upstream_url = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_srv);
        let body = payload_srv.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/x-axle-binary")
                .header("x-custom", "a")
                .header("x-custom", "b")
                .body(Full::new(body))
                .unwrap()
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-l2-binary-test
server:
  listen: "127.0.0.1:0"
  compression:
    enabled: true
    min_bytes: 256
    gzip: true
    brotli: false
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  cache:
    enabled: true
endpoints:
  - path: "/v1/bin"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/bin"
"#
    );

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;

    let raw_client = reqwest::Client::builder()
        .gzip(false)
        .brotli(false)
        .build()
        .unwrap();

    // Populate L2 via gateway A
    let resp_a = raw_client
        .get(format!("{gw_a}/v1/bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_a.status(), 200);
    assert_eq!(resp_a.bytes().await.unwrap().as_ref(), payload.as_slice());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    wait_for_redis_keys(&url, &format!("{prefix}rc:*"), 1, Duration::from_secs(2)).await;

    // 1. Plain GET via B -> identical non-UTF-8 bytes + both X-Custom values
    let resp_b = raw_client
        .get(format!("{gw_b}/v1/bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), 200);
    assert_eq!(
        resp_b
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let custom_vals: Vec<&str> = resp_b
        .headers()
        .get_all("x-custom")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(custom_vals, vec!["a", "b"]);
    let body_b = resp_b.bytes().await.unwrap();
    assert_eq!(body_b.as_ref(), payload.as_slice());

    // 2. GET with Accept-Encoding: gzip via B -> gzip-encoded bytes decode to exact payload
    let resp_gz = raw_client
        .get(format!("{gw_b}/v1/bin"))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_gz.status(), 200);
    assert_eq!(
        resp_gz
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(
        resp_gz
            .headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip"),
        "expected gzip-compressed response from B"
    );
    let gz_bytes = resp_gz.bytes().await.unwrap();
    let mut decoder = GzDecoder::new(gz_bytes.as_ref());
    let mut decoded = Vec::new();
    decoder.read_to_end(&mut decoded).unwrap();
    assert_eq!(decoded, payload);

    // 3. HEAD via B -> headers preserved, empty body
    let resp_head = raw_client
        .head(format!("{gw_b}/v1/bin"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_head.status(), 200);
    assert_eq!(
        resp_head
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let head_custom_vals: Vec<&str> = resp_head
        .headers()
        .get_all("x-custom")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(head_custom_vals, vec!["a", "b"]);
    assert_eq!(
        resp_head
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("4096")
    );
    let head_body = resp_head.bytes().await.unwrap();
    assert!(head_body.is_empty(), "HEAD response must have empty body");

    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "upstream must only be called once"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn l2_skips_entries_over_max_entry_bytes() {
    let Some(url) = redis_url() else {
        return;
    };

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let payload = Bytes::from(vec![b'x'; 4096]);
    let upstream_url = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_srv);
        let body = payload.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(body))
                .unwrap()
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-l2-max-bytes-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  cache:
    enabled: true
    max_entry_bytes: 1024
endpoints:
  - path: "/v1/big"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/big"
"#
    );

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    let resp_a = client.get(format!("{gw_a}/v1/big")).send().await.unwrap();
    assert_eq!(resp_a.status(), 200);
    assert_eq!(resp_a.bytes().await.unwrap().len(), 4096);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    tokio::time::sleep(Duration::from_millis(50)).await;

    // 4 KiB > 1024 max_entry_bytes -> not stored in L2 -> B must go upstream
    let resp_b = client.get(format!("{gw_b}/v1/big")).send().await.unwrap();
    assert_eq!(resp_b.status(), 200);
    assert_eq!(
        resp_b
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "entry over max_entry_bytes must not be cached in L2"
    );
    assert_eq!(resp_b.bytes().await.unwrap().len(), 4096);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "gateway B must call upstream when body exceeds max_entry_bytes"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn l2_stale_served_and_refreshed() {
    let Some(url) = redis_url() else {
        return;
    };

    let (upstream_url, hits) = spawn_counting_upstream().await;
    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-l2-swr-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  cache:
    enabled: true
endpoints:
  - path: "/v1/swr"
    method: "GET"
    cache_ttl: "1s"
    cache_stale_while_revalidate: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/swr"
"#
    );

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // Fill L2 via A
    let resp_a = client.get(format!("{gw_a}/v1/swr")).send().await.unwrap();
    assert_eq!(resp_a.status(), 200);
    assert_eq!(resp_a.text().await.unwrap(), r#"{"hit":1}"#);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Wait for A's detached L2 SET to land, then wait past 1s cache_ttl while inside 10s SWR window
    let l2_keys =
        wait_for_redis_keys(&url, &format!("{prefix}rc:*"), 1, Duration::from_secs(2)).await;
    let l2_key = l2_keys[0].clone();
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // Request via B must immediately serve STALE and trigger exactly one background refresh
    let resp_b = client.get(format!("{gw_b}/v1/swr")).send().await.unwrap();
    assert_eq!(resp_b.status(), 200);
    assert_eq!(
        resp_b
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("STALE"),
        "gateway B should serve expired-but-within-SWR L2 entry as STALE"
    );
    assert_eq!(resp_b.text().await.unwrap(), r#"{"hit":1}"#);

    // Wait for background refresh to complete and write the refreshed body back to L2
    let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let refresh_deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut l2_refreshed = false;
    while std::time::Instant::now() < refresh_deadline {
        if hits.load(Ordering::SeqCst) >= 2 {
            let raw_val: Option<Vec<u8>> = redis::cmd("GET")
                .arg(&l2_key)
                .query_async(&mut conn)
                .await
                .expect("GET l2_key");
            if raw_val
                .as_deref()
                .is_some_and(|b| b.windows(9).any(|w| w == br#"{"hit":2}"#))
            {
                l2_refreshed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        l2_refreshed,
        "SWR background refresh must write refreshed body back to L2"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "upstream must receive exactly one background refresh"
    );

    // Next request via B serves refreshed entry as fresh HIT
    let resp_b2 = client.get(format!("{gw_b}/v1/swr")).send().await.unwrap();
    assert_eq!(resp_b2.status(), 200);
    assert_eq!(
        resp_b2
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(resp_b2.text().await.unwrap(), r#"{"hit":2}"#);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Third gateway C with empty L1 must see the refreshed body directly from L2 without hitting upstream
    let (gw_c, _hc, sc) = start_gateway_with_holder(&yaml).await;
    let resp_c = client.get(format!("{gw_c}/v1/swr")).send().await.unwrap();
    assert_eq!(resp_c.status(), 200);
    assert_eq!(
        resp_c
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "gateway C should serve SWR-refreshed entry directly from L2"
    );
    assert_eq!(resp_c.text().await.unwrap(), r#"{"hit":2}"#);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "gateway C must not hit upstream after SWR refresh populated L2"
    );

    let _ = sa.send(());
    let _ = sb.send(());
    let _ = sc.send(());
}

#[tokio::test]
async fn l2_unavailable_falls_back_to_l1() {
    let (upstream_url, hits) = spawn_counting_upstream().await;
    let yaml = format!(
        r#"
version: 1
name: cluster-l2-fallback-test
server:
  listen: "127.0.0.1:0"
  timeout: "2s"
cluster:
  enabled: true
  redis:
    url: "redis://127.0.0.1:1"
    timeout: "50ms"
  cache:
    enabled: true
endpoints:
  - path: "/v1/local"
    method: "GET"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/local"
"#
    );

    let (gw_url, _holder, shutdown) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // First request misses L1 and L2 (Redis down), fetches upstream, stores in L1
    let r1 = client
        .get(format!("{gw_url}/v1/local"))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(
        r1.headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let body1 = r1.text().await.unwrap();
    assert_eq!(body1, r#"{"hit":1}"#);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Second request hits L1 directly despite Redis being down
    let r2 = client
        .get(format!("{gw_url}/v1/local"))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(
        r2.headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "second request must HIT from L1 even when Redis is unavailable"
    );
    assert_eq!(r2.text().await.unwrap(), body1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Metrics should record cache fallback when Redis failed during miss/put
    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains(r#"axle_cluster_fallback_total{component="cache"}"#),
        "expected cache fallback metric when Redis is unavailable:\n{metrics_text}"
    );

    let _ = shutdown.send(());
}

async fn spawn_introspection_upstream() -> String {
    spawn_mock_server(|req| async move {
        let user = req
            .headers()
            .get("x-user-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = serde_json::to_vec(&serde_json::json!({ "user": user })).unwrap();
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await
}

async fn spawn_mock_idp<F>(responder: F) -> (String, Arc<AtomicUsize>)
where
    F: Fn(&str) -> (StatusCode, serde_json::Value) + Send + Sync + 'static,
{
    use http_body_util::BodyExt as _;

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let responder = Arc::new(responder);

    let url = spawn_mock_server(move |req| {
        let hits = Arc::clone(&hits_srv);
        let responder = Arc::clone(&responder);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
            let form = String::from_utf8_lossy(&body_bytes);
            let token = form
                .split('&')
                .find_map(|kv| kv.strip_prefix("token="))
                .unwrap_or("");
            let (status, payload) = responder(token);
            Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::to_vec(&payload).unwrap(),
                )))
                .unwrap()
        }
    })
    .await;

    (url, hits)
}

fn introspection_gateway_yaml(
    redis_url: &str,
    prefix: &str,
    idp_url: &str,
    upstream_url: &str,
    cache_ttl: &str,
    negative_cache_ttl: &str,
) -> String {
    format!(
        r#"
version: 1
name: cluster-introspection-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{redis_url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  introspection:
    enabled: true
auth:
  introspection:
    url: "{idp_url}/introspect"
    client_id: "axle-gw"
    client_secret: "s3cr3t"
    timeout: "2s"
    cache_ttl: "{cache_ttl}"
    negative_cache_ttl: "{negative_cache_ttl}"
    propagate_claims:
      sub: "X-User-Id"
endpoints:
  - path: "/v1/protected"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/protected"
"#
    )
}

#[tokio::test]
async fn introspection_l2_shared_between_gateways() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) = spawn_mock_idp(|token| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if token == "shared-active-token" {
            (
                StatusCode::OK,
                serde_json::json!({
                    "active": true,
                    "sub": "alice",
                    "scope": "orders:read",
                    "exp": now + 300
                }),
            )
        } else {
            (StatusCode::OK, serde_json::json!({ "active": false }))
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, "60s", "10s");

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // First request via A -> IdP called once, 200 with propagated sub
    let resp_a = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", "Bearer shared-active-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_a.status(), 200);
    let body_a: serde_json::Value = resp_a.json().await.unwrap();
    assert_eq!(body_a["user"], "alice");
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    // Wait for A's detached L2 write to land in Redis
    wait_for_redis_keys(&url, &format!("{prefix}ic:*"), 1, Duration::from_secs(2)).await;

    // Second request via B -> served from L2 without calling IdP again
    let resp_b = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", "Bearer shared-active-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), 200);
    let body_b: serde_json::Value = resp_b.json().await.unwrap();
    assert_eq!(body_b["user"], "alice");
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        1,
        "gateway B should reuse introspection outcome from L2 without calling IdP"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn introspection_negative_cached_in_l2() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) =
        spawn_mock_idp(|_token| (StatusCode::OK, serde_json::json!({ "active": false }))).await;

    let prefix = unique_prefix();
    let yaml = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, "60s", "10s");

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // Inactive token via A -> 401, IdP called once
    let resp_a = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", "Bearer bad-token-1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_a.status(), 401);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    wait_for_redis_keys(&url, &format!("{prefix}ic:*"), 1, Duration::from_secs(2)).await;

    // Same inactive token via B -> 401, served from L2 negative cache without calling IdP
    let resp_b = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", "Bearer bad-token-1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), 401);
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        1,
        "gateway B should reuse negative introspection cache entry from L2"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn introspection_l2_result_is_not_older_than_the_reader_allows() {
    let Some(url) = redis_url() else {
        return;
    };
    let upstream_url = spawn_introspection_upstream().await;
    let prefix = unique_prefix();
    // Whether the token is active at first, and then the opposite.
    for was_active in [true, false] {
        let is_active = Arc::new(AtomicBool::new(was_active));
        let answer = Arc::clone(&is_active);
        let (idp_url, _) = spawn_mock_idp(move |_| {
            let active = answer.load(Ordering::SeqCst);
            (StatusCode::OK, serde_json::json!({ "active": active }))
        })
        .await;
        let gateway = async |ttl: &str| {
            let yaml = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, ttl, ttl);
            start_gateway_with_holder(&yaml).await
        };
        let (lax, _lax_holder, stop_lax) = gateway("10m").await;
        let (strict, _strict_holder, stop_strict) = gateway("300ms").await;
        let client = reqwest::Client::new();
        let status = async |gateway: &str| {
            let request = client.get(format!("{gateway}/v1/protected"));
            let request = request.header("Authorization", "Bearer revoked-later");
            request.send().await.unwrap().status().as_u16()
        };
        let expected = |active: bool| if active { 200 } else { 401 };
        assert_eq!(status(&lax).await, expected(was_active));
        wait_for_redis_keys(&url, &format!("{prefix}ic:*"), 1, Duration::from_secs(2)).await;
        assert_eq!(status(&strict).await, expected(was_active));

        is_active.store(!was_active, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(status(&strict).await, expected(!was_active));
        let _ = stop_lax.send(());
        let _ = stop_strict.send(());
    }
}

#[tokio::test]
async fn introspection_l2_never_stores_raw_token() {
    let Some(url) = redis_url() else {
        return;
    };

    let raw_active = "raw-secret-active-token-9f8e7d6c5b4a";
    let raw_inactive = "raw-secret-inactive-token-1a2b3c4d5e6f";

    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) = spawn_mock_idp(move |token| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if token == raw_active {
            (
                StatusCode::OK,
                serde_json::json!({
                    "active": true,
                    "sub": "alice",
                    "exp": now + 300
                }),
            )
        } else {
            (StatusCode::OK, serde_json::json!({ "active": false }))
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, "60s", "10s");

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    let r_act = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", format!("Bearer {raw_active}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_act.status(), 200);

    let r_inact = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", format!("Bearer {raw_inactive}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_inact.status(), 401);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 2);

    wait_for_redis_keys(&url, &format!("{prefix}ic:*"), 2, Duration::from_secs(2)).await;

    // Scan every key under the test prefix in Redis and inspect both key names and values
    let redis_client = redis::Client::open(url.as_str()).expect("redis client");
    let mut conn = redis_client
        .get_multiplexed_async_connection()
        .await
        .expect("redis conn");

    let mut cursor: u64 = 0;
    let mut keys: Vec<String> = Vec::new();
    let pattern = format!("{prefix}*");
    loop {
        let (next_cursor, batch): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(&pattern)
            .arg("COUNT")
            .arg(100)
            .query_async(&mut conn)
            .await
            .expect("SCAN");
        keys.extend(batch);
        cursor = next_cursor;
        if cursor == 0 {
            break;
        }
    }

    assert!(
        keys.len() >= 2,
        "expected at least 2 introspection L2 keys under prefix {prefix}, found {keys:?}"
    );

    for key in &keys {
        assert!(
            !key.contains(raw_active) && !key.contains(raw_inactive),
            "Redis key must never contain raw token: {key}"
        );
        let raw_val: Vec<u8> = redis::cmd("GET")
            .arg(key)
            .query_async(&mut conn)
            .await
            .expect("GET");
        let val_lossy = String::from_utf8_lossy(&raw_val);
        assert!(
            !val_lossy.contains(raw_active) && !val_lossy.contains(raw_inactive),
            "Redis value for {key} must never contain raw token: {val_lossy}"
        );
    }

    let _ = sa.send(());
}

#[tokio::test]
async fn introspection_l2_respects_exp() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_introspection_upstream().await;
    // Compute fixed exp 1s ahead on the first IdP call so gateway startup never eats into the 1s
    // window: A caches it with TTL capped by exp (~1s), and after 1.5s L2 has expired so B calls
    // IdP again and rejects the now-expired token.
    let exp_slot = Arc::new(std::sync::OnceLock::<f64>::new());
    let exp_srv = Arc::clone(&exp_slot);

    let (idp_url, idp_hits) = spawn_mock_idp(move |_token| {
        let exp_at = *exp_srv.get_or_init(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs_f64()
                + 1.0
        });
        (
            StatusCode::OK,
            serde_json::json!({
                "active": true,
                "sub": "carol",
                "exp": exp_at
            }),
        )
    })
    .await;

    let prefix = unique_prefix();
    let yaml = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, "60s", "5s");

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // Request via A -> active, cached with TTL capped by exp (~1s) instead of cache_ttl (60s)
    let resp_a = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", "Bearer short-exp-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_a.status(), 200);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    // Assert the Redis L2 key exists with 0 < PTTL <= 1000ms (proves exp-capped L2 write)
    let l2_keys = wait_for_redis_keys(
        &url,
        &format!("{prefix}ic:*"),
        1,
        Duration::from_millis(800),
    )
    .await;
    let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let pttl_ms: i64 = redis::cmd("PTTL")
        .arg(&l2_keys[0])
        .query_async(&mut conn)
        .await
        .expect("PTTL");
    assert!(
        pttl_ms > 0 && pttl_ms <= 1000,
        "expected exp-capped L2 PTTL in (0, 1000]ms, got {pttl_ms}ms for key {}",
        l2_keys[0]
    );

    // Wait 1.5s so exp passes and L2 entry expires
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // Request via B -> L2 expired, B calls IdP again and gets expired/inactive handling (401)
    let resp_b = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", "Bearer short-exp-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), 401);
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        2,
        "gateway B must call IdP again after token exp passes despite cache_ttl=60s"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn introspection_l2_rejects_locally_expired_claims() {
    use sha2::{Digest, Sha256};

    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) = spawn_mock_idp(|_token| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (
            StatusCode::OK,
            serde_json::json!({
                "active": true,
                "sub": "fresh",
                "exp": now + 300
            }),
        )
    })
    .await;

    let prefix = unique_prefix();
    let yaml = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, "60s", "5s");
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;

    // Seed L2 directly with an active entry whose Redis TTL is still 30s, but claims.exp is in the past
    let store = RedisStore::new(
        &ClusterRedisConfig {
            url: url.clone(),
            key_prefix: prefix.clone(),
            timeout: Duration::from_secs(1),
            pool_size: 1,
            ..Default::default()
        },
        Arc::new(Metrics::new()),
    )
    .expect("store");

    // Same namespace as `ClusterIntrospectionCache::new`: URL, client id, SHA-256 of the client
    // secret, client auth mode, token type hint (the YAML above uses the defaults: `basic`, none), and
    // both cache TTLs.
    let introspect_url = format!("{idp_url}/introspect");
    let secret_hash: [u8; 32] = Sha256::digest(b"s3cr3t").into();
    let id = axle::cluster::id_hash(&[
        introspect_url.as_bytes(),
        b"axle-gw",
        &secret_hash,
        b"basic",
        b"",
        &Duration::from_secs(60).as_nanos().to_be_bytes(),
        &Duration::from_secs(5).as_nanos().to_be_bytes(),
    ]);
    let raw_token = "clock-skew-expired-token";
    let digest: [u8; 32] = Sha256::digest(raw_token.as_bytes()).into();
    let mut hex_hash = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_hash, "{b:02x}");
    }
    let redis_key = store.key("ic", &id, &format!(":{hex_hash}"));
    let payload = serde_json::to_vec(&serde_json::json!({
        "active": true,
        "claims": {
            "active": true,
            "sub": "stale-user",
            "exp": 1
        }
    }))
    .unwrap();
    store
        .set_px(&redis_key, Bytes::from(payload), Duration::from_secs(30))
        .await
        .expect("seed L2");

    // Gateway B hits L2, sees exp <= now locally, and must reject with 401 (never serve it)
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", format!("Bearer {raw_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        401,
        "active L2 entry with locally expired exp must be rejected as 401"
    );
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        0,
        "expired L2 entry should be rejected like existing IdP exp check without serving"
    );

    let _ = sb.send(());
}

#[tokio::test]
async fn introspection_l2_unavailable_falls_back_to_l1() {
    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) = spawn_mock_idp(|_token| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (
            StatusCode::OK,
            serde_json::json!({
                "active": true,
                "sub": "alice",
                "exp": now + 300
            }),
        )
    })
    .await;

    let yaml = format!(
        r#"
version: 1
name: cluster-introspection-fallback-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "redis://127.0.0.1:1"
    timeout: "50ms"
  introspection:
    enabled: true
auth:
  introspection:
    url: "{idp_url}/introspect"
    client_id: "axle-gw"
    client_secret: "s3cr3t"
    timeout: "2s"
    cache_ttl: "60s"
    negative_cache_ttl: "5s"
    propagate_claims:
      sub: "X-User-Id"
endpoints:
  - path: "/v1/protected"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/protected"
"#
    );

    let (gw_url, _holder, shutdown) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // First request misses L1 and L2 (Redis down), calls IdP, caches in L1
    let r1 = client
        .get(format!("{gw_url}/v1/protected"))
        .header("Authorization", "Bearer fallback-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    // Second request hits L1 directly despite Redis being down
    let r2 = client
        .get(format!("{gw_url}/v1/protected"))
        .header("Authorization", "Bearer fallback-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains(r#"axle_cluster_fallback_total{component="introspection"}"#),
        "expected introspection fallback metric when Redis is unavailable:\n{metrics_text}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn introspection_l2_never_caches_idp_503() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_introspection_upstream().await;
    let idp_down = Arc::new(AtomicBool::new(true));
    let down_srv = Arc::clone(&idp_down);
    let (idp_url, idp_hits) = spawn_mock_idp(move |_token| {
        if down_srv.load(Ordering::SeqCst) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": "outage" }),
            );
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (
            StatusCode::OK,
            serde_json::json!({
                "active": true,
                "sub": "recovered",
                "exp": now + 300
            }),
        )
    })
    .await;

    let prefix = unique_prefix();
    let yaml = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, "60s", "10s");

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // IdP returns 500 -> gateway A fails closed with 503 and must NOT write to L2
    let r_err = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", "Bearer outage-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_err.status(), 503);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    tokio::time::sleep(Duration::from_millis(50)).await;

    // IdP recovers -> gateway B must call IdP (no cached 503 in L2) and succeed with 200
    idp_down.store(false, Ordering::SeqCst);
    let r_ok = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", "Bearer outage-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 2);

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn introspection_l2_zero_cache_ttl_calls_idp() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) = spawn_mock_idp(|_token| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (
            StatusCode::OK,
            serde_json::json!({
                "active": true,
                "sub": "alice",
                "exp": now + 300
            }),
        )
    })
    .await;

    let prefix = unique_prefix();
    // Gateway A: endpoint with default cache_ttl (60s)
    let yaml_a = format!(
        r#"
version: 1
name: cluster-introspection-zero-ttl-a
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  introspection:
    enabled: true
endpoints:
  - path: "/v1/protected"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    auth:
      introspection:
        url: "{idp_url}/introspect"
        client_id: "axle-gw"
        client_secret: "s3cr3t"
        timeout: "2s"
        propagate_claims:
          sub: "X-User-Id"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/protected"
"#
    );
    // Gateway B: same introspection url and client_id, but endpoint configured with cache_ttl: 0s.
    // Note: validate_config currently requires YAML cache_ttl > 0, so we set Duration::ZERO on the
    // parsed GatewayConfig to exercise the CompiledIntrospection runtime path directly.
    let mut cfg_b = GatewayConfig::from_yaml_str(&yaml_a).expect("valid test config");
    cfg_b.name = "cluster-introspection-zero-ttl-b".to_string();
    cfg_b.endpoints[0]
        .auth
        .as_mut()
        .unwrap()
        .introspection
        .as_mut()
        .unwrap()
        .cache_ttl = Duration::ZERO;

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml_a).await;
    let (gw_b, _hb, sb) = start_gateway_from_config(&cfg_b).await;
    let client = reqwest::Client::new();

    // Gateway A introspects active token and caches it in L2
    let resp_a = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", "Bearer sensitive-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_a.status(), 200);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    // Wait for A's detached L2 write to land
    wait_for_redis_keys(&url, &format!("{prefix}ic:*"), 1, Duration::from_secs(2)).await;

    // Gateway B has cache_ttl: 0s -> must ignore L2 active hit and call the IdP
    let resp_b1 = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", "Bearer sensitive-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b1.status(), 200);
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        2,
        "gateway B with cache_ttl: 0s must call IdP instead of serving cached L2 active hit"
    );

    // Second request on B must also call IdP (no L1 insertion either)
    let resp_b2 = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", "Bearer sensitive-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b2.status(), 200);
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        3,
        "gateway B with cache_ttl: 0s must call IdP on every request"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn introspection_l2_zero_negative_cache_ttl_calls_idp() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) =
        spawn_mock_idp(|_token| (StatusCode::OK, serde_json::json!({ "active": false }))).await;

    let prefix = unique_prefix();
    let yaml_a = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, "60s", "10s");
    let yaml_b = introspection_gateway_yaml(&url, &prefix, &idp_url, &upstream_url, "60s", "0s");

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml_a).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml_b).await;
    let client = reqwest::Client::new();

    // Gateway A caches inactive token in L2
    let resp_a = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", "Bearer inactive-no-neg-cache")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_a.status(), 401);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    wait_for_redis_keys(&url, &format!("{prefix}ic:*"), 1, Duration::from_secs(2)).await;

    // Gateway B has negative_cache_ttl: 0s -> must ignore L2 inactive hit and call IdP
    let resp_b = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", "Bearer inactive-no-neg-cache")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), 401);
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        2,
        "gateway B with negative_cache_ttl: 0s must call IdP instead of serving cached L2 inactive hit"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn introspection_l2_both_zero_ttls_skips_redis() {
    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) = spawn_mock_idp(|token| {
        if token == "active-tok" {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            (
                StatusCode::OK,
                serde_json::json!({
                    "active": true,
                    "sub": "alice",
                    "exp": now + 300
                }),
            )
        } else {
            (StatusCode::OK, serde_json::json!({ "active": false }))
        }
    })
    .await;

    let yaml = introspection_gateway_yaml(
        "redis://127.0.0.1:1",
        &unique_prefix(),
        &idp_url,
        &upstream_url,
        "60s",
        "0s",
    );
    let mut cfg = GatewayConfig::from_yaml_str(&yaml).expect("valid test config");
    cfg.auth
        .as_mut()
        .unwrap()
        .introspection
        .as_mut()
        .unwrap()
        .cache_ttl = Duration::ZERO;

    let (gw_url, _holder, shutdown) = start_gateway_from_config(&cfg).await;
    let client = reqwest::Client::new();

    let r1 = client
        .get(format!("{gw_url}/v1/protected"))
        .header("Authorization", "Bearer active-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);

    let r2 = client
        .get(format!("{gw_url}/v1/protected"))
        .header("Authorization", "Bearer inactive-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 401);
    assert_eq!(idp_hits.load(Ordering::SeqCst), 2);

    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !metrics_text.contains(r#"axle_cluster_fallback_total{component="introspection"}"#),
        "cluster.get must be skipped when both cache_ttl and negative_cache_ttl are 0s:\n{metrics_text}"
    );

    let _ = shutdown.send(());
}

#[tokio::test]
async fn introspection_l2_disabled_does_not_share_between_gateways() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_url = spawn_introspection_upstream().await;
    let (idp_url, idp_hits) = spawn_mock_idp(|_token| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (
            StatusCode::OK,
            serde_json::json!({
                "active": true,
                "sub": "alice",
                "exp": now + 300
            }),
        )
    })
    .await;

    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-introspection-disabled-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  introspection:
    enabled: false
auth:
  introspection:
    url: "{idp_url}/introspect"
    client_id: "axle-gw"
    client_secret: "s3cr3t"
    timeout: "2s"
    cache_ttl: "60s"
    negative_cache_ttl: "10s"
    propagate_claims:
      sub: "X-User-Id"
endpoints:
  - path: "/v1/protected"
    method: "GET"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/protected"
"#
    );

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, _hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    let resp_a = client
        .get(format!("{gw_a}/v1/protected"))
        .header("Authorization", "Bearer local-only-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_a.status(), 200);
    let body_a: serde_json::Value = resp_a.json().await.unwrap();
    assert_eq!(body_a["user"], "alice");
    assert_eq!(idp_hits.load(Ordering::SeqCst), 1);

    // Same token via gateway B must call IdP again because cluster.introspection.enabled is false
    let resp_b = client
        .get(format!("{gw_b}/v1/protected"))
        .header("Authorization", "Bearer local-only-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), 200);
    let body_b: serde_json::Value = resp_b.json().await.unwrap();
    assert_eq!(body_b["user"], "alice");
    assert_eq!(
        idp_hits.load(Ordering::SeqCst),
        2,
        "IdP must be called twice when cluster.introspection.enabled is false"
    );

    // L2 writes are detached (tokio::spawn); poll briefly to catch any stray write under our prefix.
    let redis_client = redis::Client::open(url.as_str()).expect("redis client");
    let mut conn = redis_client
        .get_multiplexed_async_connection()
        .await
        .expect("redis conn");
    let ic_pattern = format!("{prefix}ic:*");
    let check_deadline = std::time::Instant::now() + Duration::from_millis(300);
    loop {
        let mut cursor: u64 = 0;
        let mut keys: Vec<String> = Vec::new();
        loop {
            let (next_cursor, batch): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&ic_pattern)
                .arg("COUNT")
                .arg(100)
                .query_async(&mut conn)
                .await
                .expect("SCAN");
            keys.extend(batch);
            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }
        assert!(
            keys.is_empty(),
            "expected no Redis keys matching '{ic_pattern}' when cluster.introspection.enabled is false, found {keys:?}"
        );
        if std::time::Instant::now() >= check_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let _ = sa.send(());
    let _ = sb.send(());
}

fn breaker_gateway_yaml(
    redis_url: &str,
    prefix: &str,
    upstream_url: &str,
    max_errors: u32,
    timeout: &str,
) -> String {
    format!(
        r#"
version: 1
name: cluster-cb-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{redis_url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  circuit_breaker:
    enabled: true
endpoints:
  - path: "/v1/flaky"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/flaky"
        circuit_breaker:
          max_errors: {max_errors}
          timeout: "{timeout}"
"#
    )
}

#[tokio::test]
async fn breaker_open_propagates() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream_url = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"error":"boom"}"#)))
                .unwrap()
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = breaker_gateway_yaml(&url, &prefix, &upstream_url, 3, "5s");
    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, hb, sb) = start_gateway_with_holder(&yaml).await;

    // Allow B's subscriber task to connect and subscribe before A trips.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = reqwest::Client::new();
    for i in 0..3 {
        let resp = client
            .get(format!("{gw_a}/v1/flaky"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("A request {i} failed: {e}"));
        assert_eq!(resp.status(), 502, "A request {i} status");
    }
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

    // Wait up to 500ms for B's local breaker to open via cluster pub/sub.
    let cb_b = Arc::clone(
        hb.load().config.endpoints[0].backends[0]
            .circuit_breaker
            .as_ref()
            .expect("B circuit breaker"),
    );
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    while !cb_b.is_open() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cb_b.is_open(),
        "gateway B breaker must open within 500ms after gateway A trips"
    );

    // B must return the circuit-open response without calling upstream.
    let resp_b = client
        .get(format!("{gw_b}/v1/flaky"))
        .send()
        .await
        .expect("B request");
    assert_eq!(resp_b.status(), 503);
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        3,
        "gateway B must not call upstream while circuit is open"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn breaker_close_propagates() {
    let Some(url) = redis_url() else {
        return;
    };

    let failing = Arc::new(AtomicBool::new(true));
    let failing_clone = Arc::clone(&failing);
    let upstream_url = spawn_mock_server(move |_req| {
        let f = Arc::clone(&failing_clone);
        async move {
            if f.load(Ordering::SeqCst) {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"error":"down"}"#)))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = breaker_gateway_yaml(&url, &prefix, &upstream_url, 2, "1s");
    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, hb, sb) = start_gateway_with_holder(&yaml).await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = reqwest::Client::new();
    for i in 0..2 {
        let resp = client.get(format!("{gw_a}/v1/flaky")).send().await.unwrap();
        assert_eq!(resp.status(), 502, "A trip request {i}");
    }

    let cb_b = Arc::clone(
        hb.load().config.endpoints[0].backends[0]
            .circuit_breaker
            .as_ref()
            .expect("B circuit breaker"),
    );
    let open_deadline = std::time::Instant::now() + Duration::from_millis(500);
    while !cb_b.is_open() && std::time::Instant::now() < open_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(cb_b.is_open(), "B must open after A trips");

    // Upstream recovers before A's half-open probe runs.
    failing.store(false, Ordering::SeqCst);

    // Wait for A's 1s open timeout to elapse, then send A's half-open probe. B gets no request, so only
    // A can close it.
    tokio::time::sleep(Duration::from_millis(1080)).await;
    let probe_resp = client
        .get(format!("{gw_a}/v1/flaky"))
        .send()
        .await
        .expect("A half-open probe");
    assert_eq!(
        probe_resp.status(),
        200,
        "A's half-open probe must succeed against recovered upstream"
    );

    // B must receive CbClose and serve 200.
    let close_deadline = std::time::Instant::now() + Duration::from_millis(400);
    while cb_b.is_open() && std::time::Instant::now() < close_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !cb_b.is_open(),
        "gateway B breaker must close within 400ms after gateway A publishes CbClose"
    );

    let resp_b = client
        .get(format!("{gw_b}/v1/flaky"))
        .send()
        .await
        .expect("B request after close");
    assert_eq!(resp_b.status(), 200);

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn one_node_that_does_not_reach_a_backend_does_not_close_it_for_others() {
    let Some(url) = redis_url() else {
        return;
    };
    // Fails for the requests of the node that has a problem of its own.
    let upstream_url = spawn_mock_server(|req| async move {
        let is_cut_off = req.headers().contains_key("x-cut-off");
        let status = if is_cut_off { 500 } else { 200 };
        let body = Full::new(Bytes::from_static(b"{}"));
        let response = Response::builder().status(status);
        let response = response.header(CONTENT_TYPE, "application/json");
        response.body(body).unwrap()
    })
    .await;
    let prefix = unique_prefix();
    let yaml = breaker_gateway_yaml(&url, &prefix, &upstream_url, 2, "300ms");
    let yaml = yaml.replace(
        "    backends:",
        "    input_headers: [\"x-cut-off\"]\n    backends:",
    );
    let (cut_off, cut_off_holder, stop_cut_off) = start_gateway_with_holder(&yaml).await;
    let (healthy, _healthy_holder, stop_healthy) = start_gateway_with_holder(&yaml).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = reqwest::Client::new();
    let mut opened = 0;
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(3) {
        let request = client.get(format!("{healthy}/v1/flaky"));
        assert_eq!(request.send().await.unwrap().status(), 200);
        let request = client.get(format!("{cut_off}/v1/flaky"));
        let request = request.header("x-cut-off", "1");
        let status = request.send().await.unwrap().status();
        opened += usize::from(status == 503);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        opened > 100,
        "the breaker of the other node is open: {opened}"
    );
    let backend = &cut_off_holder.load().config.endpoints[0].backends[0];
    assert!(backend.circuit_breaker.as_ref().unwrap().state_code() != 0);
    let _ = stop_cut_off.send(());
    let _ = stop_healthy.send(());
}

#[tokio::test]
async fn new_gateway_inherits_open_breaker() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream_url = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"error":"boom"}"#)))
                .unwrap()
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = breaker_gateway_yaml(&url, &prefix, &upstream_url, 3, "5s");
    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;

    let client = reqwest::Client::new();
    for i in 0..3 {
        let resp = client.get(format!("{gw_a}/v1/flaky")).send().await.unwrap();
        assert_eq!(resp.status(), 502, "A request {i}");
    }
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 3);

    // Give A's publisher task a brief moment to write the cb marker key in Redis.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Start a brand-new gateway C after A has already tripped.
    let (gw_c, hc, sc) = start_gateway_with_holder(&yaml).await;
    let cb_c = Arc::clone(
        hc.load().config.endpoints[0].backends[0]
            .circuit_breaker
            .as_ref()
            .expect("C circuit breaker"),
    );
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    while !cb_c.is_open() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cb_c.is_open(),
        "new gateway C must inherit open breaker state from Redis"
    );

    // C's very first request must be circuit-open without hitting upstream.
    let resp_c = client
        .get(format!("{gw_c}/v1/flaky"))
        .send()
        .await
        .expect("C first request");
    assert_eq!(resp_c.status(), 503);
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        3,
        "new gateway C must not hit upstream on its first request"
    );

    let _ = sa.send(());
    let _ = sc.send(());
}

#[tokio::test]
async fn breaker_ids_differ_across_configs() {
    let Some(url) = redis_url() else {
        return;
    };

    let upstream_a = spawn_mock_server(|_req| async move {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"error":"a-down"}"#)))
            .unwrap()
    })
    .await;

    let hits_b = Arc::new(AtomicUsize::new(0));
    let hits_b_clone = Arc::clone(&hits_b);
    let upstream_b = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_b_clone);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml_a = breaker_gateway_yaml(&url, &prefix, &upstream_a, 3, "5s");
    let yaml_b = breaker_gateway_yaml(&url, &prefix, &upstream_b, 3, "5s");

    let (gw_a, ha, sa) = start_gateway_with_holder(&yaml_a).await;
    let (gw_b, hb, sb) = start_gateway_with_holder(&yaml_b).await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = reqwest::Client::new();
    for i in 0..3 {
        let resp = client.get(format!("{gw_a}/v1/flaky")).send().await.unwrap();
        assert_eq!(resp.status(), 502, "A request {i}");
    }
    let cb_a = Arc::clone(
        ha.load().config.endpoints[0].backends[0]
            .circuit_breaker
            .as_ref()
            .expect("A circuit breaker"),
    );
    assert!(cb_a.is_open(), "A must be open after 3 failures");

    // Allow time for any pub/sub message from A to arrive at B.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let cb_b = Arc::clone(
        hb.load().config.endpoints[0].backends[0]
            .circuit_breaker
            .as_ref()
            .expect("B circuit breaker"),
    );
    assert!(
        !cb_b.is_open(),
        "gateway B with different hosts list must not open when gateway A trips"
    );

    let resp_b = client
        .get(format!("{gw_b}/v1/flaky"))
        .send()
        .await
        .expect("B request");
    assert_eq!(resp_b.status(), 200);
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn outlier_ejection_propagates() {
    let Some(url) = redis_url() else {
        return;
    };

    let bad_hits = Arc::new(AtomicUsize::new(0));
    let bad_hits_c = Arc::clone(&bad_hits);
    let host_bad = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&bad_hits_c);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"error":"bad"}"#)))
                .unwrap()
        }
    })
    .await;

    let good_hits = Arc::new(AtomicUsize::new(0));
    let good_hits_c = Arc::clone(&good_hits);
    let host_good = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&good_hits_c);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-outlier-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  health:
    enabled: true
    max_remote_ejection_percent: 50
endpoints:
  - path: "/v1/items"
    method: "GET"
    backends:
      - hosts: ["{host_bad}", "{host_good}"]
        url_pattern: "/items"
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "10s"
          max_ejection_time: "30s"
"#
    );

    let (gw_a, ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, hb, sb) = start_gateway_with_holder(&yaml).await;

    // Allow B's subscriber task to connect and subscribe before A ejects host_bad.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = reqwest::Client::new();
    // 4 requests across 2 round-robin hosts hit host_bad twice, triggering local ejection on A.
    for i in 0..4 {
        let resp = client
            .get(format!("{gw_a}/v1/items"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("A request {i} failed: {e}"));
        assert!(
            resp.status() == 200 || resp.status() == 502,
            "unexpected status {} on A request {i}",
            resp.status()
        );
    }

    let pool_a = Arc::clone(
        ha.load().config.endpoints[0].backends[0]
            .health_pool
            .as_ref()
            .expect("A health pool"),
    );
    let bad_slot_a = pool_a
        .hosts
        .load()
        .iter()
        .find(|s| s.host == host_bad)
        .cloned()
        .expect("bad slot on A");
    assert!(
        !bad_slot_a.is_available(pool_a.now_ms()),
        "gateway A must have ejected host_bad after 2 consecutive failures"
    );

    // Wait up to 500ms for B to receive HostEject and mark host_bad unavailable.
    let pool_b = Arc::clone(
        hb.load().config.endpoints[0].backends[0]
            .health_pool
            .as_ref()
            .expect("B health pool"),
    );
    let bad_slot_b = pool_b
        .hosts
        .load()
        .iter()
        .find(|s| s.host == host_bad)
        .cloned()
        .expect("bad slot on B");
    let deadline = std::time::Instant::now() + Duration::from_millis(500);
    while bad_slot_b.is_available(pool_b.now_ms()) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !bad_slot_b.is_available(pool_b.now_ms()),
        "gateway B must mark host_bad unavailable within 500ms after gateway A ejects it"
    );

    let bad_before = bad_hits.load(Ordering::SeqCst);
    let good_before = good_hits.load(Ordering::SeqCst);

    for i in 0..10 {
        let resp = client
            .get(format!("{gw_b}/v1/items"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("B request {i} failed: {e}"));
        assert_eq!(
            resp.status(),
            200,
            "B request {i} must succeed via host_good"
        );
    }

    assert_eq!(
        bad_hits.load(Ordering::SeqCst) - bad_before,
        0,
        "gateway B must not route any of the 10 requests to ejected host_bad"
    );
    assert_eq!(
        good_hits.load(Ordering::SeqCst) - good_before,
        10,
        "gateway B must route all 10 requests to host_good"
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[tokio::test]
async fn active_down_and_up_propagate() {
    let Some(url) = redis_url() else {
        return;
    };

    let host1_health_ok = Arc::new(AtomicBool::new(true));
    let host1_health_ok_c = Arc::clone(&host1_health_ok);
    let host1_data_hits = Arc::new(AtomicUsize::new(0));
    let host1_data_hits_c = Arc::clone(&host1_data_hits);
    let host1 = spawn_mock_server(move |req| {
        let ok = Arc::clone(&host1_health_ok_c);
        let hits = Arc::clone(&host1_data_hits_c);
        async move {
            if req.uri().path() == "/health" {
                let status = if ok.load(Ordering::SeqCst) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                Response::builder()
                    .status(status)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                hits.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"host":1}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let host2_data_hits = Arc::new(AtomicUsize::new(0));
    let host2_data_hits_c = Arc::clone(&host2_data_hits);
    let host2 = spawn_mock_server(move |req| {
        let hits = Arc::clone(&host2_data_hits_c);
        async move {
            if req.uri().path() == "/health" {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            } else {
                hits.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"host":2}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let prefix = unique_prefix();
    // Gateway A runs active health checks; Gateway B has no health_check and only outlier_detection
    // with consecutive_failures: 1000 so B has a registered health pool and never ejects locally.
    let yaml_a = format!(
        r#"
version: 1
name: cluster-active-health-a
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  health:
    enabled: true
    max_remote_ejection_percent: 50
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["{host1}", "{host2}"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "80ms"
          timeout: "200ms"
          unhealthy_threshold: 2
          healthy_threshold: 2
          expected_status: 200
"#
    );

    let yaml_b = format!(
        r#"
version: 1
name: cluster-active-health-b
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  health:
    enabled: true
    max_remote_ejection_percent: 50
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["{host1}", "{host2}"]
        url_pattern: "/data"
        outlier_detection:
          consecutive_failures: 1000
          base_ejection_time: "10s"
          max_ejection_time: "30s"
"#
    );

    let (_gw_a, _ha, sa) = start_gateway_with_holder(&yaml_a).await;
    let (gw_b, hb, sb) = start_gateway_with_holder(&yaml_b).await;

    // Allow B's subscriber to connect before driving host1's health endpoint down.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let pool_b = Arc::clone(
        hb.load().config.endpoints[0].backends[0]
            .health_pool
            .as_ref()
            .expect("B health pool"),
    );
    let slot1_b = pool_b
        .hosts
        .load()
        .iter()
        .find(|s| s.host == host1)
        .cloned()
        .expect("host1 slot on B");

    // Drive host1 health endpoint to fail -> A marks it DOWN and publishes HostDown -> B avoids it.
    host1_health_ok.store(false, Ordering::SeqCst);
    let down_deadline = std::time::Instant::now() + Duration::from_secs(1);
    while slot1_b.is_available(pool_b.now_ms()) && std::time::Instant::now() < down_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !slot1_b.is_available(pool_b.now_ms()),
        "gateway B must mark host1 unavailable after gateway A marks it DOWN"
    );

    let client = reqwest::Client::new();
    let h1_before_down = host1_data_hits.load(Ordering::SeqCst);
    let h2_before_down = host2_data_hits.load(Ordering::SeqCst);
    for i in 0..10 {
        let resp = client
            .get(format!("{gw_b}/v1/data"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("B down-phase request {i} failed: {e}"));
        assert_eq!(resp.status(), 200);
    }
    assert_eq!(
        host1_data_hits.load(Ordering::SeqCst) - h1_before_down,
        0,
        "gateway B must avoid host1 while A reports it DOWN"
    );
    assert_eq!(
        host2_data_hits.load(Ordering::SeqCst) - h2_before_down,
        10,
        "gateway B must send all down-phase requests to host2"
    );

    // Extend B's remote ejection to 5s before recovering host1 so the test proves A's HostUp
    // actively clears B's remote ejection rather than waiting for the short HostDown TTL to expire.
    assert!(pool_b.apply_remote_ejection(&host1, Duration::from_secs(5)));
    let recovery_start = std::time::Instant::now();

    // Make host1 healthy again -> A publishes HostUp -> B clears remote ejection and uses host1 again.
    host1_health_ok.store(true, Ordering::SeqCst);
    let up_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !slot1_b.is_available(pool_b.now_ms()) && std::time::Instant::now() < up_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        slot1_b.is_available(pool_b.now_ms()),
        "gateway B must mark host1 available again after gateway A publishes HostUp"
    );
    assert!(
        recovery_start.elapsed() < Duration::from_secs(2),
        "HostUp must clear B's 5s remote ejection well before expiry (elapsed: {:?})",
        recovery_start.elapsed()
    );

    let h1_before_up = host1_data_hits.load(Ordering::SeqCst);
    let h2_before_up = host2_data_hits.load(Ordering::SeqCst);
    for i in 0..10 {
        let resp = client
            .get(format!("{gw_b}/v1/data"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("B up-phase request {i} failed: {e}"));
        assert_eq!(resp.status(), 200);
    }
    assert!(
        host1_data_hits.load(Ordering::SeqCst) - h1_before_up > 0,
        "gateway B must route traffic to host1 again after HostUp"
    );
    assert!(
        host2_data_hits.load(Ordering::SeqCst) - h2_before_up > 0,
        "gateway B must continue routing traffic to host2"
    );
    assert_eq!(
        (host1_data_hits.load(Ordering::SeqCst) - h1_before_up)
            + (host2_data_hits.load(Ordering::SeqCst) - h2_before_up),
        10
    );

    let _ = sa.send(());
    let _ = sb.send(());
}

#[test]
fn rediss_insecure_connects_without_prior_crypto_init() {
    // Run in a dedicated fresh child process so sibling TLS tests in `suite`
    // cannot pre-install the process-global rustls CryptoProvider before
    // `RedisStore::new` is exercised.
    let exe = std::env::current_exe().expect("locate current test executable");
    let output = std::process::Command::new(exe)
        .args([
            "--exact",
            "cluster_test::rediss_insecure_connects_without_prior_crypto_init_child",
            "--ignored",
            "--nocapture",
        ])
        .env("AXLE_CRYPTO_INIT_CHILD", "1")
        .output()
        .expect("spawn child test process");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success()
            && stdout.contains("test result: ok. 1 passed;")
            && stdout.contains("AXLE_CRYPTO_INIT_CHILD_OK"),
        "isolated crypto-init child test failed (status={:?})\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        output.status
    );
}

#[ignore = "invoked in a fresh child process by rediss_insecure_connects_without_prior_crypto_init"]
#[tokio::test]
async fn rediss_insecure_connects_without_prior_crypto_init_child() {
    use rustls::pki_types::PrivateKeyDer;

    if std::env::var_os("AXLE_CRYPTO_INIT_CHILD").is_none() {
        return;
    }

    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "child process must start with no process-global rustls CryptoProvider installed"
    );

    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    // Explicitly supply the aws-lc-rs provider to the mock server without touching the process-global
    // rustls default CryptoProvider, so RedisStore::new must install it itself.
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(tls_stream) = acceptor.accept(stream).await {
                let (r, mut w) = tokio::io::split(tls_stream);
                let mut reader = BufReader::new(r);
                while let Some(cmd) = read_resp_command(&mut reader).await {
                    let reply: &[u8] = match cmd.as_str() {
                        "PING" => b"+PONG\r\n",
                        "GETRANGE" => b"$2\r\nok\r\n",
                        _ => b"+OK\r\n",
                    };
                    if w.write_all(reply).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let cfg = ClusterRedisConfig {
        url: format!("rediss://127.0.0.1:{}/#insecure", addr.port()),
        key_prefix: unique_prefix(),
        timeout: Duration::from_secs(2),
        pool_size: 1,
        ..Default::default()
    };
    let store = RedisStore::new(&cfg, Arc::new(Metrics::new())).expect("redis store");
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_some(),
        "RedisStore::new must install the rustls CryptoProvider before any Redis TLS use"
    );
    let val = store
        .get("test-key")
        .await
        .expect("rediss://.../#insecure must succeed without prior rustls provider install");
    assert_eq!(val, Some(Bytes::from_static(b"ok")));

    server_task.abort();
    println!("AXLE_CRYPTO_INIT_CHILD_OK");
}

#[tokio::test]
async fn breaker_close_deletes_open_marker() {
    let Some(url) = redis_url() else {
        return;
    };

    let failing = Arc::new(AtomicBool::new(true));
    let failing_clone = Arc::clone(&failing);
    let upstream_url = spawn_mock_server(move |_req| {
        let f = Arc::clone(&failing_clone);
        async move {
            if f.load(Ordering::SeqCst) {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"error":"down"}"#)))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                    .unwrap()
            }
        }
    })
    .await;

    let prefix = unique_prefix();
    let yaml = breaker_gateway_yaml(&url, &prefix, &upstream_url, 2, "600ms");
    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;

    let client = reqwest::Client::new();
    for i in 0..2 {
        let resp = client.get(format!("{gw_a}/v1/flaky")).send().await.unwrap();
        assert_eq!(resp.status(), 502, "A trip request {i}");
    }

    // Locate the cb:{id} marker key in Redis and extend its TTL to 30s (simulating another pod
    // that refreshed the open marker later than A).
    let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let pattern = format!("{prefix}cb:*");
    let mut cb_key = None;
    for _ in 0..40 {
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(&pattern)
            .query_async(&mut conn)
            .await
            .expect("KEYS");
        if let Some(k) = keys.into_iter().next() {
            cb_key = Some(k);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let cb_key = cb_key.expect("CbOpen must write cb:{id} marker key to Redis");
    let _: bool = redis::cmd("PEXPIRE")
        .arg(&cb_key)
        .arg(30_000)
        .query_async(&mut conn)
        .await
        .expect("PEXPIRE");

    // Upstream recovers; wait for A's 600ms open timeout to expire and close A via half-open probe.
    failing.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(680)).await;
    let probe = client
        .get(format!("{gw_a}/v1/flaky"))
        .send()
        .await
        .expect("A half-open probe");
    assert_eq!(probe.status(), 200);

    // CbClose must delete the cb:{id} marker from Redis even though its TTL was 30s.
    let mut deleted = false;
    for _ in 0..40 {
        let pttl: i64 = redis::cmd("PTTL")
            .arg(&cb_key)
            .query_async(&mut conn)
            .await
            .expect("PTTL");
        if pttl == -2 {
            deleted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        deleted,
        "CbClose must delete the Redis cb:{{id}} OPEN marker"
    );

    // A brand-new gateway C must not inherit an open breaker.
    let (gw_c, hc, sc) = start_gateway_with_holder(&yaml).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let cb_c = Arc::clone(
        hc.load().config.endpoints[0].backends[0]
            .circuit_breaker
            .as_ref()
            .expect("C circuit breaker"),
    );
    assert!(
        !cb_c.is_open(),
        "new gateway C must not inherit open breaker after CbClose deleted the marker"
    );
    let resp_c = client
        .get(format!("{gw_c}/v1/flaky"))
        .send()
        .await
        .expect("C request");
    assert_eq!(resp_c.status(), 200);

    let _ = sa.send(());
    let _ = sc.send(());
}

#[tokio::test]
async fn failed_reload_preserves_live_cluster_sinks_registrations_and_redis_up() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix_a = unique_prefix();
    let prefix_b = unique_prefix();

    let base_yaml = format!(
        r#"
version: 1
name: failed-reload-cluster-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix_a}"
    timeout: "500ms"
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001", "http://127.0.0.1:19002"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "5s"
          timeout: "500ms"
          unhealthy_threshold: 2
          healthy_threshold: 2
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "10s"
          max_ejection_time: "30s"
        circuit_breaker:
          max_errors: 1
          timeout: "5s"
"#
    );

    let cfg_a = GatewayConfig::from_yaml_str(&base_yaml).expect("cfg_a");
    let state_a = GatewayState::from_config(&cfg_a).expect("state_a");
    let holder = Arc::new(ArcSwap::from_pointee(state_a));
    let live_handle = Arc::clone(holder.load().cluster.as_ref().expect("live cluster"));
    let live_metrics = Arc::clone(&holder.load().metrics);
    let live_pool = Arc::clone(
        holder.load().config.endpoints[0].backends[0]
            .health_pool
            .as_ref()
            .expect("live pool"),
    );
    let live_cb = Arc::clone(
        holder.load().config.endpoints[0].backends[0]
            .circuit_breaker
            .as_ref()
            .expect("live cb"),
    );

    // Wait for connectivity task to mark Redis UP.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !live_metrics.is_cluster_redis_up() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        live_metrics.is_cluster_redis_up(),
        "initial gateway must report axle_cluster_redis_up == 1"
    );
    assert_eq!(live_handle.events.registered_pool_count(), 1);
    assert_eq!(live_handle.events.registered_breaker_count(), 1);

    // Case 1: Reload changing cluster key_prefix (new ClusterHandle) + duplicate route (Router::build fails).
    let fail_new_cluster_yaml = format!(
        r#"
version: 1
name: failed-reload-cluster-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix_b}"
    timeout: "500ms"
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001", "http://127.0.0.1:19002"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "5s"
          timeout: "500ms"
          unhealthy_threshold: 2
          healthy_threshold: 2
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "10s"
          max_ejection_time: "30s"
        circuit_breaker:
          max_errors: 1
          timeout: "5s"
  - path: "/v1/conflict/{{a}}"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001"]
        url_pattern: "/a"
  - path: "/v1/conflict/{{b}}"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001"]
        url_pattern: "/b"
"#
    );
    let cfg_fail_1 = GatewayConfig::from_yaml_str(&fail_new_cluster_yaml).expect("cfg_fail_1");
    assert!(
        reload_state_from_config(&holder, &cfg_fail_1).is_err(),
        "duplicate route reload must fail"
    );
    assert!(
        live_metrics.is_cluster_redis_up(),
        "failed reload with new ClusterHandle must not flip live axle_cluster_redis_up to 0"
    );
    assert!(live_cb.has_cluster_sink());
    assert!(live_pool.has_cluster_sink());

    // Case 2: Reload disabling cluster mode + duplicate route -> must NOT detach live sinks.
    let fail_disable_cluster_yaml = r#"
version: 1
name: failed-reload-cluster-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: false
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001", "http://127.0.0.1:19002"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "5s"
          timeout: "500ms"
          unhealthy_threshold: 2
          healthy_threshold: 2
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "10s"
          max_ejection_time: "30s"
        circuit_breaker:
          max_errors: 1
          timeout: "5s"
  - path: "/v1/conflict/{a}"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001"]
        url_pattern: "/a"
  - path: "/v1/conflict/{b}"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001"]
        url_pattern: "/b"
"#;
    let cfg_fail_2 = GatewayConfig::from_yaml_str(fail_disable_cluster_yaml).expect("cfg_fail_2");
    assert!(reload_state_from_config(&holder, &cfg_fail_2).is_err());
    assert!(
        live_cb.has_cluster_sink(),
        "failed cluster-off reload must not detach live breaker sink"
    );
    assert!(
        live_pool.has_cluster_sink(),
        "failed cluster-off reload must not detach live pool sink"
    );
    assert!(live_metrics.is_cluster_redis_up());

    // Case 3: Reload reusing ClusterHandle, recreating HostHealthPool (changed health_check.interval)
    // with the same cluster_health_pool_id, plus duplicate route -> must NOT overwrite EventBus::pools
    // with a Weak to the discarded pool.
    let fail_recreate_pool_yaml = format!(
        r#"
version: 1
name: failed-reload-cluster-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix_a}"
    timeout: "500ms"
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001", "http://127.0.0.1:19002"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "10s"
          timeout: "500ms"
          unhealthy_threshold: 2
          healthy_threshold: 2
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "10s"
          max_ejection_time: "30s"
        circuit_breaker:
          max_errors: 1
          timeout: "5s"
  - path: "/v1/conflict/{{a}}"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001"]
        url_pattern: "/a"
  - path: "/v1/conflict/{{b}}"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:19001"]
        url_pattern: "/b"
"#
    );
    let cfg_fail_3 = GatewayConfig::from_yaml_str(&fail_recreate_pool_yaml).expect("cfg_fail_3");
    assert!(reload_state_from_config(&holder, &cfg_fail_3).is_err());
    assert_eq!(
        live_handle.events.registered_pool_count(),
        1,
        "failed reload recreating a pool must not overwrite live EventBus pool registration with a dropped Weak"
    );
    assert_eq!(
        live_handle.events.registered_breaker_count(),
        1,
        "failed reload must leave live EventBus breaker registration intact"
    );

    // Verify outbound emission from the live breaker still reaches the live EventBus (not a dead Weak).
    let mut sub = live_handle.store.subscribe().await.expect("subscribe");
    live_cb.acquire().unwrap().record_failure();
    assert!(live_cb.is_open());
    let msg = tokio::time::timeout(Duration::from_secs(1), sub.next())
        .await
        .expect("live breaker must still emit CbOpen to live EventBus after failed reloads")
        .expect("pubsub message");
    let text = String::from_utf8_lossy(&msg);
    assert!(
        text.contains("\"cb_open\""),
        "expected cb_open on live channel, got: {text}"
    );
}

#[tokio::test]
async fn reload_batched_to_exact_or_off_clears_dirty_ip_buckets() {
    let Some(url) = redis_url() else {
        return;
    };

    let prefix = unique_prefix();
    let make_yaml = |cluster_block: &str| {
        format!(
            r#"
version: 1
name: reload-batched-clear-test
server:
  listen: "127.0.0.1:0"
{cluster_block}
endpoints:
  - path: "/v1/rl"
    method: "GET"
    rate_limit:
      per_second: 10
      burst: 10
      strategy: "ip"
    backends:
      - hosts: ["http://127.0.0.1:19001"]
        url_pattern: "/rl"
"#
        )
    };

    let batched_cluster = format!(
        r#"cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  rate_limit:
    enabled: true
    mode: "batched"
    max_batch: 16
    settle_interval: "60s""#
    );
    let exact_cluster = format!(
        r#"cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  rate_limit:
    enabled: true
    mode: "exact""#
    );
    let off_cluster = "cluster:\n  enabled: false";

    let cfg_batched = GatewayConfig::from_yaml_str(&make_yaml(&batched_cluster)).unwrap();
    let state = GatewayState::from_config(&cfg_batched).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));

    let ip: std::net::IpAddr = "198.51.100.10".parse().unwrap();
    let rl_batched = holder.load().config.endpoints[0]
        .rate_limit
        .clone()
        .expect("batched rl");
    let local_before = Arc::clone(rl_batched.local());
    match &rl_batched {
        axle::middleware::rate_limit::EffectiveRateLimiter::Cluster(c) => {
            assert!(c.check(ip).await);
        }
        _ => panic!("expected cluster batched limiter"),
    }

    // Reload batched -> exact: reuses local RateLimiter and clears unreported/dirty state.
    let cfg_exact = GatewayConfig::from_yaml_str(&make_yaml(&exact_cluster)).unwrap();
    reload_state_from_config(&holder, &cfg_exact).expect("reload to exact");
    let rl_exact = holder.load().config.endpoints[0]
        .rate_limit
        .clone()
        .expect("exact rl");
    assert!(Arc::ptr_eq(&local_before, rl_exact.local()));

    let mut leftover = Vec::new();
    rl_exact
        .local()
        .drain_unreported(&mut |reported_ip, count| leftover.push((reported_ip, count)));
    assert!(
        leftover.is_empty(),
        "reloading batched -> exact must clear unreported/dirty per-IP buckets, got {leftover:?}"
    );

    // Reload exact -> batched -> dirty again -> cluster off: must also clear unreported/dirty state.
    reload_state_from_config(&holder, &cfg_batched).expect("reload back to batched");
    let rl_batched2 = holder.load().config.endpoints[0]
        .rate_limit
        .clone()
        .expect("batched2 rl");
    match &rl_batched2 {
        axle::middleware::rate_limit::EffectiveRateLimiter::Cluster(c) => {
            assert!(c.check(ip).await);
        }
        _ => panic!("expected cluster batched limiter"),
    }

    let cfg_off = GatewayConfig::from_yaml_str(&make_yaml(off_cluster)).unwrap();
    reload_state_from_config(&holder, &cfg_off).expect("reload to cluster off");
    let rl_off = holder.load().config.endpoints[0]
        .rate_limit
        .clone()
        .expect("local rl");
    assert!(Arc::ptr_eq(&local_before, rl_off.local()));

    let mut leftover_off = Vec::new();
    rl_off
        .local()
        .drain_unreported(&mut |reported_ip, count| leftover_off.push((reported_ip, count)));
    assert!(
        leftover_off.is_empty(),
        "reloading batched -> cluster-off must clear unreported/dirty per-IP buckets, got {leftover_off:?}"
    );
}

#[tokio::test]
async fn l2_cache_ignores_wall_clock_skew_and_caps_by_reader_ttl_and_swr() {
    let Some(url) = redis_url() else {
        return;
    };

    let hits = Arc::new(AtomicUsize::new(0));
    let fail_upstream = Arc::new(AtomicBool::new(false));
    let hits_srv = Arc::clone(&hits);
    let fail_srv = Arc::clone(&fail_upstream);
    let upstream_url = spawn_mock_server(move |_req| {
        let hits = Arc::clone(&hits_srv);
        let fail = Arc::clone(&fail_srv);
        async move {
            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
            if fail.load(Ordering::SeqCst) {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"error":"down"}"#)))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(format!(r#"{{"hit":{n}}}"#))))
                    .unwrap()
            }
        }
    })
    .await;
    let prefix = unique_prefix();
    let yaml = format!(
        r#"
version: 1
name: cluster-l2-ttl-cap-test
server:
  listen: "127.0.0.1:0"
cluster:
  enabled: true
  redis:
    url: "{url}"
    key_prefix: "{prefix}"
    timeout: "500ms"
  cache:
    enabled: true
endpoints:
  - path: "/v1/cap"
    method: "GET"
    cache_ttl: "400ms"
    cache_stale_while_revalidate: "400ms"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/cap"
"#
    );

    let (gw_a, _ha, sa) = start_gateway_with_holder(&yaml).await;
    let (gw_b, hb, sb) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    // Populate L2 via gateway A.
    let resp_a = client.get(format!("{gw_a}/v1/cap")).send().await.unwrap();
    assert_eq!(resp_a.status(), 200);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Find the written L2 key in Redis.
    let raw_client = redis::Client::open(url.as_str()).expect("raw redis client");
    let mut conn = raw_client
        .get_multiplexed_async_connection()
        .await
        .expect("raw redis conn");
    let pattern = format!("{prefix}rc:*");
    let mut l2_key = None;
    for _ in 0..40 {
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(&pattern)
            .query_async(&mut conn)
            .await
            .expect("KEYS");
        if let Some(k) = keys.into_iter().next() {
            l2_key = Some(k);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let l2_key = l2_key.expect("L2 cache key must be written to Redis");

    // Verify leading version byte is 3 (relative SWR + PTTL + RFC 9111 metadata; no cross-pod wall clocks).
    let raw_bytes: Vec<u8> = redis::cmd("GET")
        .arg(&l2_key)
        .query_async(&mut conn)
        .await
        .expect("GET l2_key");
    assert_eq!(
        raw_bytes.first().copied(),
        Some(3),
        "L2 response cache entry must use version byte 3"
    );

    // Inflate the Redis key's TTL far beyond the reader's cache_ttl (400ms) and SWR (400ms).
    let _: bool = redis::cmd("PEXPIRE")
        .arg(&l2_key)
        .arg(60_000)
        .query_async(&mut conn)
        .await
        .expect("PEXPIRE");

    // Gateway B reads the inflated L2 entry; it must hit L2 without hitting upstream...
    let resp_b1 = client.get(format!("{gw_b}/v1/cap")).send().await.unwrap();
    assert_eq!(resp_b1.status(), 200);
    assert_eq!(
        resp_b1
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // ...and B's L1 entry deadlines must be strictly capped by B's own cache_ttl (400ms) and SWR (400ms).
    let cache_b = Arc::clone(
        hb.load().config.endpoints[0]
            .cache
            .as_ref()
            .expect("B cache"),
    );
    assert_eq!(cache_b.len(), 1);
    tokio::time::sleep(Duration::from_millis(480)).await;
    let resp_b2 = client.get(format!("{gw_b}/v1/cap")).send().await.unwrap();
    assert_eq!(resp_b2.status(), 200);
    assert_eq!(
        resp_b2
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("STALE"),
        "L1 entry populated from L2 with inflated Redis TTL must be capped by reader cache_ttl (400ms)"
    );

    // Wait for B's background refresh to settle, then verify inflated swr_ms is also capped
    // by reader's cache_stale_while_revalidate (400ms) and legacy v1 payloads are ignored.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let hits_before_swr = hits.load(Ordering::SeqCst);

    // Overwrite Redis key with a stale-only v3 entry claiming 60s SWR + 60s PEXPIRE.
    let stale_v3 = axle::cluster::cache::encode_entry(
        StatusCode::OK,
        &http::HeaderMap::new(),
        &Bytes::from_static(br#"{"from":"inflated-swr"}"#),
        Duration::from_secs(60),
    );
    let _: () = redis::cmd("SET")
        .arg(&l2_key)
        .arg(stale_v3.as_ref())
        .arg("PX")
        .arg(60_000)
        .query_async(&mut conn)
        .await
        .expect("SET inflated swr v3");

    // Start fresh gateway C and wait past its capped 400ms SWR window after reading L2:
    // First confirm C serves STALE once, and verify a legacy v1 payload is rejected as a miss.
    let mut legacy_v1 = stale_v3.to_vec();
    legacy_v1[0] = 1;
    let _: () = redis::cmd("SET")
        .arg(&l2_key)
        .arg(legacy_v1.as_slice())
        .arg("PX")
        .arg(60_000)
        .query_async(&mut conn)
        .await
        .expect("SET legacy v1");
    let (gw_c, _hc, sc) = start_gateway_with_holder(&yaml).await;
    let resp_c = client.get(format!("{gw_c}/v1/cap")).send().await.unwrap();
    assert_eq!(resp_c.status(), 200);
    assert_eq!(
        resp_c
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "legacy v1 L2 payload must be ignored as a cache miss"
    );
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_swr + 1);

    // Wait for C's detached L2 SET (version byte 3) to land before overwriting l2_key for D,
    // so C's background write cannot race with our manual SET below.
    let c_write_deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut c_wrote_v3 = false;
    while std::time::Instant::now() < c_write_deadline {
        let cur: Option<Vec<u8>> = redis::cmd("GET")
            .arg(&l2_key)
            .query_async(&mut conn)
            .await
            .expect("GET l2_key after C");
        if cur.as_deref().and_then(|b| b.first().copied()) == Some(3) {
            c_wrote_v3 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(c_wrote_v3, "gateway C must write v3 entry to L2 after MISS");

    // Now exercise stale_while_revalidate capping through actual HTTP requests to gateway D
    // with a 60s-SWR v3 entry: D must serve STALE during its 400ms SWR window, then MISS once
    // 400ms elapses (far before the 60s claimed by the L2 entry).
    let _: () = redis::cmd("SET")
        .arg(&l2_key)
        .arg(stale_v3.as_ref())
        .arg("PX")
        .arg(60_000)
        .query_async(&mut conn)
        .await
        .expect("SET inflated swr v3 for D");

    // Fail upstream during D's background SWR refresh so D keeps the capped L1 stale entry
    // rather than replacing it with a fresh upstream response.
    fail_upstream.store(true, Ordering::SeqCst);
    let (gw_d, _hd, sd) = start_gateway_with_holder(&yaml).await;
    let hits_before_d = hits.load(Ordering::SeqCst);

    let resp_d1 = client.get(format!("{gw_d}/v1/cap")).send().await.unwrap();
    // Capture after resp_d1 returns so past_swr always exceeds D's 400ms SWR window
    // regardless of resp_d1 latency.
    let d_loaded_at = std::time::Instant::now();
    assert_eq!(resp_d1.status(), 200);
    assert_eq!(
        resp_d1
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("STALE"),
        "gateway D must serve stale-only L2 entry as STALE"
    );
    assert_eq!(resp_d1.text().await.unwrap(), r#"{"from":"inflated-swr"}"#);

    // Delete L2 key so subsequent requests test D's L1 stale window rather than re-reading L2.
    let _: () = redis::cmd("DEL")
        .arg(&l2_key)
        .query_async(&mut conn)
        .await
        .expect("DEL l2_key");

    // Wait for D's first failed background refresh to complete so singleflight is idle.
    let bg_deadline = std::time::Instant::now() + Duration::from_millis(500);
    while hits.load(Ordering::SeqCst) < hits_before_d + 1 && std::time::Instant::now() < bg_deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Still inside D's 400ms SWR window: second HTTP request to D must still serve STALE from L1.
    let resp_d2 = client.get(format!("{gw_d}/v1/cap")).send().await.unwrap();
    assert_eq!(resp_d2.status(), 200);
    assert_eq!(
        resp_d2
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("STALE"),
        "gateway D must keep serving STALE from L1 within its 400ms SWR window"
    );
    assert_eq!(resp_d2.text().await.unwrap(), r#"{"from":"inflated-swr"}"#);

    // Wait for D's second failed background refresh to finish, then sleep past D's 400ms SWR cap.
    let bg_deadline2 = std::time::Instant::now() + Duration::from_millis(500);
    while hits.load(Ordering::SeqCst) < hits_before_d + 2
        && std::time::Instant::now() < bg_deadline2
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let past_swr = d_loaded_at + Duration::from_millis(500);
    if let Some(rem) = past_swr.checked_duration_since(std::time::Instant::now()) {
        tokio::time::sleep(rem).await;
    }

    // Re-enable upstream: D's capped 400ms SWR window has elapsed (well before 60s), so D must MISS.
    fail_upstream.store(false, Ordering::SeqCst);
    let resp_d3 = client.get(format!("{gw_d}/v1/cap")).send().await.unwrap();
    assert_eq!(resp_d3.status(), 200);
    assert_eq!(
        resp_d3
            .headers()
            .get("x-axle-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "L1 stale window populated from 60s-SWR L2 entry must be capped by D's 400ms stale_while_revalidate"
    );
    let body_d3 = resp_d3.text().await.unwrap();
    assert!(
        body_d3.starts_with(r#"{"hit":"#),
        "expected fresh upstream body after SWR cap expiry, got: {body_d3}"
    );

    let _ = sa.send(());
    let _ = sb.send(());
    let _ = sc.send(());
    let _ = sd.send(());
}

#[tokio::test]
async fn l2_cache_lookup_bounded_by_endpoint_deadline() {
    let (upstream_url, _hits) = spawn_counting_upstream().await;

    // Hanging TCP listener masquerading as Redis: accepts connections and never replies,
    // so an unbounded L2 lookup would wait for the full 2s cluster.redis.timeout.
    let hanging_redis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_addr = hanging_redis.local_addr().unwrap();
    let redis_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = hanging_redis.accept().await {
            held.push(stream);
        }
    });

    let yaml = format!(
        r#"
version: 1
name: cluster-l2-deadline-test
server:
  listen: "127.0.0.1:0"
  timeout: "5s"
cluster:
  enabled: true
  redis:
    url: "redis://{redis_addr}"
    timeout: "2s"
    pool_size: 1
  cache:
    enabled: true
endpoints:
  - path: "/v1/cached"
    method: "GET"
    timeout: "100ms"
    cache_ttl: "10s"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/cached"
"#
    );

    let (gw_url, _holder, shutdown) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    let t0 = std::time::Instant::now();
    let resp = client
        .get(format!("{gw_url}/v1/cached"))
        .send()
        .await
        .unwrap();
    let elapsed = t0.elapsed();

    assert!(
        elapsed < Duration::from_millis(500),
        "L2 lookup must be bounded by 100ms endpoint deadline, not 2s Redis timeout (took {elapsed:?})"
    );
    assert!(
        resp.status() == 200 || resp.status() == 504,
        "expected 200 (treated as L2 miss) or 504 (deadline elapsed), got {}",
        resp.status()
    );
    if resp.status() == 200 {
        assert_eq!(
            resp.headers()
                .get("x-axle-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "timed-out L2 lookup must be treated as L2 miss"
        );
    }

    let _ = shutdown.send(());
    redis_task.abort();
}

#[tokio::test]
async fn exact_redis_down_falls_back_to_local_limiter_and_returns_429() {
    let upstream_url = spawn_ok_upstream().await;

    let yaml = format!(
        r#"
version: 1
name: rl-exact-fallback-429-test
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
  per_second: 1
  burst: 2
  strategy: global
endpoints:
  - path: "/v1/limited"
    method: "GET"
    backends:
      - hosts: ["{upstream_url}"]
        url_pattern: "/limited"
"#
    );

    let (gw_url, _holder, shutdown) = start_gateway_with_holder(&yaml).await;
    let client = reqwest::Client::new();

    for i in 0..2 {
        let resp = client
            .get(format!("{gw_url}/v1/limited"))
            .send()
            .await
            .unwrap_or_else(|e| panic!("request {i} failed: {e}"));
        assert_eq!(
            resp.status(),
            200,
            "request {i} within local fallback burst=2 must return 200"
        );
    }

    let resp3 = client
        .get(format!("{gw_url}/v1/limited"))
        .send()
        .await
        .expect("3rd request");
    assert_eq!(
        resp3.status(),
        429,
        "3rd request after local fallback burst=2 exhausted must return 429"
    );

    let metrics_text = client
        .get(format!("{gw_url}/__metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains(r#"axle_cluster_fallback_total{component="rate_limit"}"#),
        "expected rate_limit fallback metric when Redis is unreachable:\n{metrics_text}"
    );

    let _ = shutdown.send(());
}
