//! Pure-Rust Axle performance benchmark suite (zero external tools: no `oha`, `python3`, or `openssl`).
//!
//! Covers 29 scenarios (0–28): HTTP/1.1, HTTP/2 (TLS + h2c gRPC + RFC 8441 WebSocket), HTTP/3
//! (QUIC GET & POST), JSON transform, fan-out, JWT + rate-limit, caching, gzip/brotli compression,
//! Gateway API matching/redirect/mirror, live SIGHUP hot-swap, high-route-count table, live K8s
//! WATCH (`axle kube`), and Pangolin DMZ (`axle pangolin`: Traefik rules, Badger SSO, path ops +
//! sticky cookies, per-host mTLS H2, raw L4 TCP proxy, CrowdSec LAPI cached, CrowdSec LAPI +
//! AppSec WAF, live poller hot-swap, and Traefik JSON access log drop check).
//!
//! Usage:
//!   cargo run --release --example perf_test -- [options]
//!   DURATION=5s CONCURRENCY=100 cargo run --release --example perf_test
//!
//! Options:
//!   --duration <dur>      Duration per scenario (default: $DURATION or 5s, e.g. 2s, 5s, 500ms)
//!   --concurrency <n>     Concurrent worker tasks (default: $CONCURRENCY or 100)
//!   --filter <substr>     Only run scenarios whose label contains <substr> (case-insensitive)
//!   --axle-bin <path>     Use a prebuilt axle binary instead of building `./target/release/axle`
//!   --cluster-mode <m>    Cluster mode: off (default), exact, or batched
//!   --redis-url <url>     Redis URL for cluster mode (default: redis://127.0.0.1:6379)
//!   --high-routes <n>     Number of virtual hosts for High-Route Table (default: 250 => 500 routes)

use bytes::{Buf, Bytes};
use http::header::{HeaderName, HeaderValue, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::collections::HashSet;
use std::env;
use std::net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const JWT_SECRET: &str = "axle-bench-jwt-secret-2026-0123456789";
const MAX_SAMPLES_PER_WORKER: usize = 50_000;

struct BenchArgs {
    duration: Duration,
    duration_str: String,
    concurrency: usize,
    filter: Option<String>,
    axle_bin: Option<PathBuf>,
    cluster_mode: String,
    redis_url: String,
    high_route_hosts: usize,
    h3_load: Option<(String, String, String)>,
    udp_load: Option<String>,
}

fn parse_duration_str(s: &str) -> Duration {
    let t = s.trim();
    if let Some(ms) = t.strip_suffix("ms") {
        Duration::from_millis(ms.parse().expect("valid duration ms"))
    } else if let Some(sec) = t.strip_suffix('s') {
        Duration::from_secs_f64(sec.parse().expect("valid duration s"))
    } else if let Some(min) = t.strip_suffix('m') {
        Duration::from_secs(min.parse::<u64>().expect("valid duration m") * 60)
    } else {
        Duration::from_secs_f64(t.parse().expect("valid duration seconds"))
    }
}

fn parse_args() -> BenchArgs {
    let mut duration_str = env::var("DURATION").unwrap_or_else(|_| "5s".to_string());
    let mut concurrency: usize = env::var("CONCURRENCY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let mut filter: Option<String> = env::var("FILTER").ok().filter(|s| !s.is_empty());
    let mut axle_bin: Option<PathBuf> = env::var("AXLE_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut cluster_mode = env::var("CLUSTER_MODE").unwrap_or_else(|_| "off".to_string());
    let mut redis_url =
        env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
    let mut high_route_hosts: usize = env::var("HIGH_ROUTE_HOSTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(250);
    let mut h3_load: Option<(String, String, String)> = None;
    let mut udp_load: Option<String> = None;

    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (arg.as_str(), None),
        };
        let mut val = || inline.clone().or_else(|| it.next()).expect("missing value");
        match flag {
            "-z" | "--duration" => duration_str = val(),
            "-c" | "--concurrency" => concurrency = val().parse().expect("valid concurrency"),
            "-f" | "--filter" => filter = Some(val()),
            "--axle-bin" => axle_bin = Some(PathBuf::from(val())),
            "--cluster-mode" => cluster_mode = val(),
            "--redis-url" => redis_url = val(),
            "--high-routes" => high_route_hosts = val().parse().expect("valid high-routes"),
            "--h3-load" => {
                let addr = val();
                let sni = it.next().expect("missing <sni> for --h3-load");
                let path = it.next().expect("missing <path> for --h3-load");
                h3_load = Some((addr, sni, path));
            }
            "--udp-load" => {
                udp_load = Some(val());
            }
            "-h" | "--help" => {
                println!(
                    "Usage: cargo run --release --example perf_test -- [--duration 5s] [--concurrency 100] [--filter <substr>] [--axle-bin <path>] [--cluster-mode off|exact|batched] [--redis-url <url>] [--high-routes 250]"
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    assert!(
        matches!(cluster_mode.as_str(), "off" | "exact" | "batched"),
        "CLUSTER_MODE must be off, exact, or batched (got '{cluster_mode}')"
    );
    let duration = parse_duration_str(&duration_str);
    BenchArgs {
        duration,
        duration_str,
        concurrency: concurrency.max(1),
        filter: filter.map(|s| s.to_ascii_lowercase()),
        axle_bin,
        cluster_mode,
        redis_url,
        high_route_hosts: high_route_hosts.max(1),
        h3_load,
        udp_load,
    }
}

struct ChildGuardInner {
    children: Vec<Child>,
    tmp_dir: PathBuf,
}

impl ChildGuardInner {
    fn cleanup(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.children.clear();
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

struct ChildGuard {
    inner: Arc<parking_lot::Mutex<ChildGuardInner>>,
}

impl ChildGuard {
    fn new(tmp_dir: PathBuf) -> Self {
        let inner = Arc::new(parking_lot::Mutex::new(ChildGuardInner {
            children: Vec::new(),
            tmp_dir,
        }));
        let sig_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                sig_inner.lock().cleanup();
                std::process::exit(130);
            }
        });
        Self { inner }
    }

    fn push(&mut self, child: Child) {
        self.inner.lock().children.push(child);
    }

    fn kill_pid(&mut self, pid: u32) {
        let mut guard = self.inner.lock();
        if let Some(pos) = guard.children.iter().position(|c| c.id() == pid) {
            let mut c = guard.children.remove(pos);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.inner.lock().cleanup();
    }
}

fn pick_free_tcp_port(used: &mut HashSet<u16>) -> u16 {
    for _ in 0..64 {
        let l = StdTcpListener::bind("127.0.0.1:0").expect("bind port 0");
        let port = l.local_addr().unwrap().port();
        if used.insert(port) {
            return port;
        }
    }
    panic!("failed to pick unique free TCP port");
}

fn pick_free_tcp_udp_port(used: &mut HashSet<u16>) -> u16 {
    for _ in 0..64 {
        let udp = StdUdpSocket::bind("127.0.0.1:0").expect("bind udp port 0");
        let addr = udp.local_addr().unwrap();
        if !used.contains(&addr.port()) && StdTcpListener::bind(addr).is_ok() {
            used.insert(addr.port());
            return addr.port();
        }
    }
    panic!("failed to pick unique free TCP+UDP port");
}

#[derive(Debug)]
struct InsecureServerVerifier;

impl ServerCertVerifier for InsecureServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_client_config(
    alpn: Vec<Vec<u8>>,
    client_cert: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Arc<rustls::ClientConfig> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let builder = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureServerVerifier));
    let mut cfg = match client_cert {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .expect("client auth cert"),
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn build_h3_client_endpoint() -> quinn::Endpoint {
    let tls_cfg = build_tls_client_config(vec![b"h3".to_vec()], None);
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg).unwrap();
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(10)).unwrap(),
    ));
    client_cfg.transport_config(Arc::new(transport));

    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(client_cfg);
    ep
}

#[derive(Clone)]
enum BenchProto {
    Http1,
    H2c,
    HttpsH2 {
        sni: String,
        tls: Arc<rustls::ClientConfig>,
    },
    HttpsH2Ws {
        sni: String,
        tls: Arc<rustls::ClientConfig>,
    },
    Http3 {
        sni: String,
    },
}

#[derive(Clone)]
struct BenchSpec {
    label: String,
    expected_status: u16,
    addr: SocketAddr,
    proto: BenchProto,
    method: Method,
    path: String,
    authority: String,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Bytes,
    unique_query_key: bool,
}

impl BenchSpec {
    fn h1(label: impl Into<String>, expected: u16, addr: SocketAddr, path: &str) -> Self {
        Self {
            label: label.into(),
            expected_status: expected,
            addr,
            proto: BenchProto::Http1,
            method: Method::GET,
            path: path.to_string(),
            authority: addr.to_string(),
            headers: Vec::new(),
            body: Bytes::new(),
            unique_query_key: false,
        }
    }

    fn header(mut self, name: &'static str, val: &str) -> Self {
        let hn = HeaderName::from_static(name);
        let hv = HeaderValue::from_str(val).unwrap();
        if hn == HOST {
            self.authority = val.to_string();
        }
        self.headers.push((hn, hv));
        self
    }

    fn method(mut self, m: Method) -> Self {
        self.method = m;
        self
    }

    fn body(mut self, b: &'static [u8]) -> Self {
        self.body = Bytes::from_static(b);
        self
    }

    fn unique_query(mut self) -> Self {
        self.unique_query_key = true;
        self
    }
}

#[derive(Default)]
struct WorkerStats {
    total: u64,
    ok: u64,
    bytes: u64,
    latencies_ns: Vec<u64>,
}

fn build_request(spec: &BenchSpec, seq: u64, is_h2_or_h3: bool) -> Request<Full<Bytes>> {
    let path_str = if spec.unique_query_key {
        format!("{}?k={:016x}", spec.path, seq)
    } else {
        spec.path.clone()
    };
    let uri = if is_h2_or_h3 {
        let scheme = match spec.proto {
            BenchProto::H2c => "http",
            _ => "https",
        };
        format!("{scheme}://{}{path_str}", spec.authority)
    } else {
        path_str
    };
    let mut b = Request::builder().method(spec.method.clone()).uri(uri);
    let mut has_host = false;
    for (k, v) in &spec.headers {
        if *k == HOST {
            has_host = true;
            if is_h2_or_h3 {
                continue;
            }
        }
        b = b.header(k.clone(), v.clone());
    }
    if !is_h2_or_h3 && !has_host {
        b = b.header(HOST, &spec.authority);
    }
    b.body(Full::new(spec.body.clone())).unwrap()
}

fn push_sample(samples: &mut Vec<u64>, total: u64, lat_ns: u64) {
    if samples.len() < MAX_SAMPLES_PER_WORKER {
        samples.push(lat_ns);
    } else {
        // Deterministic reservoir stride so memory stays bounded under >200k RPS
        let slot = (total as usize).wrapping_mul(2654435761) % MAX_SAMPLES_PER_WORKER;
        samples[slot] = lat_ns;
    }
}

async fn run_h1_worker(spec: BenchSpec, wid: u64, deadline: Instant) -> WorkerStats {
    let mut stats = WorkerStats {
        total: 0,
        ok: 0,
        bytes: 0,
        latencies_ns: Vec::with_capacity(4096),
    };
    let mut sender: Option<hyper::client::conn::http1::SendRequest<Full<Bytes>>> = None;

    while Instant::now() < deadline {
        if sender.is_none() {
            let Ok(stream) = TcpStream::connect(spec.addr).await else {
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            };
            let _ = stream.set_nodelay(true);
            let Ok((s, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
            else {
                continue;
            };
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender = Some(s);
        }

        let s = sender.as_mut().unwrap();
        if s.ready().await.is_err() {
            sender = None;
            continue;
        }
        let seq = (wid << 40) | stats.total;
        let req = build_request(&spec, seq, false);
        let t0 = Instant::now();
        match s.send_request(req).await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let mut body = resp.into_body();
                let mut nbytes = 0u64;
                let mut err = false;
                while let Some(fr) = body.frame().await {
                    match fr {
                        Ok(f) => {
                            if let Some(d) = f.data_ref() {
                                nbytes += d.len() as u64;
                            }
                        }
                        Err(_) => {
                            err = true;
                            break;
                        }
                    }
                }
                let lat = t0.elapsed().as_nanos() as u64;
                stats.total += 1;
                if !err && status == spec.expected_status {
                    stats.ok += 1;
                }
                if err {
                    sender = None;
                }
                stats.bytes += nbytes;
                push_sample(&mut stats.latencies_ns, stats.total, lat);
            }
            Err(_) => {
                stats.total += 1;
                sender = None;
            }
        }
    }
    stats
}

struct SharedH2State {
    epoch: u64,
    sender: Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>>,
}

type SharedH2Slot = Arc<tokio::sync::Mutex<SharedH2State>>;

async fn dial_h2_sender(
    spec: &BenchSpec,
    deadline: Instant,
) -> Option<hyper::client::conn::http2::SendRequest<Full<Bytes>>> {
    let rem = deadline.checked_duration_since(Instant::now())?;
    let dial_fut = async {
        let stream = TcpStream::connect(spec.addr).await.ok()?;
        let _ = stream.set_nodelay(true);
        let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        match &spec.proto {
            BenchProto::H2c => match builder.handshake(TokioIo::new(stream)).await {
                Ok((s, conn)) => {
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    Some(s)
                }
                Err(_) => None,
            },
            BenchProto::HttpsH2 { sni, tls } => {
                let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
                let server_name = ServerName::try_from(sni.clone()).ok()?;
                let tls_stream = connector.connect(server_name, stream).await.ok()?;
                match builder.handshake(TokioIo::new(tls_stream)).await {
                    Ok((s, conn)) => {
                        tokio::spawn(async move {
                            let _ = conn.await;
                        });
                        Some(s)
                    }
                    Err(_) => None,
                }
            }
            _ => None,
        }
    };
    tokio::time::timeout(rem, dial_fut).await.ok().flatten()
}

async fn acquire_shared_h2_sender(
    spec: &BenchSpec,
    slot: &SharedH2Slot,
    failed_epoch: Option<u64>,
    deadline: Instant,
) -> Option<(u64, hyper::client::conn::http2::SendRequest<Full<Bytes>>)> {
    let mut guard = slot.lock().await;
    if let Some(ref existing) = guard.sender {
        let stale = failed_epoch == Some(guard.epoch);
        if !stale && !existing.is_closed() {
            return Some((guard.epoch, existing.clone()));
        }
        guard.sender = None;
    }
    let fresh = dial_h2_sender(spec, deadline).await?;
    guard.epoch = guard.epoch.wrapping_add(1);
    let epoch = guard.epoch;
    let cloned = fresh.clone();
    guard.sender = Some(fresh);
    Some((epoch, cloned))
}

async fn run_h2_worker(
    spec: BenchSpec,
    slot: SharedH2Slot,
    wid: u64,
    deadline: Instant,
) -> WorkerStats {
    let mut stats = WorkerStats {
        total: 0,
        ok: 0,
        bytes: 0,
        latencies_ns: Vec::with_capacity(4096),
    };
    let mut sender: Option<(u64, hyper::client::conn::http2::SendRequest<Full<Bytes>>)> = None;
    let mut failed_epoch: Option<u64> = None;

    while Instant::now() < deadline {
        if sender.is_none() {
            match acquire_shared_h2_sender(&spec, &slot, failed_epoch, deadline).await {
                Some(pair) => {
                    failed_epoch = None;
                    sender = Some(pair);
                }
                None => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    continue;
                }
            }
        }

        let (cur_epoch, s) = sender.as_mut().unwrap();
        let cur_epoch = *cur_epoch;
        if s.ready().await.is_err() {
            failed_epoch = Some(cur_epoch);
            sender = None;
            continue;
        }
        let seq = (wid << 40) | stats.total;
        let req = build_request(&spec, seq, true);
        let t0 = Instant::now();
        match s.send_request(req).await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let mut body = resp.into_body();
                let mut nbytes = 0u64;
                let mut err = false;
                while let Some(fr) = body.frame().await {
                    match fr {
                        Ok(f) => {
                            if let Some(d) = f.data_ref() {
                                nbytes += d.len() as u64;
                            }
                        }
                        Err(_) => {
                            err = true;
                            break;
                        }
                    }
                }
                let lat = t0.elapsed().as_nanos() as u64;
                stats.total += 1;
                if !err && status == spec.expected_status {
                    stats.ok += 1;
                }
                if err {
                    failed_epoch = Some(cur_epoch);
                    sender = None;
                }
                stats.bytes += nbytes;
                push_sample(&mut stats.latencies_ns, stats.total, lat);
            }
            Err(_) => {
                stats.total += 1;
                failed_epoch = Some(cur_epoch);
                sender = None;
            }
        }
    }
    stats
}

async fn run_h3_worker(
    spec: BenchSpec,
    ep: quinn::Endpoint,
    wid: u64,
    deadline: Instant,
) -> WorkerStats {
    let mut stats = WorkerStats {
        total: 0,
        ok: 0,
        bytes: 0,
        latencies_ns: Vec::with_capacity(4096),
    };
    let sni = match &spec.proto {
        BenchProto::Http3 { sni } => sni.clone(),
        _ => unreachable!(),
    };
    let mut send_req: Option<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>> = None;

    while Instant::now() < deadline {
        if send_req.is_none() {
            let Ok(connecting) = ep.connect(spec.addr, &sni) else {
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            };
            let Ok(conn) = connecting.await else {
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            };
            match h3::client::new(h3_quinn::Connection::new(conn)).await {
                Ok((mut driver, sr)) => {
                    tokio::spawn(async move {
                        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                    });
                    send_req = Some(sr);
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    continue;
                }
            }
        }

        let sr = send_req.as_mut().unwrap();
        let seq = (wid << 40) | stats.total;
        let path_str = if spec.unique_query_key {
            format!("{}?k={:016x}", spec.path, seq)
        } else {
            spec.path.clone()
        };
        let uri = format!("https://{}{path_str}", spec.authority);
        let mut rb = Request::builder().method(spec.method.clone()).uri(uri);
        for (k, v) in &spec.headers {
            if *k == HOST {
                continue;
            }
            rb = rb.header(k.clone(), v.clone());
        }
        if !spec.body.is_empty() {
            rb = rb.header(CONTENT_LENGTH, spec.body.len());
        }
        let head = rb.body(()).unwrap();
        let t0 = Instant::now();
        match sr.send_request(head).await {
            Ok(mut stream) => {
                if !spec.body.is_empty() && stream.send_data(spec.body.clone()).await.is_err() {
                    stats.total += 1;
                    send_req = None;
                    continue;
                }
                if stream.finish().await.is_err() {
                    stats.total += 1;
                    send_req = None;
                    continue;
                }
                match stream.recv_response().await {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let mut nbytes = 0u64;
                        let mut err = false;
                        loop {
                            match stream.recv_data().await {
                                Ok(Some(mut chunk)) => {
                                    nbytes += chunk.remaining() as u64;
                                    chunk.advance(chunk.remaining());
                                }
                                Ok(None) => break,
                                Err(_) => {
                                    err = true;
                                    break;
                                }
                            }
                        }
                        let lat = t0.elapsed().as_nanos() as u64;
                        stats.total += 1;
                        if !err && status == spec.expected_status {
                            stats.ok += 1;
                        }
                        if err {
                            send_req = None;
                        }
                        stats.bytes += nbytes;
                        push_sample(&mut stats.latencies_ns, stats.total, lat);
                    }
                    Err(_) => {
                        stats.total += 1;
                        send_req = None;
                    }
                }
            }
            Err(_) => {
                stats.total += 1;
                send_req = None;
            }
        }
    }
    stats
}

async fn run_h2_ws_worker(spec: BenchSpec, deadline: Instant) -> WorkerStats {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stats = WorkerStats::default();
    let (sni, tls_cfg) = match &spec.proto {
        BenchProto::HttpsH2Ws { sni, tls } => (sni.as_str(), Arc::clone(tls)),
        _ => return stats,
    };

    let payload = b"axle-h2-ws-bench-payload-0123456789abcdef0123456789abcdef0123456";
    let mut recv_buf = [0u8; 64];

    let Ok(tcp) = TcpStream::connect(spec.addr).await else {
        stats.total += 1;
        return stats;
    };
    let _ = tcp.set_nodelay(true);
    let Ok(server_name) = ServerName::try_from(sni.to_string()) else {
        stats.total += 1;
        return stats;
    };
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let Ok(tls_stream) = connector.connect(server_name, tcp).await else {
        stats.total += 1;
        return stats;
    };
    let Ok((mut sender, conn)) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream)).await
    else {
        stats.total += 1;
        return stats;
    };
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // Wait briefly for server SETTINGS_ENABLE_CONNECT_PROTOCOL=1
    let mut upgraded_io = None;
    for _ in 0..20 {
        let mut req = Request::builder()
            .method(Method::CONNECT)
            .uri(format!("https://{}{}", spec.authority, spec.path))
            .header("sec-websocket-version", "13")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req.extensions_mut()
            .insert(hyper::ext::Protocol::from_static("websocket"));
        match sender.send_request(req).await {
            Ok(mut resp) if resp.status() == StatusCode::OK => {
                if let Ok(upg) = hyper::upgrade::on(&mut resp).await {
                    upgraded_io = Some(TokioIo::new(upg));
                    break;
                }
            }
            _ => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    }

    let Some(mut ws_io) = upgraded_io else {
        stats.total += 1;
        conn_task.abort();
        return stats;
    };

    while Instant::now() < deadline {
        let t0 = Instant::now();
        let rem = deadline.saturating_duration_since(t0);
        if rem.is_zero() {
            break;
        }
        let io_res = tokio::time::timeout(rem, async {
            ws_io.write_all(payload).await?;
            ws_io.read_exact(&mut recv_buf).await?;
            std::io::Result::Ok(())
        })
        .await;
        let lat = t0.elapsed().as_nanos() as u64;
        stats.total += 1;
        match io_res {
            Ok(Ok(())) if &recv_buf == payload => {
                stats.ok += 1;
                stats.bytes += payload.len() as u64;
                push_sample(&mut stats.latencies_ns, stats.total, lat);
            }
            Ok(Ok(())) => {
                push_sample(&mut stats.latencies_ns, stats.total, lat);
            }
            Ok(Err(_)) => break,
            Err(_) => {
                stats.total -= 1;
                break;
            }
        }
    }

    drop(ws_io);
    drop(sender);
    conn_task.abort();
    stats
}

async fn run_bench(args: &BenchArgs, spec: BenchSpec) {
    if let Some(ref flt) = args.filter {
        if !spec.label.to_ascii_lowercase().contains(flt) {
            return;
        }
    }

    let start = Instant::now();
    let deadline = start + args.duration;
    // Create multiple independent client QUIC endpoints (distinct UDP source ports) so Linux
    // SO_REUSEPORT 4-tuple hashing fans out HTTP/3 flows across all server workers rather than
    // pinning every QUIC connection to a single core.
    let h3_eps: Vec<quinn::Endpoint> = if matches!(spec.proto, BenchProto::Http3 { .. }) {
        let num_eps = args.concurrency.clamp(1, 16);
        (0..num_eps).map(|_| build_h3_client_endpoint()).collect()
    } else {
        Vec::new()
    };
    // Multiplex HTTP/2 streams across up to 16 persistent connections (matching real gRPC/H2
    // clients and giving Linux SO_REUSEPORT clean multi-core distribution).
    let h2_slots: Vec<SharedH2Slot> =
        if matches!(spec.proto, BenchProto::H2c | BenchProto::HttpsH2 { .. }) {
            let num_conns = args.concurrency.clamp(1, 16);
            (0..num_conns)
                .map(|_| {
                    Arc::new(tokio::sync::Mutex::new(SharedH2State {
                        epoch: 0,
                        sender: None,
                    }))
                })
                .collect()
        } else {
            Vec::new()
        };
    let mut handles = Vec::with_capacity(args.concurrency);
    for wid in 0..args.concurrency {
        let s = spec.clone();
        let ep_opt = (!h3_eps.is_empty()).then(|| h3_eps[wid % h3_eps.len()].clone());
        let h2_slot = (!h2_slots.is_empty()).then(|| Arc::clone(&h2_slots[wid % h2_slots.len()]));
        handles.push(tokio::spawn(async move {
            match s.proto {
                BenchProto::Http1 => run_h1_worker(s, wid as u64, deadline).await,
                BenchProto::H2c | BenchProto::HttpsH2 { .. } => {
                    run_h2_worker(s, h2_slot.unwrap(), wid as u64, deadline).await
                }
                BenchProto::HttpsH2Ws { .. } => run_h2_ws_worker(s, deadline).await,
                BenchProto::Http3 { .. } => {
                    run_h3_worker(s, ep_opt.unwrap(), wid as u64, deadline).await
                }
            }
        }));
    }

    let mut total = 0u64;
    let mut ok = 0u64;
    let mut bytes = 0u64;
    let mut all_lats: Vec<u64> = Vec::new();
    for h in handles {
        let st = h.await.unwrap();
        total += st.total;
        ok += st.ok;
        bytes += st.bytes;
        all_lats.extend_from_slice(&st.latencies_ns);
    }
    for ep in &h3_eps {
        ep.close(0u32.into(), b"done");
    }
    let elapsed = start.elapsed().as_secs_f64().max(0.001);
    let rps = total as f64 / elapsed;
    let ok_pct = if total > 0 {
        (ok as f64 / total as f64) * 100.0
    } else {
        0.0
    };
    let mbps = (bytes as f64 / (1024.0 * 1024.0)) / elapsed;

    let (avg_ms, p50_ms, p95_ms, p99_ms) = if all_lats.is_empty() {
        (0.0, 0.0, 0.0, 0.0)
    } else {
        all_lats.sort_unstable();
        let sum: u128 = all_lats.iter().map(|&x| x as u128).sum();
        let avg = (sum as f64 / all_lats.len() as f64) / 1e6;
        let pct = |p: f64| -> f64 {
            let idx = ((all_lats.len() as f64 * p) as usize).min(all_lats.len() - 1);
            all_lats[idx] as f64 / 1e6
        };
        (avg, pct(0.50), pct(0.95), pct(0.99))
    };

    println!(
        "{:<34} {:>11} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>7.2}% {:>9.2}",
        spec.label,
        format_commas(rps.round() as u64),
        avg_ms,
        p50_ms,
        p95_ms,
        p99_ms,
        ok_pct,
        mbps,
    );
}

fn format_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

async fn http_get_text(addr: SocketAddr, path: &str, host: Option<&str>) -> Option<(u16, String)> {
    let stream = TcpStream::connect(addr).await.ok()?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .ok()?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, host.unwrap_or("127.0.0.1"))
        .body(Full::new(Bytes::new()))
        .ok()?;
    let resp = sender.send_request(req).await.ok()?;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.ok()?.to_bytes();
    Some((status, String::from_utf8_lossy(&body).into_owned()))
}

async fn http_get_header(
    addr: SocketAddr,
    path: &str,
    host: &str,
    header_name: &str,
) -> Option<String> {
    let stream = TcpStream::connect(addr).await.ok()?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .ok()?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(HOST, host)
        .body(Full::new(Bytes::new()))
        .ok()?;
    let resp = sender.send_request(req).await.ok()?;
    resp.headers()
        .get(header_name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

async fn wait_for_ready(addr: SocketAddr, path: &str, max_wait: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        if let Some((200, _)) = http_get_text(addr, path, None).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

fn read_rss_mib(pid: u32) -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<f64>() {
                            return kb / 1024.0;
                        }
                    }
                }
            }
        }
    }
    if let Ok(out) = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
    {
        if let Ok(kb) = String::from_utf8_lossy(&out.stdout).trim().parse::<f64>() {
            return kb / 1024.0;
        }
    }
    0.0
}

fn mint_hs256_jwt(secret: &str) -> String {
    #[derive(serde::Serialize)]
    struct Claims<'a> {
        sub: &'a str,
        role: &'a str,
        exp: usize,
    }
    jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &Claims {
            sub: "usr_42",
            role: "admin",
            exp: 4_102_444_800,
        },
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()).expect("jwt encoding key"),
    )
    .expect("mint HS256 JWT")
}

fn write_self_signed_cert(sans: Vec<String>, cert_path: &Path, key_path: &Path) {
    let ck = rcgen::generate_simple_self_signed(sans).expect("generate self-signed cert");
    std::fs::write(cert_path, ck.cert.pem()).expect("write cert");
    std::fs::write(key_path, ck.signing_key.serialize_pem()).expect("write key");
}

fn generate_mtls_certs(
    dir: &Path,
) -> (
    PathBuf,
    PathBuf,
    String,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let server_cert = dir.join("server.crt");
    let server_key = dir.join("server.key");
    write_self_signed_cert(
        vec![
            "app.example.com".into(),
            "dash.example.com".into(),
            "sso.example.com".into(),
            "rewrite.example.com".into(),
            "mtls.example.com".into(),
            "cs.example.com".into(),
            "waf.example.com".into(),
            "*.wild.example.com".into(),
        ],
        &server_cert,
        &server_key,
    );

    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut client_params =
        rcgen::CertificateParams::new(vec!["bench-device.local".into()]).unwrap();
    client_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "bench-device");
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

    let cert_der = CertificateDer::pem_slice_iter(client_cert.pem().as_bytes())
        .next()
        .unwrap()
        .unwrap();
    let key_der = PrivateKeyDer::from_pem_slice(client_key.serialize_pem().as_bytes()).unwrap();
    (server_cert, server_key, ca_pem, vec![cert_der], key_der)
}

#[allow(clippy::too_many_arguments)]
fn write_main_config(
    out_path: &Path,
    tls_port: u16,
    http_port: u16,
    exact_cert: &Path,
    exact_key: &Path,
    wild_cert: &Path,
    wild_key: &Path,
    primary_up: u16,
    secondary_up: u16,
    ws_up_port: u16,
    static_root: &Path,
    cluster_mode: &str,
    redis_url: &str,
) {
    let mut yaml = format!(
        r#"version: 1
name: axle-bench

server:
  listen: "127.0.0.1:{tls_port}"
  http_listen: "127.0.0.1:{http_port}"
  http3: true
  tls:
    certificates:
      - cert_path: "{}"
        key_path: "{}"
        hosts: ["app.example.com"]
        default: true
      - cert_path: "{}"
        key_path: "{}"
        hosts: ["*.example.com"]
  timeout: "5s"
  max_body_bytes: 4194304
  pool_max_idle_per_host: 256
  pool_idle_timeout: "90s"
  tcp_nodelay: true
  metrics_enabled: true
  health_enabled: true
  access_log: false

logging:
  level: "warn"
  format: "pretty"

endpoints:
  - path: "/bench/noop"
    method: "ANY"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}", "http://127.0.0.1:{secondary_up}"]
        url_pattern: "/ping"

  - path: "/bench/transform/{{id}}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}", "http://127.0.0.1:{secondary_up}"]
        url_pattern: "/users/{{id}}"
        target: "data"
        allow: ["id", "name", "email", "address.city", "address.geo.lat"]
        mapping:
          email: "contact.email"
          address.city: "city"
          address.geo.lat: "location.lat"

  - path: "/bench/fanout/{{id}}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        url_pattern: "/users/{{id}}"
        group: "profile"
        target: "data"
        allow: ["id", "name", "email", "address.city"]
        mapping:
          email: "contact.email"
          address.city: "city"
      - hosts: ["http://127.0.0.1:{secondary_up}"]
        url_pattern: "/orders"
        group: "orders"
        is_collection: true
        deny: ["collection.internal_cost"]

  - path: "/bench/secure"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 1000000
      burst: 1000000
      strategy: "ip"
    auth:
      jwt:
        secret: "{JWT_SECRET}"
        algorithm: "HS256"
        propagate_claims:
          sub: "X-User-Id"
          role: "X-User-Role"
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        url_pattern: "/ping"

  - path: "/bench/cached"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "60s"
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        url_pattern: "/ping"

  - path: "/bench/compressed"
    method: "GET"
    output_encoding: "json"
    compression:
      enabled: true
      min_bytes: 512
      gzip: true
      brotli: true
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        url_pattern: "/large"

  - path: "/bench/ratelimited"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 1000000
      burst: 1000000
      strategy: "global"
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        url_pattern: "/ping"

  - path: "/bench/cache-miss"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "60s"
    input_query_strings: ["k"]
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        url_pattern: "/ping"

  - hosts: ["*.example.com"]
    path: "/gw/items"
    path_type: "prefix"
    method: "ANY"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        url_pattern: "/ping"

  - hosts: ["*.example.com"]
    path: "/gw/items"
    path_type: "prefix"
    method: "ANY"
    match_headers:
      - name: "X-Env"
        value: "canary"
    match_query_params:
      - name: "version"
        value: "v2 beta"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{secondary_up}"]
        strip_prefix: "/gw/items"
        add_prefix: "/ping"

  - hosts: ["*.example.com"]
    path: "/gw/old"
    path_type: "prefix"
    method: "ANY"
    redirect:
      status_code: 301
      scheme: "https"
      replace_prefix: "/gw/new"

  - hosts: ["*.example.com"]
    path: "/gw/mirrored"
    path_type: "prefix"
    method: "POST"
    output_encoding: "no-op"
    mirror:
      percentage: 10.0
      backend:
        hosts: ["http://127.0.0.1:{secondary_up}"]
        url_pattern: "/ping"
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        url_pattern: "/ping"

  - hosts: ["grpc.example.com"]
    path: "/pkg.Users/GetUser"
    path_type: "exact"
    method: "POST"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["http://127.0.0.1:{primary_up}"]
        http2_only: true
        preserve_host: true

  - path: "/bench/ws"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{ws_up_port}"]

  - path: "/bench/static"
    path_type: "prefix"
    method: "GET"
    compression:
      enabled: true
      min_bytes: 256
      gzip: true
      brotli: true
    static_files:
      root: "{}"
      index: "index.html"
      spa_fallback: "index.html"
      cache_control: "no-cache"
      immutable_cache_control: "public, max-age=31536000, immutable"
      immutable_prefixes: ["/assets/"]
"#,
        exact_cert.display(),
        exact_key.display(),
        wild_cert.display(),
        wild_key.display(),
        static_root.display(),
    );

    if cluster_mode != "off" {
        yaml.push_str(&format!(
            r#"
cluster:
  enabled: true
  redis:
    url: "{redis_url}"
    key_prefix: "axle-bench:{}:"
  rate_limit:
    mode: "{cluster_mode}"
"#,
            std::process::id()
        ));
    }
    std::fs::write(out_path, yaml).expect("write bench yaml");
}

struct WatchBody(mpsc::UnboundedReceiver<Bytes>);

impl Body for WatchBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.0.poll_recv(cx) {
            Poll::Ready(Some(b)) => Poll::Ready(Some(Ok(Frame::data(b)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

async fn spawn_mock_k8s_api(
    up1: u16,
    up2: u16,
    mut stop_rx: watch::Receiver<bool>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let swaps = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(parking_lot::Mutex::new((up1, 1u64)));
    let watch_txs: Arc<parking_lot::Mutex<Vec<mpsc::UnboundedSender<Bytes>>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));

    fn make_slice(port: u16, rv: u64) -> serde_json::Value {
        serde_json::json!({
            "metadata": {
                "name": "bench-svc-slice",
                "namespace": "bench",
                "resourceVersion": rv.to_string(),
                "labels": {"kubernetes.io/service-name": "bench-svc"}
            },
            "addressType": "IPv4",
            "endpoints": [{"addresses": ["127.0.0.1"], "conditions": {"ready": true}}],
            "ports": [{"name": "http", "port": port}]
        })
    }

    // Emitter toggling EndpointSlice every 500ms
    let st_em = Arc::clone(&state);
    let sw_em = Arc::clone(&swaps);
    let w_em = Arc::clone(&watch_txs);
    let mut stop_em = stop_rx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                _ = stop_em.changed() => break,
                _ = tick.tick() => {
                    let (port, rv) = {
                        let mut g = st_em.lock();
                        g.0 = if g.0 == up1 { up2 } else { up1 };
                        g.1 += 1;
                        (g.0, g.1)
                    };
                    sw_em.fetch_add(1, Ordering::Relaxed);
                    let mut line = serde_json::to_string(&serde_json::json!({
                        "type": "MODIFIED",
                        "object": make_slice(port, rv)
                    })).unwrap();
                    line.push('\n');
                    let bytes = Bytes::from(line);
                    w_em.lock().retain(|tx| tx.send(bytes.clone()).is_ok());
                }
            }
        }
    });

    let st_srv = Arc::clone(&state);
    let w_srv = Arc::clone(&watch_txs);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break };
                    let st = Arc::clone(&st_srv);
                    let w = Arc::clone(&w_srv);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = server_http1::Builder::new()
                            .serve_connection(io, service_fn(move |req: Request<Incoming>| {
                                let st = Arc::clone(&st);
                                let w = Arc::clone(&w);
                                async move {
                                    let method = req.method().clone();
                                    let path = req.uri().path().to_string();
                                    let query = req.uri().query().unwrap_or("").to_string();
                                    let _ = req.into_body().collect().await;

                                    if method == Method::PATCH {
                                        let (tx, rx) = mpsc::unbounded_channel();
                                        let _ = tx.send(Bytes::from_static(br#"{"status":"ok"}"#));
                                        return Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header(CONTENT_TYPE, "application/json")
                                                .body(WatchBody(rx))
                                                .unwrap(),
                                        );
                                    }
                                    if query.contains("watch=true") {
                                        let (tx, rx) = mpsc::unbounded_channel();
                                        if path == "/apis/discovery.k8s.io/v1/endpointslices" {
                                            w.lock().push(tx);
                                        } else {
                                            // Keep watch open idle until the client disconnects.
                                            tokio::spawn(async move {
                                                tx.closed().await;
                                            });
                                        }
                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header(CONTENT_TYPE, "application/json")
                                            .body(WatchBody(rx))
                                            .unwrap());
                                    }

                                    let (port, rv) = *st.lock();
                                    let items: Option<serde_json::Value> = match path.as_str() {
                                        "/apis/discovery.k8s.io/v1/endpointslices" => {
                                            Some(serde_json::json!([make_slice(port, rv)]))
                                        }
                                        "/apis/gateway.networking.k8s.io/v1/gatewayclasses" => {
                                            Some(serde_json::json!([{"metadata":{"name":"axle","generation":1},"spec":{"controllerName":"axle.io/gateway-controller"}}]))
                                        }
                                        "/apis/gateway.networking.k8s.io/v1/gateways" => {
                                            Some(serde_json::json!([{
                                                "metadata":{"name":"bench-gw","namespace":"bench","generation":1},
                                                "spec":{
                                                    "gatewayClassName":"axle",
                                                    "listeners":[{"name":"http","hostname":"k8s.example.com","port":8080,"protocol":"HTTP","allowedRoutes":{"namespaces":{"from":"All"}}}]
                                                }
                                            }]))
                                        }
                                        "/apis/gateway.networking.k8s.io/v1/httproutes" => {
                                            Some(serde_json::json!([{
                                                "metadata":{"name":"bench-route","namespace":"bench","generation":1},
                                                "spec":{
                                                    "parentRefs":[{"name":"bench-gw","namespace":"bench","sectionName":"http"}],
                                                    "hostnames":["k8s.example.com"],
                                                    "rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/ping"}}],"backendRefs":[{"name":"bench-svc","port":80}]}]
                                                }
                                            }]))
                                        }
                                        "/api/v1/services" => {
                                            Some(serde_json::json!([{"metadata":{"name":"bench-svc","namespace":"bench"},"spec":{"ports":[{"name":"http","port":80}]}}]))
                                        }
                                        "/api/v1/secrets"
                                        | "/apis/gateway.networking.k8s.io/v1/referencegrants"
                                        | "/apis/gateway.networking.k8s.io/v1/grpcroutes" => {
                                            Some(serde_json::json!([]))
                                        }
                                        _ => None,
                                    };
                                    let (tx, rx) = mpsc::unbounded_channel();
                                    if let Some(items) = items {
                                        let body = serde_json::to_vec(&serde_json::json!({
                                            "metadata": {"resourceVersion": rv.to_string()},
                                            "items": items
                                        })).unwrap();
                                        let _ = tx.send(Bytes::from(body));
                                        Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header(CONTENT_TYPE, "application/json")
                                            .body(WatchBody(rx))
                                            .unwrap())
                                    } else {
                                        let _ = tx.send(Bytes::from_static(br#"{"code":404}"#));
                                        Ok(Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .header(CONTENT_TYPE, "application/json")
                                            .body(WatchBody(rx))
                                            .unwrap())
                                    }
                                }
                            }))
                            .await;
                    });
                }
            }
        }
    });

    (addr, swaps)
}

async fn spawn_ws_echo_server(mut stop_rx: watch::Receiver<bool>) -> SocketAddr {
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn compute_accept(key: &str) -> String {
        let mut data = Vec::with_capacity(key.len() + 36);
        data.extend_from_slice(key.as_bytes());
        data.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let bit_len = (data.len() as u64) * 8;
        data.push(0x80);
        while data.len() % 64 != 56 {
            data.push(0);
        }
        data.extend_from_slice(&bit_len.to_be_bytes());
        let mut w = [0u32; 80];
        for chunk in data.as_chunks::<64>().0 {
            for (i, b) in chunk.as_chunks::<4>().0.iter().enumerate() {
                w[i] = u32::from_be_bytes(*b);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                    _ => (b ^ c ^ d, 0xCA62C1D6u32),
                };
                let t = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = t;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let stream = tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                }
            };
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let key = req
                        .headers()
                        .get("sec-websocket-key")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let accept = compute_accept(&key);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = hyper::upgrade::on(&mut req).await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 256];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header("connection", "Upgrade")
                            .header("upgrade", "websocket")
                            .header("sec-websocket-accept", accept)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                });
                let _ = server_http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

async fn spawn_fast_ok_server(
    static_body: &'static [u8],
    mut stop_rx: watch::Receiver<bool>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break };
                    let _ = stream.set_nodelay(true);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = server_http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, service_fn(move |req: Request<Incoming>| async move {
                                let mut body = req.into_body();
                                while let Some(Ok(_)) = body.frame().await {}
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from_static(static_body)))
                                        .unwrap(),
                                )
                            }))
                            .await;
                    });
                }
            }
        }
    });
    addr
}

#[allow(clippy::too_many_arguments)]
async fn spawn_mock_pangolin_api(
    up1: u16,
    up2: u16,
    raw_tcp_port: u16,
    ca_pem: String,
    lapi_addr: SocketAddr,
    appsec_addr: SocketAddr,
    swap_enabled: Arc<AtomicBool>,
    mut stop_rx: watch::Receiver<bool>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let swaps = Arc::new(AtomicUsize::new(0));
    let flip = Arc::new(AtomicBool::new(false));

    let f_em = Arc::clone(&flip);
    let sw_em = Arc::clone(&swaps);
    let en_em = Arc::clone(&swap_enabled);
    let mut stop_em = stop_rx.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                _ = stop_em.changed() => break,
                _ = tick.tick() => {
                    if en_em.load(Ordering::Relaxed) {
                        f_em.fetch_xor(true, Ordering::Relaxed);
                        sw_em.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    });

    let f_srv = Arc::clone(&flip);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break };
                    let f = Arc::clone(&f_srv);
                    let ca = ca_pem.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = server_http1::Builder::new()
                            .serve_connection(io, service_fn(move |req: Request<Incoming>| {
                                let f = Arc::clone(&f);
                                let ca = ca.clone();
                                async move {
                                    let path = req.uri().path().to_string();
                                    let _ = req.into_body().collect().await;
                                    if path != "/api/v1/traefik-config" {
                                        return Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::NOT_FOUND)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        );
                                    }
                                    let flipped = f.load(Ordering::Relaxed);
                                    let (primary, secondary) = if flipped { (up2, up1) } else { (up1, up2) };
                                    let cfg = serde_json::json!({
                                        "http": {
                                            "middlewares": {
                                                "m-strip": {"stripPrefix": {"prefixes": ["/legacy"]}},
                                                "m-add": {"addPrefix": {"prefix": "/v2"}},
                                                "m-regex": {"replacePathRegex": {"regex": "^/v2/items/([0-9]+)", "replacement": "/ping"}},
                                                "m-hdrs": {
                                                    "headers": {
                                                        "customRequestHeaders": {"X-Pangolin-Bench": "1"},
                                                        "customResponseHeaders": {"X-Edge": "axle-pangolin"}
                                                    }
                                                },
                                                "m-mtls-hdrs": {"passTLSClientCert": {"pem": false}},
                                                "m-cs-lapi": {
                                                    "plugin": {
                                                        "crowdsec": {
                                                            "enabled": true,
                                                            "crowdsecMode": "live",
                                                            "defaultDecisionSeconds": 60,
                                                            "crowdsecLapiHost": lapi_addr.to_string(),
                                                            "crowdsecLapiKey": "bench-key",
                                                            "crowdsecAppsecEnabled": false
                                                        }
                                                    }
                                                },
                                                "m-cs-appsec": {
                                                    "plugin": {
                                                        "crowdsec": {
                                                            "enabled": true,
                                                            "crowdsecMode": "live",
                                                            "defaultDecisionSeconds": 60,
                                                            "crowdsecLapiHost": lapi_addr.to_string(),
                                                            "crowdsecLapiKey": "bench-key",
                                                            "crowdsecAppsecEnabled": true,
                                                            "crowdsecAppsecHost": appsec_addr.to_string()
                                                        }
                                                    }
                                                }
                                            },
                                            "routers": {
                                                "1-host": {
                                                    "entryPoints": ["web", "websecure"],
                                                    "rule": "Host(`app.example.com`)",
                                                    "service": "svc-dual",
                                                    "priority": 100
                                                },
                                                "2-sso": {
                                                    "entryPoints": ["web", "websecure"],
                                                    "middlewares": ["badger"],
                                                    "rule": "Host(`sso.example.com`)",
                                                    "service": "svc-primary",
                                                    "priority": 100
                                                },
                                                "3-ops-sticky": {
                                                    "entryPoints": ["web", "websecure"],
                                                    "middlewares": ["m-strip", "m-add", "m-regex", "m-hdrs"],
                                                    "rule": "HostRegexp(`^[^.]+\\.wild\\.example\\.com$`)",
                                                    "service": "svc-sticky",
                                                    "priority": 100
                                                },
                                                "4-mtls": {
                                                    "entryPoints": ["websecure"],
                                                    "middlewares": ["m-mtls-hdrs"],
                                                    "rule": "Host(`mtls.example.com`)",
                                                    "service": "svc-primary",
                                                    "priority": 100,
                                                    "tls": {"options": "bench-mtls"}
                                                },
                                                "5-swap": {
                                                    "entryPoints": ["web"],
                                                    "rule": "Host(`swap.example.com`)",
                                                    "service": "svc-swap",
                                                    "priority": 100
                                                },
                                                "6-cs-lapi": {
                                                    "entryPoints": ["web", "websecure"],
                                                    "middlewares": ["m-cs-lapi"],
                                                    "rule": "Host(`cs.example.com`)",
                                                    "service": "svc-primary",
                                                    "priority": 100
                                                },
                                                "7-cs-appsec": {
                                                    "entryPoints": ["web", "websecure"],
                                                    "middlewares": ["m-cs-appsec"],
                                                    "rule": "Host(`waf.example.com`)",
                                                    "service": "svc-primary",
                                                    "priority": 100
                                                }
                                            },
                                            "services": {
                                                "svc-primary": {"loadBalancer": {"servers": [{"url": format!("http://127.0.0.1:{up1}")}]}},
                                                "svc-dual": {"loadBalancer": {"servers": [{"url": format!("http://127.0.0.1:{up1}")}, {"url": format!("http://127.0.0.1:{up2}")}]}},
                                                "svc-sticky": {
                                                    "loadBalancer": {
                                                        "servers": [
                                                            {"url": format!("http://127.0.0.1:{up1}"), "weight": 3},
                                                            {"url": format!("http://127.0.0.1:{up2}"), "weight": 1}
                                                        ],
                                                        "sticky": {"cookie": {"name": "p_sticky", "httpOnly": true}}
                                                    }
                                                },
                                                "svc-swap": {"loadBalancer": {"servers": [{"url": format!("http://127.0.0.1:{primary}")}, {"url": format!("http://127.0.0.1:{secondary}")}]}}
                                            }
                                        },
                                        "tcp": {
                                            "routers": {
                                                "raw-tcp": {
                                                    "entryPoints": [format!("tcp-{raw_tcp_port}")],
                                                    "rule": "HostSNI(`*`)",
                                                    "service": "raw-tcp-svc"
                                                }
                                            },
                                            "services": {
                                                "raw-tcp-svc": {"loadBalancer": {"servers": [{"address": format!("127.0.0.1:{up1}")}]}}
                                            }
                                        },
                                        "tls": {
                                            "options": {
                                                "bench-mtls": {
                                                    "clientAuth": {"caFiles": [ca], "clientAuthType": "RequireAndVerifyClientCert"}
                                                }
                                            }
                                        }
                                    });
                                    let body = serde_json::to_vec(&cfg).unwrap();
                                    Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap())
                                }
                            }))
                            .await;
                    });
                }
            }
        }
    });
    (addr, swaps)
}

async fn run_h3_load_json(args: &BenchArgs, addr_str: &str, sni: &str, path: &str) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let addr: SocketAddr = addr_str.parse().expect("valid socket addr for --h3-load");
    // Create multiple independent client QUIC endpoints (distinct UDP source ports) so Linux
    // SO_REUSEPORT 4-tuple hashing distributes HTTP/3 flows evenly across all server workers.
    let num_eps = args.concurrency.clamp(1, 16);
    let h3_eps: Vec<quinn::Endpoint> = (0..num_eps).map(|_| build_h3_client_endpoint()).collect();
    let spec = BenchSpec {
        label: "h3-load".into(),
        expected_status: 200,
        addr,
        proto: BenchProto::Http3 {
            sni: sni.to_string(),
        },
        method: Method::GET,
        path: path.to_string(),
        authority: sni.to_string(),
        headers: Vec::new(),
        body: Bytes::new(),
        unique_query_key: false,
    };

    let start = Instant::now();
    let deadline = start + args.duration;
    let mut handles = Vec::with_capacity(args.concurrency);
    for wid in 0..args.concurrency {
        let s = spec.clone();
        let ep = h3_eps[wid % num_eps].clone();
        handles.push(tokio::spawn(async move {
            run_h3_worker(s, ep, wid as u64, deadline).await
        }));
    }

    let mut total = 0u64;
    let mut ok = 0u64;
    let mut all_lats: Vec<u64> = Vec::new();
    for h in handles {
        let st = h.await.unwrap();
        total += st.total;
        ok += st.ok;
        all_lats.extend_from_slice(&st.latencies_ns);
    }
    for ep in &h3_eps {
        ep.close(0u32.into(), b"done");
    }
    tokio::task::yield_now().await;
    let elapsed = start.elapsed().as_secs_f64().max(0.001);
    let rps = total as f64 / elapsed;
    let (p50_s, p99_s) = if all_lats.is_empty() {
        (0.0, 0.0)
    } else {
        all_lats.sort_unstable();
        let pct = |p: f64| -> f64 {
            let idx = ((all_lats.len() as f64 * p) as usize).min(all_lats.len() - 1);
            all_lats[idx] as f64 / 1e9
        };
        (pct(0.50), pct(0.99))
    };
    let errors = total.saturating_sub(ok);
    let mut dist = serde_json::Map::new();
    dist.insert("200".into(), serde_json::json!(ok));
    if errors > 0 {
        dist.insert("0".into(), serde_json::json!(errors));
    }
    let out = serde_json::json!({
        "summary": { "requestsPerSec": rps },
        "latencyPercentiles": { "p50": p50_s, "p99": p99_s },
        "statusCodeDistribution": dist,
    });
    println!("{out}");
}

async fn run_udp_load_json(args: &BenchArgs, addr_str: &str) {
    let addr: SocketAddr = addr_str.parse().expect("valid socket addr for --udp-load");
    let start = Instant::now();
    let deadline = start + args.duration;
    let mut handles = Vec::with_capacity(args.concurrency);
    for wid in 0..args.concurrency {
        handles.push(tokio::spawn(async move {
            let mut st = WorkerStats::default();
            let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
                return st;
            };
            if sock.connect(addr).await.is_err() {
                return st;
            }
            let mut payload = [0u8; 64];
            payload[..8].copy_from_slice(&(wid as u64).to_le_bytes());
            let mut rbuf = [0u8; 128];
            let mut seq = 0u64;
            while Instant::now() < deadline {
                seq += 1;
                payload[8..16].copy_from_slice(&seq.to_le_bytes());
                let t0 = Instant::now();
                st.total += 1;
                if sock.send(&payload).await.is_ok() {
                    let pkt_deadline = Instant::now() + Duration::from_millis(250);
                    loop {
                        let rem = pkt_deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        match tokio::time::timeout(rem, sock.recv(&mut rbuf)).await {
                            Ok(Ok(n)) if n == payload.len() && rbuf[..8] == payload[..8] => {
                                let resp_seq = u64::from_le_bytes(rbuf[8..16].try_into().unwrap());
                                if resp_seq == seq {
                                    st.ok += 1;
                                    if st.latencies_ns.len() < 4_000 {
                                        st.latencies_ns.push(t0.elapsed().as_nanos() as u64);
                                    }
                                    break;
                                }
                                // Stale delayed reply from an earlier timed-out packet: drain and keep waiting.
                                if resp_seq < seq {
                                    continue;
                                }
                                break;
                            }
                            _ => break,
                        }
                    }
                }
            }
            st
        }));
    }

    let mut total = 0u64;
    let mut ok = 0u64;
    let mut all_lats: Vec<u64> = Vec::new();
    for h in handles {
        let st = h.await.unwrap();
        total += st.total;
        ok += st.ok;
        all_lats.extend_from_slice(&st.latencies_ns);
    }
    let elapsed = start.elapsed().as_secs_f64().max(0.001);
    let rps = total as f64 / elapsed;
    let (p50_s, p99_s) = if all_lats.is_empty() {
        (0.0, 0.0)
    } else {
        all_lats.sort_unstable();
        let pct = |p: f64| -> f64 {
            let idx = ((all_lats.len() as f64 * p) as usize).min(all_lats.len() - 1);
            all_lats[idx] as f64 / 1e9
        };
        (pct(0.50), pct(0.99))
    };
    let errors = total.saturating_sub(ok);
    let mut dist = serde_json::Map::new();
    dist.insert("200".into(), serde_json::json!(ok));
    if errors > 0 {
        dist.insert("0".into(), serde_json::json!(errors));
    }
    let out = serde_json::json!({
        "summary": { "requestsPerSec": rps },
        "latencyPercentiles": { "p50": p50_s, "p99": p99_s },
        "statusCodeDistribution": dist,
    });
    println!("{out}");
}

#[tokio::main]
async fn main() {
    let args = parse_args();
    if let Some((ref addr, ref sni, ref path)) = args.h3_load {
        run_h3_load_json(&args, addr, sni, path).await;
        return;
    }
    if let Some(ref addr) = args.udp_load {
        run_udp_load_json(&args, addr).await;
        return;
    }
    let root_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // Build release binaries unless AXLE_BIN was supplied.
    let axle_bin = match &args.axle_bin {
        Some(p) => {
            println!(
                "==> Building release mock_upstream (using prebuilt gateway: {})...",
                p.display()
            );
            let st = Command::new("cargo")
                .current_dir(&root_dir)
                .args([
                    "build",
                    "--release",
                    "--example",
                    "mock_upstream",
                    "--quiet",
                ])
                .status()
                .expect("cargo build mock_upstream");
            assert!(st.success(), "cargo build mock_upstream failed");
            p.clone()
        }
        None => {
            println!("==> Building release binaries (axle + mock_upstream)...");
            let st = Command::new("cargo")
                .current_dir(&root_dir)
                .args([
                    "build",
                    "--release",
                    "--bin",
                    "axle",
                    "--example",
                    "mock_upstream",
                    "--quiet",
                ])
                .status()
                .expect("cargo build release binaries");
            assert!(st.success(), "cargo build release binaries failed");
            root_dir.join("target/release/axle")
        }
    };
    let mock_upstream_bin = root_dir.join("target/release/examples/mock_upstream");

    let tmp_dir = env::temp_dir().join(format!(
        "axle-perf-rs-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).expect("create tmp dir");
    let mut guards = ChildGuard::new(tmp_dir.clone());

    let mut used_ports = HashSet::new();
    let up1_port = pick_free_tcp_port(&mut used_ports);
    let up2_port = pick_free_tcp_port(&mut used_ports);
    let gw_port = pick_free_tcp_port(&mut used_ports);
    let tls_port = pick_free_tcp_udp_port(&mut used_ports);

    let exact_cert = tmp_dir.join("exact.crt");
    let exact_key = tmp_dir.join("exact.key");
    let wild_cert = tmp_dir.join("wild.crt");
    let wild_key = tmp_dir.join("wild.key");
    write_self_signed_cert(vec!["app.example.com".into()], &exact_cert, &exact_key);
    write_self_signed_cert(vec!["*.example.com".into()], &wild_cert, &wild_key);

    let (ws_stop_tx, ws_stop_rx) = watch::channel(false);
    let ws_up_addr = spawn_ws_echo_server(ws_stop_rx).await;
    let ws_up_port = ws_up_addr.port();

    let static_root = tmp_dir.join("www");
    let static_assets = static_root.join("assets");
    std::fs::create_dir_all(&static_assets).expect("mkdir static assets");
    std::fs::write(
        static_root.join("index.html"),
        "<!doctype html><html><head><title>Axle SPA</title></head><body><div id=\"root\"></div><script type=\"module\" src=\"/assets/app.js\"></script></body></html>",
    )
    .expect("write index.html");
    let js_bundle = "export function renderApp(state){return state.items.map((x,i)=>`<li data-i=\"${i}\">${x.name}:${x.value}</li>`).join('');}\n".repeat(32);
    std::fs::write(static_assets.join("app.js"), &js_bundle).expect("write app.js");

    let bench_cfg = tmp_dir.join("axle-bench.yaml");
    write_main_config(
        &bench_cfg,
        tls_port,
        gw_port,
        &exact_cert,
        &exact_key,
        &wild_cert,
        &wild_key,
        up1_port,
        up2_port,
        ws_up_port,
        &static_root,
        &args.cluster_mode,
        &args.redis_url,
    );

    println!("==> Validating benchmark config...");
    let chk = Command::new(&axle_bin)
        .args(["check", "-c", bench_cfg.to_str().unwrap()])
        .status()
        .expect("axle check");
    assert!(chk.success(), "axle check failed");

    println!("==> Starting 2 mock upstream servers + Axle gateway (TLS + HTTP/2 + HTTP/3)...");
    guards.push(
        Command::new(&mock_upstream_bin)
            .arg(format!("127.0.0.1:{up1_port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mock_upstream 1"),
    );
    guards.push(
        Command::new(&mock_upstream_bin)
            .arg(format!("127.0.0.1:{up2_port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mock_upstream 2"),
    );
    let axle_child = Command::new(&axle_bin)
        .args(["run", "-c", bench_cfg.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn axle");
    let axle_pid = axle_child.id();
    guards.push(axle_child);

    let up1_addr: SocketAddr = format!("127.0.0.1:{up1_port}").parse().unwrap();
    let gw_addr: SocketAddr = format!("127.0.0.1:{gw_port}").parse().unwrap();
    let tls_addr: SocketAddr = format!("127.0.0.1:{tls_port}").parse().unwrap();

    assert!(
        wait_for_ready(gw_addr, "/__health", Duration::from_secs(5)).await,
        "Axle failed to become ready"
    );
    // Warm up cache & upstream pools
    let _ = http_get_text(gw_addr, "/bench/noop", None).await;
    let _ = http_get_text(gw_addr, "/bench/cached", None).await;

    let jwt_token = mint_hs256_jwt(JWT_SECRET);
    let h2_tls = build_tls_client_config(vec![b"h2".to_vec()], None);
    let cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);

    println!();
    println!("==================================================================================================");
    println!(
        " AXLE RUST BENCHMARK  |  Duration: {}  |  Concurrency: {}  |  CPUs: {}  |  Cluster: {}",
        args.duration_str, args.concurrency, cpus, args.cluster_mode
    );
    println!("==================================================================================================");
    println!(
        "{:<34} {:>11} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9}",
        "Scenario", "Req/s", "Avg(ms)", "p50(ms)", "p95(ms)", "p99(ms)", "OK(%)", "MB/s"
    );
    println!("--------------------------------------------------------------------------------------------------");

    run_bench(
        &args,
        BenchSpec::h1("0. Direct Upstream (baseline)", 200, up1_addr, "/ping"),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "1. no-op Streaming PassThrough",
            200,
            gw_addr,
            "/bench/noop",
        ),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "2. JSON Nested Transform",
            200,
            gw_addr,
            "/bench/transform/42",
        ),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "3. 2-Backend Parallel Fan-Out",
            200,
            gw_addr,
            "/bench/fanout/42",
        ),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1("4. JWT HS256 + IP RateLimit", 200, gw_addr, "/bench/secure")
            .header("authorization", &format!("Bearer {jwt_token}")),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1("5. In-Memory Cached GET", 200, gw_addr, "/bench/cached"),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "6. Compressed JSON (~4KB gzip)",
            200,
            gw_addr,
            "/bench/compressed",
        )
        .header("accept-encoding", "gzip"),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "7. Compressed JSON (~4KB br)",
            200,
            gw_addr,
            "/bench/compressed",
        )
        .header("accept-encoding", "br"),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "8. Global RateLimit Only",
            200,
            gw_addr,
            "/bench/ratelimited",
        ),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "9. Cache Miss (unique keys)",
            200,
            gw_addr,
            "/bench/cache-miss",
        )
        .unique_query(),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "10. GW Wildcard+Prefix+Hdr/Qry",
            200,
            gw_addr,
            "/gw/items?version=v2%20beta",
        )
        .header("host", "api.example.com")
        .header("x-env", "canary"),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "11. GW RequestRedirect (301)",
            301,
            gw_addr,
            "/gw/old/docs?p=1",
        )
        .header("host", "api.example.com"),
    )
    .await;
    run_bench(
        &args,
        BenchSpec::h1(
            "12. GW RequestMirror (10% POST)",
            200,
            gw_addr,
            "/gw/mirrored",
        )
        .method(Method::POST)
        .header("host", "api.example.com")
        .header("content-type", "application/json")
        .body(br#"{"event":"order","id":42}"#),
    )
    .await;
    run_bench(
        &args,
        BenchSpec {
            label: "13. Multi-Cert SNI TLS + HTTP/2".into(),
            expected_status: 200,
            addr: tls_addr,
            proto: BenchProto::HttpsH2 {
                sni: "api.example.com".into(),
                tls: Arc::clone(&h2_tls),
            },
            method: Method::GET,
            path: "/bench/noop".into(),
            authority: "api.example.com".into(),
            headers: Vec::new(),
            body: Bytes::new(),
            unique_query_key: false,
        },
    )
    .await;
    run_bench(
        &args,
        BenchSpec {
            label: "14. gRPC over HTTP/2 (h2c)".into(),
            expected_status: 200,
            addr: gw_addr,
            proto: BenchProto::H2c,
            method: Method::POST,
            path: "/pkg.Users/GetUser".into(),
            authority: "grpc.example.com".into(),
            headers: vec![
                (CONTENT_TYPE, HeaderValue::from_static("application/grpc")),
                (
                    HeaderName::from_static("te"),
                    HeaderValue::from_static("trailers"),
                ),
            ],
            body: Bytes::new(),
            unique_query_key: false,
        },
    )
    .await;

    // 15. Live SIGHUP Swap Under Load
    #[cfg(unix)]
    {
        let should_run = args
            .filter
            .as_ref()
            .is_none_or(|f| "15. live sighup swap under load".contains(f));
        if should_run {
            let (hup_tx, mut hup_rx) = watch::channel(false);
            let cfg_p = bench_cfg.clone();
            let ec = exact_cert.clone();
            let ek = exact_key.clone();
            let wc = wild_cert.clone();
            let wk = wild_key.clone();
            let sr = static_root.clone();
            let cm = args.cluster_mode.clone();
            let ru = args.redis_url.clone();
            let hup_task = tokio::spawn(async move {
                let mut flip = false;
                let mut tick = tokio::time::interval(Duration::from_millis(500));
                loop {
                    tokio::select! {
                        _ = hup_rx.changed() => break,
                        _ = tick.tick() => {
                            let tmp_cfg = cfg_p.with_extension("yaml.tmp");
                            let (p1, p2) = if flip { (up1_port, up2_port) } else { (up2_port, up1_port) };
                            flip = !flip;
                            write_main_config(&tmp_cfg, tls_port, gw_port, &ec, &ek, &wc, &wk, p1, p2, ws_up_port, &sr, &cm, &ru);
                            let _ = std::fs::rename(&tmp_cfg, &cfg_p);
                            let _ = Command::new("kill")
                                .args(["-HUP", &axle_pid.to_string()])
                                .status();
                        }
                    }
                }
            });
            run_bench(
                &args,
                BenchSpec::h1(
                    "15. Live SIGHUP Swap Under Load",
                    200,
                    gw_addr,
                    "/bench/noop",
                ),
            )
            .await;
            let _ = hup_tx.send(true);
            let _ = hup_task.await;
        }
    }

    // 16 & 17. Native HTTP/3 (QUIC) GET + POST PassThrough
    run_bench(
        &args,
        BenchSpec {
            label: "16. HTTP/3 (QUIC) GET PassThrough".into(),
            expected_status: 200,
            addr: tls_addr,
            proto: BenchProto::Http3 {
                sni: "api.example.com".into(),
            },
            method: Method::GET,
            path: "/bench/noop".into(),
            authority: "api.example.com".into(),
            headers: Vec::new(),
            body: Bytes::new(),
            unique_query_key: false,
        },
    )
    .await;
    run_bench(
        &args,
        BenchSpec {
            label: "17. HTTP/3 (QUIC) POST PassThrough".into(),
            expected_status: 200,
            addr: tls_addr,
            proto: BenchProto::Http3 {
                sni: "api.example.com".into(),
            },
            method: Method::POST,
            path: "/bench/noop".into(),
            authority: "api.example.com".into(),
            headers: vec![(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            body: Bytes::from_static(br#"{"event":"h3-bench","id":42}"#),
            unique_query_key: false,
        },
    )
    .await;

    let main_rss_mib = read_rss_mib(axle_pid);
    let metrics_snap = http_get_text(gw_addr, "/__metrics", None)
        .await
        .map(|(_, t)| t)
        .unwrap_or_default();

    // 18. High-Route Table (250 hosts x 2 prefixes = 500 routes)
    let mut hr_note = String::new();
    let total_routes = args.high_route_hosts * 2;
    let hr_label = format!("18. High-Route Table ({total_routes} routes)");
    if args
        .filter
        .as_ref()
        .is_none_or(|f| hr_label.to_ascii_lowercase().contains(f))
    {
        let high_routes_port = pick_free_tcp_port(&mut used_ports);
        let hr_cfg = tmp_dir.join("axle-high-routes.yaml");
        let mut lines = vec![
            "version: 1".to_string(),
            "name: axle-high-routes".to_string(),
            "server:".to_string(),
            format!("  listen: \"127.0.0.1:{high_routes_port}\""),
            "  timeout: \"5s\"".to_string(),
            "  pool_max_idle_per_host: 256".to_string(),
            "  tcp_nodelay: true".to_string(),
            "  access_log: false".to_string(),
            "logging:".to_string(),
            "  level: \"warn\"".to_string(),
            "endpoints:".to_string(),
        ];
        for i in 0..args.high_route_hosts {
            let h = format!("svc-{i:03}.bench.local");
            for p in ["/api", "/v2"] {
                lines.push(format!("  - hosts: [\"{h}\"]"));
                lines.push(format!("    path: \"{p}\""));
                lines.push("    path_type: \"prefix\"".to_string());
                lines.push("    method: \"ANY\"".to_string());
                lines.push("    output_encoding: \"no-op\"".to_string());
                lines.push("    backends:".to_string());
                lines.push(format!("      - hosts: [\"http://127.0.0.1:{up1_port}\"]"));
                lines.push("        url_pattern: \"/ping\"".to_string());
            }
        }
        std::fs::write(&hr_cfg, lines.join("\n") + "\n").unwrap();
        let t_boot = Instant::now();
        let hr_child = Command::new(&axle_bin)
            .args(["run", "-c", hr_cfg.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn high-routes axle");
        let hr_pid = hr_child.id();
        guards.push(hr_child);
        let hr_addr: SocketAddr = format!("127.0.0.1:{high_routes_port}").parse().unwrap();
        assert!(
            wait_for_ready(hr_addr, "/__health", Duration::from_secs(5)).await,
            "High-route Axle did not become ready"
        );
        let boot_ms = t_boot.elapsed().as_secs_f64() * 1000.0;
        let last_host = format!("svc-{:03}.bench.local", args.high_route_hosts - 1);
        run_bench(
            &args,
            BenchSpec::h1(&hr_label, 200, hr_addr, "/v2/items").header("host", &last_host),
        )
        .await;
        let hr_rss = read_rss_mib(hr_pid);
        hr_note = format!(
            "==> High-Route Table ({total_routes} routes): boot={boot_ms:.1}ms | RSS={hr_rss:.2} MiB"
        );
        guards.kill_pid(hr_pid);
    }

    // 19. Live K8s WATCH Swap (`axle kube`)
    let mut kube_note = String::new();
    let has_kube = Command::new(&axle_bin)
        .args(["help", "kube"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if has_kube
        && args
            .filter
            .as_ref()
            .is_none_or(|f| "19. live k8s watch swap (kube)".contains(f))
    {
        let (k8s_stop_tx, k8s_stop_rx) = watch::channel(false);
        let (k8s_api_addr, k8s_swaps) = spawn_mock_k8s_api(up1_port, up2_port, k8s_stop_rx).await;
        let kube_gw_port = pick_free_tcp_port(&mut used_ports);
        let kubeconfig = tmp_dir.join("kubeconfig.yaml");
        std::fs::write(
            &kubeconfig,
            format!(
                "apiVersion: v1\nkind: Config\ncurrent-context: bench\nclusters:\n  - name: bench\n    cluster:\n      server: \"http://{k8s_api_addr}\"\ncontexts:\n  - name: bench\n    context:\n      cluster: bench\n      user: bench\nusers:\n  - name: bench\n    user:\n      token: \"bench-token\"\n"
            ),
        )
        .unwrap();
        let kube_child = Command::new(&axle_bin)
            .args([
                "kube",
                "--mode=gateway",
                "--allow-loopback-endpoints",
                &format!("--kubeconfig={}", kubeconfig.display()),
                &format!("--listen=127.0.0.1:{kube_gw_port}"),
                "--no-leader-election",
                "--log-level=warn",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn axle kube");
        let kube_pid = kube_child.id();
        guards.push(kube_child);
        let kube_addr: SocketAddr = format!("127.0.0.1:{kube_gw_port}").parse().unwrap();
        assert!(
            wait_for_ready(kube_addr, "/__ready", Duration::from_secs(5)).await,
            "axle kube did not become ready"
        );
        let before = k8s_swaps.load(Ordering::Relaxed);
        run_bench(
            &args,
            BenchSpec::h1("19. Live K8s WATCH Swap (kube)", 200, kube_addr, "/ping")
                .header("host", "k8s.example.com"),
        )
        .await;
        let after = k8s_swaps.load(Ordering::Relaxed);
        let rss = read_rss_mib(kube_pid);
        kube_note = format!(
            "==> Live K8s Controller (axle kube): {} live EndpointSlice WATCH swaps | RSS: {rss:.2} MiB",
            after.saturating_sub(before)
        );
        let _ = k8s_stop_tx.send(true);
        guards.kill_pid(kube_pid);
    }

    // 20-27. Pangolin DMZ Edge Mode (`axle pangolin`) including CrowdSec LAPI/AppSec + Access Log
    let mut pg_note = String::new();
    let has_pangolin = Command::new(&axle_bin)
        .args(["help", "pangolin"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let pg_labels = [
        "20. pangolin traefik passthrough",
        "21. pangolin badger sso auth",
        "22. pangolin pathops+sticky",
        "23. pangolin per-host mtls h2",
        "24. pangolin raw l4 tcp proxy",
        "25. pangolin crowdsec lapi (cache)",
        "26. pangolin crowdsec lapi+appsec",
        "27. pangolin poller swap + log",
    ];
    let want_pangolin = has_pangolin
        && args
            .filter
            .as_ref()
            .is_none_or(|f| pg_labels.iter().any(|l| l.contains(f)));

    if want_pangolin {
        let pg_dir = tmp_dir.join("pangolin");
        std::fs::create_dir_all(pg_dir.join("acme")).unwrap();
        let (srv_cert, srv_key, ca_pem, client_chain, client_key) = generate_mtls_certs(&pg_dir);
        let pg_dyn_yml = pg_dir.join("dynamic_config.yml");
        let pg_access_log = pg_dir.join("access.log");
        std::fs::write(
            &pg_dyn_yml,
            format!(
                "http:\n  middlewares:\n    badger:\n      plugin:\n        badger:\n          disableForwardAuth: true\n          disableDefaultCFIPs: true\n  routers:\n    dash-next:\n      entryPoints: [web, websecure]\n      rule: \"Host(`dash.example.com`) && !PathPrefix(`/api/v1`)\"\n      middlewares: [badger]\n      service: next-service\n  services:\n    next-service:\n      loadBalancer:\n        servers:\n          - url: \"http://127.0.0.1:{up1_port}\"\n"
            ),
        )
        .unwrap();

        let (pg_stop_tx, pg_stop_rx) = watch::channel(false);
        let pg_http_port = pick_free_tcp_port(&mut used_ports);
        let pg_tls_port = pick_free_tcp_udp_port(&mut used_ports);
        let pg_admin_port = pick_free_tcp_port(&mut used_ports);
        let pg_tcp_port = pick_free_tcp_port(&mut used_ports);
        let lapi_addr = spawn_fast_ok_server(b"null", pg_stop_rx.clone()).await;
        let appsec_addr = spawn_fast_ok_server(b"{}", pg_stop_rx.clone()).await;
        let pg_swap_enabled = Arc::new(AtomicBool::new(false));
        let (pg_api_addr, pg_swaps) = spawn_mock_pangolin_api(
            up1_port,
            up2_port,
            pg_tcp_port,
            ca_pem,
            lapi_addr,
            appsec_addr,
            Arc::clone(&pg_swap_enabled),
            pg_stop_rx,
        )
        .await;

        let pg_child = Command::new(&axle_bin)
            .args([
                "pangolin",
                &format!("--endpoint=http://{pg_api_addr}/api/v1/traefik-config"),
                &format!("--api-base-url=http://127.0.0.1:{up1_port}/api/v1"),
                "--poll-interval=300ms",
                &format!("--dynamic-config={}", pg_dyn_yml.display()),
                &format!("--admin-listen=127.0.0.1:{pg_admin_port}"),
                &format!("--listen=127.0.0.1:{pg_tls_port}"),
                &format!("--http-listen=127.0.0.1:{pg_http_port}"),
                &format!("--static-cert={}", srv_cert.display()),
                &format!("--static-key={}", srv_key.display()),
                &format!("--access-log-file={}", pg_access_log.display()),
                "--http3",
                "--acme-disable",
                &format!("--acme-storage={}", pg_dir.join("acme").display()),
                "--disable-default-cf-ips",
                "--l4-bind-ip=127.0.0.1",
                "--log-level=warn",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn axle pangolin");
        let pg_pid = pg_child.id();
        guards.push(pg_child);

        let pg_admin_addr: SocketAddr = format!("127.0.0.1:{pg_admin_port}").parse().unwrap();
        let pg_http_addr: SocketAddr = format!("127.0.0.1:{pg_http_port}").parse().unwrap();
        let pg_tls_addr: SocketAddr = format!("127.0.0.1:{pg_tls_port}").parse().unwrap();
        let pg_tcp_addr: SocketAddr = format!("127.0.0.1:{pg_tcp_port}").parse().unwrap();

        assert!(
            wait_for_ready(pg_admin_addr, "/__ready", Duration::from_secs(6)).await,
            "axle pangolin did not become ready"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;

        let sticky_cookie = http_get_header(
            pg_http_addr,
            "/legacy/items/42",
            "t1.wild.example.com",
            "set-cookie",
        )
        .await
        .and_then(|s| s.split(';').next().map(str::to_string))
        .unwrap_or_else(|| "p_sticky=0".to_string());

        run_bench(
            &args,
            BenchSpec::h1(
                "20. Pangolin Traefik PassThrough",
                200,
                pg_http_addr,
                "/ping",
            )
            .header("host", "app.example.com"),
        )
        .await;
        run_bench(
            &args,
            BenchSpec::h1("21. Pangolin Badger SSO Auth", 200, pg_http_addr, "/ping")
                .header("host", "sso.example.com")
                .header("cookie", "app=1; p_session_token=bench-tok"),
        )
        .await;
        run_bench(
            &args,
            BenchSpec::h1(
                "22. Pangolin PathOps+Sticky",
                200,
                pg_http_addr,
                "/legacy/items/42",
            )
            .header("host", "t1.wild.example.com")
            .header("cookie", &sticky_cookie),
        )
        .await;

        let mtls_tls =
            build_tls_client_config(vec![b"h2".to_vec()], Some((client_chain, client_key)));
        run_bench(
            &args,
            BenchSpec {
                label: "23. Pangolin Per-Host mTLS H2".into(),
                expected_status: 200,
                addr: pg_tls_addr,
                proto: BenchProto::HttpsH2 {
                    sni: "mtls.example.com".into(),
                    tls: mtls_tls,
                },
                method: Method::GET,
                path: "/ping".into(),
                authority: "mtls.example.com".into(),
                headers: Vec::new(),
                body: Bytes::new(),
                unique_query_key: false,
            },
        )
        .await;

        run_bench(
            &args,
            BenchSpec::h1("24. Pangolin Raw L4 TCP Proxy", 200, pg_tcp_addr, "/ping"),
        )
        .await;

        // Warm up LAPI cache for 127.0.0.1 so scenario 25 measures the steady-state cached hot path
        let _ = http_get_text(pg_http_addr, "/ping", Some("cs.example.com")).await;
        run_bench(
            &args,
            BenchSpec::h1(
                "25. Pangolin CrowdSec LAPI (cache)",
                200,
                pg_http_addr,
                "/ping",
            )
            .header("host", "cs.example.com"),
        )
        .await;

        run_bench(
            &args,
            BenchSpec::h1(
                "26. Pangolin CrowdSec LAPI+AppSec",
                200,
                pg_http_addr,
                "/ping",
            )
            .method(Method::POST)
            .header("host", "waf.example.com")
            .header("content-type", "application/json")
            .body(br#"{"user":"alice","action":"ping"}"#),
        )
        .await;

        pg_swap_enabled.store(true, Ordering::Relaxed);
        let sw_before = pg_swaps.load(Ordering::Relaxed);
        run_bench(
            &args,
            BenchSpec::h1("27. Pangolin Poller Swap + Log", 200, pg_http_addr, "/ping")
                .header("host", "swap.example.com"),
        )
        .await;
        pg_swap_enabled.store(false, Ordering::Relaxed);
        let sw_after = pg_swaps.load(Ordering::Relaxed);

        let pg_rss = read_rss_mib(pg_pid);
        let dropped_line = http_get_text(pg_admin_addr, "/__metrics", None)
            .await
            .and_then(|(_, m)| {
                m.lines()
                    .find(|l| l.starts_with("axle_access_log_dropped_total "))
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "axle_access_log_dropped_total n/a".to_string());
        let log_bytes = std::fs::metadata(&pg_access_log)
            .map(|m| m.len())
            .unwrap_or(0);
        pg_note = format!(
            "==> Live Pangolin Edge (axle pangolin): {} live poller swaps | RSS: {pg_rss:.2} MiB | access.log: {:.2} MiB ({dropped_line})",
            sw_after.saturating_sub(sw_before),
            log_bytes as f64 / (1024.0 * 1024.0),
        );
        let _ = pg_stop_tx.send(true);
        guards.kill_pid(pg_pid);
    }

    // 28. WebSocket over HTTP/2 (RFC 8441 Extended CONNECT -> HTTP/1.1 upstream echo)
    run_bench(
        &args,
        BenchSpec {
            label: "28. WebSocket over HTTP/2 (RFC 8441)".into(),
            expected_status: 200,
            addr: tls_addr,
            proto: BenchProto::HttpsH2Ws {
                sni: "app.example.com".into(),
                tls: Arc::clone(&h2_tls),
            },
            method: Method::CONNECT,
            path: "/bench/ws".into(),
            authority: "app.example.com".into(),
            headers: Vec::new(),
            body: Bytes::new(),
            unique_query_key: false,
        },
    )
    .await;
    let _ = ws_stop_tx.send(true);

    // 29. Static File / SPA (~4KB JS, in-memory cache + memoized gzip)
    let static_etag = {
        let stream = TcpStream::connect(gw_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("/bench/static/assets/app.js")
            .header(HOST, "127.0.0.1")
            .header("accept-encoding", "gzip")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let et = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("\"0\"")
            .to_string();
        let _ = resp.into_body().collect().await;
        et
    };
    run_bench(
        &args,
        BenchSpec::h1(
            "29. Static SPA (~4KB JS, gzip)",
            200,
            gw_addr,
            "/bench/static/assets/app.js",
        )
        .header("accept-encoding", "gzip"),
    )
    .await;

    // 30. Static File Conditional 304 Not Modified (If-None-Match fast path)
    run_bench(
        &args,
        BenchSpec::h1(
            "30. Static SPA Conditional (304)",
            304,
            gw_addr,
            "/bench/static/assets/app.js",
        )
        .header("accept-encoding", "gzip")
        .header("if-none-match", &static_etag),
    )
    .await;

    println!("==================================================================================================");
    println!("==> Main Gateway RSS: {main_rss_mib:.2} MiB");
    if !hr_note.is_empty() {
        println!("{hr_note}");
    }
    if !kube_note.is_empty() {
        println!("{kube_note}");
    }
    if !pg_note.is_empty() {
        println!("{pg_note}");
    }
    if !metrics_snap.is_empty() {
        println!("==> Key Metrics Snapshot:");
        for line in metrics_snap.lines() {
            if line.starts_with("axle_http_requests_total")
                || line.starts_with("axle_http_responses_total")
                || line.starts_with("axle_backend_requests_total")
                || line.starts_with("axle_backend_errors_total")
                || line.starts_with("axle_cache_requests_total")
            {
                println!("    {line}");
            }
        }
    }
    let _ = (COOKIE, AtomicU64::new(0));
}
