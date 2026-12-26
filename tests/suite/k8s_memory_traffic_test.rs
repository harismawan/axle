//! What requests can make `axle kube` occupy, when a user of one namespace has the routes, the backends
//! and the clients. The namespace has the default limits.

use crate::common::build_insecure_tls_connector;
use crate::k8s_memory_test::{annotate, ca_bundle_from, certificate, each, free_port, marker};
use crate::k8s_memory_test::{service, slice, text_of, Axle, Kind, Objects, DEFAULT, FULL_SIZE};
use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinSet;
use tokio::time::Instant;

/// What one namespace may take of the memory limit of the manifest, whose rest is reserve.
const MAX_MIB: f64 = 512.0;

/// Requests that a backend has read completely, and that ask it to `wait` for an answer.
#[derive(Clone, Default)]
struct Waiting(Arc<AtomicUsize>);

impl Waiting {
    fn count(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }

    async fn reach(&self, count: usize) -> Result<(), String> {
        for _ in 0..6000 {
            if self.count() >= count {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(format!("only {} of {count} requests wait", self.count()))
    }
}

/// A backend that answers with `len` bytes.
async fn backend(len: usize, waiting: Waiting, connections: &mut JoinSet<()>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n") + &"a".repeat(len);
    let answer: Arc<str> = answer.into();
    connections.spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_zero_linger();
            connections.spawn(serve(stream, Arc::clone(&answer), waiting.clone()));
        }
    });
    port
}

async fn serve(mut stream: TcpStream, answer: Arc<str>, waiting: Waiting) -> Option<()> {
    let mut buffer = vec![0; 16 * 1024];
    let mut head = Vec::new();
    loop {
        let end = loop {
            let end = head.windows(4).position(|w| w == b"\r\n\r\n");
            if let Some(end) = end {
                break end + 4;
            }
            let read = stream.read(&mut buffer).await.ok().filter(|n| *n > 0)?;
            head.extend_from_slice(&buffer[..read]);
        };
        let text = String::from_utf8_lossy(&head[..end]).to_ascii_lowercase();
        let length = text.lines().find_map(|l| l.strip_prefix("content-length:"));
        let length: usize = length.map_or(0, |l| l.trim().parse().unwrap());
        let mut left = (end + length).checked_sub(head.len())?;
        while left > 0 {
            let read = stream.read(&mut buffer).await.ok().filter(|n| *n > 0)?;
            left = left.saturating_sub(read);
        }
        if text.lines().next()?.contains("wait") {
            waiting.0.fetch_add(1, Ordering::AcqRel);
            while stream.read(&mut buffer).await.ok()? > 0 {}
            return None;
        }
        stream.write_all(answer.as_bytes()).await.ok()?;
        head.clear();
    }
}

/// Run `traffic` against the objects, which can use the Service `web` for a backend that answers with
/// `len` bytes. Returns the peak of the memory in MiB, before and after it.
async fn run<F: Future<Output = Result<(), String>>>(
    name: &str,
    len: usize,
    objects: impl FnOnce(u16) -> Objects,
    min_routes: usize,
    traffic: impl FnOnce(Arc<Axle>, u16, Waiting) -> F,
) -> [f64; 2] {
    run_with(&[], name, len, objects, min_routes, traffic).await
}

/// The same with more flags for `axle kube`.
async fn run_with<F: Future<Output = Result<(), String>>>(
    flags: &[String],
    name: &str,
    len: usize,
    objects: impl FnOnce(u16) -> Objects,
    min_routes: usize,
    traffic: impl FnOnce(Arc<Axle>, u16, Waiting) -> F,
) -> [f64; 2] {
    let _slot = FULL_SIZE.acquire().await.unwrap();
    let start = Instant::now();
    let mut connections = JoinSet::new();
    let waiting = Waiting::default();
    let port = backend(len, waiting.clone(), &mut connections).await;
    let mut objects = objects(port);
    let addresses = slice("evil", "web", &["127.0.0.1".into()], port);
    objects.push((Kind::Service, text_of(&service("evil", "web"))));
    objects.push((Kind::EndpointSlice, text_of(&addresses)));
    let axle = Axle::start(DEFAULT, objects, |command| {
        command.arg("--trusted-proxies=127.0.0.1/32").args(flags);
        command.env("TOKIO_WORKER_THREADS", "16");
    });
    let axle = Arc::new(axle.await.unwrap());
    let loaded = start.elapsed();
    assert!(loaded < Duration::from_secs(20), "{name}: {loaded:.0?}");
    let routes = axle.routes().await.unwrap();
    assert!(routes >= min_routes, "{name}: only {routes} routes");
    let before = axle.peak().unwrap();
    let result = traffic(Arc::clone(&axle), port, waiting).await;
    let peak = axle.peak().unwrap();
    let time = start.elapsed();
    println!("{peak:.0} MiB ({before:.0} before)  {name} ({time:.0?}) {result:?}");
    result.unwrap();
    [before, peak]
}

/// An Ingress for `{name}.org` with these paths.
fn ingress(name: &str, paths: &[String]) -> Value {
    let mut ingress = Kind::Ingress.object(0, paths.len());
    ingress["metadata"]["name"] = json!(name);
    ingress["spec"]["rules"][0]["host"] = json!(format!("{name}.org"));
    each(&mut ingress, "/spec/rules/0/http/paths", |i, path| {
        path["path"] = json!(paths[i]);
        path["backend"]["service"]["name"] = json!("web");
    });
    annotate(&mut ingress, "axle.io/timeout", "3600s".into());
    ingress
}

fn request(host: &str, path: &str, client: usize) -> String {
    let ip = std::net::Ipv4Addr::from(0x0a00_0001 + client as u32);
    format!("GET {path} HTTP/1.1\r\nhost: {host}.org\r\nx-forwarded-for: {ip}\r\n\r\n")
}

/// Send requests over a few connections, and wait for all answers.
async fn expect(port: u16, status: u16, requests: Vec<String>) -> Result<(), String> {
    const CONNECTIONS: usize = 8;
    let mut running = JoinSet::new();
    let requests = Arc::new(requests);
    for connection in 0..CONNECTIONS {
        let requests = Arc::clone(&requests);
        running.spawn(async move {
            let stream = TcpStream::connect(("127.0.0.1", port)).await;
            let mut stream = BufReader::new(stream.map_err(|e| e.to_string())?);
            let own = requests.iter().skip(connection).step_by(CONNECTIONS);
            let own: Vec<&str> = own.map(String::as_str).collect();
            for batch in own.chunks(100) {
                let sent = stream.get_mut().write_all(batch.concat().as_bytes()).await;
                sent.map_err(|e| e.to_string())?;
                for _ in batch {
                    let answer = read_answer(&mut stream).await.ok_or("closed")?;
                    if answer != status {
                        return Err(format!("{answer} instead of {status}"));
                    }
                }
            }
            Ok(())
        });
    }
    while let Some(result) = running.join_next().await {
        result.unwrap()?;
    }
    Ok(())
}

/// The status of the next answer.
async fn read_answer(stream: &mut BufReader<TcpStream>) -> Option<u16> {
    let (mut status, mut length) = (None, 0);
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let line = line.trim_end().to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix("http/1.1 ") {
            status = rest.get(..3)?.parse().ok();
        }
        if let Some(rest) = line.strip_prefix("content-length:") {
            length = rest.trim().parse().ok()?;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    status
}

/// As many clients as a namespace may have, again and again for other routes, whose limits have recovered
/// each time.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn clients_of_rate_limits_do_not_add_up() {
    const ROUNDS: usize = 12;
    const ROUTES: usize = 5000;
    const PER_INGRESS: usize = 100;
    let path = |route: usize| format!("/{}/{}", route % PER_INGRESS, "x".repeat(900));
    let objects = (0..ROUTES / PER_INGRESS).map(|i| {
        let paths: Vec<String> = (0..PER_INGRESS).map(path).collect();
        let mut ingress = ingress(&format!("i{i}"), &paths);
        annotate(&mut ingress, "axle.io/rate-limit-rps", "1".into());
        annotate(&mut ingress, "axle.io/rate-limit-burst", "1".into());
        (Kind::Ingress, text_of(&ingress))
    });
    let traffic = |axle: Arc<Axle>, _, _| async move {
        for round in 0..ROUNDS {
            let start = Instant::now();
            let routes = (round..ROUTES).step_by(ROUNDS);
            let clients = 230;
            let requests = routes.flat_map(|route| {
                let host = format!("i{}", route / PER_INGRESS);
                (0..clients).map(move |client| request(&host, &path(route), client))
            });
            expect(axle.http_port, 200, requests.collect()).await?;
            tokio::time::sleep_until(start + Duration::from_secs(14)).await;
        }
        Ok(())
    };
    let [before, peak] = run("clients", 1, |_| objects.collect(), ROUTES, traffic).await;
    // A table with 100,000 clients.
    assert!(peak - before <= 20.0);
}

/// Replace an Ingress `count` times, with answered requests of `clients` to each version, and one that
/// waits for an answer. Returns what each of these takes, in KiB.
async fn waiting_over_versions(
    name: &str,
    count: usize,
    clients: usize,
    objects: impl FnOnce(u16) -> Objects,
    change: impl Fn(usize, u16, &mut Value) -> Option<(Kind, Value)>,
) -> f64 {
    let traffic = |axle: Arc<Axle>, port, waiting: Waiting| async move {
        let mut connections = Vec::new();
        for version in 0..count {
            let path = format!("/{version}");
            let mut ingress = ingress("v", std::slice::from_ref(&path));
            if let Some((kind, object)) = change(version, port, &mut ingress) {
                axle.apply(kind, &object);
            }
            axle.apply(Kind::Ingress, &ingress);
            let deadline = Instant::now() + Duration::from_secs(30);
            // Until then the path gets a `404`.
            while let Err(reason) = expect(axle.http_port, 200, vec![request("v", &path, 0)]).await
            {
                if Instant::now() > deadline {
                    return Err(format!("version {version}: {reason}"));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let answered = (1..clients).map(|client| request("v", &path, client));
            if clients > 1 {
                // Until those of the last version are forgotten, which has just been replaced.
                tokio::time::sleep(Duration::from_secs(14)).await;
            }
            expect(axle.http_port, 200, answered.collect()).await?;
            let wait = request("v", &format!("{path}/wait"), clients + 1);
            connections.push(axle.send(wait.as_bytes()).await?);
            waiting.reach(version + 1).await?;
        }
        Ok(())
    };
    let [before, peak] = run(name, 1, objects, 1, traffic).await;
    let each = (peak - before) * 1024.0 / count as f64;
    println!("{each:.0} KiB each  {name}");
    each
}

/// A CA for all Services of a route changes, while a request to each version waits for a backend that does
/// not answer. Returns what each version takes, in KiB.
async fn waiting_over_cas(services: usize) -> f64 {
    const VERSIONS: usize = 24;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Waiting::default();
    let count = accepted.clone();
    let mut servers = JoinSet::new();
    servers.spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_zero_linger();
            open.push(stream);
            count.0.fetch_add(1, Ordering::AcqRel);
        }
    });

    let object = |kind: Kind, name: String| {
        let mut object = kind.object(0, 1);
        object["metadata"]["name"] = json!(name);
        object
    };
    let changing = |version: usize| {
        let mut ca = object(Kind::ConfigMap, "changing".into());
        ca["data"]["ca.crt"] = json!(ca_bundle_from(version, 100));
        ca
    };
    let mut objects = vec![(Kind::ConfigMap, text_of(&changing(0)))];
    let mut backends = Vec::new();
    for i in 0..services {
        let name = format!("s{i}");
        let mut ca = object(Kind::ConfigMap, name.clone());
        ca["data"]["ca.crt"] = json!(ca_bundle_from(3 * i, 100));
        let mut policy = object(Kind::BackendTlsPolicy, name.clone());
        policy["spec"]["targetRefs"][0]["name"] = json!(name);
        // Another list for each Service.
        let reference = |name: &str| json!({ "group": "", "kind": "ConfigMap", "name": name });
        policy["spec"]["validation"]["caCertificateRefs"] =
            json!([reference("changing"), reference(&name)]);
        let addresses = slice("evil", &name, &["127.0.0.1".into()], port);
        objects.extend([
            (Kind::ConfigMap, text_of(&ca)),
            (Kind::BackendTlsPolicy, text_of(&policy)),
            (Kind::Service, text_of(&service("evil", &name))),
            (Kind::EndpointSlice, text_of(&addresses)),
        ]);
        backends.push(json!({ "name": name, "port": 80 }));
    }
    let mut route = object(Kind::HttpRoute, "route".into());
    let rule = &mut route["spec"]["rules"][0];
    rule["backendRefs"] = json!(backends);
    rule["timeouts"] = json!({ "request": "0s", "backendRequest": "0s" });
    objects.push((Kind::HttpRoute, text_of(&route)));

    let axle = Axle::start(DEFAULT, objects, |command| {
        command
            .env("MIMALLOC_PURGE_DELAY", "0")
            .env("MIMALLOC_ARENA_EAGER_COMMIT", "0")
            .env("MIMALLOC_ABANDONED_PAGE_PURGE", "1")
            .env("TOKIO_WORKER_THREADS", "2");
    });
    let axle = axle.await.unwrap();
    let mut open = Vec::new();
    let mut before = 0.0;
    for version in 1..=VERSIONS {
        axle.apply(Kind::ConfigMap, &changing(version));
        // The kinds are read independently, so the one that shows the version has to be later.
        tokio::time::sleep(Duration::from_millis(100)).await;
        axle.apply(Kind::HttpRoute, &marker(version as u64 + 1));
        axle.observe(version as u64 + 1).await.unwrap();
        let path = "GET /0 HTTP/1.1\r\nhost: r0.org\r\n\r\n";
        open.push(axle.send(path.as_bytes()).await.unwrap());
        accepted.reach(version).await.unwrap();
        if version == 4 || version == VERSIONS {
            // Until the allocator has given back what is free.
            let mut now = f64::MAX;
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let last = std::mem::replace(&mut now, axle.memory("RssAnon:").unwrap());
                if now > last - 0.2 {
                    break;
                }
            }
            if version == VERSIONS {
                let each = (now - before) * 1024.0 / (VERSIONS - 4) as f64;
                println!("{each:.0} KiB each  {services} Services");
                return each;
            }
            before = now;
        }
    }
    unreachable!()
}

/// Small enough to run always.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_requests_keep_only_the_cas_that_they_use() {
    // With all clients of the 64 Services it is over 3000 KiB. It takes about 150, but up to 500 were measured
    // on a busy machine.
    const MAX_KIB: f64 = 1000.0;
    for services in [1, 64] {
        let mut each = f64::MAX;
        for _ in 0..3 {
            // What the allocator does not give back on a busy machine only adds to it.
            each = each.min(waiting_over_cas(services).await);
            if each <= MAX_KIB {
                break;
            }
        }
        assert!(each <= MAX_KIB, "{services} Services: {each}");
    }
}

/// About as many as one Ingress may have.
fn origins(version: usize) -> String {
    let origins = (0..700).map(|i| format!("{i:03}"));
    let origins: Vec<String> = [format!("v{version}")].into_iter().chain(origins).collect();
    origins.join(",")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn waiting_requests_share_settings_that_did_not_change() {
    let each = waiting_over_versions(
        "same settings",
        200,
        1,
        |_| Vec::new(),
        |version, _, ingress| {
            annotate(ingress, "axle.io/cors-allow-origins", origins(0));
            let rps = format!("{}", 1000 + version);
            annotate(ingress, "axle.io/rate-limit-rps", rps);
            None
        },
    )
    .await;
    assert!(each <= 150.0, "{each}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn waiting_requests_keep_little_of_settings_that_change() {
    let each = waiting_over_versions(
        "other settings",
        200,
        1,
        |_| Vec::new(),
        |version, _, ingress| {
            let origins = origins(version);
            annotate(ingress, "axle.io/cors-allow-origins", origins);
            None
        },
    )
    .await;
    assert!(each <= 200.0, "{each}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn waiting_requests_keep_little_of_addresses_that_change() {
    // The first in the order of addresses is the one that answers.
    let slice_of = |i: usize, version: usize, port| {
        let address = |j: usize| format!("127.{}.{}.{}", 1 + i, j / 250, 1 + j % 250);
        let mut addresses: Vec<String> = (0..998).map(address).collect();
        addresses.push(format!(
            "127.{}.200.{}",
            100 + version / 250,
            1 + version % 250
        ));
        addresses.push("127.0.0.1".into());
        let mut slice = slice("evil", "many", &addresses, port);
        slice["metadata"]["name"] = json!(format!("many{i}"));
        (Kind::EndpointSlice, slice)
    };
    let objects = |port| {
        let slices = (0..50).map(|i| slice_of(i, 0, port));
        let service = [(Kind::Service, service("evil", "many"))];
        let objects = slices.chain(service);
        objects.map(|(kind, o)| (kind, text_of(&o))).collect()
    };
    let each = waiting_over_versions(
        "other addresses",
        200,
        1,
        objects,
        |version, port, ingress| {
            // Only the request that waits, as each route starts with the first address.
            let paths = ingress.pointer_mut("/spec/rules/0/http/paths").unwrap();
            let mut waiting = paths[0].clone();
            waiting["path"] = json!(format!("/{version}/wait"));
            waiting["backend"]["service"]["name"] = json!("many");
            paths.as_array_mut().unwrap().push(waiting);
            Some(slice_of(0, version, port))
        },
    )
    .await;
    assert!(each <= 400.0, "{each}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn waiting_requests_keep_no_clients_of_rate_limits() {
    let each = waiting_over_versions(
        "other rate limits",
        12,
        99_000,
        |_| Vec::new(),
        |version, _, ingress| {
            annotate(
                ingress,
                "axle.io/rate-limit-rps",
                format!("{}", version + 1),
            );
            annotate(ingress, "axle.io/rate-limit-burst", "1".into());
            None
        },
    )
    .await;
    assert!(each <= 2048.0, "{each}");
}

/// How much `count` waiting requests take, in KiB for each.
async fn each_takes(
    name: &str,
    count: usize,
    len: usize,
    objects: Objects,
    make: impl Fn(usize) -> Vec<u8>,
    is_answered: bool,
) -> f64 {
    let traffic = |axle: Arc<Axle>, _, waiting: Waiting| {
        async move {
            let mut connections = Vec::new();
            for i in 0..count {
                // Hardly anything is left in the buffers of the system.
                let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
                let _ = socket.set_recv_buffer_size(4096);
                let address = ([127, 0, 0, 1], axle.http_port).into();
                let mut stream = socket.connect(address).await.map_err(|e| e.to_string())?;
                let sent = stream.write_all(&make(i)).await;
                sent.map_err(|e| e.to_string())?;
                connections.push(stream);
            }
            if is_answered {
                for stream in &connections {
                    stream.readable().await.map_err(|e| e.to_string())?;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            } else {
                waiting.reach(count).await?;
            }
            Ok(())
        }
    };
    let [before, peak] = run(name, len, |_| objects, 1, traffic).await;
    assert!(peak <= MAX_MIB, "{name}: {peak:.0} MiB");
    let each = (peak - before) * 1024.0 / count as f64;
    println!("{each:.0} KiB each  {name}");
    each
}

fn one_ingress(annotations: &[(&str, &str)]) -> Objects {
    let mut ingress = ingress("w", &["/".into()]);
    for (key, value) in annotations {
        annotate(&mut ingress, key, value.to_string());
    }
    vec![(Kind::Ingress, text_of(&ingress))]
}

fn with_body(host: &str, bytes: usize) -> Vec<u8> {
    let head =
        format!("POST /wait HTTP/1.1\r\nhost: {host}.org\r\ncontent-length: {bytes}\r\n\r\n");
    [head.into_bytes(), vec![b'b'; bytes]].concat()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn small_requests() {
    let make = |i| request("w", "/wait", i).into_bytes();
    let each = each_takes("small requests", 1000, 1, one_ingress(&[]), make, false).await;
    assert!(each <= 90.0, "{each}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn bodies_for_retries() {
    let objects = one_ingress(&[("axle.io/retries", "3")]);
    let make = |_| with_body("w", 64 * 1024).to_vec();
    // Only of methods that can be repeated.
    let make = |i| {
        String::from_utf8(make(i))
            .unwrap()
            .replacen("POST", "PUT", 1)
            .into_bytes()
    };
    let each = each_takes("bodies for retries", 1000, 1, objects, make, false).await;
    assert!(each <= 300.0, "{each}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn bodies_for_mirrors() {
    let mut route = Kind::HttpRoute.object(0, 1);
    route["spec"]["hostnames"] = json!(["w.org"]);
    let backend = json!({ "name": "web", "port": 80 });
    let mirror = json!({ "type": "RequestMirror", "requestMirror": { "backendRef": backend } });
    route["spec"]["rules"] = json!([{ "backendRefs": [backend], "filters": [mirror],
        "timeouts": { "request": "3600s" } }]);
    let objects = vec![(Kind::HttpRoute, text_of(&route))];
    let make = |_| with_body("w", 1024 * 1024);
    each_takes("bodies for mirrors", 1000, 1, objects, make, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_of_a_request_are_limited() {
    let traffic = |axle: Arc<Axle>, _, _| async move {
        for (kib, status) in [(120, 200), (260, 431)] {
            let headers = (0..kib / 10).map(|i| format!("x-{i}: {}\r\n", "v".repeat(10 * 1024)));
            let headers: String = headers.collect();
            let request = format!("GET / HTTP/1.1\r\nhost: w.org\r\n{headers}\r\n");
            expect(axle.http_port, status, vec![request]).await?;
        }
        Ok(())
    };
    run("limited headers", 1, |_| one_ingress(&[]), 1, traffic).await;
}

/// Beyond 128 KiB, headers only pass if enough of them arrives at once, so a client may have to try again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn large_headers() {
    const COUNT: usize = 300;
    let headers = (0..40).map(|i| format!("a{i}: {}\r\n", "v".repeat(6000)));
    let headers: String = headers.collect();
    let request = format!("GET /wait HTTP/1.1\r\nhost: w.org\r\n{headers}\r\n");
    let traffic = |axle: Arc<Axle>, _, waiting: Waiting| async move {
        let (mut connections, mut refused) = (Vec::new(), 0);
        while connections.len() < COUNT {
            if refused > 100 * COUNT {
                return Err(format!("only {} requests wait", connections.len()));
            }
            let Ok(stream) = axle.send(request.as_bytes()).await else {
                refused += 1;
                continue;
            };
            let arrived = waiting.reach(connections.len() + 1);
            tokio::select! {
                arrived = arrived => arrived?,
                _ = stream.readable() => {
                    refused += 1;
                    continue;
                }
            }
            connections.push(stream);
        }
        println!("{refused} requests with large headers were refused");
        Ok(())
    };
    let objects = |_| one_ingress(&[]);
    let [before, peak] = run("large headers", 1, objects, 1, traffic).await;
    let each = (peak - before) * 1024.0 / COUNT as f64;
    println!("{each:.0} KiB each  large headers");
    assert!(each <= 1024.0, "{each}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn slow_readers() {
    let make = |i| request("w", "/", i).into_bytes();
    let each = each_takes(
        "slow readers",
        1000,
        256 * 1024,
        one_ingress(&[]),
        make,
        true,
    )
    .await;
    assert!(each <= 300.0, "{each}");
}

/// Only one list of addresses fits, and each of a thousand routes asks for another one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn refused_lists_of_addresses_take_little_time() {
    let ports = |port: u16| {
        let port = |i| json!({ "name": format!("p{i}"), "port": 1 + i, "targetPort": port });
        (0..1000).map(port).collect::<Vec<Value>>()
    };
    let slices = (0..100).map(|i| {
        let address = |j: usize| format!("10.{i}.{}.{}", j / 250, 1 + j % 250);
        let addresses: Vec<String> = (0..1000).map(address).collect();
        let mut slice = slice("evil", "many", &addresses, 80);
        slice["metadata"]["name"] = json!(format!("many{i}"));
        slice["ports"] = json!(ports(80));
        (Kind::EndpointSlice, text_of(&slice))
    });
    let mut many = service("evil", "many");
    many["spec"]["ports"] = json!(ports(80));
    let paths: Vec<String> = (0..1000).map(|i| format!("/{i}")).collect();
    let mut ingress = ingress("many", &paths);
    each(&mut ingress, "/spec/rules/0/http/paths", |i, path| {
        path["backend"]["service"] = json!({ "name": "many", "port": { "number": 1 + i } });
    });
    let own = [
        (Kind::Service, text_of(&many)),
        (Kind::Ingress, text_of(&ingress)),
    ];
    let objects = slices.chain(own).collect();
    let traffic = |_, _, _| async { Ok(()) };
    run("refused lists", 1, |_| objects, 1000, traffic).await;
}

/// Requests of `w.org` go to a Service of its own with this address and protocol.
fn one_ingress_to(port: u16, protocol: &str) -> Objects {
    let mut ingress = ingress("w", &["/".into()]);
    annotate(&mut ingress, "axle.io/backend-protocol", protocol.into());
    each(&mut ingress, "/spec/rules/0/http/paths", |_, path| {
        path["backend"]["service"]["name"] = json!("own");
    });
    ingress["spec"]["tls"] = json!([{ "hosts": ["w.org"], "secretName": "cert" }]);
    let mut secret = Kind::Secret.object(0, 1);
    secret["metadata"]["name"] = json!("cert");
    secret["data"] = certificate(&["w.org".into()], 1)["data"].take();
    vec![
        (Kind::Ingress, text_of(&ingress)),
        (Kind::Secret, text_of(&secret)),
        (Kind::Service, text_of(&service("evil", "own"))),
        (
            Kind::EndpointSlice,
            text_of(&slice("evil", "own", &["127.0.0.1".into()], port)),
        ),
    ]
}

/// Accepts connections, and never reads from them.
async fn deaf_backend(connections: &mut JoinSet<()>) -> (u16, Arc<AtomicUsize>) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let listener = socket.listen(1024).unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    connections.spawn(async move {
        let mut kept = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            let _ = stream.set_zero_linger();
            count.fetch_add(1, Ordering::AcqRel);
            kept.push(stream);
        }
    });
    (port, accepted)
}

/// Until the memory does not grow any more.
async fn settle(axle: &Axle) -> Result<(), String> {
    let mut last = 0.0;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let peak = axle.peak()?;
        if peak <= last {
            return Ok(());
        }
        last = peak;
    }
}

/// An HTTP/2 connection to `axle` with uploads of 4 MiB, of which nobody reads anything.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn uploads_over_http2() {
    const CLIENTS: usize = 200;
    let mut backends = JoinSet::new();
    let (port, accepted) = deaf_backend(&mut backends).await;
    let traffic = |axle: Arc<Axle>, _, _| async move {
        let body = Bytes::from(vec![b'a'; 4 * 1024 * 1024]);
        let mut clients = JoinSet::new();
        for _ in 0..CLIENTS {
            let stream = TcpStream::connect(("127.0.0.1", axle.http_port)).await;
            let stream = TokioIo::new(stream.map_err(|e| e.to_string())?);
            let client = http2::handshake(TokioExecutor::new(), stream).await;
            let (mut requests, connection) = client.map_err(|e| e.to_string())?;
            clients.spawn(async move {
                let _ = connection.await;
            });
            let body = body.clone();
            clients.spawn(async move {
                let request = http::Request::post("http://w.org/").body(Full::new(body));
                let _ = requests.send_request(request.unwrap()).await;
            });
        }
        settle(&axle).await?;
        let accepted = accepted.load(Ordering::Acquire);
        (accepted >= CLIENTS)
            .then_some(())
            .ok_or(format!("only {accepted} uploads"))
    };
    let objects = |_| one_ingress_to(port, "http");
    let [before, peak] = run("HTTP/2 uploads", 1, objects, 1, traffic).await;
    let each = (peak - before) * 1024.0 / CLIENTS as f64;
    println!("{each:.0} KiB each  HTTP/2 uploads");
    assert!(each <= 2048.0, "{each}");
}

/// Large answers of an h2c backend, which the clients do not read.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn answers_over_http2() {
    const CLIENTS: usize = 200;
    // Few of them share a connection to a backend.
    let addresses: Vec<String> = (1..=100).map(|i| format!("127.0.0.{i}")).collect();
    let body = Bytes::from(vec![b'a'; 4 * 1024 * 1024]);
    let mut backends = JoinSet::new();
    let connections = Arc::new(AtomicUsize::new(0));
    let mut port = 0;
    for address in &addresses {
        let listener = TcpListener::bind((address.as_str(), port)).await.unwrap();
        port = listener.local_addr().unwrap().port();
        let (body, count) = (body.clone(), Arc::clone(&connections));
        backends.spawn(async move {
            let mut connections = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::AcqRel);
                let body = body.clone();
                let service = service_fn(move |_| {
                    let answer = http::Response::new(Full::new(body.clone()));
                    async { Ok::<_, std::convert::Infallible>(answer) }
                });
                let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                connections.spawn(async move {
                    let _ = builder
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
    }
    let traffic = |axle: Arc<Axle>, _, _| async move {
        let mut clients = Vec::new();
        for i in 0..CLIENTS {
            let socket = TcpSocket::new_v4().map_err(|e| e.to_string())?;
            let _ = socket.set_recv_buffer_size(4096);
            let address = ([127, 0, 0, 1], axle.http_port).into();
            let mut stream = socket.connect(address).await.map_err(|e| e.to_string())?;
            let sent = stream.write_all(request("w", "/", i).as_bytes()).await;
            sent.map_err(|e| e.to_string())?;
            stream.readable().await.map_err(|e| e.to_string())?;
            clients.push(stream);
        }
        settle(&axle).await
    };
    let objects = |_| {
        let mut objects = one_ingress_to(port, "h2c");
        let own = slice("evil", "own", &addresses, port);
        objects.last_mut().unwrap().1 = text_of(&own);
        objects
    };
    let [before, peak] = run("HTTP/2 answers", 1, objects, 1, traffic).await;
    let each = (peak - before) * 1024.0 / CLIENTS as f64;
    let connections = connections.load(Ordering::Acquire);
    println!("{each:.0} KiB each  HTTP/2 answers over {connections} connections");
    assert!(connections >= 50 && each <= 1024.0, "{each}");
}

/// Eight uploads over each HTTP/3 connection, of which nobody reads anything.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes"]
async fn uploads_over_http3() {
    const CLIENTS: usize = 40;
    const UPLOADS: usize = 8;
    let mut backends = JoinSet::new();
    let (port, accepted) = deaf_backend(&mut backends).await;
    let https_port = free_port();
    let traffic = |axle: Arc<Axle>, _, _| async move {
        let mut tls = (**build_insecure_tls_connector().config()).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
        let body = Bytes::from(vec![b'a'; 4 * 1024 * 1024]);
        let mut clients = JoinSet::new();
        for _ in 0..CLIENTS {
            let address = ([127, 0, 0, 1], https_port).into();
            let connection = endpoint.connect(address, "w.org").unwrap().await;
            let connection = h3_quinn::Connection::new(connection.map_err(|e| e.to_string())?);
            let client = h3::client::new(connection)
                .await
                .map_err(|e| e.to_string())?;
            let (mut driver, requests) = client;
            clients.spawn(async move {
                std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            for _ in 0..UPLOADS {
                let (mut requests, body) = (requests.clone(), body.clone());
                clients.spawn(async move {
                    let request = http::Request::post("https://w.org/");
                    let request = request.header("content-length", body.len());
                    let stream = requests.send_request(request.body(()).unwrap()).await;
                    let mut stream = stream.unwrap();
                    let _ = stream.send_data(body).await;
                    std::future::pending::<()>().await;
                });
            }
        }
        settle(&axle).await?;
        // Some do not start before others are read.
        let accepted = accepted.load(Ordering::Acquire);
        (accepted >= 2 * CLIENTS)
            .then_some(())
            .ok_or(format!("only {accepted} uploads"))
    };
    let flags = [
        "--http3".to_string(),
        format!("--listen=127.0.0.1:{https_port}"),
    ];
    let objects = |_| one_ingress_to(port, "http");
    let [before, peak] = run_with(&flags, "HTTP/3 uploads", 1, objects, 1, traffic).await;
    let each = (peak - before) * 1024.0 / CLIENTS as f64;
    println!("{each:.0} KiB for each connection  HTTP/3 uploads");
    // The window of the connection, and what is read for each upload.
    assert!(each <= 7168.0, "{each}");
}
