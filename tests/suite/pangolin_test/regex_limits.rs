//! Requests and connections whose routing takes too much work must be rejected: which router they
//! belong to is unknown, so none of the others may handle them.

use super::*;
use axle::config::HttpsRedirectConfig;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Follows about 4,000 alternatives at every character.
const HEAVY: &str = "(?:a{1000}){4}b";

/// Counts the requests of a backend that answers with `ok`.
async fn spawn_counting_backend() -> (Value, Arc<AtomicUsize>, watch::Sender<bool>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    let (addr, stop) = spawn_http_mock(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        async { Response::new(full_body("ok")) }
    })
    .await;
    let servers = json!([{ "url": format!("http://{addr}") }]);
    let service = json!({ "loadBalancer": { "servers": servers } });
    (service, hits, stop)
}

fn translate(
    server: ServerConfig,
    config: Value,
) -> axle::pangolin::translator::TranslatedPangolin {
    let opts = TranslatorOptions {
        server,
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: "http://127.0.0.1:1".into(),
        insecure_skip_verify: false,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let config: TraefikDynamicConfig = serde_json::from_value(config).unwrap();
    translate_pangolin_configs(&config, &Default::default(), &opts)
}

/// Serve `config`, with TLS if there is a certificate.
async fn serve(
    server: ServerConfig,
    config: Value,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> (SocketAddr, watch::Sender<bool>) {
    let (addr, stop, _) = serve_with_metrics(server, config, tls).await;
    (addr, stop)
}

async fn serve_with_metrics(
    server: ServerConfig,
    config: Value,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> (SocketAddr, watch::Sender<bool>, Arc<axle::metrics::Metrics>) {
    let tr = translate(server, config);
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
    let metrics = Arc::clone(&state.metrics);
    let state = Arc::new(ArcSwap::from_pointee(state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, mut stopped) = watch::channel(false);
    let stopped = async move {
        let _ = stopped.changed().await;
    };
    tokio::spawn(async move {
        let _ = match tls {
            Some(tls) => {
                let tls = Arc::new(ArcSwap::from_pointee(Some(tls)));
                serve_with_listener_and_tls_holder(listener, state, tls, stopped).await
            }
            None => serve_with_listener(listener, state, None, stopped).await,
        };
    });
    (addr, stop, metrics)
}

async fn send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> reqwest::Response {
    let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut request = client
        .build()
        .unwrap()
        .request(method, format!("http://{addr}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.send().await.unwrap()
}

fn router(rule: &str, middlewares: &[&str]) -> Value {
    json!({ "rule": rule, "service": "s", "entryPoints": ["web"], "middlewares": middlewares })
}

#[tokio::test]
async fn no_other_http_router_is_used_after_the_limit() {
    let (service, hits, _stop_backend) = spawn_counting_backend().await;
    let host = "Host(`r.example.com`)";
    let cors = json!({ "headers": { "accessControlAllowOriginList": ["https://ok.example"] } });
    let config = json!({ "http": {
        "middlewares": { "cors": cors, "deny": { "ipAllowList": { "sourceRange": ["192.0.2.1"] } } },
        "routers": {
            "path": router(&format!("{host} && PathRegexp(`{HEAVY}`)"), &["deny"]),
            "header": router(&format!("{host} && HeaderRegexp(`X-Big`, `{HEAVY}`)"), &["deny"]),
            "lower": router(host, &["cors"]),
            "any": router("PathPrefix(`/`)", &["cors"])
        },
        "services": { "s": service }
    } });
    let (addr, _stop) = serve(ServerConfig::default(), config, None).await;
    let long = "a".repeat(30_000);
    let origin = ("origin", "https://ok.example");
    let preflight = [
        ("host", "r.example.com"),
        origin,
        ("access-control-request-method", "GET"),
    ];
    for (method, path, headers, status) in [
        ("GET", format!("/{long}"), &preflight[..2], 414),
        (
            "GET",
            "/".to_string(),
            &[preflight[0], ("x-big", &long)][..],
            431,
        ),
        ("OPTIONS", format!("/{long}"), &preflight[..], 414),
        ("OPTIONS", format!("/{long}"), &preflight[..1], 414),
    ] {
        let resp = send(addr, method, &path, headers).await;
        assert_eq!(resp.status(), status, "{method}");
        let allowed = resp.headers().get("access-control-allow-origin");
        assert_eq!(allowed, None, "the policy of another router");
        let body = resp.text().await.unwrap();
        assert!(body.contains("too much work"), "{body}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let resp = send(addr, "GET", "/aaa", &preflight[..2]).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["access-control-allow-origin"], origin.1);
    let resp = send(addr, "OPTIONS", "/aaa", &preflight).await;
    assert_eq!(resp.status(), 204);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// `count` routers that do not match, each with a simple regex.
fn simple_routers(
    count: usize,
    matcher: impl Fn(usize) -> String,
) -> serde_json::Map<String, Value> {
    let rule = |i| format!("Host(`r.example.com`) && {}", matcher(i));
    (0..count)
        .map(|i| (format!("simple{i}"), router(&rule(i), &[])))
        .collect()
}

/// A router that is tried after all others.
fn last_router(rule: &str) -> Value {
    let mut last = router(rule, &[]);
    last["priority"] = json!(1);
    last
}

#[tokio::test]
async fn the_status_names_the_part_of_the_request_that_used_up_the_limit() {
    let (service, _hits, _stop_backend) = spawn_counting_backend().await;
    let path = format!("/{}", "a".repeat(8000));
    // All simple ones together take twice as many steps as the heavy one, but none of its share.
    let by_path = |i| format!("PathRegexp(`x{i}!`)");
    let by_header = |i| format!("HeaderRegexp(`X-Big`, `x{i}!`)");
    let heavy_path = format!("PathRegexp(`{HEAVY}`)");
    let heavy_header = format!("HeaderRegexp(`X-Big`, `{HEAVY}`)");
    for (mut routers, heavy, status) in [
        (simple_routers(400, by_path), heavy_header, 431),
        (simple_routers(400, by_header), heavy_path, 414),
    ] {
        let rule = format!("Host(`r.example.com`) && {heavy}");
        routers.insert("heavy".into(), last_router(&rule));
        let config = json!({ "http": { "routers": routers, "services": { "s": service } } });
        let (addr, _stop) = serve(ServerConfig::default(), config, None).await;
        let headers = [("host", "r.example.com"), ("x-big", &path[1..])];
        let resp = send(addr, "GET", &path, &headers).await;
        assert_eq!(resp.status(), status);
    }
}

#[tokio::test]
async fn both_searches_for_the_route_of_a_preflight_share_the_limit() {
    let (service, hits, _stop_backend) = spawn_counting_backend().await;
    // More than half of what one request may take.
    let mut routers = simple_routers(900, |i| format!("PathRegexp(`x{i}!`)"));
    routers.insert("last".into(), last_router("Host(`r.example.com`)"));
    let config = json!({ "http": { "routers": routers, "services": { "s": service } } });
    let (addr, _stop) = serve(ServerConfig::default(), config, None).await;
    let path = format!("/{}", "a".repeat(8191));
    let headers = [
        ("host", "r.example.com"),
        ("origin", "https://ok.example"),
        ("access-control-request-method", "GET"),
    ];
    assert_eq!(send(addr, "GET", &path, &headers).await.status(), 200);
    assert_eq!(send(addr, "OPTIONS", "/a", &headers).await.status(), 200);
    assert_eq!(send(addr, "OPTIONS", &path, &headers).await.status(), 414);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_request_with_an_origin_that_no_router_matches_is_not_found() {
    let (service, hits, _stop_backend) = spawn_counting_backend().await;
    let cors = json!({ "headers": { "accessControlAllowOriginList": ["https://ok.example"] } });
    let config = json!({ "http": {
        "middlewares": { "cors": cors },
        "routers": { "r": router("Host(`r.example.com`) && Path(`/a`)", &["cors"]) },
        "services": { "s": service }
    } });
    let (addr, _stop) = serve(ServerConfig::default(), config, None).await;
    for (host, path, status) in [
        ("other.example.com", "/a", 404),
        ("r.example.com", "/b", 404),
        ("r.example.com", "/a", 200),
    ] {
        let headers = [("host", host), ("origin", "https://ok.example")];
        let resp = send(addr, "GET", path, &headers).await;
        assert_eq!(resp.status(), status);
        let allowed = resp.headers().get("access-control-allow-origin");
        assert_eq!(allowed.is_some(), status == 200, "{host}{path}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn many_routers_with_simple_regexes_stay_within_the_limit() {
    let (service, hits, _stop_backend) = spawn_counting_backend().await;
    let host = "Host(`r.example.com`)";
    let mut routers = serde_json::Map::new();
    for i in 0..500 {
        let rule = format!("{host} && PathRegexp(`/admin{i}`)");
        routers.insert(format!("path{i}"), router(&rule, &[]));
    }
    for i in 0..300 {
        let rule = format!("{host} && HeaderRegexp(`Cookie`, `(^|; )lang{i}=(de|fr)(;|$)`)");
        routers.insert(format!("header{i}"), router(&rule, &[]));
    }
    routers.insert("last".into(), router(host, &[]));
    let config = json!({ "http": { "routers": routers, "services": { "s": service } } });
    let (addr, _stop) = serve(ServerConfig::default(), config, None).await;
    let path = format!("/{}", "users/42/".repeat(910));
    let cookie = "sid=0123456789; theme=dark; ".repeat(146);
    let headers = [("host", "r.example.com"), ("cookie", cookie.as_str())];
    assert_eq!(send(addr, "GET", &path, &headers).await.status(), 200);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn origins_that_take_too_much_work_are_not_allowed() {
    let (service, _hits, _stop_backend) = spawn_counting_backend().await;
    let origins = json!([HEAVY, "^https://[a-z.]*ok\\.example$"]);
    let config = json!({ "http": {
        "middlewares": { "cors": { "headers": { "accessControlAllowOriginListRegex": origins } } },
        "routers": { "r": router("PathPrefix(`/`)", &["cors"]) },
        "services": { "s": service }
    } });
    let (addr, _stop) = serve(ServerConfig::default(), config, None).await;
    for (origin, is_allowed) in [
        ("https://a.ok.example".to_string(), true),
        (format!("https://{}.ok.example", "a".repeat(20_000)), false),
    ] {
        let resp = send(addr, "GET", "/", &[("origin", &origin)]).await;
        assert_eq!(resp.status(), 200);
        let allowed = resp.headers().get("access-control-allow-origin");
        assert_eq!(allowed.is_some(), is_allowed);
    }
}

/// `matcher` with a regex, repeated until 250 characters of a host name are too much for it.
fn heavy_for_hosts(matcher: &str) -> String {
    vec![format!("{matcher}(`(?:[a-z.]?){{1000}}!`)"); 40].join(" || ")
}

fn long_host() -> String {
    format!("{}example.com", "aaaaaaaaa.".repeat(23))
}

#[tokio::test]
async fn https_redirects_of_unknown_hosts_differ_from_those_that_take_too_much_work() {
    let (service, _hits, _stop_backend) = spawn_counting_backend().await;
    let redirect: HttpsRedirectConfig = serde_json::from_value(json!({})).unwrap();
    let server = ServerConfig {
        https_redirect: Some(redirect),
        ..Default::default()
    };
    let config = json!({ "http": {
        "routers": {
            "heavy": router(&heavy_for_hosts("HostRegexp"), &[]),
            "known": router("Host(`r.example.com`)", &[])
        },
        "services": { "s": service }
    } });
    let (addr, _stop) = serve(server, config, None).await;
    for (host, status) in [
        ("r.example.com", 308),
        ("other.example.com", 404),
        (&long_host(), 414),
    ] {
        let resp = send(addr, "GET", "/", &[("host", host)]).await;
        assert_eq!(resp.status(), status, "{host}");
    }
}

const ERRORS: &str = "axle_l4_errors_total{protocol=\"tcp\"}";
const ONE_ERROR: &str = "axle_l4_errors_total{protocol=\"tcp\"} 1\n";

/// Backends and certificates for TLS connections to `r.example.com` and [`long_host`]. A router with
/// heavy regexes comes before one that takes everything.
async fn tcp_routers(entry_point: &str) -> (Value, String, String, watch::Sender<bool>) {
    let names = vec!["r.example.com".to_string(), long_host()];
    let pair = rcgen::generate_simple_self_signed(names).unwrap();
    let (cert, key) = (pair.cert.pem(), pair.signing_key.serialize_pem());
    let (backend, stop) = spawn_tls_echo_backend(&cert, &key, "lower").await;
    let router = |rule: &str| {
        json!({
            "rule": rule,
            "service": "s",
            "entryPoints": [entry_point],
            "tls": { "passthrough": true }
        })
    };
    let config = json!({ "tcp": {
        "routers": {
            "heavy": router(&heavy_for_hosts("HostSNIRegexp")),
            "lower": router("HostSNIRegexp(`example`)")
        },
        "services": { "s": { "loadBalancer": { "servers": [{ "address": backend.to_string() }] } } }
    } });
    (config, cert, key, stop)
}

/// What the backend answers through a TLS connection with this SNI, `None` without a connection.
async fn tls_echo(addr: SocketAddr, cert: &str, sni: &str) -> Option<String> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let connector = build_tls_connector_trusting_pem(cert);
    let handshake = tokio::time::timeout(Duration::from_secs(30), connector.connect(name, tcp));
    let mut tls = handshake.await.unwrap().ok()?;
    tls.write_all(b"hello").await.unwrap();
    let mut answer = String::new();
    let _ = tls.read_to_string(&mut answer).await;
    Some(answer)
}

#[tokio::test]
async fn no_other_tcp_router_is_used_after_the_limit() {
    let port = find_free_tcp_port();
    let (config, cert, _key, _stop_backend) = tcp_routers(&format!("tcp-{port}")).await;
    let tr = translate(ServerConfig::default(), config);
    let metrics = Arc::new(axle::metrics::Metrics::new());
    let context = axle::proxy::l4::tcp::L4RuntimeContext::with_metrics(Arc::clone(&metrics));
    let localhost = [127, 0, 0, 1].into();
    let l4 = axle::proxy::l4::L4Manager::with_workers_and_context(localhost, 1, context);
    l4.reconcile(&tr.l4_state);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..200 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let known = tls_echo(addr, &cert, "r.example.com").await;
    assert_eq!(known.as_deref(), Some("lower:hello"));
    let errors = || {
        let text = metrics.render_prometheus();
        let line = text.lines().find(|line| line.starts_with(ERRORS));
        line.map_or(0, |line| {
            line[ERRORS.len()..].trim().parse::<u64>().unwrap()
        })
    };
    let before = errors();
    assert_eq!(tls_echo(addr, &cert, &long_host()).await, None);
    assert_eq!(errors(), before + 1);
    tokio::task::spawn_blocking(move || l4.shutdown_all())
        .await
        .unwrap();
}

#[tokio::test]
async fn no_other_https_passthrough_router_is_used_after_the_limit() {
    let (config, cert, key, _stop_backend) = tcp_routers("websecure").await;
    // Would also accept the connection if none of the TCP routers did.
    let tls = build_tls_acceptor_for_pem(&cert, &key);
    let (addr, _stop, metrics) =
        serve_with_metrics(ServerConfig::default(), config, Some(tls)).await;
    let known = tls_echo(addr, &cert, "r.example.com").await;
    assert_eq!(known.as_deref(), Some("lower:hello"));
    assert!(!metrics.render_prometheus().contains(ONE_ERROR));
    assert_eq!(tls_echo(addr, &cert, &long_host()).await, None);
    assert!(metrics.render_prometheus().contains(ONE_ERROR));
}

#[tokio::test]
async fn forward_auth_fails_closed_if_header_names_take_too_much_work() {
    let long = "a".repeat(30_000);
    let name = long.clone();
    let (auth, _stop_auth) = spawn_http_mock(move |req| {
        let is_long = req.uri().path() == "/long";
        let name = if is_long {
            name.clone()
        } else {
            "x-extra".into()
        };
        async move {
            Response::builder()
                .header(name, "1")
                .header("x-user", "alice")
                .body(full_body(""))
                .unwrap()
        }
    })
    .await;
    let (service, hits, _stop_backend) = spawn_counting_backend().await;
    let auth = |path: &str| {
        json!({ "forwardAuth": {
            "address": format!("http://{auth}{path}"),
            "authResponseHeadersRegex": format!("^x-user$|{HEAVY}")
        } })
    };
    let config = json!({ "http": {
        "middlewares": { "short": auth("/short"), "long": auth("/long") },
        "routers": {
            "short": router("PathPrefix(`/short`)", &["short"]),
            "long": router("PathPrefix(`/long`)", &["long"])
        },
        "services": { "s": service }
    } });
    let (addr, _stop) = serve(ServerConfig::default(), config, None).await;
    let spoofed = [(long.as_str(), "1"), ("x-user", "admin")];
    for (path, headers, status) in [
        ("/long", &[][..], 502),
        ("/short", &spoofed[..], 431),
        ("/short", &spoofed[1..], 200),
    ] {
        let resp = send(addr, "GET", path, headers).await;
        assert_eq!(resp.status(), status, "{path}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
