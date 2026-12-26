use crate::common::{build_insecure_tls_connector, spawn_mock_server_addr as spawn_pod};
use arc_swap::ArcSwap;
use axle::k8s::client::{KubeClient, KubeClientConfig};
use axle::k8s::controller::spawn_kube_reconciler;
use axle::k8s::{KubeControllerConfig, KubeMode};
use axle::proxy::l7::GatewayState;
use axle::server::{serve_with_listener, serve_with_listener_and_tls_holder, TlsAcceptorHolder};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot, watch};

fn test_kube_client(base_url: String) -> KubeClient {
    KubeClient::from_config(KubeClientConfig {
        base_url,
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        insecure_skip_tls_verify: false,
        bearer_token: None,
        bearer_token_file: None,
    })
    .unwrap()
}

async fn spawn_http_gw_listener(
    state_holder: &Arc<ArcSwap<GatewayState>>,
) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let sh = Arc::clone(state_holder);
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, sh, None, async move {
            let _ = rx.await;
        })
        .await;
    });
    (addr, tx)
}

async fn spawn_tls_gw_listener(
    state_holder: &Arc<ArcSwap<GatewayState>>,
    tls_holder: &TlsAcceptorHolder,
) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let sh = Arc::clone(state_holder);
    let th = Arc::clone(tls_holder);
    tokio::spawn(async move {
        let _ = serve_with_listener_and_tls_holder(listener, sh, th, async move {
            let _ = rx.await;
        })
        .await;
    });
    (addr, tx)
}

type MockBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// In-memory mock Kubernetes API server supporting LIST, streaming NDJSON WATCH,
/// 404 for missing CRDs, Lease GET/POST/PUT, PATCH `/status` recording, and optional LIST gate.
struct MockKubeApi {
    lists: Mutex<HashMap<String, Value>>,
    leases: Mutex<HashMap<String, Value>>,
    status_patches: Mutex<Vec<(String, Value)>>,
    watch_tx: broadcast::Sender<(String, String)>,
    /// Holds back LIST requests for paths with this end.
    list_gate: Mutex<Option<(&'static str, watch::Receiver<bool>)>>,
    /// Path and `limit` of every LIST request.
    list_limits: Mutex<Vec<(String, usize)>>,
    /// Paths that there is no permission for.
    forbidden: Mutex<Vec<&'static str>>,
    /// Called before each write of a status with its path, and tells how long it takes, or why it fails.
    before_status: Mutex<Option<BeforeStatus>>,
    /// Only allows what these say, if there are any.
    roles: Mutex<Vec<Role>>,
}

/// The rules of a Role or ClusterRole that are bound to Axle.
struct Role {
    namespace: Option<String>,
    rules: Vec<Value>,
}

impl Role {
    /// Those of the manifests, as far as they are bound to the account of the controller.
    fn read(files: &[&str], change: impl Fn(String) -> String) -> Vec<Self> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy/k8s/controller");
        let texts = files
            .iter()
            .map(|file| std::fs::read_to_string(dir.join(file)).unwrap());
        let documents: Vec<Value> = texts
            .flat_map(|text| serde_saphyr::from_multiple::<Value>(&change(text)).unwrap())
            .collect();
        let account = json!({ "kind": "ServiceAccount", "name": "axle-controller", "namespace": "axle-system" });
        let is_bound = |role: &Value| {
            documents.iter().any(|binding| {
                binding["kind"] == format!("{}Binding", role["kind"].as_str().unwrap())
                    && binding["roleRef"]["kind"] == role["kind"]
                    && binding["roleRef"]["name"] == role["metadata"]["name"]
                    && binding["metadata"]["namespace"] == role["metadata"]["namespace"]
                    && binding["subjects"].as_array().unwrap().contains(&account)
            })
        };
        let roles = documents.iter().filter(|d| !d["rules"].is_null());
        roles
            .map(|role| {
                assert!(is_bound(role), "{role}");
                Self {
                    namespace: role["metadata"]["namespace"].as_str().map(str::to_string),
                    rules: role["rules"].as_array().unwrap().clone(),
                }
            })
            .collect()
    }

    fn allows(&self, method: &Method, path: &str, query: &str) -> bool {
        let (path, namespace) = split_namespace(path);
        if self.namespace.is_some() && self.namespace != namespace {
            return false;
        }
        let path = path.trim_start_matches('/');
        let (group, rest) = match path.strip_prefix("api/v1/") {
            Some(rest) => ("", rest),
            None => {
                let mut parts = path.strip_prefix("apis/").unwrap().splitn(3, '/');
                let group = parts.next().unwrap();
                (group, parts.nth(1).unwrap())
            }
        };
        let parts: Vec<&str> = rest.split('/').collect();
        let resource = match parts[..] {
            [resource, _, sub] => format!("{resource}/{sub}"),
            _ => parts[0].to_string(),
        };
        let selected = query
            .split('&')
            .find_map(|q| q.strip_prefix("fieldSelector=metadata.name%3D"));
        let name = parts.get(1).copied().or(selected);
        let verb = match (method.as_str(), parts.len()) {
            ("GET", 1) if query.contains("watch=true") => "watch",
            ("GET", 1) => "list",
            ("GET", _) => "get",
            ("POST", _) => "create",
            ("PUT", _) => "update",
            _ => "patch",
        };
        let has = |list: &Value, value: &str| list.as_array().unwrap().contains(&json!(value));
        self.rules.iter().any(|rule| {
            let names = &rule["resourceNames"];
            has(&rule["apiGroups"], group)
                && has(&rule["resources"], &resource)
                && has(&rule["verbs"], verb)
                && (names.is_null() || name.is_some_and(|name| has(names, name)))
        })
    }
}

type BeforeStatus = Arc<dyn Fn(&str) -> Result<Duration, StatusCode> + Send + Sync>;

/// The path of the list that an object is in, for all namespaces, with its namespace and the rest.
fn split_namespace(path: &str) -> (String, Option<String>) {
    match path.split_once("/namespaces/") {
        Some((group, rest)) if rest.contains('/') => {
            let (namespace, rest) = rest.split_once('/').unwrap();
            (format!("{group}/{rest}"), Some(namespace.to_string()))
        }
        _ => (path.to_string(), None),
    }
}

fn is_named(object: &Value, namespace: Option<&str>, name: &str) -> bool {
    let metadata = &object["metadata"];
    let is_in = |ns: &str| metadata["namespace"].as_str().unwrap_or("default") == ns;
    metadata["name"] == name && namespace.is_none_or(is_in)
}

impl MockKubeApi {
    fn new() -> Arc<Self> {
        let (watch_tx, _) = broadcast::channel(64);
        Arc::new(Self {
            lists: Mutex::new(HashMap::new()),
            leases: Mutex::new(HashMap::new()),
            status_patches: Mutex::new(Vec::new()),
            watch_tx,
            list_gate: Mutex::new(None),
            list_limits: Mutex::new(Vec::new()),
            forbidden: Mutex::new(Vec::new()),
            before_status: Mutex::new(None),
            roles: Mutex::new(Vec::new()),
        })
    }

    fn set_list_gate(&self, paths: &'static str, rx: watch::Receiver<bool>) {
        *self.list_gate.lock() = Some((paths, rx));
    }

    fn set_list(&self, path: &str, items: Vec<Value>, rv: &str) {
        self.lists.lock().insert(
            path.to_string(),
            json!({
                "metadata": { "resourceVersion": rv },
                "items": items
            }),
        );
    }

    /// Change the object with this name, which the controller is not told.
    fn change(&self, path: &str, name: &str, change: impl FnOnce(&mut Value)) {
        let mut lists = self.lists.lock();
        let items = lists.get_mut(path).unwrap()["items"].as_array_mut();
        let object = items.unwrap().iter_mut().find(|o| is_named(o, None, name));
        change(object.unwrap());
    }

    fn object(&self, path: &str, name: &str) -> Value {
        let mut object = Value::Null;
        self.change(path, name, |found| object = found.clone());
        object
    }

    /// Merge a status into its object, unless that has changed.
    fn write_status(&self, path: &str, body: &Value) -> StatusCode {
        let (path, namespace) = split_namespace(path.strip_suffix("/status").unwrap());
        let (path, name) = path.rsplit_once('/').unwrap();
        let mut lists = self.lists.lock();
        let items = lists.get_mut(path).and_then(|l| l["items"].as_array_mut());
        let mut items = items.into_iter().flatten();
        let Some(object) = items.find(|o| is_named(o, namespace.as_deref(), name)) else {
            return StatusCode::NOT_FOUND;
        };
        let version = object["metadata"]["resourceVersion"].take();
        let expected = &body["metadata"]["resourceVersion"];
        if !expected.is_null() && *expected != version {
            object["metadata"]["resourceVersion"] = version;
            return StatusCode::CONFLICT;
        }
        let version = version.as_str().map_or(0, |v| v.parse::<u64>().unwrap());
        object["metadata"]["resourceVersion"] = json!((version + 1).to_string());
        if !object["status"].is_object() {
            object["status"] = json!({});
        }
        for (field, value) in body["status"].as_object().unwrap() {
            object["status"][field] = value.clone();
        }
        StatusCode::OK
    }

    fn emit_watch(&self, path: &str, event: Value) {
        if let Some(list) = self.lists.lock().get_mut(path) {
            let object = &event["object"];
            let name = object["metadata"]["name"].as_str().unwrap_or("");
            let namespace = object["metadata"]["namespace"].as_str();
            let items = list["items"].as_array_mut().unwrap();
            let known = items.iter().position(|o| is_named(o, namespace, name));
            match (event["type"].as_str().unwrap(), known) {
                ("ADDED" | "MODIFIED", Some(index)) => items[index] = object.clone(),
                ("ADDED" | "MODIFIED", None) => items.push(object.clone()),
                ("DELETED", Some(index)) => drop(items.remove(index)),
                _ => {}
            }
        }
        let line = format!("{}\n", serde_json::to_string(&event).unwrap());
        let _ = self.watch_tx.send((path.to_string(), line));
    }

    fn status_patches(&self) -> Vec<(String, Value)> {
        self.status_patches.lock().clone()
    }

    async fn start(self: Arc<Self>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let api = Arc::clone(&self);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let api = Arc::clone(&api);
                        async move { Ok::<_, Infallible>(api.handle(req).await) }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });
        format!("http://{addr}")
    }

    /// The same over HTTP/2 like a real one, with a limit of requests at a time for each connection.
    async fn start_http2(self: Arc<Self>, max_streams: u32) -> String {
        let certificate = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let key = certificate.signing_key.serialize_der().into();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key);
        let server = rustls::ServerConfig::builder().with_no_client_auth();
        let mut server = server
            .with_single_cert(vec![certificate.cert.der().clone()], key)
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (api, acceptor) = (Arc::clone(&self), acceptor.clone());
                tokio::spawn(async move {
                    let io = TokioIo::new(acceptor.accept(stream).await.unwrap());
                    let service = service_fn(move |req| {
                        let api = Arc::clone(&api);
                        async move { Ok::<_, Infallible>(api.handle(req).await) }
                    });
                    let executor = hyper_util::rt::TokioExecutor::new();
                    let _ = hyper::server::conn::http2::Builder::new(executor)
                        .max_concurrent_streams(max_streams)
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
        format!("https://{addr}")
    }

    async fn handle(self: Arc<Self>, req: Request<Incoming>) -> Response<MockBody> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or("").to_string();

        let is_discovery = path.starts_with("/apis/") && path.split('/').count() <= 4;
        let is_allowed = {
            let roles = self.roles.lock();
            roles.is_empty() || roles.iter().any(|r| r.allows(&method, &path, &query))
        };
        if !is_discovery && !is_allowed {
            let message = format!("{method} {path}?{query} is forbidden");
            return json_resp(
                StatusCode::FORBIDDEN,
                json!({ "code": 403, "message": message }),
            );
        }

        // Status PATCH
        if method == Method::PATCH && path.ends_with("/status") {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let val: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
            let before = self.before_status.lock().clone();
            if let Some(before) = before {
                match before(&path) {
                    Ok(time) => tokio::time::sleep(time).await,
                    Err(status) => return json_resp(status, json!({ "message": "refused" })),
                }
            }
            let status = self.write_status(&path, &val);
            if status == StatusCode::OK {
                self.status_patches.lock().push((path, val));
            }
            return json_resp(status, json!({ "message": status.as_str() }));
        }

        // Lease CRUD (`coordination.k8s.io/v1`)
        if path.contains("/apis/coordination.k8s.io/v1/") {
            if method == Method::GET {
                if let Some(lease) = self.leases.lock().get(&path).cloned() {
                    return json_resp(StatusCode::OK, lease);
                }
                return json_resp(
                    StatusCode::NOT_FOUND,
                    json!({ "code": 404, "reason": "NotFound", "message": "lease not found" }),
                );
            }
            if method == Method::POST {
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let mut val: Value = serde_json::from_slice(&body).unwrap();
                let name = val["metadata"]["name"]
                    .as_str()
                    .unwrap_or("lease")
                    .to_string();
                val["metadata"]["resourceVersion"] = json!("1");
                let item_path = format!("{path}/{name}");
                let mut map = self.leases.lock();
                if map.contains_key(&item_path) {
                    return json_resp(
                        StatusCode::CONFLICT,
                        json!({ "code": 409, "reason": "AlreadyExists" }),
                    );
                }
                map.insert(item_path, val.clone());
                return json_resp(StatusCode::CREATED, val);
            }
            if method == Method::PUT {
                let body = req.into_body().collect().await.unwrap().to_bytes();
                let mut val: Value = serde_json::from_slice(&body).unwrap();
                val["metadata"]["resourceVersion"] = json!("2");
                self.leases.lock().insert(path, val.clone());
                return json_resp(StatusCode::OK, val);
            }
        }

        if self.forbidden.lock().contains(&path.as_str()) {
            let status = json!({ "code": 403, "reason": "Forbidden", "message": "forbidden" });
            return json_resp(StatusCode::FORBIDDEN, status);
        }

        // Streaming WATCH
        if method == Method::GET && query.contains("watch=true") {
            let rx = self.watch_tx.subscribe();
            let target_path = path.clone();
            let stream = futures_util::stream::unfold(
                (rx, target_path),
                |(mut rx, target_path)| async move {
                    loop {
                        match rx.recv().await {
                            Ok((ev_path, line)) if ev_path == target_path => {
                                return Some((
                                    Ok::<_, Infallible>(Frame::data(Bytes::from(line))),
                                    (rx, target_path),
                                ));
                            }
                            Ok(_) => continue,
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                },
            );
            return Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(StreamBody::new(stream).boxed())
                .unwrap();
        }

        // LIST
        if method == Method::GET {
            let gate = self.list_gate.lock().clone();
            if let Some((_, mut rx)) = gate.filter(|(paths, _)| path.ends_with(paths)) {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            }
            let param = |name: &str| {
                let value = query.split('&').find_map(|p| p.strip_prefix(name));
                value.and_then(|v| v.parse::<usize>().ok())
            };
            let limit = param("limit=").unwrap_or(usize::MAX);
            let start = param("continue=").unwrap_or(0);
            if let Some(name) = query.strip_prefix("fieldSelector=metadata.name%3D") {
                if !query.contains("limit=") {
                    let (list, namespace) = match self.lists.lock().contains_key(&path) {
                        true => (path, None),
                        false => split_namespace(&path),
                    };
                    let lists = self.lists.lock();
                    let items = lists.get(&list).and_then(|list| list["items"].as_array());
                    let mut items = items.into_iter().flatten();
                    let found = items.find(|o| is_named(o, namespace.as_deref(), name));
                    let items: Vec<&Value> = found.into_iter().collect();
                    return json_resp(StatusCode::OK, json!({ "metadata": {}, "items": items }));
                }
            }
            let page = self.lists.lock().get(&path).map(|list| {
                let items = list["items"].as_array().unwrap();
                let mut metadata = list["metadata"].clone();
                if items.len() - start > limit {
                    metadata["continue"] = json!((start + limit).to_string());
                }
                let page: Vec<&Value> = items.iter().skip(start).take(limit).collect();
                // The API server writes the metadata of built-in lists first.
                let items = serde_json::to_string(&page).unwrap();
                format!(r#"{{"kind":"List","metadata":{metadata},"items":{items}}}"#)
            });
            if let Some(page) = page {
                self.list_limits.lock().push((path, limit));
                return Response::new(Full::new(Bytes::from(page)).boxed());
            }
            return json_resp(
                StatusCode::NOT_FOUND,
                json!({ "code": 404, "reason": "NotFound", "message": "not found" }),
            );
        }

        json_resp(StatusCode::METHOD_NOT_ALLOWED, json!({}))
    }
}

fn json_resp(status: StatusCode, val: Value) -> Response<MockBody> {
    let bytes = serde_json::to_vec(&val).unwrap();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(bytes)).boxed())
        .unwrap()
}

#[allow(deprecated)]
#[tokio::test]
async fn k8s_ingress_end_to_end_sni_tls_live_endpointslice_update_and_status() {
    use rustls::pki_types::ServerName;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let pod_a = spawn_pod(|req| async move {
        let p = req.uri().path().to_string();
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(format!("pod-a:{p}"))))
            .unwrap()
    })
    .await;
    let pod_b = spawn_pod(|req| async move {
        let p = req.uri().path().to_string();
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(format!("pod-b:{p}"))))
            .unwrap()
    })
    .await;
    let pod_default = spawn_pod(|req| async move {
        let p = req.uri().path().to_string();
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(format!("default:{p}"))))
            .unwrap()
    })
    .await;

    let cert = rcgen::generate_simple_self_signed(vec!["app.local".into()]).unwrap();
    let cert_der = cert.cert.der().to_vec();
    let cert_b64 = B64.encode(cert.cert.pem().as_bytes());
    let key_b64 = B64.encode(cert.signing_key.serialize_pem().as_bytes());

    let api = MockKubeApi::new();
    api.set_list(
        "/apis/networking.k8s.io/v1/ingressclasses",
        vec![json!({
            "metadata": { "name": "axle" },
            "spec": { "controller": "axle.io/ingress-controller" }
        })],
        "10",
    );
    api.set_list(
        "/api/v1/services",
        vec![
            json!({
                "metadata": { "name": "api-svc", "namespace": "prod" },
                "spec": { "ports": [{ "name": "http", "port": 80, "targetPort": pod_a.port() }] }
            }),
            json!({
                "metadata": { "name": "fallback-svc", "namespace": "prod" },
                "spec": { "ports": [{ "name": "http", "port": 80, "targetPort": pod_default.port() }] }
            }),
        ],
        "10",
    );
    api.set_list(
        "/apis/discovery.k8s.io/v1/endpointslices",
        vec![
            json!({
                "metadata": {
                    "name": "api-svc-slice",
                    "namespace": "prod",
                    "labels": { "kubernetes.io/service-name": "api-svc" }
                },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "name": "http", "port": pod_a.port() }]
            }),
            json!({
                "metadata": {
                    "name": "fallback-svc-slice",
                    "namespace": "prod",
                    "labels": { "kubernetes.io/service-name": "fallback-svc" }
                },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "name": "http", "port": pod_default.port() }]
            }),
        ],
        "10",
    );
    api.set_list(
        "/api/v1/secrets",
        vec![json!({
            "metadata": { "name": "app-tls", "namespace": "prod" },
            "type": "kubernetes.io/tls",
            "data": { "tls.crt": cert_b64, "tls.key": key_b64 }
        })],
        "10",
    );
    api.set_list(
        "/apis/networking.k8s.io/v1/ingresses",
        vec![json!({
            "metadata": {
                "name": "demo-ing",
                "namespace": "prod",
                "annotations": {
                    "axle.io/strip-prefix": "/api"
                }
            },
            "spec": {
                "ingressClassName": "axle",
                "defaultBackend": {
                    "service": { "name": "fallback-svc", "port": { "number": 80 } }
                },
                "tls": [{ "hosts": ["app.local"], "secretName": "app-tls" }],
                "rules": [{
                    "host": "app.local",
                    "http": {
                        "paths": [{
                            "path": "/api",
                            "pathType": "Prefix",
                            "backend": {
                                "service": { "name": "api-svc", "port": { "number": 80 } }
                            }
                        }]
                    }
                }]
            }
        })],
        "10",
    );

    let api_url = Arc::clone(&api).start().await;
    let kube_client = KubeClient::from_config(KubeClientConfig {
        base_url: api_url,
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        insecure_skip_tls_verify: false,
        bearer_token: Some("test-token".into()),
        bearer_token_file: None,
    })
    .unwrap();

    let mut cfg = KubeControllerConfig {
        mode: KubeMode::Ingress,
        publish_address: Some("203.0.113.55".into()),
        leader_election: true,
        lease_namespace: "axle-system".into(),
        lease_name: "axle-test-leader".into(),
        holder_identity: "pod-leader-1".into(),
        reconcile_debounce: Duration::from_millis(20),
        allow_loopback_endpoints: true,
        ..Default::default()
    };
    cfg.server.http_listen = Some("127.0.0.1:0".into()); // enables TLS mode on primary listener

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(kube_client, cfg, stop_rx).unwrap();

    let (tls_addr, srv_tx) =
        spawn_tls_gw_listener(&handles.state_holder, &handles.tls_holder).await;

    // Wait until controller reconciles endpoints & TLS secret
    for _ in 0..80 {
        if handles.state_holder.load().metrics.is_ready()
            && !handles.state_holder.load().config.endpoints.is_empty()
            && !api.status_patches().is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !handles.state_holder.load().config.endpoints.is_empty(),
        "Ingress route should be reconciled"
    );

    // Verify SNI TLS handshake presents the K8s Secret cert for app.local
    let tcp = TcpStream::connect(tls_addr).await.unwrap();
    let tls = build_insecure_tls_connector()
        .connect(ServerName::try_from("app.local").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        cert_der.as_slice()
    );

    // Send HTTPS traffic via reqwest with custom SNI resolve -> routed to pod-a with strip-prefix
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("app.local", tls_addr)
        .build()
        .unwrap();
    let r1 = client
        .get(format!("https://app.local:{}/api/orders", tls_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.text().await.unwrap(), "pod-a:/orders");

    // Unmatched path hits Ingress defaultBackend (pod-default)
    let r_def = client
        .get(format!("https://app.local:{}/missing", tls_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r_def.status(), 200);
    assert_eq!(r_def.text().await.unwrap(), "default:/missing");

    // Emit live EndpointSlice WATCH MODIFIED event swapping pod-a -> pod-b
    api.emit_watch(
        "/apis/discovery.k8s.io/v1/endpointslices",
        json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {
                    "name": "api-svc-slice",
                    "namespace": "prod",
                    "resourceVersion": "11",
                    "labels": { "kubernetes.io/service-name": "api-svc" }
                },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "name": "http", "port": pod_b.port() }]
            }
        }),
    );

    // Wait for hot-swap to pod-b
    let mut saw_pod_b = false;
    for _ in 0..40 {
        let body = client
            .get(format!("https://app.local:{}/api/orders", tls_addr.port()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        if body == "pod-b:/orders" {
            saw_pod_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_pod_b,
        "live EndpointSlice watch update must hot-swap traffic to pod-b"
    );

    // Verify leader patched Ingress.status.loadBalancer.ingress
    let patches = api.status_patches();
    assert!(
        patches.iter().any(|(p, body)| {
            p == "/apis/networking.k8s.io/v1/namespaces/prod/ingresses/demo-ing/status"
                && body["status"]["loadBalancer"]["ingress"][0]["ip"] == "203.0.113.55"
        }),
        "expected Ingress status patch with publish_address, got: {patches:?}"
    );

    let _ = stop_tx.send(true);
    let _ = srv_tx.send(());
}

#[tokio::test]
async fn k8s_gateway_api_httproute_weights_filters_referencegrant_and_410_relist() {
    let pod_a = spawn_pod(|req| async move {
        let from_gw = req
            .headers()
            .get("x-from-gw")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let body = format!("svc-a:{}:{from_gw}", req.uri().path());
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;
    let pod_b = spawn_pod(|req| async move {
        let from_gw = req
            .headers()
            .get("x-from-gw")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let body = format!("svc-b:{}:{from_gw}", req.uri().path());
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;
    let pod_shared = spawn_pod(|_req| async move {
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from("shared-ok")))
            .unwrap()
    })
    .await;
    let pod_relist = spawn_pod(|_req| async move {
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from("after-410-relist")))
            .unwrap()
    })
    .await;

    let api = MockKubeApi::new();
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
        vec![json!({
            "metadata": { "name": "axle", "generation": 1 },
            "spec": { "controllerName": "axle.io/gateway-controller" }
        })],
        "20",
    );
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/gateways",
        vec![json!({
            "metadata": { "name": "main-gw", "namespace": "infra", "generation": 2 },
            "spec": {
                "gatewayClassName": "axle",
                "listeners": [{
                    "name": "http",
                    "hostname": "*.example.com",
                    "port": 8080,
                    "protocol": "HTTP",
                    "allowedRoutes": { "namespaces": { "from": "All" } }
                }]
            }
        })],
        "20",
    );
    api.set_list(
        "/api/v1/services",
        vec![
            json!({
                "metadata": { "name": "svc-a", "namespace": "app" },
                "spec": { "ports": [{ "port": 80 }] }
            }),
            json!({
                "metadata": { "name": "svc-b", "namespace": "app" },
                "spec": { "ports": [{ "port": 80 }] }
            }),
            json!({
                "metadata": { "name": "secret-svc", "namespace": "restricted" },
                "spec": { "ports": [{ "port": 80 }] }
            }),
            json!({
                "metadata": { "name": "shared-svc", "namespace": "shared" },
                "spec": { "ports": [{ "port": 80 }] }
            }),
            json!({
                "metadata": { "name": "relist-svc", "namespace": "app" },
                "spec": { "ports": [{ "port": 80 }] }
            }),
        ],
        "20",
    );
    api.set_list(
        "/apis/discovery.k8s.io/v1/endpointslices",
        vec![
            json!({
                "metadata": { "name": "es-a", "namespace": "app", "labels": { "kubernetes.io/service-name": "svc-a" } },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "port": pod_a.port() }]
            }),
            json!({
                "metadata": { "name": "es-b", "namespace": "app", "labels": { "kubernetes.io/service-name": "svc-b" } },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "port": pod_b.port() }]
            }),
            json!({
                "metadata": { "name": "es-sec", "namespace": "restricted", "labels": { "kubernetes.io/service-name": "secret-svc" } },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "port": pod_shared.port() }]
            }),
            json!({
                "metadata": { "name": "es-sh", "namespace": "shared", "labels": { "kubernetes.io/service-name": "shared-svc" } },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "port": pod_shared.port() }]
            }),
            json!({
                "metadata": { "name": "es-rel", "namespace": "app", "labels": { "kubernetes.io/service-name": "relist-svc" } },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "port": pod_relist.port() }]
            }),
        ],
        "20",
    );
    api.set_list("/api/v1/secrets", vec![], "20");
    // ReferenceGrant ONLY permits app/HTTPRoute -> shared/Service/shared-svc (NOT restricted/secret-svc!)
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1beta1/referencegrants",
        vec![json!({
            "metadata": { "name": "allow-app", "namespace": "shared" },
            "spec": {
                "from": [{ "group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "app" }],
                "to": [{ "group": "", "kind": "Service", "name": "shared-svc" }]
            }
        })],
        "20",
    );

    let base_route = json!({
        "metadata": { "name": "api-route", "namespace": "app", "generation": 3 },
        "spec": {
            "parentRefs": [{ "name": "main-gw", "namespace": "infra", "sectionName": "http" }],
            "hostnames": ["api.example.com", "unrelated.other.org"],
            "rules": [
                {
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/v1" } }],
                    "filters": [
                        { "type": "RequestHeaderModifier", "requestHeaderModifier": { "set": [{ "name": "X-From-Gw", "value": "axle" }] } },
                        { "type": "ResponseHeaderModifier", "responseHeaderModifier": { "set": [{ "name": "X-Resp", "value": "gw-ok" }] } },
                        { "type": "URLRewrite", "urlRewrite": { "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/internal" } } }
                    ],
                    "backendRefs": [
                        { "name": "svc-a", "port": 80, "weight": 3 },
                        { "name": "svc-b", "port": 80, "weight": 1 }
                    ]
                },
                {
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/old" } }],
                    "filters": [{
                        "type": "RequestRedirect",
                        "requestRedirect": {
                            "scheme": "https",
                            "statusCode": 301,
                            "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/new" }
                        }
                    }]
                },
                {
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/shared" } }],
                    "backendRefs": [{ "name": "shared-svc", "namespace": "shared", "port": 80 }]
                },
                {
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/denied" } }],
                    "backendRefs": [{ "name": "secret-svc", "namespace": "restricted", "port": 80 }]
                }
            ]
        }
    });
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/httproutes",
        vec![base_route.clone()],
        "20",
    );

    let api_url = Arc::clone(&api).start().await;
    let kube_client = test_kube_client(api_url);

    let cfg = KubeControllerConfig {
        mode: KubeMode::Gateway,
        leader_election: false, // single-replica direct status write
        publish_address: Some("gw.example.com".into()),
        reconcile_debounce: Duration::from_millis(20),
        allow_loopback_endpoints: true,
        ..Default::default()
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(kube_client, cfg, stop_rx).unwrap();

    let (gw_addr, srv_tx) = spawn_http_gw_listener(&handles.state_holder).await;

    for _ in 0..80 {
        if handles.state_holder.load().metrics.is_ready()
            && !handles.state_holder.load().config.endpoints.is_empty()
            && api.status_patches().len() >= 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Weighted 3:1 split + RequestHeaderModifier + ResponseHeaderModifier + URLRewrite
    let mut count_a = 0;
    let mut count_b = 0;
    for _ in 0..8 {
        let resp = client
            .get(format!("http://{gw_addr}/v1/items"))
            .header("Host", "api.example.com")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get("x-resp").unwrap(), "gw-ok");
        let text = resp.text().await.unwrap();
        if text == "svc-a:/internal/items:axle" {
            count_a += 1;
        } else if text == "svc-b:/internal/items:axle" {
            count_b += 1;
        } else {
            panic!("unexpected response body: {text}");
        }
    }
    assert_eq!((count_a, count_b), (6, 2), "expected exact 3:1 SWRR split");

    // 2. Hostname intersection excluded unrelated.other.org -> 404
    let r_unrel = client
        .get(format!("http://{gw_addr}/v1/items"))
        .header("Host", "unrelated.other.org")
        .send()
        .await
        .unwrap();
    assert_eq!(r_unrel.status(), 404);

    // 3. RequestRedirect with ReplacePrefixMatch
    let r_redir = client
        .get(format!("http://{gw_addr}/old/docs?p=1"))
        .header("Host", "api.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_redir.status(), 301);
    assert_eq!(
        r_redir.headers().get("location").unwrap(),
        "https://api.example.com/new/docs?p=1"
    );

    // 4. Cross-namespace ReferenceGrant: /shared allowed (200), /denied blocked (500 per Gateway API spec)
    let r_shared = client
        .get(format!("http://{gw_addr}/shared"))
        .header("Host", "api.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_shared.status(), 200);
    assert_eq!(r_shared.text().await.unwrap(), "shared-ok");

    let r_denied = client
        .get(format!("http://{gw_addr}/denied"))
        .header("Host", "api.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_denied.status(), 500);

    // 5. Verify GatewayClass, Gateway, and HTTPRoute status patches (including RefNotPermitted!)
    let patches = api.status_patches();
    assert!(patches
        .iter()
        .any(|(p, _)| p == "/apis/gateway.networking.k8s.io/v1/gatewayclasses/axle/status"));
    assert!(patches.iter().any(|(p, b)| {
        p == "/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/main-gw/status"
            && b["status"]["addresses"][0]["value"] == "gw.example.com"
            && b["status"]["listeners"][0]["attachedRoutes"] == 1
    }));
    assert!(patches.iter().any(|(p, b)| {
        p == "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/api-route/status"
            && b["status"]["parents"][0]["conditions"]
                .as_array()
                .is_some_and(|cs| {
                    cs.iter().any(|c| {
                        c["type"] == "ResolvedRefs"
                            && c["status"] == "False"
                            && c["reason"] == "RefNotPermitted"
                    })
                })
    }));

    // 6. Test 410 Gone WATCH ERROR -> client must relist and pick up newly added HTTPRoute
    let new_route = json!({
        "metadata": { "name": "relist-route", "namespace": "app", "generation": 1 },
        "spec": {
            "parentRefs": [{ "name": "main-gw", "namespace": "infra" }],
            "hostnames": ["api.example.com"],
            "rules": [{
                "matches": [{ "path": { "type": "Exact", "value": "/relisted" } }],
                "backendRefs": [{ "name": "relist-svc", "port": 80 }]
            }]
        }
    });
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/httproutes",
        vec![base_route, new_route],
        "30",
    );
    api.emit_watch(
        "/apis/gateway.networking.k8s.io/v1/httproutes",
        json!({
            "type": "ERROR",
            "object": { "status": "Failure", "reason": "Expired", "code": 410, "message": "too old resource version" }
        }),
    );

    let mut relisted_ok = false;
    for _ in 0..40 {
        let r = client
            .get(format!("http://{gw_addr}/relisted"))
            .header("Host", "api.example.com")
            .send()
            .await
            .unwrap();
        if r.status() == 200 && r.text().await.unwrap() == "after-410-relist" {
            relisted_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(relisted_ok, "WATCH 410 Gone must trigger automatic relist");

    let _ = stop_tx.send(true);
    let _ = srv_tx.send(());
}

#[tokio::test]
async fn k8s_follower_does_not_write_status_and_kubeconfig_parses() {
    let api = MockKubeApi::new();
    // Pre-populate an active Lease held by ANOTHER replica with fresh renewTime
    let now_rfc = "2099-01-01T00:00:00.000000Z";
    api.leases.lock().insert(
        "/apis/coordination.k8s.io/v1/namespaces/axle-system/leases/shared-lease".into(),
        json!({
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": { "name": "shared-lease", "namespace": "axle-system", "resourceVersion": "5" },
            "spec": {
                "holderIdentity": "other-leader-pod",
                "leaseDurationSeconds": 60,
                "acquireTime": now_rfc,
                "renewTime": now_rfc
            }
        }),
    );
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
        vec![json!({
            "metadata": { "name": "axle", "generation": 1 },
            "spec": { "controllerName": "axle.io/gateway-controller" }
        })],
        "1",
    );
    api.set_list("/apis/gateway.networking.k8s.io/v1/gateways", vec![], "1");
    api.set_list("/apis/gateway.networking.k8s.io/v1/httproutes", vec![], "1");
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1beta1/referencegrants",
        vec![],
        "1",
    );
    api.set_list("/api/v1/services", vec![], "1");
    api.set_list("/apis/discovery.k8s.io/v1/endpointslices", vec![], "1");
    api.set_list("/api/v1/secrets", vec![], "1");

    let api_url = Arc::clone(&api).start().await;

    // Test YAML kubeconfig parsing via KubeClient::from_kubeconfig_file
    let kc_path = std::env::temp_dir().join(format!("axle_test_kc_{}.yaml", std::process::id()));
    let kc_yaml = format!(
        r#"
apiVersion: v1
kind: Config
current-context: test-ctx
clusters:
  - name: test-cluster
    cluster:
      server: "{api_url}"
contexts:
  - name: test-ctx
    context:
      cluster: test-cluster
      user: test-user
users:
  - name: test-user
    user:
      token: "my-secret-token"
"#
    );
    std::fs::write(&kc_path, kc_yaml).unwrap();
    let client = KubeClient::from_kubeconfig_file(&kc_path).unwrap();
    let _ = std::fs::remove_file(&kc_path);

    let cfg = KubeControllerConfig {
        mode: KubeMode::Gateway,
        leader_election: true,
        lease_namespace: "axle-system".into(),
        lease_name: "shared-lease".into(),
        holder_identity: "follower-pod".into(),
        reconcile_debounce: Duration::from_millis(20),
        allow_loopback_endpoints: true,
        ..Default::default()
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(client, cfg, stop_rx).unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !handles.is_leader.load(std::sync::atomic::Ordering::Acquire),
        "follower must not steal unexpired Lease"
    );
    assert!(
        api.status_patches().is_empty(),
        "follower must NOT write Kubernetes status patches"
    );

    let _ = stop_tx.send(true);
}

#[allow(deprecated)]
#[tokio::test]
async fn k8s_gateway_dual_http_https_isolation_poison_pill_zero_ready_and_readiness() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let pod_app = spawn_pod(|req| async move {
        let body = format!("pod-app:{}", req.uri().path());
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;

    let cert = rcgen::generate_simple_self_signed(vec!["app.example.com".into()]).unwrap();
    let cert_b64 = B64.encode(cert.cert.pem().as_bytes());
    let key_b64 = B64.encode(cert.signing_key.serialize_pem().as_bytes());

    let api = MockKubeApi::new();
    let (gate_tx, gate_rx) = watch::channel(false);
    api.set_list_gate("", gate_rx);

    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
        vec![json!({
            "metadata": { "name": "axle", "generation": 1 },
            "spec": { "controllerName": "axle.io/gateway-controller" }
        })],
        "1",
    );
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/gateways",
        vec![json!({
            "metadata": { "name": "dual-gw", "namespace": "infra", "generation": 1 },
            "spec": {
                "gatewayClassName": "axle",
                "listeners": [
                    {
                        "name": "http",
                        "hostname": "app.example.com",
                        "port": 80,
                        "protocol": "HTTP",
                        "allowedRoutes": { "namespaces": { "from": "All" } }
                    },
                    {
                        "name": "https",
                        "hostname": "app.example.com",
                        "port": 443,
                        "protocol": "HTTPS",
                        "tls": {
                            "mode": "Terminate",
                            "certificateRefs": [{ "name": "app-tls" }]
                        },
                        "allowedRoutes": { "namespaces": { "from": "All" } }
                    }
                ]
            }
        })],
        "1",
    );
    api.set_list(
        "/api/v1/secrets",
        vec![json!({
            "metadata": { "name": "app-tls", "namespace": "infra" },
            "type": "kubernetes.io/tls",
            "data": { "tls.crt": cert_b64, "tls.key": key_b64 }
        })],
        "1",
    );
    api.set_list(
        "/api/v1/services",
        vec![
            json!({
                "metadata": { "name": "app-svc", "namespace": "app" },
                "spec": { "clusterIP": "10.96.0.10", "ports": [{ "port": 80 }] }
            }),
            json!({
                "metadata": { "name": "down-svc", "namespace": "app" },
                "spec": { "clusterIP": "10.96.0.11", "ports": [{ "port": 80 }] }
            }),
        ],
        "1",
    );
    api.set_list(
        "/apis/discovery.k8s.io/v1/endpointslices",
        vec![
            json!({
                "metadata": { "name": "es-app", "namespace": "app", "labels": { "kubernetes.io/service-name": "app-svc" } },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
                "ports": [{ "port": pod_app.port() }]
            }),
            // 0 ready pods -> must return synthetic 503 (NOT fall back to ClusterIP!)
            json!({
                "metadata": { "name": "es-down", "namespace": "app", "labels": { "kubernetes.io/service-name": "down-svc" } },
                "addressType": "IPv4",
                "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": false } }],
                "ports": [{ "port": 80 }]
            }),
        ],
        "1",
    );
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/httproutes",
        vec![
            // HTTP listener redirects / -> https://app.example.com/...
            json!({
                "metadata": { "name": "http-redirect", "namespace": "app", "generation": 1 },
                "spec": {
                    "parentRefs": [{ "name": "dual-gw", "namespace": "infra", "sectionName": "http" }],
                    "hostnames": ["app.example.com"],
                    "rules": [{
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
                        "filters": [{
                            "type": "RequestRedirect",
                            "requestRedirect": { "scheme": "https", "statusCode": 301 }
                        }]
                    }]
                }
            }),
            // HTTPS listener serves SAME (app.example.com, /) -> pod_app + /unhealthy -> 503
            json!({
                "metadata": { "name": "https-app", "namespace": "app", "generation": 1 },
                "spec": {
                    "parentRefs": [{ "name": "dual-gw", "namespace": "infra", "sectionName": "https" }],
                    "hostnames": ["app.example.com"],
                    "rules": [
                        {
                            "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
                            "backendRefs": [{ "name": "app-svc", "port": 80 }]
                        },
                        {
                            "matches": [{ "path": { "type": "PathPrefix", "value": "/unhealthy" } }],
                            "backendRefs": [{ "name": "down-svc", "port": 80 }]
                        }
                    ]
                }
            }),
            // Poison-pill HTTPRoute (SSRF URLRewrite + CRLF header + unsupported header matcher)
            // must be rejected per-route without impacting sibling routes!
            json!({
                "metadata": { "name": "poison-route", "namespace": "app", "generation": 1 },
                "spec": {
                    "parentRefs": [{ "name": "dual-gw", "namespace": "infra", "sectionName": "https" }],
                    "hostnames": ["app.example.com"],
                    "rules": [
                        {
                            "matches": [{ "path": { "type": "PathPrefix", "value": "/ssrf" } }],
                            "filters": [{
                                "type": "URLRewrite",
                                "urlRewrite": {
                                    "path": { "type": "ReplaceFullPath", "replaceFullPath": "@169.254.169.254/latest/meta-data" }
                                }
                            }],
                            "backendRefs": [{ "name": "app-svc", "port": 80 }]
                        },
                        {
                            "matches": [{
                                "path": { "type": "PathPrefix", "value": "/hdr" },
                                "headers": [{ "type": "RegularExpression", "name": "X-Env", "value": "can.*" }]
                            }],
                            "backendRefs": [{ "name": "app-svc", "port": 80 }]
                        }
                    ]
                }
            }),
        ],
        "1",
    );

    let api_url = Arc::clone(&api).start().await;
    let kube_client = KubeClient::from_config(KubeClientConfig {
        base_url: api_url,
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        insecure_skip_tls_verify: false,
        bearer_token: None,
        bearer_token_file: None,
    })
    .unwrap();

    let mut cfg = KubeControllerConfig {
        mode: KubeMode::Gateway,
        leader_election: false,
        tls_enabled: true,
        reconcile_debounce: Duration::from_millis(20),
        allow_loopback_endpoints: true,
        ..Default::default()
    };
    cfg.server.http_listen = Some("127.0.0.1:0".into());

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(kube_client, cfg, stop_rx).unwrap();

    let (http_addr, http_tx) = spawn_http_gw_listener(&handles.state_holder).await;
    let (tls_addr, tls_tx) =
        spawn_tls_gw_listener(&handles.state_holder, &handles.tls_holder).await;

    let http_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Before initial K8s LIST completes, `/__ready` MUST return 503
    let r_not_ready = http_client
        .get(format!("http://{http_addr}/__ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_not_ready.status(), 503);

    // Release LIST gate and wait until `/__ready` flips to 200 and routes reconcile
    let _ = gate_tx.send(true);
    let mut ready = false;
    for _ in 0..80 {
        let resp = http_client
            .get(format!("http://{http_addr}/__ready"))
            .send()
            .await
            .unwrap();
        if resp.status() == 200
            && !handles.state_holder.load().config.endpoints.is_empty()
            && api.status_patches().len() >= 4
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "/__ready must flip to 200 after initial K8s sync");

    // 2. Plain HTTP on (app.example.com, /) -> 301 redirect to https://app.example.com/hello
    let r_http = http_client
        .get(format!("http://{http_addr}/hello"))
        .header("Host", "app.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_http.status(), 301);
    assert_eq!(
        r_http.headers().get("location").unwrap(),
        "https://app.example.com/hello"
    );

    // 3. HTTPS on SAME (app.example.com, /) -> 200 from pod_app (no collision or redirect loop!)
    let https_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve("app.example.com", tls_addr)
        .build()
        .unwrap();
    let r_https = https_client
        .get(format!("https://app.example.com:{}/hello", tls_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r_https.status(), 200);
    assert_eq!(r_https.text().await.unwrap(), "pod-app:/hello");

    // 4. Zero-ready EndpointSlice returns synthetic 503 (never falls back to ClusterIP)
    let r_down = https_client
        .get(format!(
            "https://app.example.com:{}/unhealthy",
            tls_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_down.status(), 503);

    // 5. Poison-pill HTTPRoute rejected with Accepted: False while sibling routes stay healthy
    let patches = api.status_patches();
    assert!(
        patches.iter().any(|(p, b)| {
            p == "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/poison-route/status"
                && b["status"]["parents"][0]["conditions"]
                    .as_array()
                    .is_some_and(|cs| {
                        cs.iter()
                            .any(|c| c["type"] == "Accepted" && c["status"] == "False")
                    })
        }),
        "poison-route must be reported as Accepted: False in status patches, got: {patches:?}"
    );

    let _ = stop_tx.send(true);
    let _ = http_tx.send(());
    let _ = tls_tx.send(());
}

/// Lightweight mock HTTP/2 (h2c) upstream gRPC pod returning response body + HTTP/2 `grpc-status` trailer.
async fn spawn_h2c_grpc_pod<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = (Bytes, &'static str)> + Send + 'static,
{
    use futures_util::stream;
    use http::header::{HeaderName, HeaderValue};
    use hyper::server::conn::http2;
    use hyper_util::rt::TokioExecutor;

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
                    async move {
                        let (payload, grpc_status) = h(req).await;
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert(
                            HeaderName::from_static("grpc-status"),
                            HeaderValue::from_static(grpc_status),
                        );
                        let frames: Vec<Result<Frame<Bytes>, Infallible>> =
                            vec![Ok(Frame::data(payload)), Ok(Frame::trailers(trailers))];
                        let body = StreamBody::new(stream::iter(frames));
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(body)
                                .unwrap(),
                        )
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn k8s_gateway_fase3_header_query_matching_request_mirror_and_grpcroute() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let pod_stable = spawn_pod(|req| async move {
        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes);
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(format!("stable:{body_str}"))))
            .unwrap()
    })
    .await;
    let pod_canary_hdr = spawn_pod(|_req| async move {
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from("canary-header")))
            .unwrap()
    })
    .await;
    let pod_canary_hq = spawn_pod(|_req| async move {
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from("canary-header-and-query")))
            .unwrap()
    })
    .await;

    let mirror_hits = Arc::new(AtomicUsize::new(0));
    let mirror_last_body = Arc::new(Mutex::new(String::new()));
    let mh = Arc::clone(&mirror_hits);
    let mb = Arc::clone(&mirror_last_body);
    let pod_mirror = spawn_pod(move |req| {
        let mh = Arc::clone(&mh);
        let mb = Arc::clone(&mb);
        async move {
            let b = req.into_body().collect().await.unwrap().to_bytes();
            *mb.lock() = String::from_utf8_lossy(&b).into_owned();
            mh.fetch_add(1, Ordering::SeqCst);
            // Mirror returns 500 to prove mirror failures NEVER affect primary 200 response!
            Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("mirror-error")))
                .unwrap()
        }
    })
    .await;

    let denied_mirror_hits = Arc::new(AtomicUsize::new(0));
    let dmh = Arc::clone(&denied_mirror_hits);
    let pod_denied_mirror = spawn_pod(move |_req| {
        let dmh = Arc::clone(&dmh);
        async move {
            dmh.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(200)
                .body(Full::new(Bytes::from("denied")))
                .unwrap()
        }
    })
    .await;

    let grpc_pod_exact = spawn_h2c_grpc_pod(|req| async move {
        let p = req.uri().path().to_string();
        (Bytes::from(format!("grpc-exact:{p}")), "0")
    })
    .await;
    let grpc_pod_prefix = spawn_h2c_grpc_pod(|req| async move {
        let p = req.uri().path().to_string();
        (Bytes::from(format!("grpc-prefix:{p}")), "0")
    })
    .await;

    let api = MockKubeApi::new();
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
        vec![json!({
            "metadata": { "name": "axle", "generation": 1 },
            "spec": { "controllerName": "axle.io/gateway-controller" }
        })],
        "1",
    );
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/gateways",
        vec![json!({
            "metadata": { "name": "edge-gw", "namespace": "infra", "generation": 1 },
            "spec": {
                "gatewayClassName": "axle",
                "listeners": [{
                    "name": "http",
                    "hostname": "*.example.com",
                    "port": 8080,
                    "protocol": "HTTP",
                    "allowedRoutes": { "namespaces": { "from": "All" } }
                }]
            }
        })],
        "1",
    );
    api.set_list("/api/v1/secrets", vec![], "1");
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/referencegrants",
        vec![],
        "1",
    );
    api.set_list(
        "/api/v1/services",
        vec![
            json!({ "metadata": { "name": "svc-stable", "namespace": "app" }, "spec": { "ports": [{ "port": 80 }] } }),
            json!({ "metadata": { "name": "svc-canary-hdr", "namespace": "app" }, "spec": { "ports": [{ "port": 80 }] } }),
            json!({ "metadata": { "name": "svc-canary-hq", "namespace": "app" }, "spec": { "ports": [{ "port": 80 }] } }),
            json!({ "metadata": { "name": "svc-mirror", "namespace": "app" }, "spec": { "ports": [{ "port": 80 }] } }),
            json!({ "metadata": { "name": "svc-mirror-denied", "namespace": "restricted" }, "spec": { "ports": [{ "port": 80 }] } }),
            json!({ "metadata": { "name": "grpc-users", "namespace": "app" }, "spec": { "ports": [{ "port": 50051 }] } }),
            json!({ "metadata": { "name": "grpc-orders", "namespace": "app" }, "spec": { "ports": [{ "port": 50051 }] } }),
        ],
        "1",
    );
    api.set_list(
        "/apis/discovery.k8s.io/v1/endpointslices",
        vec![
            json!({ "metadata": { "name": "es-st", "namespace": "app", "labels": { "kubernetes.io/service-name": "svc-stable" } }, "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }], "ports": [{ "port": pod_stable.port() }] }),
            json!({ "metadata": { "name": "es-ch", "namespace": "app", "labels": { "kubernetes.io/service-name": "svc-canary-hdr" } }, "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }], "ports": [{ "port": pod_canary_hdr.port() }] }),
            json!({ "metadata": { "name": "es-hq", "namespace": "app", "labels": { "kubernetes.io/service-name": "svc-canary-hq" } }, "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }], "ports": [{ "port": pod_canary_hq.port() }] }),
            json!({ "metadata": { "name": "es-mi", "namespace": "app", "labels": { "kubernetes.io/service-name": "svc-mirror" } }, "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }], "ports": [{ "port": pod_mirror.port() }] }),
            json!({ "metadata": { "name": "es-md", "namespace": "restricted", "labels": { "kubernetes.io/service-name": "svc-mirror-denied" } }, "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }], "ports": [{ "port": pod_denied_mirror.port() }] }),
            json!({ "metadata": { "name": "es-gu", "namespace": "app", "labels": { "kubernetes.io/service-name": "grpc-users" } }, "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }], "ports": [{ "port": grpc_pod_exact.port() }] }),
            json!({ "metadata": { "name": "es-go", "namespace": "app", "labels": { "kubernetes.io/service-name": "grpc-orders" } }, "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }], "ports": [{ "port": grpc_pod_prefix.port() }] }),
        ],
        "1",
    );
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/httproutes",
        vec![json!({
            "metadata": { "name": "advanced-http", "namespace": "app", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "edge-gw", "namespace": "infra", "sectionName": "http" }],
                "hostnames": ["api.example.com"],
                "rules": [
                    // Default /items with 50% RequestMirror to svc-mirror
                    {
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/items" } }],
                        "filters": [{
                            "type": "RequestMirror",
                            "requestMirror": {
                                "backendRef": { "name": "svc-mirror", "port": 80 },
                                "percent": 50
                            }
                        }],
                        "backendRefs": [{ "name": "svc-stable", "port": 80 }]
                    },
                    // Header-only canary match on SAME /items
                    {
                        "matches": [{
                            "path": { "type": "PathPrefix", "value": "/items" },
                            "headers": [{ "name": "X-Env", "value": "canary" }]
                        }],
                        "backendRefs": [{ "name": "svc-canary-hdr", "port": 80 }]
                    },
                    // Header + Query match on SAME /items (highest precedence!)
                    {
                        "matches": [{
                            "path": { "type": "PathPrefix", "value": "/items" },
                            "headers": [{ "name": "X-Env", "value": "canary" }],
                            "queryParams": [{ "name": "version", "value": "v2" }]
                        }],
                        "backendRefs": [{ "name": "svc-canary-hq", "port": 80 }]
                    },
                    // Cross-namespace RequestMirror without ReferenceGrant must NOT leak traffic
                    {
                        "matches": [{ "path": { "type": "PathPrefix", "value": "/no-leak" } }],
                        "filters": [{
                            "type": "RequestMirror",
                            "requestMirror": {
                                "backendRef": { "name": "svc-mirror-denied", "namespace": "restricted", "port": 80 },
                                "percent": 100
                            }
                        }],
                        "backendRefs": [{ "name": "svc-stable", "port": 80 }]
                    }
                ]
            }
        })],
        "1",
    );
    api.set_list(
        "/apis/gateway.networking.k8s.io/v1/grpcroutes",
        vec![json!({
            "metadata": { "name": "app-grpc", "namespace": "app", "generation": 1 },
            "spec": {
                "parentRefs": [{ "name": "edge-gw", "namespace": "infra", "sectionName": "http" }],
                "hostnames": ["grpc.example.com"],
                "rules": [
                    {
                        "matches": [{
                            "method": { "service": "pkg.Users", "method": "GetUser" }
                        }],
                        "backendRefs": [{ "name": "grpc-users", "port": 50051 }]
                    },
                    {
                        "matches": [{
                            "method": { "service": "pkg.Orders" }
                        }],
                        "backendRefs": [{ "name": "grpc-orders", "port": 50051 }]
                    }
                ]
            }
        })],
        "1",
    );

    let api_url = Arc::clone(&api).start().await;
    let kube_client = test_kube_client(api_url);

    let cfg = KubeControllerConfig {
        mode: KubeMode::Gateway,
        leader_election: false,
        reconcile_debounce: Duration::from_millis(20),
        allow_loopback_endpoints: true,
        ..Default::default()
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(kube_client, cfg, stop_rx).unwrap();

    let (gw_addr, srv_tx) = spawn_http_gw_listener(&handles.state_holder).await;

    for _ in 0..80 {
        if handles.state_holder.load().metrics.is_ready()
            && handles.state_holder.load().config.endpoints.len() >= 6
            && api.status_patches().len() >= 4
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        handles.state_holder.load().config.endpoints.len() >= 6,
        "expected HTTPRoute + GRPCRoute endpoints to reconcile"
    );

    let client = reqwest::Client::new();

    // 1. Header + query precedence on /items
    let r_hq = client
        .get(format!("http://{gw_addr}/items/42?version=v2"))
        .header("Host", "api.example.com")
        .header("X-Env", "canary")
        .send()
        .await
        .unwrap();
    assert_eq!(r_hq.status(), 200);
    assert_eq!(r_hq.text().await.unwrap(), "canary-header-and-query");

    let r_h = client
        .get(format!("http://{gw_addr}/items/42?version=v1"))
        .header("Host", "api.example.com")
        .header("X-Env", "canary")
        .send()
        .await
        .unwrap();
    assert_eq!(r_h.status(), 200);
    assert_eq!(r_h.text().await.unwrap(), "canary-header");

    // 2. RequestMirror (50% Bresenham sampling across 6 POST requests -> exactly 3 shadow hits + body mirrored, primary stays 200)
    for i in 0..6 {
        let resp = client
            .post(format!("http://{gw_addr}/items"))
            .header("Host", "api.example.com")
            .body(format!("payload-{i}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), format!("stable:payload-{i}"));
    }
    for _ in 0..40 {
        if mirror_hits.load(Ordering::SeqCst) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        mirror_hits.load(Ordering::SeqCst),
        3,
        "50% RequestMirror over 6 requests must mirror exactly 3 times"
    );
    assert!(
        mirror_last_body.lock().starts_with("payload-"),
        "mirrored POST body must be forwarded to shadow pod"
    );

    // 3. Cross-namespace RequestMirror without ReferenceGrant must NOT send shadow traffic
    let r_noleak = client
        .get(format!("http://{gw_addr}/no-leak"))
        .header("Host", "api.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_noleak.status(), 200);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        denied_mirror_hits.load(Ordering::SeqCst),
        0,
        "unpermitted cross-namespace mirror MUST NOT receive traffic"
    );

    // 4. GRPCRoute over real HTTP/2 (h2c) preserving HTTP/2 trailers (`grpc-status: 0`)
    let tcp = TcpStream::connect(gw_addr).await.unwrap();
    let (mut h2_sender, h2_conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let grpc_req1 = Request::builder()
        .method(Method::POST)
        .uri("http://grpc.example.com/pkg.Users/GetUser")
        .header("content-type", "application/grpc")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let grpc_resp1 = h2_sender.send_request(grpc_req1).await.unwrap();
    assert_eq!(grpc_resp1.status(), 200);
    let collected1 = grpc_resp1.into_body().collect().await.unwrap();
    assert_eq!(
        collected1.trailers().and_then(|t| t.get("grpc-status")),
        Some(&http::HeaderValue::from_static("0"))
    );
    assert_eq!(
        collected1.to_bytes(),
        Bytes::from("grpc-exact:/pkg.Users/GetUser")
    );

    let grpc_req2 = Request::builder()
        .method(Method::POST)
        .uri("http://grpc.example.com/pkg.Orders/CreateOrder")
        .header("content-type", "application/grpc")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let grpc_resp2 = h2_sender.send_request(grpc_req2).await.unwrap();
    assert_eq!(grpc_resp2.status(), 200);
    let collected2 = grpc_resp2.into_body().collect().await.unwrap();
    assert_eq!(
        collected2.trailers().and_then(|t| t.get("grpc-status")),
        Some(&http::HeaderValue::from_static("0"))
    );
    assert_eq!(
        collected2.to_bytes(),
        Bytes::from("grpc-prefix:/pkg.Orders/CreateOrder")
    );

    // 5. Verify GRPCRoute.status & Gateway attachedRoutes == 2 (1 HTTPRoute + 1 GRPCRoute)
    let patches = api.status_patches();
    assert!(
        patches.iter().any(|(p, b)| {
            p == "/apis/gateway.networking.k8s.io/v1/namespaces/app/grpcroutes/app-grpc/status"
                && b["status"]["parents"][0]["conditions"]
                    .as_array()
                    .is_some_and(|cs| {
                        cs.iter()
                            .any(|c| c["type"] == "Accepted" && c["status"] == "True")
                    })
        }),
        "expected GRPCRoute Accepted status patch, got: {patches:?}"
    );
    assert!(
        patches.iter().any(|(p, b)| {
            p == "/apis/gateway.networking.k8s.io/v1/namespaces/infra/gateways/edge-gw/status"
                && b["status"]["listeners"][0]["attachedRoutes"] == 2
        }),
        "expected Gateway attachedRoutes == 2 (HTTPRoute + GRPCRoute), got: {patches:?}"
    );

    let _ = stop_tx.send(true);
    let _ = srv_tx.send(());
}

#[tokio::test]
async fn k8s_controller_enforces_custom_server_limits_and_max_body_annotation() {
    // Echo backend that reads request body and optionally delays response headers via `/slow`
    let pod_addr = spawn_pod(|req: Request<Incoming>| async move {
        let path = req.uri().path().to_string();
        if path == "/slow" {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(format!("len={}", body.len()))))
            .unwrap()
    })
    .await;

    let api = MockKubeApi::new();
    api.set_list(
        "/api/v1/services",
        vec![json!({
            "metadata": { "name": "upload-svc", "namespace": "app" },
            "spec": { "ports": [{ "name": "http", "port": 80, "targetPort": pod_addr.port() }] }
        })],
        "1",
    );
    api.set_list(
        "/apis/discovery.k8s.io/v1/endpointslices",
        vec![json!({
            "metadata": {
                "name": "upload-svc-1",
                "namespace": "app",
                "labels": { "kubernetes.io/service-name": "upload-svc" }
            },
            "addressType": "IPv4",
            "endpoints": [{ "addresses": ["127.0.0.1"], "conditions": { "ready": true } }],
            "ports": [{ "name": "http", "port": pod_addr.port() }]
        })],
        "1",
    );
    api.set_list("/api/v1/secrets", vec![], "1");
    api.set_list(
        "/apis/networking.k8s.io/v1/ingressclasses",
        vec![json!({
            "metadata": { "name": "axle" },
            "spec": { "controller": "axle.io/ingress-controller" }
        })],
        "1",
    );
    api.set_list(
        "/apis/networking.k8s.io/v1/ingresses",
        vec![
            // 1. Default Ingress: inherits controller server.max_body_bytes (256B) and server.timeout (2s)
            json!({
                "metadata": { "name": "default-limits", "namespace": "app" },
                "spec": {
                    "ingressClassName": "axle",
                    "rules": [{
                        "host": "default.example.com",
                        "http": { "paths": [{
                            "path": "/",
                            "pathType": "Prefix",
                            "backend": { "service": { "name": "upload-svc", "port": { "number": 80 } } }
                        }] }
                    }]
                }
            }),
            // 2. Large-upload Ingress: overrides max_body_bytes to 2k
            json!({
                "metadata": {
                    "name": "large-upload",
                    "namespace": "app",
                    "annotations": { "axle.io/max-body-bytes": "2k" }
                },
                "spec": {
                    "ingressClassName": "axle",
                    "rules": [{
                        "host": "upload.example.com",
                        "http": { "paths": [{
                            "path": "/",
                            "pathType": "Prefix",
                            "backend": { "service": { "name": "upload-svc", "port": { "number": 80 } } }
                        }] }
                    }]
                }
            }),
            // 3. Tight-timeout Ingress: overrides controller server.timeout (2s) down to 50ms
            json!({
                "metadata": {
                    "name": "tight-timeout",
                    "namespace": "app",
                    "annotations": { "axle.io/timeout": "50ms" }
                },
                "spec": {
                    "ingressClassName": "axle",
                    "rules": [{
                        "host": "tight.example.com",
                        "http": { "paths": [{
                            "path": "/",
                            "pathType": "Prefix",
                            "backend": { "service": { "name": "upload-svc", "port": { "number": 80 } } }
                        }] }
                    }]
                }
            }),
        ],
        "1",
    );

    let api_url = Arc::clone(&api).start().await;
    let kube_client = test_kube_client(api_url);

    let mut cfg = KubeControllerConfig {
        mode: KubeMode::Ingress,
        leader_election: false,
        reconcile_debounce: Duration::from_millis(20),
        allow_loopback_endpoints: true,
        ..Default::default()
    };
    cfg.server.timeout = Duration::from_secs(2);
    cfg.server.connect_timeout = Some(Duration::from_secs(1));
    cfg.server.max_body_bytes = 256;
    cfg.server.idle_timeout = Duration::from_secs(120);
    cfg.server.write_timeout = Duration::from_secs(90);

    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(kube_client, cfg, stop_rx).unwrap();
    let (gw_addr, srv_tx) = spawn_http_gw_listener(&handles.state_holder).await;

    let client = reqwest::Client::new();
    // Wait until controller reports ready
    let mut ready = false;
    for _ in 0..40 {
        let r = client
            .get(format!("http://{gw_addr}/__ready"))
            .send()
            .await
            .unwrap();
        if r.status() == 200 {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "controller did not become ready");

    // Verify all controller server limit overrides are live in the reconciled GatewayState
    {
        let live_srv = &handles.state_holder.load().config.server;
        assert_eq!(live_srv.timeout, Duration::from_secs(2));
        assert_eq!(live_srv.connect_timeout, Some(Duration::from_secs(1)));
        assert_eq!(live_srv.max_body_bytes, 256);
        assert_eq!(live_srv.idle_timeout, Duration::from_secs(120));
        assert_eq!(live_srv.write_timeout, Duration::from_secs(90));
    }

    // 1. Default Ingress: 128B passes (200), 512B exceeds controller 256B cap (413)
    let r_small = client
        .post(format!("http://{gw_addr}/upload"))
        .header("Host", "default.example.com")
        .body(vec![b'a'; 128])
        .send()
        .await
        .unwrap();
    assert_eq!(r_small.status(), 200);
    assert_eq!(r_small.text().await.unwrap(), "len=128");

    let r_too_big = client
        .post(format!("http://{gw_addr}/upload"))
        .header("Host", "default.example.com")
        .body(vec![b'a'; 512])
        .send()
        .await
        .unwrap();
    assert_eq!(r_too_big.status(), 413);

    // 1b. Chunked streaming upload (no Content-Length) exercises LimitedStreamBody 413 path
    let chunked_512 = reqwest::Body::wrap(StreamBody::new(futures_util::stream::iter(vec![
        Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![b'c'; 200]))),
        Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![b'c'; 312]))),
    ])));
    let r_chunked_default_413 = client
        .post(format!("http://{gw_addr}/upload"))
        .header("Host", "default.example.com")
        .body(chunked_512)
        .send()
        .await
        .unwrap();
    assert_eq!(r_chunked_default_413.status(), 413);

    // 2. Large-upload Ingress (`axle.io/max-body-bytes: 2k`): 512B passes (200), 4096B rejected (413)
    let r_override_ok = client
        .post(format!("http://{gw_addr}/upload"))
        .header("Host", "upload.example.com")
        .body(vec![b'b'; 512])
        .send()
        .await
        .unwrap();
    assert_eq!(r_override_ok.status(), 200);
    assert_eq!(r_override_ok.text().await.unwrap(), "len=512");

    let r_override_big = client
        .post(format!("http://{gw_addr}/upload"))
        .header("Host", "upload.example.com")
        .body(vec![b'b'; 4096])
        .send()
        .await
        .unwrap();
    assert_eq!(r_override_big.status(), 413);

    // 2b. Chunked streaming upload exceeding `axle.io/max-body-bytes: 2k` -> 413
    let chunked_3k = reqwest::Body::wrap(StreamBody::new(futures_util::stream::iter(vec![
        Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![b'd'; 1500]))),
        Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![b'd'; 1600]))),
    ])));
    let r_chunked_override_413 = client
        .post(format!("http://{gw_addr}/upload"))
        .header("Host", "upload.example.com")
        .body(chunked_3k)
        .send()
        .await
        .unwrap();
    assert_eq!(r_chunked_override_413.status(), 413);

    // 2c. Live WATCH MODIFIED hot-swap: emit invalid `"0"` on `default-limits` FIRST, then raise
    //     `upload.example.com` to 8k SECOND on the same watch stream so observing `8k` live
    //     strictly proves the `"0"` update was already reconciled and fell back to 256B.
    api.emit_watch(
        "/apis/networking.k8s.io/v1/ingresses",
        json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {
                    "name": "default-limits",
                    "namespace": "app",
                    "annotations": { "axle.io/max-body-bytes": "0" }
                },
                "spec": {
                    "ingressClassName": "axle",
                    "rules": [{
                        "host": "default.example.com",
                        "http": { "paths": [{
                            "path": "/",
                            "pathType": "Prefix",
                            "backend": { "service": { "name": "upload-svc", "port": { "number": 80 } } }
                        }] }
                    }]
                }
            }
        }),
    );
    api.emit_watch(
        "/apis/networking.k8s.io/v1/ingresses",
        json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {
                    "name": "large-upload",
                    "namespace": "app",
                    "annotations": { "axle.io/max-body-bytes": "8k" }
                },
                "spec": {
                    "ingressClassName": "axle",
                    "rules": [{
                        "host": "upload.example.com",
                        "http": { "paths": [{
                            "path": "/",
                            "pathType": "Prefix",
                            "backend": { "service": { "name": "upload-svc", "port": { "number": 80 } } }
                        }] }
                    }]
                }
            }
        }),
    );

    let mut swapped = false;
    for _ in 0..40 {
        let r = client
            .post(format!("http://{gw_addr}/upload"))
            .header("Host", "upload.example.com")
            .body(vec![b'e'; 4096])
            .send()
            .await
            .unwrap();
        if r.status() == 200 && r.text().await.unwrap() == "len=4096" {
            swapped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        swapped,
        "live WATCH MODIFIED must hot-swap axle.io/max-body-bytes to 8k"
    );

    let r_invalid_fallback = client
        .post(format!("http://{gw_addr}/upload"))
        .header("Host", "default.example.com")
        .body(vec![b'f'; 512])
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_invalid_fallback.status(),
        413,
        "invalid axle.io/max-body-bytes=0 must fall back to controller 256B default"
    );

    // 3. Timeout: default Ingress inherits controller 2s timeout (400ms slow backend -> 200),
    //    while tight-timeout Ingress (`axle.io/timeout: 50ms`) returns 504.
    let r_slow_ok = client
        .get(format!("http://{gw_addr}/slow"))
        .header("Host", "default.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_slow_ok.status(), 200);

    let r_slow_timeout = client
        .get(format!("http://{gw_addr}/slow"))
        .header("Host", "tight.example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(r_slow_timeout.status(), 504);

    let _ = stop_tx.send(true);
    let _ = srv_tx.send(());
}

/// An Ingress controller for the given Ingresses and Secrets, where namespace `good` has a Service.
async fn start_ingress_controller(
    api: &Arc<MockKubeApi>,
    secrets: Vec<Value>,
    ingresses: Vec<Value>,
    cfg: KubeControllerConfig,
) -> (
    axle::k8s::controller::KubeControllerHandles,
    watch::Sender<bool>,
) {
    api.set_list(
        "/apis/networking.k8s.io/v1/ingressclasses",
        vec![json!({
            "metadata": { "name": "axle" },
            "spec": { "controller": "axle.io/ingress-controller" }
        })],
        "1",
    );
    api.set_list(
        "/api/v1/services",
        vec![json!({
            "metadata": { "name": "app", "namespace": "good" },
            "spec": { "clusterIP": "10.96.0.10", "ports": [{ "port": 80 }] }
        })],
        "1",
    );
    api.set_list("/apis/discovery.k8s.io/v1/endpointslices", vec![], "1");
    api.set_list("/api/v1/secrets", secrets, "1");
    api.set_list("/apis/networking.k8s.io/v1/ingresses", ingresses, "1");
    let client = test_kube_client(Arc::clone(api).start().await);
    let cfg = KubeControllerConfig {
        mode: KubeMode::Ingress,
        leader_election: false,
        tls_enabled: true,
        reconcile_debounce: Duration::from_millis(5),
        ..cfg
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    (
        spawn_kube_reconciler(client, cfg, stop_rx).unwrap(),
        stop_tx,
    )
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

fn ingress(ns: &str, name: &str, host: &str) -> Value {
    json!({
        "metadata": { "name": name, "namespace": ns },
        "spec": {
            "ingressClassName": "axle",
            "tls": [{ "hosts": [host], "secretName": "cert" }],
            "rules": [{
                "host": host,
                "http": { "paths": [{
                    "path": "/",
                    "pathType": "Prefix",
                    "backend": { "service": { "name": "app", "port": { "number": 80 } } }
                }] }
            }]
        }
    })
}

fn served_hosts(handles: &axle::k8s::controller::KubeControllerHandles) -> Vec<String> {
    let state = handles.state_holder.load();
    let mut hosts: Vec<String> = state
        .config
        .endpoints
        .iter()
        .flat_map(|ep| ep.hosts.clone())
        .collect();
    hosts.sort();
    hosts
}

/// The Secrets of one namespace do not fit into one LIST response, and one of them is larger than any
/// response may be, but the certificate of another namespace must still be served.
#[tokio::test]
async fn large_objects_of_one_namespace_do_not_keep_others_from_syncing() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["good.example.com".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_b64 = B64.encode(cert.signing_key.serialize_pem().as_bytes());
    let secret = |ns: &str, name: String, pem: String| {
        json!({
            "metadata": { "name": name, "namespace": ns },
            "type": "kubernetes.io/tls",
            "data": { "tls.crt": B64.encode(pem), "tls.key": key_b64 }
        })
    };
    let filler = "x".repeat(1024 * 1024);
    let mut secrets: Vec<Value> = (0..12)
        .map(|i| secret("evil", format!("big-{i}"), format!("{cert_pem}{filler}")))
        .collect();
    secrets.insert(6, secret("evil", "huge".into(), filler.repeat(8)));
    secrets.push(json!({
        "metadata": { "name": "undecodable", "namespace": "evil" },
        "data": 5
    }));
    secrets.extend((0..200).map(|i| secret("evil", format!("small-{i}"), String::new())));
    secrets.push(secret("good", "cert".into(), cert_pem));

    let api = MockKubeApi::new();
    let ingresses = vec![ingress("good", "i", "good.example.com")];
    let (handles, stop) =
        start_ingress_controller(&api, secrets, ingresses, Default::default()).await;
    let tls_config = || {
        let acceptor = handles.tls_holder.load();
        let config = acceptor.as_ref().as_ref().unwrap().config().clone();
        config
    };
    eventually("the first sync", || {
        handles.state_holder.load().metrics.is_ready()
    })
    .await;
    assert_eq!(served_hosts(&handles), ["good.example.com"]);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio_rustls::TlsAcceptor::from(tls_config()).accept(server_io);
    let name = rustls::pki_types::ServerName::try_from("good.example.com").unwrap();
    let connector = build_insecure_tls_connector();
    let (client, server) = tokio::join!(connector.connect(name, client_io), server);
    server.unwrap();
    assert_eq!(
        client.unwrap().get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        cert.cert.der().as_ref()
    );

    let limits = api.list_limits.lock().clone();
    let of = |path: &str| -> Vec<usize> {
        let limits = limits.iter().filter(|(p, _)| p == path);
        limits.map(|(_, limit)| *limit).collect()
    };
    let secret_limits = of("/api/v1/secrets");
    assert_eq!(secret_limits[0], 500);
    assert!(secret_limits.contains(&1));
    assert!(
        secret_limits.len() < 40,
        "pages must grow again: {secret_limits:?}"
    );
    assert_eq!(of("/apis/networking.k8s.io/v1/ingresses"), [500]);
    let _ = stop.send(true);
}

#[tokio::test]
async fn a_namespace_beyond_its_budget_loses_only_its_own_objects() {
    let ingresses: Vec<Value> = (0..20)
        .map(|i| ingress("evil", &format!("i{i:02}"), &format!("h{i:02}.evil.com")))
        .chain([ingress("good", "i", "good.example.com")])
        .collect();
    let api = MockKubeApi::new();
    let cfg = KubeControllerConfig {
        max_namespace_bytes: 8 * 1024,
        ..Default::default()
    };
    let (handles, stop) = start_ingress_controller(&api, vec![], ingresses, cfg).await;
    eventually("the first sync", || {
        handles.state_holder.load().metrics.is_ready()
    })
    .await;
    let hosts = served_hosts(&handles);
    assert!(hosts.contains(&"good.example.com".to_string()));
    let kept = hosts.len() - 1;
    assert!((1..20).contains(&kept), "{hosts:?}");

    // One that grows beyond the budget is not served in its old version either.
    let path = "/apis/networking.k8s.io/v1/ingresses";
    let mut grown = ingress("evil", "i00", "h00.evil.com");
    grown["metadata"]["annotations"] = json!({ "axle.io/add-prefix": "/x".repeat(8 * 1024) });
    api.emit_watch(path, json!({ "type": "MODIFIED", "object": grown }));
    eventually("removal of the grown Ingress", || {
        !served_hosts(&handles).contains(&"h00.evil.com".to_string())
    })
    .await;
    assert!(served_hosts(&handles).contains(&"good.example.com".to_string()));
    let _ = stop.send(true);
}

/// Requests that wait for a slow backend must not keep the routes of every past state in memory.
#[tokio::test]
async fn slow_requests_do_not_keep_replaced_routes_alive() {
    let arrived = Arc::new(tokio::sync::Semaphore::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let (pod_arrived, pod_release) = (Arc::clone(&arrived), Arc::clone(&release));
    let pod = spawn_pod(move |_req| {
        let (arrived, release) = (Arc::clone(&pod_arrived), Arc::clone(&pod_release));
        async move {
            arrived.add_permits(1);
            let _permit = release.acquire().await.unwrap();
            Response::new(Full::new(Bytes::from("slow")))
        }
    })
    .await;

    let slow = |generation: usize| {
        let mut ing = ingress("good", "slow", "slow.example.com");
        ing["metadata"]["annotations"] = json!({
            "axle.io/timeout": "1h",
            "axle.io/cors-allow-origins": format!("https://{generation}.example.com")
        });
        ing
    };
    let api = MockKubeApi::new();
    let cfg = KubeControllerConfig {
        allow_loopback_endpoints: true,
        ..Default::default()
    };
    let (handles, stop) = start_ingress_controller(&api, vec![], vec![slow(0)], cfg).await;
    let holder = Arc::clone(&handles.state_holder);
    let slice = json!({
        "metadata": {
            "name": "app-1",
            "namespace": "good",
            "labels": { "kubernetes.io/service-name": "app" }
        },
        "endpoints": [{ "addresses": ["127.0.0.1"] }],
        "ports": [{ "port": pod.port() }]
    });
    eventually("the address of the pod", || {
        // Repeated, as the WATCH may start after the first event.
        let event = json!({ "type": "ADDED", "object": slice });
        api.emit_watch("/apis/discovery.k8s.io/v1/endpointslices", event);
        let state = holder.load();
        let backends = state.config.endpoints.iter().flat_map(|ep| &ep.backends);
        let mut hosts = backends.flat_map(|b| b.hosts.iter());
        hosts.any(|h| h.contains("127.0.0.1"))
    })
    .await;

    let (addr, srv_tx) = spawn_http_gw_listener(&holder).await;
    let client = reqwest::Client::new();
    let mut generations = Vec::new();
    let mut requests = Vec::new();
    for generation in 1..=15 {
        let current = Arc::downgrade(&holder.load_full());
        // The attacker chooses the method.
        let method = [Method::GET, Method::OPTIONS, Method::DELETE][generation % 3].clone();
        let request = client
            .request(method, format!("http://{addr}/x"))
            .header("Host", "slow.example.com")
            .header("Origin", format!("https://{}.example.com", generation - 1))
            .send();
        requests.push(tokio::spawn(request));
        arrived.acquire().await.unwrap().forget();

        api.emit_watch(
            "/apis/networking.k8s.io/v1/ingresses",
            json!({ "type": "MODIFIED", "object": slow(generation) }),
        );
        eventually("the next state", || {
            !std::ptr::eq(Arc::as_ptr(&holder.load_full()), current.as_ptr())
        })
        .await;
        generations.push(current);
    }
    let live = generations.iter().filter(|g| g.strong_count() > 0).count();
    assert!(live <= 1, "{live} of 15 replaced states are still alive");

    // Each request is still answered with the settings it was routed with.
    release.add_permits(requests.len());
    for (generation, request) in requests.into_iter().enumerate() {
        let response = request.await.unwrap().unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers()["access-control-allow-origin"],
            format!("https://{generation}.example.com")
        );
    }
    let _ = stop.send(true);
    let _ = srv_tx.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_namespace_does_not_delay_endpoints_of_others() {
    let busy = |name: usize, revision: usize| {
        let mut ing = ingress(
            &format!("busy{}", name % 2),
            &format!("many{name}"),
            "busy.example.com",
        );
        let path = ing["spec"]["rules"][0]["http"]["paths"][0].clone();
        let paths = (0..900).map(|i| {
            let mut path = path.clone();
            path["path"] = json!(format!("/{name}/{i}"));
            path
        });
        ing["spec"]["rules"][0]["http"]["paths"] = paths.collect();
        ing["metadata"]["annotations"] = json!({ "axle.io/timeout": format!("{}s", 5 + revision) });
        ing
    };
    let slice = |address: usize| {
        json!({
            "metadata": {
                "name": "app-1",
                "namespace": "good",
                "labels": { "kubernetes.io/service-name": "app" }
            },
            "endpoints": [{ "addresses": [format!("10.1.0.{address}")] }],
            "ports": [{ "port": 8080 }]
        })
    };
    let api = MockKubeApi::new();
    let mut ingresses = vec![ingress("good", "app", "good.example.com")];
    ingresses.extend((0..6).map(|name| busy(name, 0)));
    let (handles, stop) =
        start_ingress_controller(&api, vec![], ingresses, KubeControllerConfig::default()).await;
    let holder = Arc::clone(&handles.state_holder);

    let busy_api = api.clone();
    let updates = tokio::spawn(async move {
        for revision in (0..100).cycle() {
            let event = json!({ "type": "MODIFIED", "object": busy(0, revision) });
            busy_api.emit_watch("/apis/networking.k8s.io/v1/ingresses", event);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let is_served = |address: usize| {
        let address = format!("10.1.0.{address}");
        let state = holder.load();
        let backends = state.config.endpoints.iter().flat_map(|ep| &ep.backends);
        let mut hosts = backends.flat_map(|b| b.hosts.iter());
        hosts.any(|h| h.contains(&address))
    };
    let next_state = async || {
        let current = Arc::downgrade(&holder.load_full());
        eventually("the next state", || {
            !std::ptr::eq(Arc::as_ptr(&holder.load_full()), current.as_ptr())
        })
        .await;
    };
    // How often the changes of the busy namespace are used, once its pauses have reached their full length.
    for _ in 0..5 {
        next_state().await;
    }
    let start = std::time::Instant::now();
    for _ in 0..2 {
        next_state().await;
    }
    let interval = start.elapsed() / 2;

    let mut delays = Vec::new();
    for address in 1..=6 {
        next_state().await;
        let start = std::time::Instant::now();
        eventually("the new address", || {
            // Repeated, as the WATCH may start after the first event.
            let event = json!({ "type": "MODIFIED", "object": slice(address) });
            api.emit_watch("/apis/discovery.k8s.io/v1/endpointslices", event);
            is_served(address)
        })
        .await;
        if address > 1 {
            delays.push(start.elapsed());
        }
        // Long enough that this namespace is not a busy one itself.
        tokio::time::sleep(interval).await;
    }
    updates.abort();
    // Not the slowest, as a busy machine can hold up a single one. If they had to wait, all of them would.
    delays.sort();
    assert!(delays[2] < interval, "{delays:?} instead of {interval:?}");
    let _ = stop.send(true);
}

/// Answers requests once `release` allows it, and echoes what comes over a WebSocket.
async fn spawn_slow_or_websocket_pod(
    arrived: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (arrived, release) = (Arc::clone(&arrived), Arc::clone(&release));
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap().to_lowercase();
                if head.contains("upgrade: websocket") {
                    let accepted = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\n\
                                    upgrade: websocket\r\n\
                                    sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    stream.write_all(accepted.as_bytes()).await.unwrap();
                    arrived.add_permits(1);
                    let (mut read, mut write) = stream.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                } else {
                    arrived.add_permits(1);
                    let _permit = release.acquire().await.unwrap();
                    let answer = "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nslow";
                    stream.write_all(answer.as_bytes()).await.unwrap();
                }
            });
        }
    });
    addr
}

async fn free_tcp_and_udp_port() -> SocketAddr {
    loop {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        if TcpListener::bind(addr).await.is_ok() {
            break addr;
        }
    }
}

#[tokio::test]
async fn http3_and_websocket_requests_keep_only_their_own_route() {
    let host = "slow.example.com";
    let arrived = Arc::new(tokio::sync::Semaphore::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let pod = spawn_slow_or_websocket_pod(Arc::clone(&arrived), Arc::clone(&release)).await;

    let (cert_pem, key_pem, cert) = super::http3_test::make_self_signed_cert(host);
    let secret = json!({
        "metadata": { "name": "cert", "namespace": "good" },
        "type": "kubernetes.io/tls",
        "data": { "tls.crt": B64.encode(cert_pem), "tls.key": B64.encode(key_pem) }
    });
    let slow = |generation: usize| {
        let mut ing = ingress("good", "slow", host);
        ing["spec"]["tls"] = json!([{ "hosts": [host], "secretName": "cert" }]);
        ing["metadata"]["annotations"] = json!({
            "axle.io/timeout": "1h",
            "axle.io/max-body-bytes": format!("{}", 1_000_000 + generation)
        });
        ing
    };
    let listen = free_tcp_and_udp_port().await;
    let api = MockKubeApi::new();
    let mut cfg = KubeControllerConfig {
        allow_loopback_endpoints: true,
        ..Default::default()
    };
    cfg.server.listen = listen.to_string();
    cfg.server.http3 = true;
    let (handles, stop) = start_ingress_controller(&api, vec![secret], vec![slow(0)], cfg).await;
    let holder = Arc::clone(&handles.state_holder);
    let slice = json!({
        "metadata": {
            "name": "app-1",
            "namespace": "good",
            "labels": { "kubernetes.io/service-name": "app" }
        },
        "endpoints": [{ "addresses": ["127.0.0.1"] }],
        "ports": [{ "port": pod.port() }]
    });
    eventually("the address of the pod", || {
        // Repeated, as the WATCH may start after the first event.
        let event = json!({ "type": "ADDED", "object": slice });
        api.emit_watch("/apis/discovery.k8s.io/v1/endpointslices", event);
        let state = holder.load();
        let backends = state.config.endpoints.iter().flat_map(|ep| &ep.backends);
        let mut hosts = backends.flat_map(|b| b.hosts.iter());
        hosts.any(|h| h.contains("127.0.0.1"))
    })
    .await;
    let mut server_stop = stop.subscribe();
    let server = axle::server::run_server_with_tls_holder(
        Arc::clone(&holder),
        Arc::clone(&handles.tls_holder),
        async move {
            let _ = server_stop.changed().await;
        },
    );
    tokio::spawn(server);
    let (plain, plain_stop) = spawn_http_gw_listener(&holder).await;

    let endpoint = super::http3_test::build_h3_client_endpoint(cert);
    let mut generations = Vec::new();
    let mut requests = Vec::new();
    let mut sockets = Vec::new();
    for generation in 1..=6 {
        let current = Arc::downgrade(&holder.load_full());
        let endpoint = endpoint.clone();
        requests.push(tokio::spawn(async move {
            super::http3_test::send_h3_request(&endpoint, listen, host, "GET", "/", None).await
        }));
        let mut socket = TcpStream::connect(plain).await.unwrap();
        let request = format!(
            "GET /ws HTTP/1.1\r\nhost: {host}\r\nconnection: upgrade\r\nupgrade: websocket\r\n\
             sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        arrived.acquire_many(2).await.unwrap().forget();
        sockets.push(socket);

        api.emit_watch(
            "/apis/networking.k8s.io/v1/ingresses",
            json!({ "type": "MODIFIED", "object": slow(generation) }),
        );
        eventually("the next state", || {
            !std::ptr::eq(Arc::as_ptr(&holder.load_full()), current.as_ptr())
        })
        .await;
        generations.push(current);
    }
    let live = generations.iter().filter(|g| g.strong_count() > 0).count();
    assert!(live <= 1, "{live} of 6 replaced states are still alive");

    release.add_permits(requests.len());
    for request in requests {
        let (status, _, body) = request.await.unwrap();
        assert_eq!((status, body.as_str()), (StatusCode::OK, "slow"));
    }
    for mut socket in sockets {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 101"));
        socket.write_all(b"ping").await.unwrap();
        let mut echo = [0; 4];
        socket.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
    }
    let _ = stop.send(true);
    let _ = plain_stop.send(());
}

#[tokio::test]
async fn no_status_is_written_from_an_incomplete_snapshot() {
    for leader_election in [true, false] {
        check_status_of_an_incomplete_snapshot(leader_election).await;
    }
}

async fn check_status_of_an_incomplete_snapshot(leader_election: bool) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let api = MockKubeApi::new();
    let gateway_api = "/apis/gateway.networking.k8s.io/v1";
    let class = json!({
        "metadata": { "name": "axle", "generation": 1 },
        "spec": { "controllerName": "axle.io/gateway-controller" }
    });
    let gateway = json!({
        "metadata": { "name": "gw", "namespace": "infra", "generation": 1 },
        "spec": {
            "gatewayClassName": "axle",
            "listeners": [{ "name": "http", "port": 80, "protocol": "HTTP" }]
        }
    });
    let route = json!({
        "metadata": { "name": "r", "namespace": "infra", "generation": 1 },
        "spec": { "parentRefs": [{ "name": "gw" }], "hostnames": ["a.example.com"], "rules": [{}] },
        "status": { "parents": [{
            "parentRef": { "name": "gw" },
            "controllerName": "axle.io/gateway-controller",
            "conditions": []
        }] }
    });
    for (kind, items) in [
        ("gatewayclasses", vec![class]),
        ("gateways", vec![gateway]),
        ("httproutes", vec![route]),
        ("grpcroutes", vec![]),
        ("referencegrants", vec![]),
    ] {
        api.set_list(&format!("{gateway_api}/{kind}"), items, "1");
    }
    api.set_list("/api/v1/services", vec![], "1");
    api.set_list("/api/v1/secrets", vec![], "1");
    api.set_list("/apis/discovery.k8s.io/v1/endpointslices", vec![], "1");
    let (gate_tx, gate_rx) = watch::channel(false);
    api.set_list_gate("/gateways", gate_rx);

    let cfg = KubeControllerConfig {
        mode: KubeMode::Gateway,
        leader_election,
        lease_namespace: "axle-system".into(),
        reconcile_debounce: Duration::from_millis(5),
        ..Default::default()
    };
    let client = test_kube_client(Arc::clone(&api).start().await);
    let (stop, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(client, cfg, stop_rx).unwrap();
    // Without Gateways, the status that Axle wrote before would be removed from the route.
    eventually("the other lists", || api.list_limits.lock().len() >= 7).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(api.status_patches().is_empty());
    assert!(api.leases.lock().is_empty());
    let is_leader = &handles.is_leader;
    assert!(!leader_election || !is_leader.load(std::sync::atomic::Ordering::Acquire));

    gate_tx.send(true).unwrap();
    let path = format!("{gateway_api}/namespaces/infra/httproutes/r/status");
    eventually("the status of the route", || {
        api.status_patches().iter().any(|(p, _)| *p == path)
    })
    .await;
    for (_, body) in api.status_patches().iter().filter(|(p, _)| *p == path) {
        let accepted = &body["status"]["parents"][0]["conditions"][0];
        assert_eq!(accepted["status"], "True", "{body}");
    }
    assert_eq!(!api.leases.lock().is_empty(), leader_election);
    let _ = stop.send(true);
}

const GATEWAY_API: &str = "/apis/gateway.networking.k8s.io/v1";

/// A Gateway controller for these objects, by the end of their path. Kinds without any do not exist.
async fn start_gateway_controller(
    api: &Arc<MockKubeApi>,
    objects: &[(&str, Vec<Value>)],
    cfg: KubeControllerConfig,
) -> (
    axle::k8s::controller::KubeControllerHandles,
    watch::Sender<bool>,
) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for core in ["services", "secrets"] {
        api.set_list(&format!("/api/v1/{core}"), vec![], "1");
    }
    api.set_list("/apis/discovery.k8s.io/v1/endpointslices", vec![], "1");
    let class = json!({
        "metadata": { "name": "axle" },
        "spec": { "controllerName": "axle.io/gateway-controller" }
    });
    api.set_list(&format!("{GATEWAY_API}/gatewayclasses"), vec![class], "1");
    for kind in ["gateways", "httproutes"] {
        api.set_list(&format!("{GATEWAY_API}/{kind}"), vec![], "1");
    }
    for (path, objects) in objects {
        api.set_list(path, objects.clone(), "1");
    }
    let client = test_kube_client(Arc::clone(api).start().await);
    let cfg = KubeControllerConfig {
        mode: KubeMode::Gateway,
        leader_election: false,
        reconcile_debounce: Duration::from_millis(5),
        allow_loopback_endpoints: true,
        ..cfg
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(client, cfg, stop_rx).unwrap();
    (handles, stop_tx)
}

/// Status, reason and message of a condition in the last status of an object. `conditions` leads to them.
fn last_condition(
    api: &MockKubeApi,
    object: &str,
    conditions: &str,
    kind: &str,
) -> Option<(String, String, String)> {
    let patches = api.status_patches();
    let path = format!("/{object}/status");
    let (_, body) = patches.iter().rev().find(|(p, _)| p.ends_with(&path))?;
    let conditions = body.pointer(conditions)?.as_array()?;
    let condition = conditions.iter().find(|c| c["type"] == kind)?;
    let text = |field: &str| condition[field].as_str().unwrap().to_string();
    Some((text("status"), text("reason"), text("message")))
}

/// One listener for the namespaces with the label `gateway: public`, and a route in `team`.
fn selecting_gateway() -> Vec<(&'static str, Vec<Value>)> {
    let selector = json!({ "matchLabels": { "gateway": "public" } });
    let gateway = json!({
        "metadata": { "name": "gw", "namespace": "infra" },
        "spec": { "gatewayClassName": "axle", "listeners": [{
            "name": "web", "port": 80, "protocol": "HTTP",
            "allowedRoutes": { "namespaces": { "from": "Selector", "selector": selector } }
        }] }
    });
    let redirect = json!({ "type": "RequestRedirect", "requestRedirect": { "scheme": "https" } });
    let route = json!({
        "metadata": { "name": "r", "namespace": "team" },
        "spec": {
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": ["team.org"],
            "rules": [{ "filters": [redirect] }]
        }
    });
    vec![
        ("/apis/gateway.networking.k8s.io/v1/gateways", vec![gateway]),
        ("/apis/gateway.networking.k8s.io/v1/httproutes", vec![route]),
    ]
}

#[tokio::test]
async fn the_labels_of_a_namespace_decide_about_its_routes_as_they_change() {
    let team = |labels: Value| json!({ "metadata": { "name": "team", "labels": labels } });
    let api = MockKubeApi::new();
    let mut objects = selecting_gateway();
    objects.push(("/api/v1/namespaces", vec![team(json!({ "other": "x" }))]));
    let (handles, _stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    eventually("ready without the route", || {
        handles.state_holder.load().metrics.is_ready() && served_hosts(&handles).is_empty()
    })
    .await;
    let change = |labels: Value| {
        let event = json!({ "type": "MODIFIED", "object": team(labels) });
        api.emit_watch("/api/v1/namespaces", event);
    };
    // Until the watch has started, there is nobody to tell.
    eventually("the route is served", || {
        change(json!({ "gateway": "public" }));
        served_hosts(&handles) == ["team.org"]
    })
    .await;
    change(json!({ "gateway": "internal" }));
    eventually("the route is gone", || served_hosts(&handles).is_empty()).await;
}

#[tokio::test]
async fn without_permission_for_namespaces_only_selecting_listeners_are_affected() {
    let api = MockKubeApi::new();
    api.forbidden.lock().push("/api/v1/namespaces");
    // The API server does not tell with this that the cluster does not have the resource.
    let policies = "/apis/gateway.networking.k8s.io/v1/backendtlspolicies";
    api.forbidden.lock().push(policies);
    let objects = selecting_gateway();
    let (handles, _stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    eventually("ready", || handles.state_holder.load().metrics.is_ready()).await;
    let conditions = "/status/listeners/0/conditions";
    eventually("the status tells it", || {
        let accepted = last_condition(&api, "gateways/gw", conditions, "Accepted");
        accepted.is_some_and(|(.., message)| message.contains("no permission to list and watch"))
    })
    .await;
    let programmed = last_condition(&api, "gateways/gw", conditions, "Programmed");
    assert_eq!(programmed.unwrap().0, "False");
    let metrics = handles.state_holder.load().metrics.render_prometheus();
    for (resource, value) in [
        ("namespaces", 1),
        ("gateways", 0),
        ("backendtlspolicies", 0),
    ] {
        let line =
            format!("axle_controller_resource_unreadable{{resource=\"{resource}\"}} {value}\n");
        assert!(metrics.contains(&line), "{line}{metrics}");
    }
    assert!(served_hosts(&handles).is_empty());
}

/// A CA, and certificates that it issued.
struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl Ca {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        let issuer = rcgen::Issuer::new(params, key);
        Self { issuer, pem }
    }

    fn issue(
        &self,
        name: &str,
    ) -> (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
        (vec![cert.der().clone()], key.into())
    }

    /// The data of a Secret or ConfigMap with it.
    fn config_map(&self, ns: &str, name: &str) -> Value {
        json!({ "metadata": { "name": name, "namespace": ns }, "data": { "ca.crt": self.pem } })
    }
}

/// An HTTPS server that answers with the server name that the client asked for.
async fn spawn_tls_pod(ca: &Ca, name: &str) -> SocketAddr {
    let (chain, key) = ca.issue(name);
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let name = stream.get_ref().1.server_name().unwrap_or("").to_string();
                let service = service_fn(move |_| {
                    let body = Full::new(Bytes::from(name.clone()));
                    async move { Ok::<_, Infallible>(Response::new(body)) }
                });
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });
    address
}

fn service_with_pod(ns: &str, name: &str, pod: SocketAddr) -> [(&'static str, Value); 2] {
    let service = json!({
        "metadata": { "name": name, "namespace": ns },
        "spec": { "clusterIP": "10.96.0.10", "ports": [{ "port": 80 }] }
    });
    let slice = json!({
        "metadata": { "name": name, "namespace": ns,
            "labels": { "kubernetes.io/service-name": name } },
        "addressType": "IPv4",
        "endpoints": [{ "addresses": [pod.ip().to_string()], "conditions": { "ready": true } }],
        "ports": [{ "port": pod.port() }]
    });
    [
        ("/api/v1/services", service),
        ("/apis/discovery.k8s.io/v1/endpointslices", slice),
    ]
}

/// Status and body of a plain-HTTP request.
async fn get(address: SocketAddr, host: &str, path: &str) -> (u16, String) {
    let stream = TcpStream::connect(address).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(connection);
    let request = Request::get(path).header("host", host);
    let request = request.body(Full::new(Bytes::new())).unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn a_backend_is_verified_by_the_ca_and_name_of_its_policy() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (ca, other) = (Ca::new(), Ca::new());
    let pod = spawn_tls_pod(&ca, "app.internal").await;
    let services = ["good", "name", "plain"].map(|name| service_with_pod("infra", name, pod));
    let list = |at: usize| services.iter().map(|s| s[at].1.clone()).collect::<Vec<_>>();
    let policy = |service: &str, hostname: &str| {
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "metadata": { "name": service, "namespace": "infra" },
            "spec": {
                "targetRefs": [{ "group": "", "kind": "Service", "name": service }],
                "validation": {
                    "hostname": hostname,
                    "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "ca" }]
                }
            }
        })
    };
    let rule = |service: &str| {
        let path = json!({ "type": "PathPrefix", "value": format!("/{service}") });
        json!({
            "matches": [{ "path": path }],
            "backendRefs": [{ "name": service, "port": 80 }]
        })
    };
    let route = json!({
        "metadata": { "name": "r", "namespace": "infra" },
        "spec": {
            "parentRefs": [{ "name": "gw" }],
            "rules": [rule("good"), rule("name"), rule("plain")]
        }
    });
    let gateway = json!({
        "metadata": { "name": "gw", "namespace": "infra" },
        "spec": { "gatewayClassName": "axle", "listeners": [
            { "name": "web", "port": 80, "protocol": "HTTP" }
        ] }
    });
    let policies = vec![policy("good", "app.internal"), policy("name", "x.internal")];
    let objects = [
        ("/api/v1/services", list(0)),
        ("/apis/discovery.k8s.io/v1/endpointslices", list(1)),
        ("/api/v1/configmaps", vec![ca.config_map("infra", "ca")]),
        ("/apis/gateway.networking.k8s.io/v1/gateways", vec![gateway]),
        ("/apis/gateway.networking.k8s.io/v1/httproutes", vec![route]),
        (
            "/apis/gateway.networking.k8s.io/v1/backendtlspolicies",
            policies,
        ),
    ];
    let api = MockKubeApi::new();
    let (handles, _stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    eventually("ready", || handles.state_holder.load().metrics.is_ready()).await;
    let (address, _server) = spawn_http_gw_listener(&handles.state_holder).await;

    let good = get(address, "a.org", "/good").await;
    assert_eq!(
        good,
        (200, "app.internal".to_string()),
        "the name is sent as SNI"
    );
    assert_eq!(get(address, "a.org", "/name").await.0, 502);
    // The pod only speaks TLS.
    assert_ne!(get(address, "a.org", "/plain").await.0, 200);
    let condition = |policy: &str, kind: &str| {
        let object = format!("backendtlspolicies/{policy}");
        last_condition(&api, &object, "/status/ancestors/0/conditions", kind)
    };
    eventually("a status", || condition("good", "Accepted").is_some()).await;
    assert_eq!(condition("good", "Accepted").unwrap().0, "True");

    // Another CA is used at once, and one that is gone makes all requests fail.
    let change = |kind: &str, object: Value| {
        let event = json!({ "type": kind, "object": object });
        api.emit_watch("/api/v1/configmaps", event);
    };
    let changed = |status: u16| async move {
        for _ in 0..500 {
            if get(address, "a.org", "/good").await.0 == status {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no {status}");
    };
    change("MODIFIED", other.config_map("infra", "ca"));
    changed(502).await;
    change("MODIFIED", ca.config_map("infra", "ca"));
    changed(200).await;
    change("DELETED", ca.config_map("infra", "ca"));
    changed(500).await;
    eventually("the status tells it", || {
        let accepted = condition("good", "Accepted");
        accepted.is_some_and(|(_, reason, _)| reason == "NoValidCACertificate")
    })
    .await;
    let resolved = condition("good", "ResolvedRefs").unwrap();
    assert_eq!(resolved.1, "InvalidCACertificateRef");
}

#[tokio::test]
async fn an_ingress_verifies_its_backend_by_the_ca_of_a_secret() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (ca, other) = (Ca::new(), Ca::new());
    let pod = spawn_tls_pod(&ca, "app.good.svc").await;
    let secret = |name: &str, ca: &Ca| {
        json!({
            "metadata": { "name": name, "namespace": "good" },
            "type": "kubernetes.io/tls",
            "data": { "ca.crt": B64.encode(&ca.pem) }
        })
    };
    let with_ca = |name: &str| {
        let mut ingress = ingress("good", name, &format!("{name}.org"));
        ingress["metadata"]["annotations"] = json!({ "axle.io/backend-ca-secret": name });
        ingress
    };
    let api = MockKubeApi::new();
    let cfg = KubeControllerConfig {
        allow_loopback_endpoints: true,
        ..Default::default()
    };
    let secrets = vec![secret("right", &ca), secret("wrong", &other)];
    let ingresses = vec![with_ca("right"), with_ca("wrong")];
    let (handles, _stop) = start_ingress_controller(&api, secrets, ingresses, cfg).await;
    let [_, (path, slice)] = service_with_pod("good", "app", pod);
    let (address, _server) = spawn_http_gw_listener(&handles.state_holder).await;
    let mut answer = (0, String::new());
    for _ in 0..500 {
        api.emit_watch(path, json!({ "type": "ADDED", "object": slice }));
        answer = get(address, "right.org", "/").await;
        if answer.0 == 200 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(answer, (200, "app.good.svc".to_string()));
    assert_eq!(get(address, "wrong.org", "/").await.0, 502);
}

type ClientCert = (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
);

/// An HTTP/1.1 connection over TLS that can send several requests, or `None` if it is refused.
async fn connect_tls(
    address: SocketAddr,
    server_name: &str,
    cert: Option<&ClientCert>,
) -> Option<hyper::client::conn::http1::SendRequest<Full<Bytes>>> {
    let builder = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::common::NoVerifyCertVerifier));
    let config = match cert {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(address).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from(server_name.to_string()).unwrap();
    let stream = connector.connect(name, stream).await.ok()?;
    let io = TokioIo::new(stream);
    let (sender, connection) = hyper::client::conn::http1::handshake(io).await.ok()?;
    tokio::spawn(connection);
    Some(sender)
}

/// Status and body, or `None` if the connection is closed instead.
async fn send(
    connection: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    host: &str,
) -> Option<(u16, String)> {
    let request = Request::get("/").header("host", host);
    // Nobody may claim to be somebody else.
    let request = request.header("x-client-cert-san", "forged");
    let request = request.body(Full::new(Bytes::new())).unwrap();
    connection.ready().await.ok()?;
    let response = connection.send_request(request).await.ok()?;
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.ok()?.to_bytes();
    Some((status, String::from_utf8_lossy(&body).into_owned()))
}

#[tokio::test]
async fn a_gateway_verifies_clients_by_hostname() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (ca, other) = (Ca::new(), Ca::new());
    // Answers with the names in the certificate of the client.
    let pod = spawn_pod(|req| async move {
        let names = req.headers().get("x-client-cert-san");
        let names = names.map_or("nobody", |names| names.to_str().unwrap());
        Response::new(Full::new(Bytes::from(names.to_string())))
    })
    .await;
    let reference = json!([{ "group": "", "kind": "ConfigMap", "name": "clients" }]);
    let validation =
        |mode: &str| json!({ "validation": { "caCertificateRefs": reference, "mode": mode } });
    let listener = |host: &str, port: u16| {
        json!({
            "name": format!("l{port}"), "port": port, "protocol": "HTTPS", "hostname": host,
            "tls": { "certificateRefs": [{ "name": "cert" }] }
        })
    };
    let gateway = json!({
        "metadata": { "name": "gw", "namespace": "infra" },
        "spec": {
            "gatewayClassName": "axle",
            "tls": { "frontend": {
                "default": validation("AllowValidOnly"),
                "perPort": [
                    { "port": 8443, "tls": {} },
                    { "port": 9443, "tls": validation("AllowInsecureFallback") }
                ]
            } },
            "listeners": [
                listener("*.strict.org", 443),
                listener("open.org", 8443),
                listener("loose.org", 9443)
            ]
        }
    });
    let route = json!({
        "metadata": { "name": "r", "namespace": "infra" },
        "spec": {
            "parentRefs": [{ "name": "gw" }],
            "rules": [{ "backendRefs": [{ "name": "app", "port": 80 }] }]
        }
    });
    let names = ["a.strict.org", "a.b.strict.org", "open.org", "loose.org"];
    let cert = rcgen::generate_simple_self_signed(names.map(String::from)).unwrap();
    let secret = json!({
        "metadata": { "name": "cert", "namespace": "infra" },
        "type": "kubernetes.io/tls",
        "data": {
            "tls.crt": B64.encode(cert.cert.pem()),
            "tls.key": B64.encode(cert.signing_key.serialize_pem())
        }
    });
    let [service, slice] = service_with_pod("infra", "app", pod);
    let objects = [
        (service.0, vec![service.1]),
        (slice.0, vec![slice.1]),
        ("/api/v1/secrets", vec![secret]),
        (
            "/api/v1/configmaps",
            vec![ca.config_map("infra", "clients")],
        ),
        ("/apis/gateway.networking.k8s.io/v1/gateways", vec![gateway]),
        ("/apis/gateway.networking.k8s.io/v1/httproutes", vec![route]),
    ];
    let address = free_tcp_and_udp_port().await;
    let mut cfg = KubeControllerConfig {
        tls_enabled: true,
        gateway_https_ports: vec![443, 8443, 9443],
        ..Default::default()
    };
    cfg.server.listen = address.to_string();
    cfg.server.http3 = true;
    let api = MockKubeApi::new();
    let (handles, stop) = start_gateway_controller(&api, &objects, cfg).await;
    eventually("ready", || handles.state_holder.load().metrics.is_ready()).await;
    let mut server_stop = stop.subscribe();
    tokio::spawn(axle::server::run_server_with_tls_holder(
        Arc::clone(&handles.state_holder),
        Arc::clone(&handles.tls_holder),
        async move {
            let _ = server_stop.changed().await;
        },
    ));
    let mut is_listening = false;
    for _ in 0..500 {
        is_listening = TcpStream::connect(address).await.is_ok();
        if is_listening {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(is_listening);

    let (valid, foreign) = (ca.issue("alice"), other.issue("mallory"));
    let answer = async |name: &str, host: &str, cert: Option<&ClientCert>| {
        let mut connection = connect_tls(address, name, cert).await?;
        send(&mut connection, host).await
    };
    let ok = |body: &str| Some((200, body.to_string()));
    for host in ["a.strict.org", "a.b.strict.org"] {
        assert_eq!(answer(host, host, Some(&valid)).await, ok("alice"));
        assert_eq!(answer(host, host, Some(&foreign)).await, None);
        assert_eq!(answer(host, host, None).await, None);
    }
    assert_eq!(answer("open.org", "open.org", None).await, ok("nobody"));
    // The name of another host does not lead around the verification.
    for host in ["a.strict.org", "A.Strict.org.", "a.strict.org:443"] {
        let status = answer("open.org", host, None).await.unwrap().0;
        assert_eq!(status, 421, "{host}");
    }
    let loose = |cert| answer("loose.org", "loose.org", cert);
    assert_eq!(loose(Some(&valid)).await, ok("alice"));
    assert_eq!(loose(None).await, ok("nobody"));
    // Served, but without a name that nobody has confirmed.
    assert_eq!(loose(Some(&foreign)).await, ok("nobody"));

    // Over HTTP/3, nobody is asked for a certificate.
    let endpoint = super::http3_test::build_h3_client_endpoint(cert.cert.der().clone());
    let mut statuses = Vec::new();
    for host in ["open.org", "a.strict.org", "loose.org"] {
        let answer =
            super::http3_test::send_h3_request(&endpoint, address, host, "GET", "/", None).await;
        statuses.push(answer.0.as_u16());
    }
    assert_eq!(statuses, [200, 421, 421]);

    // Another CA also counts for open connections.
    let mut open = connect_tls(address, "a.strict.org", Some(&valid))
        .await
        .unwrap();
    assert_eq!(send(&mut open, "a.strict.org").await, ok("alice"));
    let event = json!({ "type": "MODIFIED", "object": other.config_map("infra", "clients") });
    api.emit_watch("/api/v1/configmaps", event);
    let mut is_changed = false;
    for _ in 0..500 {
        is_changed = answer("a.strict.org", "a.strict.org", Some(&foreign))
            .await
            .is_some();
        if is_changed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(is_changed);
    let last = send(&mut open, "a.strict.org").await;
    assert!(last.is_none_or(|(status, _)| status == 421));
    assert_eq!(
        answer("a.strict.org", "a.strict.org", Some(&valid)).await,
        None
    );

    // Without the CA nobody is let in or stays, but other hostnames go on.
    let mut open = connect_tls(address, "a.strict.org", Some(&foreign))
        .await
        .unwrap();
    assert_eq!(send(&mut open, "a.strict.org").await, ok("mallory"));
    let event = json!({ "type": "DELETED", "object": other.config_map("infra", "clients") });
    api.emit_watch("/api/v1/configmaps", event);
    for _ in 0..500 {
        let refused = answer("a.strict.org", "a.strict.org", Some(&foreign)).await;
        if refused.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        answer("a.strict.org", "a.strict.org", Some(&foreign)).await,
        None
    );
    assert_eq!(answer("open.org", "open.org", None).await, ok("nobody"));
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        while open.ready().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    closed.await.expect("an open connection must be closed");
    eventually("the status tells it", || {
        let conditions = "/status/listeners/0/conditions";
        let accepted = last_condition(&api, "gateways/gw", conditions, "Accepted");
        accepted.is_some_and(|(_, reason, _)| reason == "NoValidCACertificate")
    })
    .await;
}

#[tokio::test]
async fn a_slow_upload_keeps_the_client_for_its_backend_when_the_cas_change() {
    let ca = Ca::new();
    let pods = [
        spawn_tls_pod(&ca, "app.internal").await,
        spawn_tls_pod(&ca, "app.internal").await,
    ];
    let to = |name: &str| json!({ "name": name, "port": 80 });
    let mirror = json!({ "type": "RequestMirror", "requestMirror": { "backendRef": to("b") } });
    let gateway = json!({
        "metadata": { "name": "gw", "namespace": "infra" },
        "spec": {
            "gatewayClassName": "axle",
            "listeners": [{ "name": "web", "port": 80, "protocol": "HTTP" }]
        }
    });
    let route = json!({
        "metadata": { "name": "r", "namespace": "infra" },
        "spec": {
            "parentRefs": [{ "name": "gw" }],
            "hostnames": ["a.org"],
            // Because of the mirror, the body is read before the backend gets anything.
            "rules": [{
                "filters": [mirror],
                "backendRefs": [to("a"), to("b")],
                "timeouts": { "request": "30s" }
            }]
        }
    });
    let policy = |name: &str| {
        json!({
            "metadata": { "name": name, "namespace": "infra" },
            "spec": {
                "targetRefs": [{ "group": "", "kind": "Service", "name": name }],
                "validation": {
                    "hostname": "app.internal",
                    "caCertificateRefs": [{ "group": "", "kind": "ConfigMap", "name": "ca" }]
                }
            }
        })
    };
    let [service_a, slice_a] = service_with_pod("infra", "a", pods[0]);
    let [service_b, slice_b] = service_with_pod("infra", "b", pods[1]);
    let objects = [
        (service_a.0, vec![service_a.1, service_b.1]),
        (slice_a.0, vec![slice_a.1, slice_b.1]),
        ("/api/v1/configmaps", vec![ca.config_map("infra", "ca")]),
        (
            "/apis/gateway.networking.k8s.io/v1/backendtlspolicies",
            vec![policy("a"), policy("b")],
        ),
        ("/apis/gateway.networking.k8s.io/v1/gateways", vec![gateway]),
        ("/apis/gateway.networking.k8s.io/v1/httproutes", vec![route]),
    ];
    let api = MockKubeApi::new();
    let (handles, _stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    eventually("ready", || handles.state_holder.load().metrics.is_ready()).await;
    let (address, _server) = spawn_http_gw_listener(&handles.state_holder).await;
    assert_eq!(get(address, "a.org", "/").await.0, 200);

    let mut slow = TcpStream::connect(address).await.unwrap();
    let head =
        "POST / HTTP/1.1\r\nhost: a.org\r\nconnection: close\r\ncontent-length: 10\r\n\r\nfirst";
    slow.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let state = Arc::downgrade(&handles.state_holder.load_full());
    let event = json!({ "type": "MODIFIED", "object": Ca::new().config_map("infra", "ca") });
    api.emit_watch("/api/v1/configmaps", event);
    // With the state, the configuration gives up its clients.
    eventually("another state", || state.strong_count() == 0).await;
    assert_eq!(get(address, "a.org", "/").await.0, 502);

    slow.write_all(b" last").await.unwrap();
    let mut answer = String::new();
    slow.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

fn gateway_with_routes(routes: Vec<Value>) -> Vec<(&'static str, Vec<Value>)> {
    let allowed = json!({ "namespaces": { "from": "All" } });
    let listener =
        json!({ "name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": allowed });
    let gateway = json!({
        "metadata": { "name": "gw", "namespace": "infra", "uid": "gw-1" },
        "spec": { "gatewayClassName": "axle", "listeners": [listener] }
    });
    vec![(GATEWAYS, vec![gateway]), (HTTP_ROUTES, routes)]
}

const GATEWAYS: &str = "/apis/gateway.networking.k8s.io/v1/gateways";
const HTTP_ROUTES: &str = "/apis/gateway.networking.k8s.io/v1/httproutes";

fn route(ns: &str, name: &str, uid: &str) -> Value {
    json!({
        "metadata": { "name": name, "namespace": ns, "uid": uid, "resourceVersion": "1" },
        "spec": {
            "parentRefs": [{ "name": "gw", "namespace": "infra" }],
            "hostnames": [format!("{name}.{ns}.example.com")],
            "rules": [{}]
        }
    })
}

#[tokio::test]
async fn only_a_websocket_connect_gets_the_route_for_get() {
    let redirect = |method: Option<&str>, hostname: &str| {
        let mut rule = json!({
            "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
            "filters": [{
                "type": "RequestRedirect",
                "requestRedirect": { "hostname": hostname }
            }]
        });
        if let Some(method) = method {
            rule["matches"][0]["method"] = json!(method);
        }
        rule
    };
    let mut route = route("team", "r", "1");
    route["spec"]["rules"] = json!([redirect(Some("GET"), "get.org"), redirect(None, "any.org")]);
    let api = MockKubeApi::new();
    let objects = gateway_with_routes(vec![route]);
    let (handles, _stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    eventually("the route", || !served_hosts(&handles).is_empty()).await;
    let (address, _server) = spawn_http_gw_listener(&handles.state_holder).await;

    let stream = TokioIo::new(TcpStream::connect(address).await.unwrap());
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), stream)
            .await
            .unwrap();
    tokio::spawn(connection);
    let mut location = async |method: Method, protocol: Option<&'static str>| {
        let mut request = Request::builder()
            .method(method)
            .uri("http://r.team.example.com/x")
            .body(Full::new(Bytes::new()))
            .unwrap();
        if let Some(protocol) = protocol {
            let protocol = hyper::ext::Protocol::from_static(protocol);
            request.extensions_mut().insert(protocol);
        }
        let response = sender.send_request(request).await.unwrap();
        let location = response.headers().get("location");
        let location = location.map(|l| l.to_str().unwrap().to_string());
        (response.status().as_u16(), location.unwrap_or_default())
    };
    let get = (302, "http://get.org/x".to_string());
    let any = (302, "http://any.org/x".to_string());
    // Also waits for the settings of the server, which allow a protocol.
    assert_eq!(location(Method::GET, None).await, get);
    assert_eq!(location(Method::POST, None).await, any);
    assert_eq!(location(Method::CONNECT, Some("websocket")).await, get);
    assert_eq!(location(Method::CONNECT, Some("connect-udp")).await, any);
}

fn accepted_at(route: &Value) -> Option<&str> {
    let parents = route["status"]["parents"].as_array()?;
    let own = parents
        .iter()
        .find(|p| p["controllerName"] == "axle.io/gateway-controller")?;
    own["conditions"][0]["lastTransitionTime"].as_str()
}

#[tokio::test]
async fn an_object_that_is_created_again_gets_a_status() {
    let api = MockKubeApi::new();
    let objects = gateway_with_routes(vec![route("team", "r", "1")]);
    let (handles, stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    let has_status = || accepted_at(&api.object(HTTP_ROUTES, "r")).is_some();
    eventually("the status", has_status).await;
    // With the same content, so that only the UID differs.
    let event = json!({ "type": "MODIFIED", "object": route("team", "r", "2") });
    api.emit_watch(HTTP_ROUTES, event);
    assert!(!has_status());
    eventually("the status of the new one", has_status).await;
    drop(handles);
    let _ = stop.send(true);
}

#[tokio::test]
async fn entries_of_other_controllers_are_not_lost() {
    let api = MockKubeApi::new();
    let theirs = json!({
        "controllerName": "example.com/other", "parentRef": { "name": "theirs" }, "conditions": []
    });
    // Another controller writes its entry just before each write of Axle arrives, as long as it misses.
    let (weak, entry) = (Arc::downgrade(&api), theirs.clone());
    *api.before_status.lock() = Some(Arc::new(move |path: &str| {
        let is_route = path.ends_with("/httproutes/r/status");
        if let Some(api) = weak.upgrade().filter(|_| is_route) {
            api.change(HTTP_ROUTES, "r", |route| {
                if !route["status"].is_object() {
                    route["status"] = json!({ "parents": [entry] });
                    route["metadata"]["resourceVersion"] = json!("5");
                }
            });
        }
        Ok(Duration::ZERO)
    }));
    let objects = gateway_with_routes(vec![route("team", "r", "1")]);
    let (handles, stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    let current = || api.object(HTTP_ROUTES, "r");
    eventually("the status", || accepted_at(&current()).is_some()).await;
    assert_eq!(current()["status"]["parents"][0], theirs);
    assert_eq!(current()["status"]["parents"].as_array().unwrap().len(), 2);

    // It is noticed at once if they replace the whole list, and not only by a later check.
    let mut replaced = current();
    replaced["status"]["parents"] = json!([{ "controllerName": "example.com/other" }]);
    let event = json!({ "type": "MODIFIED", "object": replaced });
    api.emit_watch(HTTP_ROUTES, event);
    assert!(accepted_at(&current()).is_none());
    eventually("the entry again", || accepted_at(&current()).is_some()).await;
    drop(handles);
    let _ = stop.send(true);
}

#[tokio::test]
async fn a_new_leader_keeps_what_is_right() {
    let api = MockKubeApi::new();
    let routes = vec![route("team", "same", "1"), route("team", "changed", "2")];
    let objects = gateway_with_routes(routes);
    let (handles, stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    let status = |name: &str| api.object(HTTP_ROUTES, name)["status"].clone();
    let has_status = |name: &str| accepted_at(&api.object(HTTP_ROUTES, name)).is_some();
    eventually("the status", || has_status("same") && has_status("changed")).await;
    let _ = stop.send(true);
    drop(handles);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Whoever was the leader before had written something else.
    api.change(HTTP_ROUTES, "changed", |route| {
        let parent = &mut route["status"]["parents"][0];
        parent["conditions"][1]["status"] = json!("True");
        for condition in parent["conditions"].as_array_mut().unwrap() {
            condition["lastTransitionTime"] = json!("2026-01-02T03:04:05Z");
        }
    });
    let same = status("same");
    let written = api.status_patches().len();
    let client = test_kube_client(Arc::clone(&api).start().await);
    let cfg = KubeControllerConfig {
        mode: KubeMode::Gateway,
        leader_election: false,
        ..Default::default()
    };
    let (stop, stop_rx) = watch::channel(false);
    let _handles = spawn_kube_reconciler(client, cfg, stop_rx).unwrap();
    eventually("the correction", || api.status_patches().len() > written).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(status("same"), same);
    let patches = api.status_patches().split_off(written);
    let paths: Vec<&String> = patches.iter().map(|(path, _)| path).collect();
    assert!(
        matches!(&paths[..], [path] if path.contains("/changed/")),
        "{paths:?}"
    );
    let conditions = &status("changed")["parents"][0]["conditions"];
    assert_eq!(conditions[0]["lastTransitionTime"], "2026-01-02T03:04:05Z");
    assert_eq!(conditions[1]["status"], "False");
    assert_ne!(conditions[1]["lastTransitionTime"], "2026-01-02T03:04:05Z");
    let _ = stop.send(true);
}

#[tokio::test]
async fn many_statuses_of_one_namespace_do_not_delay_others() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const EACH: Duration = Duration::from_millis(40);
    let api = MockKubeApi::new();
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (now, peak) = (Arc::clone(&running), Arc::clone(&most));
    *api.before_status.lock() = Some(Arc::new(move |_: &str| {
        peak.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        let now = Arc::clone(&now);
        tokio::spawn(async move {
            tokio::time::sleep(EACH).await;
            now.fetch_sub(1, Ordering::SeqCst);
        });
        Ok(EACH)
    }));
    let busy = (0..1500).map(|i| route("busy", &format!("r{i:04}"), &i.to_string()));
    // Its routes are the last ones by name and age.
    let routes = busy.chain([route("quiet", "z", "z")]).collect();
    let objects = gateway_with_routes(routes);
    let (handles, stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    eventually("the first status", || !api.status_patches().is_empty()).await;
    let started = std::time::Instant::now();
    let quiet = || accepted_at(&api.object(HTTP_ROUTES, "z")).is_some();
    eventually("the status of the other namespace", quiet).await;
    let waited = started.elapsed();
    let before = api.status_patches().len();
    assert!(
        before < 60 && waited < Duration::from_secs(2),
        "{before}, {waited:?}"
    );
    let most = most.load(Ordering::SeqCst);
    assert!((2..=8).contains(&most), "{most}");
    drop(handles);
    let _ = stop.send(true);
}

#[tokio::test]
async fn watches_do_not_keep_the_leader_and_statuses_waiting() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let api = MockKubeApi::new();
    for (path, objects) in application("team-a") {
        api.set_list(path, objects, "1");
    }
    // As many as there are watches in this mode.
    const WATCHES: u32 = 5;
    let client = KubeClient::from_config(KubeClientConfig {
        base_url: Arc::clone(&api).start_http2(WATCHES).await,
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        insecure_skip_tls_verify: true,
        bearer_token: None,
        bearer_token_file: None,
    });
    let cfg = KubeControllerConfig {
        mode: KubeMode::Ingress,
        lease_namespace: "axle-system".into(),
        publish_address: Some("192.0.2.1".into()),
        // Until all of them are open.
        reconcile_debounce: Duration::from_millis(300),
        ..Default::default()
    };
    let (stop, stop_rx) = watch::channel(false);
    let _handles = spawn_kube_reconciler(client.unwrap(), cfg, stop_rx).unwrap();
    eventually("a leader", || !api.leases.lock().is_empty()).await;
    eventually("a status", || !api.status_patches().is_empty()).await;
    assert_eq!(api.watch_tx.receiver_count(), WATCHES as usize);
    let _ = stop.send(true);
}

#[tokio::test]
async fn an_api_server_that_asks_for_less_gets_less() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let api = MockKubeApi::new();
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let started = std::time::Instant::now();
    *api.before_status.lock() = Some(Arc::new(move |_: &str| {
        if started.elapsed() < Duration::from_secs(4) {
            count.fetch_add(1, Ordering::SeqCst);
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(Duration::ZERO)
    }));
    let routes = (0..100).map(|i| route(&format!("n{i}"), &format!("r{i}"), "1"));
    let objects = gateway_with_routes(routes.collect());
    let (handles, stop) = start_gateway_controller(&api, &objects, Default::default()).await;
    // Those of the class, the Gateway and the routes.
    eventually("all statuses", || api.status_patches().len() == 102).await;
    let attempts = attempts.load(Ordering::SeqCst);
    assert!((8..=32).contains(&attempts), "{attempts}");
    drop(handles);
    let _ = stop.send(true);
}

/// All kinds of objects for a route in `team-a`, which refers to a Secret.
fn application(certificate_namespace: &str) -> Vec<(&'static str, Vec<Value>)> {
    let certificate = rcgen::generate_simple_self_signed(vec!["a.example.com".into()]).unwrap();
    let secret = json!({
        "metadata": { "name": "cert", "namespace": certificate_namespace },
        "type": "kubernetes.io/tls",
        "data": {
            "tls.crt": B64.encode(certificate.cert.pem()),
            "tls.key": B64.encode(certificate.signing_key.serialize_pem())
        }
    });
    let reference = json!({ "name": "cert", "namespace": certificate_namespace });
    let gateway = json!({
        "metadata": { "name": "gw", "namespace": "team-a" },
        "spec": { "gatewayClassName": "axle", "listeners": [{
            "name": "https", "port": 443, "protocol": "HTTPS",
            "tls": { "certificateRefs": [reference] }
        }] }
    });
    let grant = json!({
        "metadata": { "name": "grant", "namespace": certificate_namespace },
        "spec": {
            "from": [{ "group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": "team-a" }],
            "to": [{ "group": "", "kind": "Secret" }]
        }
    });
    let mut route = route("team-a", "r", "1");
    route["spec"]["parentRefs"] = json!([{ "name": "gw" }]);
    let policy = json!({
        "metadata": { "name": "p", "namespace": "team-a" },
        "spec": { "targetRefs": [], "validation": {} }
    });
    vec![
        ("/api/v1/services", vec![]),
        ("/api/v1/secrets", vec![secret]),
        ("/api/v1/configmaps", vec![]),
        (
            "/api/v1/namespaces",
            vec![json!({ "metadata": { "name": "team-a" } })],
        ),
        ("/apis/discovery.k8s.io/v1/endpointslices", vec![]),
        (
            "/apis/networking.k8s.io/v1/ingressclasses",
            vec![json!({
                "metadata": { "name": "axle" },
                "spec": { "controller": "axle.io/ingress-controller" }
            })],
        ),
        (
            "/apis/networking.k8s.io/v1/ingresses",
            vec![ingress("team-a", "i", "b.example.com")],
        ),
        (
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses",
            vec![json!({
                "metadata": { "name": "axle" },
                "spec": { "controllerName": "axle.io/gateway-controller" }
            })],
        ),
        (GATEWAYS, vec![gateway]),
        (HTTP_ROUTES, vec![route]),
        ("/apis/gateway.networking.k8s.io/v1/grpcroutes", vec![]),
        (
            "/apis/gateway.networking.k8s.io/v1/backendtlspolicies",
            vec![policy],
        ),
        (
            "/apis/gateway.networking.k8s.io/v1/referencegrants",
            vec![grant],
        ),
    ]
}

/// Run a controller that may only do what `roles` say. Returns the API and the metrics once it has written
/// all statuses, or `None` if it does not become ready.
async fn run_with_roles(
    roles: Vec<Role>,
    objects: Vec<(&'static str, Vec<Value>)>,
    cfg: KubeControllerConfig,
) -> Option<(Arc<MockKubeApi>, String)> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let api = MockKubeApi::new();
    *api.roles.lock() = roles;
    for (path, items) in objects {
        if let Some(ns) = &cfg.namespace {
            // Lists of one namespace have their own path.
            let is_in = |o: &Value| o["metadata"]["namespace"] == **ns;
            let items = items.iter().filter(|o| is_in(o)).cloned().collect();
            let (group, kind) = path.rsplit_once('/').unwrap();
            api.set_list(&format!("{group}/namespaces/{ns}/{kind}"), items, "1");
        }
        for ns in cfg.tls_secret_namespaces.iter().flatten() {
            let of_namespace = items.iter().filter(|o| o["metadata"]["namespace"] == **ns);
            let (group, kind) = path.rsplit_once('/').unwrap();
            if kind == "secrets" {
                let list = format!("{group}/namespaces/{ns}/{kind}");
                api.set_list(&list, of_namespace.cloned().collect(), "1");
            }
        }
        api.set_list(path, items, "1");
    }
    let client = test_kube_client(Arc::clone(&api).start().await);
    let cfg = KubeControllerConfig {
        tls_enabled: true,
        lease_namespace: "axle-system".into(),
        publish_address: Some("192.0.2.1".into()),
        reconcile_debounce: Duration::from_millis(5),
        ..cfg
    };
    let (stop, stop_rx) = watch::channel(false);
    let handles = spawn_kube_reconciler(client, cfg, stop_rx).unwrap();
    let metrics = || Arc::clone(&handles.state_holder.load().metrics);
    let mut left = 100;
    while !metrics().is_ready() {
        left -= 1;
        if left == 0 {
            let _ = stop.send(true);
            assert!(api.status_patches().is_empty());
            return None;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let is_written = |end: &str| {
        api.status_patches()
            .iter()
            .any(|(path, _)| path.ends_with(end))
    };
    for status in [
        "gatewayclasses/axle",
        "gateways/gw",
        "httproutes/r",
        "ingresses/i",
    ] {
        let status = format!("/{status}/status");
        eventually(&format!("{status}, which needs all permissions"), || {
            is_written(&status)
        })
        .await;
    }
    let metrics = metrics().render_prometheus();
    let _ = stop.send(true);
    Some((api, metrics))
}

fn unreadable(metrics: &str) -> Vec<&str> {
    let lines = metrics.lines();
    let lines = lines.filter_map(|l| l.strip_prefix("axle_controller_resource_unreadable"));
    lines.filter_map(|l| l.strip_suffix(" 1")).collect()
}

fn is_programmed(api: &MockKubeApi, gateway: &str) -> (String, String) {
    let conditions = "/status/listeners/0/conditions";
    let (status, _, _) = last_condition(api, gateway, conditions, "Programmed").unwrap();
    let (_, _, reason) = last_condition(api, gateway, conditions, "ResolvedRefs").unwrap();
    (status, reason)
}

#[tokio::test]
async fn the_permissions_of_the_manifests_are_enough() {
    let same = |text: String| text;
    let all = Role::read(&["rbac.yaml"], same);
    let (api, metrics) = run_with_roles(all, application("team-a"), Default::default())
        .await
        .expect("ready");
    assert_eq!(is_programmed(&api, "gateways/gw").0, "True");
    assert_eq!(unreadable(&metrics), [""; 0]);

    let one = Role::read(&["rbac-single-namespace.yaml"], same);
    let cfg = KubeControllerConfig {
        namespace: Some("team-a".into()),
        ..Default::default()
    };
    let (api, metrics) = run_with_roles(one, application("team-a"), cfg)
        .await
        .expect("ready");
    assert_eq!(is_programmed(&api, "gateways/gw").0, "True");
    assert_eq!(unreadable(&metrics), [""; 0]);
}

#[tokio::test]
async fn secrets_can_be_read_in_single_namespaces_only() {
    let without_secrets =
        |text: String| text.replace(r#"["services", "secrets"]"#, r#"["services"]"#);
    let files = ["rbac.yaml", "rbac-secrets-in-namespace.yaml"];
    let read = |secrets_in: &str| {
        let roles = Role::read(&files, |text| {
            without_secrets(text).replace("namespace: team-a", &format!("namespace: {secrets_in}"))
        });
        assert_eq!(roles.len(), 3);
        roles
    };
    let cfg = |namespaces: &[&str]| KubeControllerConfig {
        tls_secret_namespaces: Some(namespaces.iter().map(|ns| ns.to_string()).collect()),
        ..Default::default()
    };
    // That of the team, or one for all certificates.
    for namespace in ["team-a", "certs"] {
        let objects = application(namespace);
        let (api, metrics) = run_with_roles(read(namespace), objects, cfg(&[namespace]))
            .await
            .expect("ready");
        assert_eq!(is_programmed(&api, "gateways/gw").0, "True", "{namespace}");
        assert_eq!(unreadable(&metrics), [""; 0]);
    }

    // The others go on without one that is not allowed, and it is told why.
    let (api, metrics) = run_with_roles(
        read("team-b"),
        application("team-a"),
        cfg(&["team-a", "team-b"]),
    )
    .await
    .expect("ready");
    let (programmed, reason) = is_programmed(&api, "gateways/gw");
    assert_eq!(programmed, "False");
    assert!(reason.contains("no permission"), "{reason}");
    assert_eq!(
        unreadable(&metrics),
        [r#"{resource="secrets",namespace="team-a"}"#]
    );

    let (api, _) = run_with_roles(read("team-b"), application("team-a"), cfg(&["team-b"]))
        .await
        .expect("ready");
    let (_, reason) = is_programmed(&api, "gateways/gw");
    assert!(reason.contains("--tls-secret-namespaces"), "{reason}");

    // But not if there is no certificate at all, as when the manifest was forgotten.
    for cfg in [cfg(&["team-a", "certs"]), Default::default()] {
        let run = run_with_roles(read("team-b"), application("team-a"), cfg).await;
        assert!(run.is_none());
    }
}
