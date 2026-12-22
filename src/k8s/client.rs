use crate::k8s::types::{KubeList, KubeObject, KubeStatusObj, WatchEventRaw};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::{Bytes, BytesMut};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use parking_lot::RwLock;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Deserialize;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{debug, info, warn};

const IN_CLUSTER_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const IN_CLUSTER_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const TOKEN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const MAX_LIST_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_LIST_PAGES: usize = 1000;
const MAX_WATCH_LINE_BYTES: usize = 16 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const WATCH_TIMEOUT_SECS: u64 = 300;
const OPTIONAL_CRD_REPROBE_INTERVAL: Duration = Duration::from_secs(60);
const FAST_WATCH_CLOSE_THRESHOLD: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum KubeError {
    Config(String),
    Http(String),
    Api { status: StatusCode, message: String },
    Decode(String),
    Shutdown,
}

impl fmt::Display for KubeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(s) => write!(f, "k8s config error: {s}"),
            Self::Http(s) => write!(f, "k8s http error: {s}"),
            Self::Api { status, message } => write!(f, "k8s api error ({status}): {message}"),
            Self::Decode(s) => write!(f, "k8s decode error: {s}"),
            Self::Shutdown => write!(f, "k8s client shutting down"),
        }
    }
}

impl std::error::Error for KubeError {}

/// Secret-redacting token source supporting projected Kubernetes ServiceAccount token rotation.
enum TokenSource {
    None,
    Static(String),
    File {
        path: PathBuf,
        cached: RwLock<(Instant, String)>,
    },
}

impl fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "TokenSource::None"),
            Self::Static(_) => write!(f, "TokenSource::Static(<redacted>)"),
            Self::File { path, .. } => {
                write!(f, "TokenSource::File(path={})", path.display())
            }
        }
    }
}

const MAX_K8S_TOKEN_BYTES: u64 = 1024 * 1024;
const MAX_KUBECONFIG_BYTES: u64 = 16 * 1024 * 1024;

impl TokenSource {
    fn from_file(path: PathBuf) -> Result<Self, KubeError> {
        let raw = crate::util::read_bounded_regular_file(
            &path,
            "k8s bearer token",
            MAX_K8S_TOKEN_BYTES,
            true,
        )
        .map_err(|e| KubeError::Config(e.to_string()))?;
        let tok = String::from_utf8(raw)
            .map_err(|e| {
                KubeError::Config(format!("invalid UTF-8 in token '{}': {e}", path.display()))
            })?
            .trim()
            .to_string();
        Ok(Self::File {
            path,
            cached: RwLock::new((Instant::now(), tok)),
        })
    }

    async fn current(&self, force_reload: bool) -> Option<String> {
        match self {
            Self::None => None,
            Self::Static(s) if !s.is_empty() => Some(s.clone()),
            Self::Static(_) => None,
            Self::File { path, cached } => {
                if !force_reload {
                    let guard = cached.read();
                    if guard.0.elapsed() < TOKEN_REFRESH_INTERVAL && !guard.1.is_empty() {
                        return Some(guard.1.clone());
                    }
                }
                let path_clone = path.clone();
                let read_res = tokio::task::spawn_blocking(move || {
                    let bytes = crate::util::read_bounded_regular_file(
                        &path_clone,
                        "k8s bearer token",
                        MAX_K8S_TOKEN_BYTES,
                        true,
                    )?;
                    String::from_utf8(bytes).map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid UTF-8 in k8s token: {e}"),
                        )
                    })
                })
                .await;
                match read_res {
                    Ok(Ok(raw)) => {
                        let trimmed = raw.trim().to_string();
                        *cached.write() = (Instant::now(), trimmed.clone());
                        if trimmed.is_empty() {
                            None
                        } else {
                            Some(trimmed)
                        }
                    }
                    Ok(Err(err)) => {
                        warn!(path = %path.display(), error = %err, "failed to reload serviceaccount token; reusing cached token");
                        let guard = cached.read();
                        if guard.1.is_empty() {
                            None
                        } else {
                            Some(guard.1.clone())
                        }
                    }
                    Err(join_err) => {
                        warn!(path = %path.display(), error = %join_err, "token reload task failed; reusing cached token");
                        let guard = cached.read();
                        if guard.1.is_empty() {
                            None
                        } else {
                            Some(guard.1.clone())
                        }
                    }
                }
            }
        }
    }
}

type K8sHttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Pure-Rust Kubernetes API client built on Axle's `hyper-rustls` + `aws-lc-rs` stack.
#[derive(Clone)]
pub struct KubeClient {
    base_url: String,
    token: Arc<TokenSource>,
    client: K8sHttpClient,
}

impl fmt::Debug for KubeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = crate::config::redact_configured_url(&self.base_url);
        f.debug_struct("KubeClient")
            .field("base_url", &redacted)
            .field("token", &self.token)
            .finish()
    }
}

/// Configuration input for constructing a [`KubeClient`].
pub struct KubeClientConfig {
    pub base_url: String,
    pub ca_pem: Option<Vec<u8>>,
    pub client_cert_pem: Option<Vec<u8>>,
    pub client_key_pem: Option<Vec<u8>>,
    pub insecure_skip_tls_verify: bool,
    pub bearer_token: Option<String>,
    pub bearer_token_file: Option<PathBuf>,
}

impl KubeClient {
    /// Discover Kubernetes credentials:
    /// 1. Explicit `kubeconfig` path if provided
    /// 2. `$KUBECONFIG` environment variable if set
    /// 3. In-cluster ServiceAccount (`KUBERNETES_SERVICE_HOST` + `/var/run/secrets/...`)
    /// 4. `~/.kube/config` fallback
    pub fn discover(explicit_kubeconfig: Option<&Path>) -> Result<Self, KubeError> {
        if let Some(p) = explicit_kubeconfig {
            return Self::from_kubeconfig_file(p);
        }
        if let Ok(kc) = std::env::var("KUBECONFIG") {
            for entry in kc.split(':') {
                let trimmed = entry.trim();
                if !trimmed.is_empty() {
                    let p = PathBuf::from(trimmed);
                    if p.exists() {
                        return Self::from_kubeconfig_file(&p);
                    }
                }
            }
        }
        if std::env::var("KUBERNETES_SERVICE_HOST").is_ok()
            && Path::new(IN_CLUSTER_TOKEN_PATH).exists()
        {
            return Self::from_in_cluster();
        }
        if let Ok(home) = std::env::var("HOME") {
            let default_kc = PathBuf::from(home).join(".kube").join("config");
            if default_kc.exists() {
                return Self::from_kubeconfig_file(&default_kc);
            }
        }
        Err(KubeError::Config(
            "could not discover Kubernetes config (pass --kubeconfig, set KUBECONFIG, or run in-cluster)".into(),
        ))
    }

    /// Build client using in-cluster ServiceAccount environment & projected token.
    pub fn from_in_cluster() -> Result<Self, KubeError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST")
            .map_err(|_| KubeError::Config("KUBERNETES_SERVICE_HOST not set".into()))?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT")
            .map_err(|_| KubeError::Config("KUBERNETES_SERVICE_PORT not set".into()))?;
        let formatted_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host
        };
        let ca_pem = crate::util::read_bounded_regular_file(
            Path::new(IN_CLUSTER_CA_PATH),
            "in-cluster CA",
            crate::tls::MAX_TLS_FILE_BYTES as u64,
            true,
        )
        .map_err(|e| KubeError::Config(e.to_string()))?;
        Self::from_config(KubeClientConfig {
            base_url: format!("https://{formatted_host}:{port}"),
            ca_pem: Some(ca_pem),
            client_cert_pem: None,
            client_key_pem: None,
            insecure_skip_tls_verify: false,
            bearer_token: None,
            bearer_token_file: Some(PathBuf::from(IN_CLUSTER_TOKEN_PATH)),
        })
    }

    /// Build client from a YAML kubeconfig file (supports current-context, CA, client mTLS, token/tokenFile).
    pub fn from_kubeconfig_file(path: &Path) -> Result<Self, KubeError> {
        let raw_bytes =
            crate::util::read_bounded_regular_file(path, "kubeconfig", MAX_KUBECONFIG_BYTES, true)
                .map_err(|e| KubeError::Config(e.to_string()))?;
        let raw = String::from_utf8(raw_bytes).map_err(|e| {
            KubeError::Config(format!(
                "invalid UTF-8 in kubeconfig '{}': {e}",
                path.display()
            ))
        })?;
        let kc: KubeConfigFile =
            serde_saphyr::from_str_with_options(&raw, crate::util::safe_yaml_options())
                .map_err(|e| KubeError::Config(format!("failed to parse kubeconfig YAML: {e}")))?;

        let ctx_entry = if !kc.current_context.trim().is_empty() {
            kc.contexts
                .iter()
                .find(|c| c.name == kc.current_context)
                .ok_or_else(|| {
                    KubeError::Config(format!(
                        "kubeconfig current-context '{}' not found",
                        kc.current_context
                    ))
                })?
        } else {
            kc.contexts
                .first()
                .ok_or_else(|| KubeError::Config("kubeconfig has no contexts".into()))?
        };

        let cluster = kc
            .clusters
            .iter()
            .find(|c| c.name == ctx_entry.context.cluster)
            .ok_or_else(|| {
                KubeError::Config(format!(
                    "kubeconfig cluster '{}' not found",
                    ctx_entry.context.cluster
                ))
            })?;

        let user = kc
            .users
            .iter()
            .find(|u| u.name == ctx_entry.context.user)
            .map(|u| &u.user);

        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let resolve_path = |p: &str| {
            let pb = PathBuf::from(p);
            if pb.is_absolute() {
                pb
            } else {
                base_dir.join(pb)
            }
        };

        let ca_pem = load_pem_data_or_file(
            cluster.cluster.certificate_authority_data.as_deref(),
            cluster.cluster.certificate_authority.as_deref(),
            &resolve_path,
            "CA",
        )?;

        let mut client_cert_pem = None;
        let mut client_key_pem = None;
        let mut bearer_token = None;
        let mut bearer_token_file = None;

        if let Some(u) = user {
            client_cert_pem = load_pem_data_or_file(
                u.client_certificate_data.as_deref(),
                u.client_certificate.as_deref(),
                &resolve_path,
                "client cert",
            )?;
            client_key_pem = load_pem_data_or_file(
                u.client_key_data.as_deref(),
                u.client_key.as_deref(),
                &resolve_path,
                "client key",
            )?;

            if let Some(tok) = &u.token {
                bearer_token = Some(tok.clone());
            } else if let Some(tf) = &u.token_file {
                bearer_token_file = Some(resolve_path(tf));
            }
        }

        Self::from_config(KubeClientConfig {
            base_url: cluster.cluster.server.clone(),
            ca_pem,
            client_cert_pem,
            client_key_pem,
            insecure_skip_tls_verify: cluster.cluster.insecure_skip_tls_verify,
            bearer_token,
            bearer_token_file,
        })
    }

    /// Build client directly from explicit [`KubeClientConfig`] (also used by tests).
    pub fn from_config(cfg: KubeClientConfig) -> Result<Self, KubeError> {
        crate::tls::ensure_crypto_provider();

        let base_url = cfg.base_url.trim().trim_end_matches('/').to_string();
        let parsed_uri: Uri = base_url.parse().map_err(|e| {
            KubeError::Config(format!(
                "invalid API server URL '{}': {e}",
                crate::config::redact_configured_url(&base_url)
            ))
        })?;
        if !matches!(parsed_uri.scheme_str(), Some("http" | "https")) {
            return Err(KubeError::Config(format!(
                "API server URL '{base_url}' must use http:// or https://"
            )));
        }
        if parsed_uri.authority().is_none() {
            return Err(KubeError::Config(format!(
                "API server URL '{base_url}' is missing host/authority"
            )));
        }
        if parsed_uri.query().is_some() {
            return Err(KubeError::Config(format!(
                "API server URL '{base_url}' must not contain a query string"
            )));
        }

        let token = if let Some(path) = cfg.bearer_token_file {
            TokenSource::from_file(path)?
        } else if let Some(tok) = cfg.bearer_token {
            let trimmed = tok.trim().to_string();
            if trimmed.is_empty() {
                TokenSource::None
            } else {
                TokenSource::Static(trimmed)
            }
        } else {
            TokenSource::None
        };

        if parsed_uri.scheme_str() == Some("http")
            && !matches!(token, TokenSource::None)
            && !parsed_uri.host().is_some_and(crate::util::is_loopback_host)
        {
            warn!(
                api_server = %crate::config::redact_configured_url(&base_url),
                "sending Kubernetes bearer token over cleartext non-loopback HTTP"
            );
        }

        let tls_cfg = build_client_tls_config(
            cfg.ca_pem.as_deref(),
            cfg.client_cert_pem.as_deref(),
            cfg.client_key_pem.as_deref(),
            cfg.insecure_skip_tls_verify,
        )?;

        let mut http_conn = HttpConnector::new();
        http_conn.enforce_http(false);
        http_conn.set_nodelay(true);
        http_conn.set_connect_timeout(Some(Duration::from_secs(10)));
        http_conn.set_keepalive(Some(Duration::from_secs(30)));

        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http_conn);

        let client = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .build(https);

        Ok(Self {
            base_url,
            token: Arc::new(token),
            client,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn build_request(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Bytes,
        force_token_reload: bool,
    ) -> Result<Request<Full<Bytes>>, KubeError> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let mut builder = Request::builder()
            .method(method)
            .uri(&url)
            .header(ACCEPT, "application/json");
        if let Some(ct) = content_type {
            builder = builder.header(CONTENT_TYPE, ct);
        }
        if let Some(tok) = self.token.current(force_token_reload).await {
            builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        builder.body(Full::new(body)).map_err(|e| {
            KubeError::Http(format!(
                "failed to build request for '{}': {e}",
                crate::config::redact_configured_url(&url)
            ))
        })
    }

    async fn send_request_with_auth_retry_deadline(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Bytes,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<http::Response<Incoming>, KubeError> {
        for attempt in 0..2 {
            let force_reload = attempt > 0;
            let req = self
                .build_request(
                    method.clone(),
                    path_and_query,
                    content_type,
                    body.clone(),
                    force_reload,
                )
                .await?;
            let fut = self.client.request(req);
            let resp = match deadline {
                Some(dl) => tokio::time::timeout_at(dl, fut)
                    .await
                    .map_err(|_| KubeError::Http(format!("request timed out: {path_and_query}")))?
                    .map_err(|e| {
                        KubeError::Http(format!("request failed ({path_and_query}): {e}"))
                    })?,
                None => fut.await.map_err(|e| {
                    KubeError::Http(format!("request failed ({path_and_query}): {e}"))
                })?,
            };
            if resp.status() == StatusCode::UNAUTHORIZED
                && attempt == 0
                && matches!(*self.token, TokenSource::File { .. })
            {
                debug!(
                    path = path_and_query,
                    "received 401 from k8s API; reloading projected token and retrying once"
                );
                // Drain small error body within remaining deadline so HTTP/1.1 keep-alive can reuse the connection.
                let _ = Self::read_bounded_body(resp.into_body(), 16 * 1024, deadline).await;
                continue;
            }
            return Ok(resp);
        }
        Err(KubeError::Api {
            status: StatusCode::UNAUTHORIZED,
            message: "unauthorized after token refresh".into(),
        })
    }

    async fn read_bounded_body(
        mut body: Incoming,
        max_bytes: usize,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Bytes, KubeError> {
        let read_fut = async move {
            let mut buf = BytesMut::new();
            while let Some(frame_res) = body.frame().await {
                let frame =
                    frame_res.map_err(|e| KubeError::Http(format!("body read error: {e}")))?;
                if let Some(data) = frame.data_ref() {
                    if buf.len() + data.len() > max_bytes {
                        return Err(KubeError::Http(format!(
                            "response body exceeded {max_bytes} byte safety cap"
                        )));
                    }
                    buf.extend_from_slice(data);
                }
            }
            Ok(buf.freeze())
        };
        match deadline {
            Some(dl) => tokio::time::timeout_at(dl, read_fut)
                .await
                .map_err(|_| KubeError::Http("response body read timed out".into()))?,
            None => read_fut.await,
        }
    }

    async fn send_api_request(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Bytes,
        max_resp_bytes: usize,
        timeout: Duration,
    ) -> Result<Bytes, KubeError> {
        let deadline = Some(tokio::time::Instant::now() + timeout);
        let resp = self
            .send_request_with_auth_retry_deadline(
                method,
                path_and_query,
                content_type,
                body,
                deadline,
            )
            .await?;
        let status = resp.status();
        let bytes = Self::read_bounded_body(resp.into_body(), max_resp_bytes, deadline).await?;
        if !status.is_success() {
            return Err(KubeError::Api {
                status,
                message: extract_api_error_msg(&bytes),
            });
        }
        Ok(bytes)
    }

    async fn send_json_with_timeout<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        payload: &B,
        timeout: Duration,
    ) -> Result<T, KubeError> {
        let verb = method.as_str();
        let bytes = serde_json::to_vec(payload)
            .map_err(|e| KubeError::Decode(format!("encode {verb} {path}: {e}")))?;
        let resp_bytes = self
            .send_api_request(
                method.clone(),
                path,
                Some("application/json"),
                Bytes::from(bytes),
                1024 * 1024,
                timeout,
            )
            .await?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| KubeError::Decode(format!("decode {verb} {path}: {e}")))
    }

    /// Perform a typed `GET` request returning JSON `T`.
    pub async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path_and_query: &str,
    ) -> Result<T, KubeError> {
        self.get_json_with_timeout(path_and_query, REQUEST_TIMEOUT)
            .await
    }

    pub async fn get_json_with_timeout<T: serde::de::DeserializeOwned>(
        &self,
        path_and_query: &str,
        timeout: Duration,
    ) -> Result<T, KubeError> {
        let bytes = self
            .send_api_request(
                Method::GET,
                path_and_query,
                None,
                Bytes::new(),
                MAX_LIST_BODY_BYTES,
                timeout,
            )
            .await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| KubeError::Decode(format!("failed to decode GET {path_and_query}: {e}")))
    }

    /// Perform a typed `LIST` request, automatically following Kubernetes `continue` pagination tokens
    /// (percent-encoded, bounded to `MAX_LIST_PAGES`, with cycle detection).
    pub async fn list<T: KubeObject>(&self, resource_path: &str) -> Result<KubeList<T>, KubeError> {
        let mut all_items: Vec<T> = Vec::new();
        let mut continue_token: Option<String> = None;
        let mut seen_tokens = std::collections::HashSet::new();

        for _ in 0..MAX_LIST_PAGES {
            let sep = if resource_path.contains('?') {
                '&'
            } else {
                '?'
            };
            let url = match &continue_token {
                Some(tok) => format!(
                    "{resource_path}{sep}limit=500&continue={}",
                    percent_encode_component(tok)
                ),
                None => format!("{resource_path}{sep}limit=500"),
            };
            let page: KubeList<T> = self.get_json(&url).await?;
            let final_rv = page.metadata.resource_version;
            all_items.extend(page.items);
            match page.metadata.r#continue {
                Some(next) if !next.is_empty() => {
                    if !seen_tokens.insert(next.clone()) {
                        return Err(KubeError::Http(format!(
                            "duplicate continue token during LIST {resource_path}"
                        )));
                    }
                    continue_token = Some(next);
                }
                _ => {
                    return Ok(KubeList {
                        metadata: crate::k8s::types::ListMeta {
                            resource_version: final_rv,
                            r#continue: None,
                        },
                        items: all_items,
                    });
                }
            }
        }

        Err(KubeError::Http(format!(
            "LIST {resource_path} exceeded max pagination limit ({MAX_LIST_PAGES} pages)"
        )))
    }

    /// `POST` JSON object (e.g. creating a `coordination.k8s.io/v1` `Lease`).
    pub async fn post_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        payload: &B,
    ) -> Result<T, KubeError> {
        self.post_json_with_timeout(path, payload, REQUEST_TIMEOUT)
            .await
    }

    pub async fn post_json_with_timeout<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        payload: &B,
        timeout: Duration,
    ) -> Result<T, KubeError> {
        self.send_json_with_timeout(Method::POST, path, payload, timeout)
            .await
    }

    /// `PUT` JSON object (optimistic concurrency update with `resourceVersion`, e.g. `Lease` renew).
    pub async fn put_json<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        payload: &B,
    ) -> Result<T, KubeError> {
        self.put_json_with_timeout(path, payload, REQUEST_TIMEOUT)
            .await
    }

    pub async fn put_json_with_timeout<B: serde::Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        payload: &B,
        timeout: Duration,
    ) -> Result<T, KubeError> {
        self.send_json_with_timeout(Method::PUT, path, payload, timeout)
            .await
    }

    /// Patch a resource's `/status` subresource using `application/merge-patch+json`.
    pub async fn patch_status(
        &self,
        status_path: &str,
        patch_body: &serde_json::Value,
    ) -> Result<(), KubeError> {
        let bytes = serde_json::to_vec(patch_body)
            .map_err(|e| KubeError::Decode(format!("encode PATCH {status_path}: {e}")))?;
        self.send_api_request(
            Method::PATCH,
            status_path,
            Some("application/merge-patch+json"),
            Bytes::from(bytes),
            1024 * 1024,
            REQUEST_TIMEOUT,
        )
        .await?;
        Ok(())
    }

    /// Long-running Kubernetes Reflector (`LIST` + `WATCH` with bookmarks, `410 Gone` relist,
    /// periodic `404 Not Found` optional-CRD re-probing, fallback path support for version transitions
    /// like `ReferenceGrant` v1/v1beta1, idle stream timeout, and clean shutdown cancellation).
    pub async fn watch_loop<T, FList, FEvent>(
        &self,
        resource_label: &'static str,
        resource_paths: Vec<String>,
        optional_crd: bool,
        mut on_relist: FList,
        mut on_event: FEvent,
        mut shutdown: watch::Receiver<bool>,
    ) where
        T: KubeObject,
        FList: FnMut(Vec<T>) + Send,
        FEvent: FnMut(WatchAction<T>) + Send,
    {
        let mut backoff = Duration::from_millis(250);
        let max_backoff = Duration::from_secs(30);
        let mut logged_missing_crd = false;
        let mut path_idx = 0usize;
        let mut not_found_in_cycle = 0usize;
        let mut error_relist = false;

        loop {
            if *shutdown.borrow() || resource_paths.is_empty() {
                return;
            }
            let resource_path = &resource_paths[path_idx % resource_paths.len()];

            // 1. Initial / recovery LIST
            let list_res = tokio::select! {
                _ = shutdown.changed() => return,
                res = self.list::<T>(resource_path) => res,
            };

            let mut rv = match list_res {
                Ok(list) => {
                    logged_missing_crd = false;
                    not_found_in_cycle = 0;
                    // Preserve backoff across error-induced relists so repeated in-stream WATCH
                    // failures cannot tight-loop LIST+WATCH against the API server.
                    if !error_relist {
                        backoff = Duration::from_millis(250);
                    }
                    error_relist = false;
                    let rv = list.metadata.resource_version.unwrap_or_default();
                    on_relist(list.items);
                    rv
                }
                Err(KubeError::Api {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) if resource_paths.len() > 1 && not_found_in_cycle + 1 < resource_paths.len() => {
                    // Wrap around all candidate API versions (e.g. ReferenceGrant v1beta1 -> v1
                    // upgrade) immediately before treating the optional CRD as absent.
                    not_found_in_cycle += 1;
                    path_idx = (path_idx + 1) % resource_paths.len();
                    continue;
                }
                Err(KubeError::Api {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) if optional_crd => {
                    path_idx = 0;
                    not_found_in_cycle = 0;
                    if !logged_missing_crd {
                        logged_missing_crd = true;
                        info!(
                            resource = resource_label,
                            path = %resource_path,
                            "optional Kubernetes CRD not installed in cluster (404); will re-probe periodically"
                        );
                        // Signal initial sync completion (empty resource set) so readiness gating
                        // does not stall waiting for an uninstalled optional CRD.
                        on_relist(Vec::new());
                    }
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(OPTIONAL_CRD_REPROBE_INTERVAL) => {}
                    }
                    continue;
                }
                Err(err) => {
                    // Reset version-probe cycle counter after transient non-404 errors (e.g. 503)
                    // or non-optional 404 exhaustion so subsequent probes wrap all API versions cleanly.
                    if matches!(
                        err,
                        KubeError::Api {
                            status: StatusCode::NOT_FOUND,
                            ..
                        }
                    ) {
                        path_idx = 0;
                    }
                    not_found_in_cycle = 0;
                    warn!(
                        resource = resource_label,
                        error = %err,
                        backoff_ms = backoff.as_millis() as u64,
                        "k8s LIST failed; retrying"
                    );
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(max_backoff);
                    continue;
                }
            };

            // 2. Streaming WATCH loop until 410 Gone or fatal error requires relist
            loop {
                if *shutdown.borrow() {
                    return;
                }
                let sep = if resource_path.contains('?') {
                    '&'
                } else {
                    '?'
                };
                let watch_url = format!(
                    "{resource_path}{sep}watch=true&allowWatchBookmarks=true&timeoutSeconds={WATCH_TIMEOUT_SECS}&resourceVersion={}",
                    percent_encode_component(&rv)
                );
                let watch_started = Instant::now();
                let watch_deadline = Some(tokio::time::Instant::now() + REQUEST_TIMEOUT);
                let watch_resp = tokio::select! {
                    _ = shutdown.changed() => return,
                    res = self.send_request_with_auth_retry_deadline(
                        Method::GET,
                        &watch_url,
                        None,
                        Bytes::new(),
                        watch_deadline,
                    ) => res,
                };

                let resp = match watch_resp {
                    Ok(r) => r,
                    Err(err) => {
                        warn!(
                            resource = resource_label,
                            error = %err,
                            "k8s WATCH connect failed; retrying"
                        );
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(max_backoff);
                        error_relist = true;
                        break;
                    }
                };

                let status = resp.status();
                if status == StatusCode::GONE {
                    debug!(
                        resource = resource_label,
                        "k8s WATCH returned 410 Gone; relisting"
                    );
                    if watch_started.elapsed() < FAST_WATCH_CLOSE_THRESHOLD {
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(max_backoff);
                        error_relist = true;
                    }
                    break;
                }
                if !status.is_success() {
                    let body = Self::read_bounded_body(
                        resp.into_body(),
                        64 * 1024,
                        Some(tokio::time::Instant::now() + Duration::from_secs(5)),
                    )
                    .await
                    .unwrap_or_default();
                    warn!(
                        resource = resource_label,
                        status = status.as_u16(),
                        message = %extract_api_error_msg(&body),
                        "k8s WATCH rejected; relisting"
                    );
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(max_backoff);
                    error_relist = true;
                    break;
                }

                let mut body = resp.into_body();
                let mut line_buf = BytesMut::new();
                let mut need_relist = false;
                let mut saw_event = false;
                let mut stream_err = false;
                let idle_timeout = Duration::from_secs(WATCH_TIMEOUT_SECS + 30);

                let process_line = |trimmed: &[u8],
                                    rv: &mut String,
                                    on_event: &mut FEvent,
                                    need_relist: &mut bool,
                                    stream_err: &mut bool,
                                    saw_event: &mut bool| {
                    if trimmed.is_empty() {
                        return;
                    }
                    match serde_json::from_slice::<WatchEventRaw>(trimmed) {
                        Ok(ev) => match ev.event_type.as_str() {
                            kind @ ("ADDED" | "MODIFIED" | "DELETED") => {
                                match serde_json::from_value::<T>(ev.object) {
                                    Ok(obj) => {
                                        if let Some(new_rv) = obj.meta().resource_version.as_deref()
                                        {
                                            if !new_rv.is_empty() {
                                                *rv = new_rv.to_string();
                                            }
                                        }
                                        *saw_event = true;
                                        let action = if kind == "DELETED" {
                                            WatchAction::Delete(obj)
                                        } else {
                                            WatchAction::Apply(obj)
                                        };
                                        on_event(action);
                                    }
                                    Err(e) => {
                                        warn!(
                                            resource = resource_label,
                                            event_type = kind,
                                            error = %e,
                                            "failed to decode watch object; relisting to avoid stale state"
                                        );
                                        *need_relist = true;
                                        *stream_err = true;
                                    }
                                }
                            }
                            "BOOKMARK" => {
                                if let Some(new_rv) = ev
                                    .object
                                    .get("metadata")
                                    .and_then(|m| m.get("resourceVersion"))
                                    .and_then(|v| v.as_str())
                                {
                                    if !new_rv.is_empty() {
                                        *rv = new_rv.to_string();
                                    }
                                }
                                *saw_event = true;
                            }
                            "ERROR" => {
                                let st: KubeStatusObj =
                                    serde_json::from_value(ev.object).unwrap_or_default();
                                if st.code == Some(410) || st.reason.as_deref() == Some("Expired") {
                                    debug!(
                                        resource = resource_label,
                                        "k8s WATCH stream expired (410); relisting"
                                    );
                                } else {
                                    warn!(
                                        resource = resource_label,
                                        code = ?st.code,
                                        reason = ?st.reason,
                                        message = ?st.message,
                                        "k8s WATCH ERROR event; backing off before relist"
                                    );
                                    *stream_err = true;
                                }
                                *need_relist = true;
                            }
                            other => {
                                debug!(
                                    resource = resource_label,
                                    event_type = other,
                                    "ignoring unknown k8s watch event type"
                                );
                            }
                        },
                        Err(e) => {
                            warn!(
                                resource = resource_label,
                                error = %e,
                                "malformed JSON in k8s WATCH stream; backing off before relist"
                            );
                            *need_relist = true;
                            *stream_err = true;
                        }
                    }
                };

                loop {
                    let frame_res = tokio::select! {
                        _ = shutdown.changed() => return,
                        r = tokio::time::timeout(idle_timeout, body.frame()) => r,
                    };
                    match frame_res {
                        Ok(Some(Ok(frame))) => {
                            if let Some(chunk) = frame.data_ref() {
                                if line_buf.len() + chunk.len() > MAX_WATCH_LINE_BYTES {
                                    warn!(
                                        resource = resource_label,
                                        "k8s WATCH line exceeded safety limit; backing off before relist"
                                    );
                                    need_relist = true;
                                    stream_err = true;
                                    break;
                                }
                                line_buf.extend_from_slice(chunk);
                                while let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
                                    let line = line_buf.split_to(nl + 1);
                                    process_line(
                                        line.trim_ascii(),
                                        &mut rv,
                                        &mut on_event,
                                        &mut need_relist,
                                        &mut stream_err,
                                        &mut saw_event,
                                    );
                                    if need_relist {
                                        break;
                                    }
                                }
                                if need_relist {
                                    break;
                                }
                            }
                        }
                        Ok(Some(Err(err))) => {
                            debug!(
                                resource = resource_label,
                                error = %err,
                                "k8s WATCH stream interrupted; reconnecting"
                            );
                            stream_err = true;
                            break;
                        }
                        Ok(None) => {
                            if !line_buf.is_empty() {
                                process_line(
                                    line_buf.trim_ascii(),
                                    &mut rv,
                                    &mut on_event,
                                    &mut need_relist,
                                    &mut stream_err,
                                    &mut saw_event,
                                );
                            }
                            debug!(
                                resource = resource_label,
                                "k8s WATCH stream closed cleanly; resuming"
                            );
                            break;
                        }
                        Err(_) => {
                            warn!(
                                resource = resource_label,
                                "k8s WATCH stream idle timeout exceeded; reconnecting"
                            );
                            stream_err = true;
                            break;
                        }
                    }
                }

                let mut backed_off = false;
                if !stream_err
                    && (saw_event || watch_started.elapsed() >= FAST_WATCH_CLOSE_THRESHOLD)
                {
                    backoff = Duration::from_millis(250);
                } else {
                    // Also back off on fast in-stream `410 Gone` / `Expired` loops so a stale
                    // LIST resourceVersion can never spin tight LIST -> WATCH(410) storms.
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(max_backoff);
                    backed_off = true;
                }

                if need_relist {
                    error_relist = stream_err || backed_off;
                    break;
                }
            }
        }
    }
}

pub enum WatchAction<T> {
    Apply(T),
    Delete(T),
}

/// RFC 3986 percent-encode a URL path segment or query parameter value (unreserved chars only).
pub(crate) fn percent_encode_component(input: &str) -> String {
    crate::util::percent_encode_unreserved(input)
}

fn extract_api_error_msg(bytes: &[u8]) -> String {
    if let Ok(st) = serde_json::from_slice::<KubeStatusObj>(bytes) {
        if let Some(msg) = st.message {
            return msg;
        }
        if let Some(reason) = st.reason {
            return reason;
        }
    }
    let s = String::from_utf8_lossy(bytes);
    let trimmed = s.trim();
    if trimmed.chars().count() > 256 {
        let prefix: String = trimmed.chars().take(256).collect();
        format!("{prefix}...")
    } else {
        trimmed.to_string()
    }
}

fn load_pem_data_or_file(
    data_b64: Option<&str>,
    file_path: Option<&str>,
    resolve_path: &impl Fn(&str) -> PathBuf,
    label: &str,
) -> Result<Option<Vec<u8>>, KubeError> {
    if let Some(b64) = data_b64 {
        Ok(Some(B64.decode(b64.trim()).map_err(|e| {
            KubeError::Config(format!("invalid {label} base64: {e}"))
        })?))
    } else if let Some(path) = file_path {
        let resolved = resolve_path(path);
        Ok(Some(
            crate::util::read_bounded_regular_file(
                &resolved,
                label,
                crate::tls::MAX_TLS_FILE_BYTES as u64,
                true,
            )
            .map_err(|e| KubeError::Config(e.to_string()))?,
        ))
    } else {
        Ok(None)
    }
}

fn build_client_tls_config(
    ca_pem: Option<&[u8]>,
    client_cert_pem: Option<&[u8]>,
    client_key_pem: Option<&[u8]>,
    insecure_skip_tls_verify: bool,
) -> Result<rustls::ClientConfig, KubeError> {
    use hyper_rustls::ConfigBuilderExt as _;

    let builder = if insecure_skip_tls_verify {
        warn!("k8s API client TLS certificate verification is disabled (insecure-skip-tls-verify)");
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::tls::NoCertificateVerification))
    } else if let Some(pem_bytes) = ca_pem {
        let mut roots = rustls::RootCertStore::empty();
        let mut added = 0usize;
        for cert_res in CertificateDer::pem_slice_iter(pem_bytes) {
            let cert =
                cert_res.map_err(|e| KubeError::Config(format!("invalid k8s CA PEM: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| KubeError::Config(format!("invalid k8s CA cert: {e}")))?;
            added += 1;
        }
        if added == 0 {
            return Err(KubeError::Config(
                "no certificates found in k8s CA PEM".into(),
            ));
        }
        rustls::ClientConfig::builder().with_root_certificates(roots)
    } else {
        rustls::ClientConfig::builder().with_webpki_roots()
    };

    if client_cert_pem.is_some() != client_key_pem.is_some() {
        return Err(KubeError::Config(
            "kubeconfig client certificate and client key must both be configured together".into(),
        ));
    }

    let cfg = if let (Some(cert_pem), Some(key_pem)) = (client_cert_pem, client_key_pem) {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<_, _>>()
            .map_err(|e| KubeError::Config(format!("invalid k8s client cert PEM: {e}")))?;
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|e| KubeError::Config(format!("invalid k8s client key PEM: {e}")))?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| KubeError::Config(format!("invalid k8s client mTLS pair: {e}")))?
    } else {
        builder.with_no_client_auth()
    };

    Ok(cfg)
}

// Minimal Kubeconfig YAML schema

#[derive(Debug, Deserialize)]
struct KubeConfigFile {
    #[serde(default, rename = "current-context")]
    current_context: String,
    #[serde(default)]
    clusters: Vec<KubeConfigNamedCluster>,
    #[serde(default)]
    contexts: Vec<KubeConfigNamedContext>,
    #[serde(default)]
    users: Vec<KubeConfigNamedUser>,
}

#[derive(Debug, Deserialize)]
struct KubeConfigNamedCluster {
    name: String,
    cluster: KubeConfigCluster,
}

#[derive(Debug, Deserialize)]
struct KubeConfigCluster {
    server: String,
    #[serde(default, rename = "certificate-authority")]
    certificate_authority: Option<String>,
    #[serde(default, rename = "certificate-authority-data")]
    certificate_authority_data: Option<String>,
    #[serde(default, rename = "insecure-skip-tls-verify")]
    insecure_skip_tls_verify: bool,
}

#[derive(Debug, Deserialize)]
struct KubeConfigNamedContext {
    name: String,
    context: KubeConfigContext,
}

#[derive(Debug, Deserialize)]
struct KubeConfigContext {
    cluster: String,
    #[serde(default)]
    user: String,
}

#[derive(Debug, Deserialize)]
struct KubeConfigNamedUser {
    name: String,
    #[serde(default)]
    user: KubeConfigUser,
}

#[derive(Default, Deserialize)]
struct KubeConfigUser {
    #[serde(default)]
    token: Option<String>,
    #[serde(default, rename = "tokenFile")]
    token_file: Option<String>,
    #[serde(default, rename = "client-certificate")]
    client_certificate: Option<String>,
    #[serde(default, rename = "client-certificate-data")]
    client_certificate_data: Option<String>,
    #[serde(default, rename = "client-key")]
    client_key: Option<String>,
    #[serde(default, rename = "client-key-data")]
    client_key_data: Option<String>,
}

impl fmt::Debug for KubeConfigUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeConfigUser")
            .field("has_token", &self.token.is_some())
            .field("token_file", &self.token_file)
            .field(
                "has_client_cert",
                &(self.client_certificate.is_some() || self.client_certificate_data.is_some()),
            )
            .field(
                "has_client_key",
                &(self.client_key.is_some() || self.client_key_data.is_some()),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k8s::types::ReferenceGrant;
    use http_body_util::Full;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn watch_loop_wraps_reference_grant_v1beta1_to_v1_upgrade_without_60s_wipe() {
        let upgraded = Arc::new(AtomicBool::new(false));
        let v1_hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let upgraded_srv = Arc::clone(&upgraded);
        let v1_hits_srv = Arc::clone(&v1_hits);
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let upg = Arc::clone(&upgraded_srv);
                let hits = Arc::clone(&v1_hits_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let upg = Arc::clone(&upg);
                        let hits = Arc::clone(&hits);
                        async move {
                            let pq = req
                                .uri()
                                .path_and_query()
                                .map(|p| p.as_str())
                                .unwrap_or("/");
                            let is_v1 = pq.starts_with("/apis/gateway.networking.k8s.io/v1/");
                            let is_beta =
                                pq.starts_with("/apis/gateway.networking.k8s.io/v1beta1/");
                            let is_watch = pq.contains("watch=true");
                            let is_upgraded = upg.load(Ordering::Acquire);

                            if (is_v1 && !is_upgraded) || (is_beta && is_upgraded) {
                                return Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"not found")))
                                        .unwrap(),
                                );
                            }
                            if is_watch {
                                // Simulate API server ending the v1beta1 watch during CRD upgrade
                                if is_beta {
                                    upg.store(true, Ordering::Release);
                                    return Ok(http::Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap());
                                }
                                // Keep v1 watch open briefly until test cancels
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                return Ok(http::Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            if is_v1 {
                                hits.fetch_add(1, Ordering::AcqRel);
                            }
                            let body = serde_json::json!({
                                "metadata": { "resourceVersion": "1" },
                                "items": [{
                                    "metadata": { "name": "grant-1", "namespace": "shared" },
                                    "spec": { "from": [], "to": [] }
                                }]
                            });
                            Ok(http::Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap())
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client = KubeClient::from_config(KubeClientConfig {
            base_url: format!("http://{addr}"),
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            insecure_skip_tls_verify: false,
            bearer_token: None,
            bearer_token_file: None,
        })
        .unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let saw_empty_relist = Arc::new(AtomicBool::new(false));
        let saw_empty_cb = Arc::clone(&saw_empty_relist);
        let (v1_done_tx, mut v1_done_rx) = watch::channel(false);
        let v1_hits_cb = Arc::clone(&v1_hits);

        let watch_task = tokio::spawn(async move {
            client
                .watch_loop::<ReferenceGrant, _, _>(
                    "referencegrants",
                    vec![
                        "/apis/gateway.networking.k8s.io/v1/referencegrants".to_string(),
                        "/apis/gateway.networking.k8s.io/v1beta1/referencegrants".to_string(),
                    ],
                    true,
                    move |items| {
                        if items.is_empty() {
                            saw_empty_cb.store(true, Ordering::Release);
                        }
                        if v1_hits_cb.load(Ordering::Acquire) > 0 && !items.is_empty() {
                            let _ = v1_done_tx.send(true);
                        }
                    },
                    |_| {},
                    stop_rx,
                )
                .await;
        });

        tokio::time::timeout(Duration::from_secs(3), v1_done_rx.wait_for(|&done| done))
            .await
            .expect("watch_loop must wrap v1beta1 -> v1 immediately without 60s optional-CRD sleep")
            .unwrap();

        assert!(
            !saw_empty_relist.load(Ordering::Acquire),
            "ReferenceGrant upgrade from v1beta1 to v1 must not wipe grants with empty relist"
        );

        let _ = stop_tx.send(true);
        let _ = watch_task.await;
        srv_task.abort();
    }
}
