pub use crate::k8s::decode::Decoded;
use crate::k8s::decode::{
    decode_event, decode_page, object_name, peek_page, unreadable, BoundedValue, ClearedBuf,
    LineSplitter, WatchEvent,
};
use crate::k8s::types::{KubeObject, KubeStatusObj, ResourceKey};
use crate::util::ZeroizingBytes;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use parking_lot::RwLock;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::de::IgnoredAny;
use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tracing::{debug, info, warn};

const IN_CLUSTER_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const IN_CLUSTER_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const TOKEN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// Most bytes of one LIST page or WATCH line. Objects stay below, as etcd limits them to 1.5 MiB by
/// default, unless most of their text is escaped in JSON.
const MAX_OBJECT_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const LIST_PAGE_OBJECTS: usize = 500;
/// Stops a server that never ends a LIST.
const MAX_LIST_REQUESTS: usize = 50_000;
/// Below this, decoding on the control-plane thread is cheaper than a blocking task.
const INLINE_DECODE_BYTES: usize = 4 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const WATCH_TIMEOUT_SECS: u64 = 300;
const OPTIONAL_CRD_REPROBE_INTERVAL: Duration = Duration::from_secs(60);
const FAST_WATCH_CLOSE_THRESHOLD: Duration = Duration::from_secs(5);
const MIN_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum KubeError {
    Config(String),
    Http(String),
    Api {
        status: StatusCode,
        message: String,
    },
    Decode(String),
    /// The response did not arrive completely in time.
    Timeout,
    /// The response is longer than this many bytes.
    TooLarge(usize),
    Shutdown,
}

impl fmt::Display for KubeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(s) => write!(f, "k8s config error: {s}"),
            Self::Http(s) => write!(f, "k8s http error: {s}"),
            Self::Api { status, message } => write!(f, "k8s api error ({status}): {message}"),
            Self::Decode(s) => write!(f, "k8s decode error: {s}"),
            Self::Timeout => write!(f, "k8s request timed out"),
            Self::TooLarge(max) => write!(f, "k8s response exceeds {max} bytes"),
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
        if tok.is_empty() {
            return Err(KubeError::Config(format!(
                "the token file '{}' is empty",
                path.display()
            )));
        }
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

/// What has to be known of an object to write its status.
#[derive(Deserialize)]
pub(super) struct LiveObject {
    pub(super) metadata: LiveMeta,
    #[serde(default)]
    pub(super) status: BoundedValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct LiveMeta {
    pub(super) uid: Option<String>,
    pub(super) resource_version: Option<String>,
}

#[derive(Deserialize)]
struct LiveObjects {
    items: Vec<LiveObject>,
}

type K8sHttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

fn http_client(connector: &HttpsConnector<HttpConnector>) -> K8sHttpClient {
    Client::builder(TokioExecutor::new())
        .timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .http2_keep_alive_timeout(Duration::from_secs(10))
        .http2_keep_alive_while_idle(true)
        .build(connector.clone())
}

/// Pure-Rust Kubernetes API client built on Axle's `hyper-rustls` + `aws-lc-rs` stack.
#[derive(Clone)]
pub struct KubeClient {
    base_url: String,
    token: Arc<TokenSource>,
    /// To open another connection.
    connector: HttpsConnector<HttpConnector>,
    client: K8sHttpClient,
    /// For one page of a LIST.
    page_timeout: Duration,
    /// How long a resource has to be gone until its objects are.
    gone_after: Duration,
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
                    if file_exists(&p)? {
                        return Self::from_kubeconfig_file(&p);
                    }
                }
            }
        }
        if std::env::var("KUBERNETES_SERVICE_HOST").is_ok()
            && file_exists(Path::new(IN_CLUSTER_TOKEN_PATH))?
        {
            return Self::from_in_cluster();
        }
        if let Ok(home) = std::env::var("HOME") {
            let default_kc = PathBuf::from(home).join(".kube").join("config");
            if file_exists(&default_kc)? {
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
    /// Fails if it wants to authenticate in another way, instead of going on as somebody else.
    pub fn from_kubeconfig_file(path: &Path) -> Result<Self, KubeError> {
        let raw_bytes =
            crate::util::read_bounded_regular_file(path, "kubeconfig", MAX_KUBECONFIG_BYTES, true)
                .map(ZeroizingBytes::new)
                .map_err(|e| KubeError::Config(e.to_string()))?;
        let raw = std::str::from_utf8(&raw_bytes).map_err(|e| {
            KubeError::Config(format!(
                "invalid UTF-8 in kubeconfig '{}': {e}",
                path.display()
            ))
        })?;
        let kc: KubeConfigFile =
            serde_saphyr::from_str_with_options(raw, crate::util::safe_yaml_options())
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

        let user_name = &ctx_entry.context.user;
        let user = kc.users.iter().find(|u| u.name == *user_name);
        let user = user.map(|u| &u.user);
        if user.is_none() && !user_name.is_empty() {
            return Err(KubeError::Config(format!(
                "kubeconfig user '{user_name}' of context '{}' not found",
                ctx_entry.name
            )));
        }
        let user = user.map(KubeConfigUser::without_empty);
        if let Some(user) = &user {
            user.check_supported(user_name)?;
        }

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

        if let Some(u) = &user {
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

            // As other clients do it, since only the file can have a newer token.
            if let Some(tf) = &u.token_file {
                bearer_token_file = Some(resolve_path(tf));
            } else {
                bearer_token = u.token.clone();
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
        let safe_url = crate::config::redact_configured_url(&base_url);
        let parsed_uri: Uri = base_url
            .parse()
            .map_err(|e| KubeError::Config(format!("invalid API server URL '{safe_url}': {e}")))?;
        if !matches!(parsed_uri.scheme_str(), Some("http" | "https")) {
            return Err(KubeError::Config(format!(
                "API server URL '{safe_url}' must use http:// or https://"
            )));
        }
        if parsed_uri.authority().is_none() {
            return Err(KubeError::Config(format!(
                "API server URL '{safe_url}' is missing host/authority"
            )));
        }
        if parsed_uri.query().is_some() {
            return Err(KubeError::Config(format!(
                "API server URL '{safe_url}' must not contain a query string"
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
                api_server = %safe_url,
                "sending Kubernetes bearer token over cleartext non-loopback HTTP"
            );
        }

        let client_key_pem = cfg.client_key_pem.map(ZeroizingBytes::new);
        let tls_cfg = build_client_tls_config(
            cfg.ca_pem.as_deref(),
            cfg.client_cert_pem.as_deref(),
            client_key_pem.as_deref(),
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

        Ok(Self {
            base_url,
            token: Arc::new(token),
            client: http_client(&https),
            connector: https,
            page_timeout: REQUEST_TIMEOUT,
            gone_after: Duration::from_secs(60),
        })
    }

    /// The same with connections of its own. Requests on a connection wait while there are as many as the
    /// API server allows, which are 100 by default, and each watch is one of them for minutes.
    pub(super) fn with_own_connections(&self) -> Self {
        Self {
            client: http_client(&self.connector),
            ..self.clone()
        }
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
            let mut value = http::HeaderValue::from_str(&format!("Bearer {tok}"))
                .map_err(|_| KubeError::Config("the bearer token has invalid characters".into()))?;
            value.set_sensitive(true);
            builder = builder.header(AUTHORIZATION, value);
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
                    .map_err(|_| KubeError::Timeout)?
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

    /// Read up to `max_bytes`, and whether the body ended by then.
    async fn read_capped_body(
        mut body: Incoming,
        max_bytes: usize,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(ClearedBuf, bool), KubeError> {
        let read_fut = async move {
            let mut buf = ClearedBuf::default();
            while let Some(frame_res) = body.frame().await {
                let frame =
                    frame_res.map_err(|e| KubeError::Http(format!("body read error: {e}")))?;
                if let Some(data) = frame.data_ref() {
                    let fits = data.len().min(max_bytes - buf.len());
                    buf.extend(&data[..fits]);
                    if fits < data.len() {
                        return Ok((buf, false));
                    }
                }
            }
            Ok((buf, true))
        };
        match deadline {
            Some(dl) => tokio::time::timeout_at(dl, read_fut)
                .await
                .map_err(|_| KubeError::Timeout)?,
            None => read_fut.await,
        }
    }

    async fn read_bounded_body(
        body: Incoming,
        max_bytes: usize,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<ClearedBuf, KubeError> {
        match Self::read_capped_body(body, max_bytes, deadline).await? {
            (buf, true) => Ok(buf),
            (_, false) => Err(KubeError::TooLarge(max_bytes)),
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
    ) -> Result<ClearedBuf, KubeError> {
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
                MAX_OBJECT_RESPONSE_BYTES,
                timeout,
            )
            .await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| KubeError::Decode(format!("failed to decode GET {path_and_query}: {e}")))
    }

    /// `LIST` a resource page by page into `sink`, and return its `resourceVersion`.
    ///
    /// A page that is too large or cannot be decoded is asked for again with fewer objects, down to
    /// one. If that one is the problem, it is skipped, so that it does not keep the others away.
    /// `skipped` holds the objects already warned about.
    async fn list_into<T: KubeObject, S: WatchSink<T>>(
        &self,
        resource_path: &str,
        sink: &mut S,
        skipped: &mut HashSet<String>,
    ) -> Result<String, KubeError> {
        sink.start_list();
        let sep = if resource_path.contains('?') {
            '&'
        } else {
            '?'
        };
        let mut limit = LIST_PAGE_OBJECTS;
        let mut continue_token: Option<String> = None;
        let mut seen_tokens = HashSet::new();

        let page_timeout = self.page_timeout;
        for _ in 0..MAX_LIST_REQUESTS {
            let mut url = format!("{resource_path}{sep}limit={limit}");
            if let Some(token) = &continue_token {
                url.push_str("&continue=");
                url.push_str(&percent_encode_component(token));
            }
            let deadline = Some(tokio::time::Instant::now() + page_timeout);
            let read = async {
                let resp = self
                    .send_request_with_auth_retry_deadline(
                        Method::GET,
                        &url,
                        None,
                        Bytes::new(),
                        deadline,
                    )
                    .await?;
                let status = resp.status();
                let body = resp.into_body();
                let (body, complete) =
                    Self::read_capped_body(body, MAX_OBJECT_RESPONSE_BYTES, deadline).await?;
                Ok((status, body, complete))
            };
            // The API server can take as long to collect a page as to send it.
            let (status, body, complete) = match read.await {
                Err(KubeError::Timeout) if limit > 1 => {
                    limit = (limit / 4).max(1);
                    continue;
                }
                read => read?,
            };
            if !status.is_success() {
                return Err(KubeError::Api {
                    status,
                    message: extract_api_error_msg(&body),
                });
            }

            let body_len = body.len();
            let decode = move || {
                let decoded = match complete {
                    true => decode_page::<T>(&body),
                    false => Err("is too large".to_string()),
                };
                decoded.map_err(|reason| {
                    let peeked = if limit == 1 {
                        peek_page(&body)
                    } else {
                        (None, None)
                    };
                    Box::new((reason, peeked))
                })
            };
            let decoded = run_decode(body_len, decode).await?;
            let meta = match decoded {
                Ok((meta, items)) => {
                    sink.page(items);
                    if body_len < MAX_OBJECT_RESPONSE_BYTES / 4 {
                        limit = (limit * 2).min(LIST_PAGE_OBJECTS);
                    }
                    meta
                }
                Err(_) if limit > 1 => {
                    limit = (limit / 4).max(1);
                    continue;
                }
                Err(failed) => {
                    let (reason, (meta, object)) = *failed;
                    let Some(meta) = meta else {
                        return Err(KubeError::Decode(format!("LIST {resource_path}: {reason}")));
                    };
                    let name = object.as_ref().map_or_else(String::new, object_name);
                    if skipped.insert(name.clone()) {
                        warn!(path = resource_path, object = %name, reason, "ignoring a Kubernetes object that cannot be read");
                    }
                    sink.page(object.and_then(unreadable).into_iter().collect());
                    meta
                }
            };
            match meta.r#continue.filter(|next| !next.is_empty()) {
                Some(next) => {
                    if !seen_tokens.insert(next.clone()) {
                        return Err(KubeError::Http(format!(
                            "duplicate continue token during LIST {resource_path}"
                        )));
                    }
                    continue_token = Some(next);
                }
                None => {
                    sink.finish_list();
                    return Ok(meta.resource_version.unwrap_or_default());
                }
            }
        }

        Err(KubeError::Http(format!(
            "LIST {resource_path} did not end after {MAX_LIST_REQUESTS} requests"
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
        let answer = self
            .send_api_request(
                Method::PATCH,
                status_path,
                Some("application/merge-patch+json"),
                Bytes::from(bytes),
                MAX_OBJECT_RESPONSE_BYTES,
                REQUEST_TIMEOUT,
            )
            .await;
        match answer {
            // Repeats the whole object, which nobody needs.
            Ok(_) | Err(KubeError::TooLarge(_)) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// The current version of the object that `status_path` is for, if it exists. Asks for a list of one
    /// object, which needs no more permissions than to watch it.
    pub(super) async fn find_live(
        &self,
        status_path: &str,
    ) -> Result<Option<LiveObject>, KubeError> {
        let object_path = status_path.strip_suffix("/status").unwrap_or(status_path);
        let (list_path, name) = object_path.rsplit_once('/').unwrap_or(("", object_path));
        let url = format!("{list_path}?fieldSelector=metadata.name%3D{name}");
        let body = self
            .send_api_request(
                Method::GET,
                &url,
                None,
                Bytes::new(),
                MAX_OBJECT_RESPONSE_BYTES,
                REQUEST_TIMEOUT,
            )
            .await?;
        let len = body.len();
        let decode = move || {
            let list = serde_json::from_slice::<LiveObjects>(&body);
            list.map_err(|e| KubeError::Decode(format!("GET {url}: {e}")))
        };
        let list = run_decode(len, decode).await??;
        Ok(list.items.into_iter().next())
    }

    /// Whether the cluster has none of these paths, which are for versions of one custom resource, or
    /// `None` if that cannot be told. Everybody may ask for this, also without permission for the resource,
    /// for which the API server answers alike whether it exists or not.
    async fn is_absent(&self, resource_paths: &[String]) -> Option<bool> {
        #[derive(Deserialize)]
        struct Resources {
            resources: Vec<Resource>,
        }
        #[derive(Deserialize)]
        struct Resource {
            name: String,
        }
        for path in resource_paths {
            let (version_end, _) = path.match_indices('/').nth(3)?;
            let name = path.rsplit('/').next()?;
            match self.get_json::<Resources>(&path[..version_end]).await {
                Ok(found) if found.resources.iter().any(|r| r.name == name) => return Some(false),
                Ok(_) => {}
                Err(KubeError::Api {
                    status: StatusCode::NOT_FOUND,
                    ..
                }) => {}
                Err(_) => return None,
            }
        }
        Some(true)
    }

    /// Long-running Kubernetes Reflector (`LIST` + `WATCH` with bookmarks, `410 Gone` relist,
    /// periodic `404 Not Found` optional-CRD re-probing, fallback path support for version transitions
    /// like `ReferenceGrant` v1/v1beta1, idle stream timeout, and clean shutdown cancellation).
    pub async fn watch_loop<T, S>(
        &self,
        resource_label: &'static str,
        resource_paths: Vec<String>,
        availability: Availability,
        mut sink: S,
        mut shutdown: watch::Receiver<bool>,
    ) where
        T: KubeObject,
        S: WatchSink<T>,
    {
        let mut skipped = HashSet::new();
        let mut backoff = MIN_BACKOFF;
        let max_backoff = MAX_BACKOFF;
        let mut is_missing = false;
        let mut has_objects = false;
        let mut missing_since: Option<Instant> = None;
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
                res = self.list_into(resource_path, &mut sink, &mut skipped) => res,
            };

            let mut rv = match list_res {
                Ok(rv) => {
                    if std::mem::take(&mut is_missing) {
                        sink.set_readable(true);
                    }
                    has_objects = true;
                    missing_since = None;
                    sink.set_failing(false);
                    not_found_in_cycle = 0;
                    // Preserve backoff across error-induced relists so repeated in-stream WATCH
                    // failures cannot tight-loop LIST+WATCH against the API server.
                    if !error_relist {
                        backoff = MIN_BACKOFF;
                    }
                    error_relist = false;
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
                Err(KubeError::Api { status, .. }) if availability.is_optional(status) => {
                    path_idx = 0;
                    not_found_in_cycle = 0;
                    let is_absent = match availability {
                        Availability::MayNotExist => tokio::select! {
                            _ = shutdown.changed() => return,
                            is_absent = self.is_absent(&resource_paths) => is_absent,
                        },
                        _ => Some(true),
                    };
                    if is_absent != Some(true) {
                        missing_since = None;
                    }
                    // What was read once is kept until it is certain that there is nothing any more: an
                    // API server that starts does not know its CRDs at first, and nothing may lose its
                    // protection for that. Without permission it can only be the operator who tells.
                    let is_certain = is_absent == Some(true)
                        && match (has_objects, availability) {
                            (false, _) => true,
                            (true, Availability::MayNotExist) => {
                                let since = missing_since.get_or_insert_with(Instant::now);
                                since.elapsed() >= self.gone_after
                            }
                            (true, _) => false,
                        };
                    if !is_certain && (!is_missing || is_absent == Some(false)) {
                        sink.set_failing(true);
                        let consequence = match (has_objects, is_missing) {
                            (true, _) => "its last known objects stay in use",
                            (_, true) => "it was installed after the start, and its objects are not used until they can be read, whatever they protect",
                            _ => "not ready until it can be read",
                        };
                        warn!(
                            resource = resource_label,
                            path = %resource_path,
                            status = status.as_u16(),
                            exists = ?is_absent.map(|is_absent| !is_absent),
                            backoff_ms = backoff.as_millis() as u64,
                            consequence,
                            "cannot list a Kubernetes resource; retrying"
                        );
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(max_backoff);
                        continue;
                    }
                    if !is_missing {
                        is_missing = true;
                        has_objects = false;
                        if (status, availability)
                            == (StatusCode::FORBIDDEN, Availability::MayBeForbidden)
                        {
                            warn!(
                                resource = resource_label,
                                path = %resource_path,
                                "no permission to list a Kubernetes resource (403); what refers to it is not used"
                            );
                        } else {
                            info!(
                                resource = resource_label,
                                path = %resource_path,
                                "optional Kubernetes CRD not installed in cluster; will re-probe periodically"
                            );
                        }
                        sink.set_readable(false);
                        // Signal initial sync completion (empty resource set) so readiness gating
                        // does not stall waiting for an uninstalled optional CRD.
                        sink.start_list();
                        sink.finish_list();
                    }
                    // A resource that does not exist has nothing to read. Another error could have said
                    // so since it was found missing.
                    sink.set_failing(availability == Availability::MayBeForbidden);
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
                    // Nothing was confirmed meanwhile.
                    missing_since = None;
                    sink.set_failing(true);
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
                let mut lines = LineSplitter::new(MAX_OBJECT_RESPONSE_BYTES);
                let mut need_relist = false;
                let mut saw_event = false;
                let mut stream_err = false;
                let idle_timeout = Duration::from_secs(WATCH_TIMEOUT_SECS + 30);

                loop {
                    let frame_res = tokio::select! {
                        _ = shutdown.changed() => return,
                        r = tokio::time::timeout(idle_timeout, body.frame()) => r,
                    };
                    let mut ended = false;
                    let frame = match frame_res {
                        Ok(Some(Ok(frame))) => frame,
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
                            debug!(
                                resource = resource_label,
                                "k8s WATCH stream closed cleanly; resuming"
                            );
                            ended = true;
                            Frame::data(Bytes::new())
                        }
                        Err(_) => {
                            warn!(
                                resource = resource_label,
                                "k8s WATCH stream idle timeout exceeded; reconnecting"
                            );
                            stream_err = true;
                            break;
                        }
                    };
                    let Some(mut chunk) = frame.data_ref().map(|data| &data[..]) else {
                        continue;
                    };
                    while let Some(line) = lines
                        .next_line(&mut chunk)
                        .or_else(|| ended.then(|| lines.take()))
                    {
                        if line.bytes.trim_ascii().is_empty() {
                            if ended {
                                break;
                            }
                            continue;
                        }
                        let line_len = line.bytes.len();
                        let decode = move || decode_event::<T>(&line, !ended);
                        let event = match run_decode(line_len, decode).await {
                            Ok(event) => event,
                            Err(err) => WatchEvent::Malformed(err.to_string()),
                        };
                        match event {
                            WatchEvent::Apply(decoded) => {
                                advance(&mut rv, decoded.resource_version.as_deref());
                                saw_event = true;
                                sink.event(WatchAction::Apply(decoded));
                            }
                            WatchEvent::Remove(meta, reason) => {
                                advance(&mut rv, meta.resource_version.as_deref());
                                saw_event = true;
                                let key = ResourceKey::from_meta(&meta);
                                let mut left = None;
                                if let Some(reason) = reason {
                                    let name = object_name(&meta);
                                    if skipped.insert(name.clone()) {
                                        warn!(resource = resource_label, object = %name, reason, "ignoring a Kubernetes object that cannot be read");
                                    }
                                    left = unreadable(meta).map(WatchAction::Apply);
                                }
                                sink.event(left.unwrap_or(WatchAction::Remove(key)));
                            }
                            WatchEvent::Bookmark(new_rv) => {
                                advance(&mut rv, new_rv.as_deref());
                                saw_event = true;
                            }
                            WatchEvent::Expired => {
                                debug!(
                                    resource = resource_label,
                                    "k8s WATCH stream expired (410); relisting"
                                );
                                need_relist = true;
                            }
                            WatchEvent::Error(st) => {
                                warn!(
                                    resource = resource_label,
                                    code = ?st.code,
                                    reason = ?st.reason,
                                    message = ?st.message,
                                    "k8s WATCH ERROR event; backing off before relist"
                                );
                                need_relist = true;
                                stream_err = true;
                            }
                            WatchEvent::Unknown(kind) => {
                                debug!(
                                    resource = resource_label,
                                    event_type = %kind,
                                    "ignoring unknown k8s watch event type"
                                );
                            }
                            WatchEvent::Malformed(reason) => {
                                warn!(
                                    resource = resource_label,
                                    reason,
                                    "malformed JSON in k8s WATCH stream; backing off before relist"
                                );
                                need_relist = true;
                                stream_err = true;
                            }
                        }
                        if need_relist || ended {
                            break;
                        }
                    }
                    if need_relist || ended {
                        break;
                    }
                }
                need_relist |= sink.wants_relist();

                // Also after a quick `410 Gone` / `Expired`, so a stale LIST resourceVersion can never
                // spin tight LIST -> WATCH(410) storms.
                let lasted = watch_started.elapsed();
                let pause = pause_after_watch(&mut backoff, lasted, saw_event, stream_err);
                if let Some(pause) = pause {
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(pause) => {}
                    }
                }

                if need_relist {
                    error_relist = pause.is_some();
                    break;
                }
            }
        }
    }
}

/// How long to wait before the next WATCH, if at all. One that ends with an error counts as healthy too if
/// it lasted, as a proxy may cut all of them.
fn pause_after_watch(
    backoff: &mut Duration,
    lasted: Duration,
    saw_event: bool,
    has_failed: bool,
) -> Option<Duration> {
    let was_healthy = lasted >= FAST_WATCH_CLOSE_THRESHOLD || saw_event && !has_failed;
    if was_healthy {
        *backoff = MIN_BACKOFF;
        if !has_failed {
            return None;
        }
    }
    let pause = *backoff;
    *backoff = (pause * 2).min(MAX_BACKOFF);
    Some(pause)
}

/// What to do if a resource cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// Try again until it can.
    Required,
    /// Go on without its objects if the cluster does not have it. If it does, but there is no permission,
    /// try again.
    MayNotExist,
    /// Go on without its objects if there is no permission.
    MayBeForbidden,
}

impl Availability {
    fn is_optional(self, status: StatusCode) -> bool {
        match status {
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN => self != Self::Required,
            _ => false,
        }
    }
}

pub enum WatchAction<T> {
    Apply(Decoded<T>),
    Remove(ResourceKey),
}

/// Receives the objects of one resource.
pub trait WatchSink<T>: Send {
    /// A LIST begins. Its objects replace the known ones once it is finished.
    fn start_list(&mut self);
    fn page(&mut self, items: Vec<Decoded<T>>);
    fn finish_list(&mut self);
    fn event(&mut self, action: WatchAction<T>);
    /// Whether the resource can be read, if that is not the case or was not before.
    fn set_readable(&mut self, _is_readable: bool) {}
    /// Whether the last attempt to read it failed, so that known objects can be out of date.
    fn set_failing(&mut self, _is_failing: bool) {}
    /// Asked when a WATCH ends, about every five minutes.
    fn wants_relist(&self) -> bool {
        false
    }
}

fn advance(rv: &mut String, new_rv: Option<&str>) {
    if let Some(new_rv) = new_rv.filter(|v| !v.is_empty()) {
        *rv = new_rv.to_string();
    }
}

async fn run_decode<R: Send + 'static>(
    len: usize,
    decode: impl FnOnce() -> R + Send + 'static,
) -> Result<R, KubeError> {
    if len <= INLINE_DECODE_BYTES {
        return Ok(decode());
    }
    tokio::task::spawn_blocking(decode)
        .await
        .map_err(|_| KubeError::Decode("decoding a response panicked".into()))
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

/// Fails if that cannot be told, for example because the storage does not answer.
fn file_exists(path: &Path) -> Result<bool, KubeError> {
    match crate::core::storage::metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => {
            let path = path.display();
            Err(KubeError::Config(format!("cannot look for '{path}': {e}")))
        }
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

#[derive(Deserialize)]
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

#[derive(Deserialize)]
struct KubeConfigNamedCluster {
    name: String,
    cluster: KubeConfigCluster,
}

#[derive(Deserialize)]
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
    /// Only noticed, like all of the following, as they are not supported.
    #[serde(default)]
    exec: Option<IgnoredAny>,
    #[serde(default, rename = "auth-provider")]
    auth_provider: Option<IgnoredAny>,
    #[serde(default)]
    username: Option<IgnoredAny>,
    #[serde(default, rename = "as")]
    impersonate: Option<IgnoredAny>,
    #[serde(default, rename = "as-uid")]
    impersonate_uid: Option<IgnoredAny>,
    #[serde(default, rename = "as-groups")]
    impersonate_groups: Option<IgnoredAny>,
    #[serde(default, rename = "as-user-extra")]
    impersonate_extra: Option<IgnoredAny>,
}

impl KubeConfigUser {
    /// Without credentials that are there, but empty, which is the same as none.
    fn without_empty(&self) -> Self {
        let text = |value: &Option<String>| value.clone().filter(|v| !v.trim().is_empty());
        Self {
            token: text(&self.token),
            token_file: text(&self.token_file),
            client_certificate: text(&self.client_certificate),
            client_certificate_data: text(&self.client_certificate_data),
            client_key: text(&self.client_key),
            client_key_data: text(&self.client_key_data),
            ..*self
        }
    }

    fn check_supported(&self, name: &str) -> Result<(), KubeError> {
        let error = |what: &str| {
            let hint = "use a token, tokenFile or client certificate";
            let message =
                format!("kubeconfig user '{name}' {what}, which is not supported; {hint}");
            Err(KubeError::Config(message))
        };
        let impersonation = [
            &self.impersonate,
            &self.impersonate_uid,
            &self.impersonate_groups,
            &self.impersonate_extra,
        ];
        if impersonation.iter().any(|field| field.is_some()) {
            return error("acts as somebody else (as)");
        }
        let certificate = self.client_certificate.as_ref();
        let known = [&self.token, &self.token_file, &self.client_certificate_data];
        if certificate.is_some() || known.iter().any(|field| field.is_some()) {
            return Ok(());
        }
        if self.exec.is_some() {
            error("gets its credentials from a command (exec)")
        } else if self.auth_provider.is_some() {
            error("gets its credentials from an auth-provider")
        } else if self.username.is_some() {
            error("has a username and password")
        } else {
            Ok(())
        }
    }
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

        struct Sink<F> {
            items: usize,
            on_list: F,
        }
        impl<F: FnMut(usize) + Send> WatchSink<ReferenceGrant> for Sink<F> {
            fn start_list(&mut self) {
                self.items = 0;
            }
            fn page(&mut self, items: Vec<Decoded<ReferenceGrant>>) {
                self.items += items.len();
            }
            fn finish_list(&mut self) {
                (self.on_list)(self.items);
            }
            fn event(&mut self, _: WatchAction<ReferenceGrant>) {}
        }
        let sink = Sink {
            items: 0,
            on_list: move |items| {
                if items == 0 {
                    saw_empty_cb.store(true, Ordering::Release);
                }
                if v1_hits_cb.load(Ordering::Acquire) > 0 && items > 0 {
                    let _ = v1_done_tx.send(true);
                }
            },
        };

        let watch_task = tokio::spawn(async move {
            client
                .watch_loop::<ReferenceGrant, _>(
                    "referencegrants",
                    vec![
                        "/apis/gateway.networking.k8s.io/v1/referencegrants".to_string(),
                        "/apis/gateway.networking.k8s.io/v1beta1/referencegrants".to_string(),
                    ],
                    Availability::MayNotExist,
                    sink,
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

    #[test]
    fn a_watch_that_was_healthy_for_long_does_not_delay_the_next_one() {
        let minutes = Duration::from_secs(120);
        let short = Duration::from_millis(10);
        let mut backoff = MIN_BACKOFF;
        let mut pause = |lasted, saw_event, has_failed| {
            pause_after_watch(&mut backoff, lasted, saw_event, has_failed)
        };
        // Cut by a proxy each time.
        for _ in 0..20 {
            assert_eq!(pause(minutes, true, true), Some(MIN_BACKOFF));
        }
        // Not if it fails at once, also with an event before.
        for expected in [500, 1000, 2000, 4000, 8000, 16_000, 30_000, 30_000] {
            let expected = Duration::from_millis(expected);
            assert_eq!(pause(short, true, true), Some(expected));
        }
        assert_eq!(pause(short, false, false), Some(MAX_BACKOFF));
        assert_eq!(pause(short, true, false), None);
        assert_eq!(pause(short, false, false), Some(MIN_BACKOFF));
        assert_eq!(pause(minutes, false, false), None);
    }

    struct KubeconfigDir(PathBuf);

    impl KubeconfigDir {
        fn new(name: &str) -> Self {
            let id = std::process::id();
            let dir = std::env::temp_dir().join(format!("axle-kubeconfig-{name}-{id}"));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn load(&self, user: &str) -> Result<KubeClient, String> {
            let path = self.0.join("config");
            let yaml = format!(
                "current-context: c\ncontexts: [{{ name: c, context: {{ cluster: k, user: u }} }}]\n\
                 clusters: [{{ name: k, cluster: {{ server: 'http://127.0.0.1:1' }} }}]\nusers: [{user}]\n"
            );
            std::fs::write(&path, yaml).unwrap();
            KubeClient::from_kubeconfig_file(&path).map_err(|e| e.to_string())
        }
    }

    impl Drop for KubeconfigDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn a_kubeconfig_that_cannot_be_followed_is_an_error() {
        let dir = KubeconfigDir::new("auth");
        for (user, expected) in [
            ("", "user 'u' of context 'c' not found"),
            ("{ name: other, user: { token: t } }", "not found"),
            ("{ name: u, user: { exec: { command: aws } } }", "(exec)"),
            (
                "{ name: u, user: { auth-provider: { name: gcp } } }",
                "auth-provider",
            ),
            (
                "{ name: u, user: { username: a, password: hunter2 } }",
                "password",
            ),
            ("{ name: u, user: { token: hunter2, as: viewer } }", "(as)"),
            (
                "{ name: u, user: { token: hunter2, as-groups: [g] } }",
                "(as)",
            ),
            (
                "{ name: u, user: { token: '', exec: { command: aws } } }",
                "(exec)",
            ),
            (
                "{ name: u, user: { tokenFile: ' ', auth-provider: { name: gcp } } }",
                "auth-provider",
            ),
            (
                "{ name: u, user: { client-certificate-data: '', client-certificate: '', exec: {} } }",
                "(exec)",
            ),
            ("{ name: u, user: { tokenFile: empty } }", "is empty"),
        ] {
            std::fs::write(dir.0.join("empty"), "\n").unwrap();
            let error = dir.load(user).unwrap_err();
            assert!(error.contains(expected), "{user}: {error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
        let token = async |user: &str| dir.load(user).unwrap().token.current(false).await;
        assert_eq!(token("{ name: u }").await, None);
        let both = "{ name: u, user: { token: t, exec: { command: aws } } }";
        assert_eq!(token(both).await.as_deref(), Some("t"));
        std::fs::write(dir.0.join("token"), "from-file\n").unwrap();
        let both = "{ name: u, user: { token: t, tokenFile: token } }";
        assert_eq!(token(both).await.as_deref(), Some("from-file"));
    }

    #[test]
    fn looking_for_a_kubeconfig_does_not_wait_for_storage_without_end() {
        let dir = KubeconfigDir::new("blocked");
        let path = dir.0.join("config");
        assert!(!file_exists(&path).unwrap());
        std::fs::write(&path, "").unwrap();
        assert!(file_exists(&path).unwrap());
        let _held = crate::core::storage::hold::hold(&path);
        let error = file_exists(&path).unwrap_err().to_string();
        assert!(error.contains("storage does not answer"), "{error}");
    }

    #[tokio::test]
    async fn the_token_is_not_shown_in_requests() {
        let dir = KubeconfigDir::new("token");
        let client = dir.load("{ name: u, user: { token: hunter2 } }").unwrap();
        let request = client.build_request(Method::GET, "/api", None, Bytes::new(), false);
        let request = request.await.unwrap();
        assert_eq!(request.headers()[AUTHORIZATION], "Bearer hunter2");
        assert!(!format!("{request:?} {client:?}").contains("hunter2"));
    }

    #[derive(Default)]
    struct Collected {
        pending: Vec<String>,
        done: Vec<Vec<String>>,
        is_failing: Option<bool>,
    }

    impl WatchSink<ReferenceGrant> for &mut Collected {
        fn start_list(&mut self) {
            self.pending.clear();
        }
        fn page(&mut self, items: Vec<Decoded<ReferenceGrant>>) {
            let names = items.into_iter().map(|d| d.item.metadata.name.unwrap());
            self.pending.extend(names);
        }
        fn finish_list(&mut self) {
            self.done.push(std::mem::take(&mut self.pending));
        }
        fn set_failing(&mut self, is_failing: bool) {
            self.is_failing = Some(is_failing);
        }
        fn event(&mut self, _: WatchAction<ReferenceGrant>) {}
    }

    /// Answers every request with what `answer` returns for its `limit` and `continue`. A body that
    /// is `None` never arrives, and with the status 0 not even the headers do.
    async fn list_server(
        answer: impl Fn(usize, Option<usize>) -> (u16, Option<String>) + Send + Sync + 'static,
    ) -> KubeClient {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let answer = Arc::clone(&answer);
                let service = service_fn(move |req: Request<Incoming>| {
                    let query = req.uri().query().unwrap_or("").to_string();
                    let param = |name: &str| {
                        let value = query.split('&').find_map(|p| p.strip_prefix(name));
                        value.map(|v| v.parse::<usize>().unwrap())
                    };
                    let (status, body) = answer(param("limit=").unwrap(), param("continue="));
                    let frames = futures_util::stream::unfold(body, |body| async move {
                        match body {
                            Some(body) if body.is_empty() => None,
                            Some(body) => {
                                let frame = Frame::data(Bytes::from(body));
                                Some((Ok::<_, std::io::Error>(frame), Some(String::new())))
                            }
                            None => std::future::pending().await,
                        }
                    });
                    let body = http_body_util::StreamBody::new(frames);
                    async move {
                        if status == 0 {
                            std::future::pending::<()>().await;
                        }
                        http::Response::builder().status(status).body(body)
                    }
                });
                tokio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        KubeClient::from_config(KubeClientConfig {
            base_url: format!("http://{addr}"),
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            insecure_skip_tls_verify: false,
            bearer_token: None,
            bearer_token_file: None,
        })
        .unwrap()
    }

    fn page_of(names: std::ops::Range<usize>, next: Option<usize>) -> Option<String> {
        let items: Vec<_> = names
            .map(|i| serde_json::json!({ "metadata": { "name": i.to_string() } }))
            .collect();
        let next = next.map_or(String::new(), |n| n.to_string());
        let metadata = serde_json::json!({ "resourceVersion": "7", "continue": next });
        Some(serde_json::json!({ "metadata": metadata, "items": items }).to_string())
    }

    #[tokio::test]
    async fn a_page_that_takes_too_long_is_asked_for_in_smaller_parts() {
        for slow_status in [200, 0] {
            let mut client = list_server(move |limit, from| {
                let from = from.unwrap_or(0);
                let end = (from + limit).min(300);
                match limit > 125 {
                    true => (slow_status, None),
                    false => (200, page_of(from..end, (end < 300).then_some(end))),
                }
            })
            .await;
            client.page_timeout = Duration::from_millis(300);
            let mut sink = Collected::default();
            let rv = client
                .list_into("/grants", &mut &mut sink, &mut HashSet::new())
                .await;
            assert_eq!(rv.unwrap(), "7");
            assert_eq!(sink.done[0].len(), 300);
        }
    }

    /// Run a watch loop against a server that answers LISTs and questions about resources of the version
    /// `v1` as `answers` tells, one after another and then as the last one. Returns the LISTs that the sink
    /// got in 2.5 seconds, and whether reading fails at the end. Each WATCH ends at once, so that a new LIST is needed.
    async fn lists_of(
        availability: Availability,
        answers: &'static [(u16, Option<bool>)],
    ) -> (Vec<Vec<String>>, bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let count = Arc::clone(&count);
                let service = service_fn(move |req: Request<Incoming>| {
                    let answer = |i: usize| answers[i.min(answers.len() - 1)];
                    let query = req.uri().query().unwrap_or("");
                    let (status, body) = match req.uri().path() {
                        "/apis/g/v1" => {
                            let last = count.load(Ordering::Acquire).saturating_sub(1);
                            let names = |name: &str| {
                                let resources = [serde_json::json!({ "name": name })];
                                serde_json::json!({ "resources": resources }).to_string()
                            };
                            match answer(last).1 {
                                None => (503, String::new()),
                                Some(true) => (200, names("grants")),
                                Some(false) => (200, names("grants/status")),
                            }
                        }
                        "/apis/g/v1beta1" => (404, String::new()),
                        _ if query.contains("watch=true") => (410, String::new()),
                        "/apis/g/v1/grants" => {
                            let status = answer(count.fetch_add(1, Ordering::AcqRel)).0;
                            (status, page_of(0..1, None).unwrap())
                        }
                        _ => (404, String::new()),
                    };
                    let body = Full::new(Bytes::from(body));
                    async move { http::Response::builder().status(status).body(body) }
                });
                tokio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        let mut client = KubeClient::from_config(KubeClientConfig {
            base_url: format!("http://{addr}"),
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            insecure_skip_tls_verify: false,
            bearer_token: None,
            bearer_token_file: None,
        })
        .unwrap();
        client.gone_after = Duration::from_millis(600);
        let paths = match availability {
            Availability::MayNotExist => &["/apis/g/v1/grants", "/apis/g/v1beta1/grants"][..],
            _ => &["/apis/g/v1/grants"][..],
        };
        let paths = paths.iter().map(|path| path.to_string()).collect();
        let mut sink = Collected::default();
        let (_stop, stop_rx) = watch::channel(false);
        let run = client.watch_loop::<ReferenceGrant, _>(
            "grants",
            paths,
            availability,
            &mut sink,
            stop_rx,
        );
        let _ = tokio::time::timeout(Duration::from_millis(2500), run).await;
        (sink.done, sink.is_failing.unwrap())
    }

    #[tokio::test]
    async fn a_resource_without_permission_only_counts_as_missing_if_it_does_not_exist() {
        use Availability::{MayBeForbidden, MayNotExist};
        // Whether the first LIST that counts is empty.
        let cases: [(_, &'static [_], _); 8] = [
            (MayNotExist, &[(403, Some(false))], Some(true)),
            (
                MayNotExist,
                &[(404, Some(false)), (500, None), (404, Some(false))],
                Some(true),
            ),
            (MayNotExist, &[(404, Some(false))], Some(true)),
            (MayNotExist, &[(403, Some(true))], None),
            (MayNotExist, &[(403, None)], None),
            (MayNotExist, &[(404, None)], None),
            (
                MayNotExist,
                &[(403, Some(true)), (200, Some(true))],
                Some(false),
            ),
            // The other resources have to do without it.
            (MayBeForbidden, &[(403, None)], Some(true)),
        ];
        let run = cases.map(async |(availability, answers, expected)| {
            let (lists, is_failing) = lists_of(availability, answers).await;
            // Not for one that does not exist, as there is nothing to read.
            let is_read = expected == Some(false);
            let is_absent = availability == MayNotExist && expected == Some(true);
            assert_eq!(
                is_failing,
                !is_read && !is_absent,
                "{availability:?} {answers:?}"
            );
            let is_empty = lists.first().map(Vec::is_empty);
            assert_eq!(is_empty, expected, "{availability:?} {answers:?}");
        });
        futures_util::future::join_all(run).await;
    }

    #[tokio::test]
    async fn what_was_read_is_kept_until_it_is_certainly_gone() {
        use Availability::{MayBeForbidden, MayNotExist};
        let cases: [(_, &'static [_], _); 7] = [
            // An API server that has just started does not know its CRDs.
            (
                MayNotExist,
                &[(200, None), (404, Some(false)), (200, None)],
                true,
            ),
            // Nobody could tell in between.
            (
                MayNotExist,
                &[
                    (200, None),
                    (404, Some(false)),
                    (500, None),
                    (404, Some(false)),
                ],
                true,
            ),
            (MayNotExist, &[(200, None), (404, None)], true),
            (MayNotExist, &[(200, None), (404, Some(true))], true),
            (MayNotExist, &[(200, None), (403, Some(true))], true),
            (MayNotExist, &[(200, None), (404, Some(false))], false),
            (MayBeForbidden, &[(200, None), (403, None)], true),
        ];
        let run = cases.map(async |(availability, answers, is_kept)| {
            let (lists, is_failing) = lists_of(availability, answers).await;
            let is_read = answers.last().unwrap().0 == 200;
            assert_eq!(
                is_failing,
                is_kept && !is_read,
                "{availability:?} {answers:?}"
            );
            assert_eq!(lists[0], ["0"]);
            let is_empty = lists.contains(&vec![]);
            assert_eq!(!is_empty, is_kept, "{availability:?} {answers:?}");
        });
        futures_util::future::join_all(run).await;
    }

    #[tokio::test]
    async fn a_list_that_expires_between_pages_starts_again() {
        let expired = AtomicBool::new(false);
        let client = list_server(move |_, from| match from {
            None => (200, page_of(0..2, Some(2))),
            Some(_) if !expired.swap(true, Ordering::AcqRel) => (410, Some("{}".into())),
            Some(_) => (200, page_of(2..3, None)),
        })
        .await;
        let mut sink = Collected::default();
        let mut list = async || {
            let mut skipped = HashSet::new();
            client
                .list_into("/grants", &mut &mut sink, &mut skipped)
                .await
        };
        assert!(matches!(
            list().await,
            Err(KubeError::Api {
                status: StatusCode::GONE,
                ..
            })
        ));
        assert!(list().await.is_ok());
        assert_eq!(
            sink.done,
            [["0", "1", "2"]],
            "nothing of the first attempt is kept"
        );
    }
}
