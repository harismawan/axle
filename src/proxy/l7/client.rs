use crate::config::{BackendTlsConfig, ConfigError, ServerConfig};
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, CONNECTION};
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_rustls::{ConfigBuilderExt, FixedServerNameResolver, HttpsConnector};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use smallvec::SmallVec;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tracing::warn;

pub const BODY_ERR_NONE: u8 = 0;
pub const BODY_ERR_TOO_LARGE: u8 = 1;
pub const BODY_ERR_CLIENT_ABORT: u8 = 2;

#[derive(Debug)]
pub enum UpstreamBodyError {
    PayloadTooLarge,
    Hyper(hyper::Error),
    Stream(String),
}

impl fmt::Display for UpstreamBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(f, "request body exceeded max_body_bytes"),
            Self::Hyper(e) => write!(f, "request body stream error: {e}"),
            Self::Stream(e) => write!(f, "request body stream error: {e}"),
        }
    }
}

impl std::error::Error for UpstreamBodyError {}

/// Zero-Box wrapper around `hyper::body::Incoming` that enforces `max_body_bytes`
/// while streaming DATA frames (and passing TRAILERS straight through), recording
/// client-side limit/abort errors via `error_kind` so they never blame upstream backends.
pub struct LimitedStreamBody {
    prefix: Option<Bytes>,
    inner: Incoming,
    remaining: usize,
    error_kind: Arc<AtomicU8>,
}

impl Body for LimitedStreamBody {
    type Data = Bytes;
    type Error = UpstreamBodyError;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(prefix) = this.prefix.take() {
            if !prefix.is_empty() {
                if prefix.len() > this.remaining {
                    this.error_kind.store(BODY_ERR_TOO_LARGE, Ordering::Release);
                    return Poll::Ready(Some(Err(UpstreamBodyError::PayloadTooLarge)));
                }
                this.remaining -= prefix.len();
                return Poll::Ready(Some(Ok(Frame::data(prefix))));
            }
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > this.remaining {
                        this.error_kind.store(BODY_ERR_TOO_LARGE, Ordering::Release);
                        return Poll::Ready(Some(Err(UpstreamBodyError::PayloadTooLarge)));
                    }
                    this.remaining -= data.len();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.error_kind
                    .store(BODY_ERR_CLIENT_ABORT, Ordering::Release);
                Poll::Ready(Some(Err(UpstreamBodyError::Hyper(e))))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.prefix.as_ref().is_none_or(|b| b.is_empty()) && self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        let hint = self.inner.size_hint();
        let prefix_len = self.prefix.as_ref().map_or(0u64, |b| b.len() as u64);
        let rem = self.remaining as u64;
        let new_lower = hint.lower().saturating_add(prefix_len).min(rem);
        // Build a fresh SizeHint so `set_lower` never asserts against a smaller stale `upper`.
        let mut out = SizeHint::new();
        out.set_lower(new_lower);
        if let Some(upper) = hint.upper() {
            out.set_upper(upper.saturating_add(prefix_len).min(rem).max(new_lower));
        }
        out
    }
}

/// Channel-backed bounded streaming request body (used by HTTP/3 QUIC streams so large
/// uploads and streaming RPCs flow straight to upstreams without buffering into RAM).
pub struct LimitedChannelBody {
    prefix: Option<Bytes>,
    rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, String>>,
    remaining: usize,
    error_kind: Arc<AtomicU8>,
}

impl Body for LimitedChannelBody {
    type Data = Bytes;
    type Error = UpstreamBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(prefix) = this.prefix.take() {
            if !prefix.is_empty() {
                if prefix.len() > this.remaining {
                    this.error_kind.store(BODY_ERR_TOO_LARGE, Ordering::Release);
                    return Poll::Ready(Some(Err(UpstreamBodyError::PayloadTooLarge)));
                }
                this.remaining -= prefix.len();
                return Poll::Ready(Some(Ok(Frame::data(prefix))));
            }
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > this.remaining {
                        this.error_kind.store(BODY_ERR_TOO_LARGE, Ordering::Release);
                        return Poll::Ready(Some(Err(UpstreamBodyError::PayloadTooLarge)));
                    }
                    this.remaining -= data.len();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.error_kind
                    .store(BODY_ERR_CLIENT_ABORT, Ordering::Release);
                Poll::Ready(Some(Err(UpstreamBodyError::Stream(e))))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Zero-Box upstream request body supporting buffered `Full<Bytes>`, streamed `Incoming`,
/// and boxed channel streams (HTTP/3).
pub enum UpstreamBody {
    Full(Full<Bytes>),
    Stream(LimitedStreamBody),
    Channel(Box<LimitedChannelBody>),
}

impl UpstreamBody {
    #[inline]
    pub fn empty() -> Self {
        Self::Full(Full::new(Bytes::new()))
    }

    #[inline]
    pub fn full(bytes: Bytes) -> Self {
        Self::Full(Full::new(bytes))
    }

    #[inline]
    pub fn stream(inner: Incoming, max_bytes: usize, error_kind: Arc<AtomicU8>) -> Self {
        Self::stream_with_prefix(None, inner, max_bytes, error_kind)
    }

    #[inline]
    pub fn stream_with_prefix(
        prefix: Option<Bytes>,
        inner: Incoming,
        max_bytes: usize,
        error_kind: Arc<AtomicU8>,
    ) -> Self {
        Self::Stream(LimitedStreamBody {
            prefix,
            inner,
            remaining: max_bytes,
            error_kind,
        })
    }

    pub fn channel(
        rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, String>>,
        max_bytes: usize,
        error_kind: Arc<AtomicU8>,
    ) -> Self {
        Self::channel_with_prefix(None, rx, max_bytes, error_kind)
    }

    pub fn channel_with_prefix(
        prefix: Option<Bytes>,
        rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, String>>,
        max_bytes: usize,
        error_kind: Arc<AtomicU8>,
    ) -> Self {
        Self::Channel(Box::new(LimitedChannelBody {
            prefix,
            rx,
            remaining: max_bytes,
            error_kind,
        }))
    }
}

impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = UpstreamBodyError;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(full) => match Pin::new(full).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(never))) => match never {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Self::Stream(stream) => Pin::new(stream).poll_frame(cx),
            Self::Channel(chan) => Pin::new(&mut **chan).poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(full) => full.is_end_stream(),
            Self::Stream(stream) => stream.is_end_stream(),
            Self::Channel(_) => false,
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(full) => full.size_hint(),
            Self::Stream(stream) => stream.size_hint(),
            Self::Channel(_) => SizeHint::default(),
        }
    }
}

pub type UpstreamClient = Client<HttpsConnector<HttpConnector>, UpstreamBody>;

/// Protocol negotiation mode for upstream TLS/HTTP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamProtocolMode {
    /// Negotiate HTTP/2 via ALPN on HTTPS or HTTP/1.1 fallback.
    Auto,
    /// Force HTTP/1.1 ALPN only (required for HTTP/1.1 `Upgrade: websocket` over HTTPS upstreams
    /// that also advertise `h2`).
    Http1Only,
    /// Prior-knowledge HTTP/2 (`h2c` on `http://`, `h2` only on `https://`).
    Http2Only,
}

fn finish_https_connector(
    connector_builder: hyper_rustls::HttpsConnectorBuilder<
        hyper_rustls::builderstates::WantsProtocols1,
    >,
    http: HttpConnector,
    mode: UpstreamProtocolMode,
) -> HttpsConnector<HttpConnector> {
    match mode {
        UpstreamProtocolMode::Http2Only => connector_builder.enable_http2().wrap_connector(http),
        UpstreamProtocolMode::Http1Only => connector_builder.enable_http1().wrap_connector(http),
        UpstreamProtocolMode::Auto => connector_builder
            .enable_http1()
            .enable_http2()
            .wrap_connector(http),
    }
}

pub fn build_upstream_client(cfg: &ServerConfig) -> UpstreamClient {
    build_upstream_client_inner(cfg, UpstreamProtocolMode::Auto)
}

/// Build an upstream client restricted to HTTP/1.1 ALPN (used for WebSocket upgrades over HTTPS).
pub fn build_upstream_client_http1_only(cfg: &ServerConfig) -> UpstreamClient {
    build_upstream_client_inner(cfg, UpstreamProtocolMode::Http1Only)
}

/// Build an upstream client configured for prior-knowledge HTTP/2 (supports h2c on `http://`
/// upstreams as well as HTTP/2-only over `https://`).
pub fn build_upstream_client_h2c(cfg: &ServerConfig) -> UpstreamClient {
    build_upstream_client_inner(cfg, UpstreamProtocolMode::Http2Only)
}

fn apply_upstream_client_options(
    cfg: &ServerConfig,
    http: &mut HttpConnector,
    builder: &mut hyper_util::client::legacy::Builder,
    http2_only: bool,
) {
    http.set_nodelay(cfg.tcp_nodelay);
    http.enforce_http(false);
    http.set_connect_timeout(Some(cfg.connect_timeout.unwrap_or(cfg.timeout)));
    if let Some(ka) = cfg.upstream_tcp_keepalive.filter(|d| !d.is_zero()) {
        http.set_keepalive(Some(ka));
    }

    builder
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host)
        .pool_idle_timeout(cfg.pool_idle_timeout);
    if let Some(h2_ka) = cfg
        .upstream_http2_keep_alive_interval
        .filter(|d| !d.is_zero())
    {
        builder
            .http2_keep_alive_interval(h2_ka)
            .http2_keep_alive_timeout(cfg.upstream_http2_keep_alive_timeout)
            .http2_keep_alive_while_idle(true);
    }
    if http2_only {
        builder.http2_only(true);
    }
}

fn build_upstream_client_inner(cfg: &ServerConfig, mode: UpstreamProtocolMode) -> UpstreamClient {
    crate::tls::ensure_crypto_provider();

    let mut http = HttpConnector::new();
    let mut builder = Client::builder(TokioExecutor::new());
    apply_upstream_client_options(
        cfg,
        &mut http,
        &mut builder,
        mode == UpstreamProtocolMode::Http2Only,
    );

    let https_builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http();
    let https = finish_https_connector(https_builder, http, mode);

    builder.build(https)
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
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

/// Build an `UpstreamClient` with per-backend TLS options (custom CA, mTLS client cert,
/// SNI/server_name override, and/or insecure_skip_verify). Compiled once per distinct TLS config.
pub fn build_custom_upstream_client(
    cfg: &ServerConfig,
    tls: &BackendTlsConfig,
    http2_only: bool,
) -> Result<UpstreamClient, ConfigError> {
    let mode = if http2_only {
        UpstreamProtocolMode::Http2Only
    } else {
        UpstreamProtocolMode::Auto
    };
    build_custom_upstream_client_with_mode(cfg, tls, mode)
}

pub fn build_custom_upstream_client_with_mode(
    cfg: &ServerConfig,
    tls: &BackendTlsConfig,
    mode: UpstreamProtocolMode,
) -> Result<UpstreamClient, ConfigError> {
    crate::tls::ensure_crypto_provider();

    let has_custom_cas =
        tls.ca_file.is_some() || !tls.ca_files.is_empty() || !tls.ca_pems.is_empty();
    let wants_auth = if tls.insecure_skip_verify {
        warn!(
            server_name = ?tls.server_name,
            "upstream backend TLS has insecure_skip_verify enabled; server certificate verification is disabled"
        );
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
    } else if has_custom_cas {
        let roots = crate::tls::load_root_cert_store_from_sources(
            tls.ca_file.as_deref(),
            &tls.ca_files,
            &tls.ca_pems,
            "backend tls root CAs",
        )
        .map_err(|e| ConfigError::Compile(e.to_string()))?;
        rustls::ClientConfig::builder().with_root_certificates(roots)
    } else {
        rustls::ClientConfig::builder().with_webpki_roots()
    };

    let client_tls_cfg = match (&tls.client_cert_file, &tls.client_key_file) {
        (Some(cert_path), Some(key_path)) => {
            let cert_bytes = crate::tls::read_bounded_tls_file(
                cert_path,
                "backend tls.client_cert_file",
                crate::tls::MAX_TLS_FILE_BYTES,
            )
            .map_err(|e| ConfigError::Compile(e.to_string()))?;
            let certs: Vec<_> = CertificateDer::pem_slice_iter(&cert_bytes)
                .collect::<Result<_, _>>()
                .map_err(|e| {
                    ConfigError::Compile(format!(
                        "failed to parse PEM in backend tls.client_cert_file '{cert_path}': {e}"
                    ))
                })?;
            if certs.is_empty() {
                return Err(ConfigError::Compile(format!(
                    "no client certificates found in backend tls.client_cert_file '{cert_path}'"
                )));
            }

            let key_bytes = crate::tls::read_bounded_tls_file(
                key_path,
                "backend tls.client_key_file",
                crate::tls::MAX_TLS_FILE_BYTES,
            )
            .map_err(|e| ConfigError::Compile(e.to_string()))?;
            let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| match e {
                pem::Error::NoItemsFound => ConfigError::Compile(format!(
                    "no private key found in backend tls.client_key_file '{key_path}'"
                )),
                other => ConfigError::Compile(format!(
                    "failed to parse private key in backend tls.client_key_file '{key_path}': {other}"
                )),
            })?;

            wants_auth.with_client_auth_cert(certs, key).map_err(|e| {
                ConfigError::Compile(format!("invalid backend mTLS client cert/key: {e}"))
            })?
        }
        _ => wants_auth.with_no_client_auth(),
    };

    let mut http = HttpConnector::new();
    let mut builder = Client::builder(TokioExecutor::new());
    apply_upstream_client_options(
        cfg,
        &mut http,
        &mut builder,
        mode == UpstreamProtocolMode::Http2Only,
    );

    let connector_builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(client_tls_cfg)
        .https_or_http();
    let connector_builder = if let Some(sn) = &tls.server_name {
        let server_name = ServerName::try_from(sn.clone()).map_err(|e| {
            ConfigError::Compile(format!("invalid backend tls.server_name '{sn}': {e}"))
        })?;
        connector_builder.with_server_name_resolver(FixedServerNameResolver::new(server_name))
    } else {
        connector_builder
    };

    let https = finish_https_connector(connector_builder, http, mode);

    Ok(builder.build(https))
}

/// Build an `UpstreamClient` with optional inline PEM CA bundle and/or `insecure_skip_verify`.
/// Used by middleware HTTP clients (e.g. CrowdSec LAPI / AppSec custom TLS).
pub fn build_upstream_client_with_tls(
    cfg: &ServerConfig,
    ca_pem: Option<&[u8]>,
    insecure_skip_verify: bool,
) -> Result<UpstreamClient, ConfigError> {
    crate::tls::ensure_crypto_provider();

    let wants_auth = if insecure_skip_verify {
        warn!("middleware HTTPS client has insecure_skip_verify enabled; server certificate verification is disabled");
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
    } else if let Some(pem_bytes) = ca_pem {
        let roots =
            crate::tls::load_root_cert_store_from_bytes(pem_bytes, "<inline>", "middleware TLS CA")
                .map_err(|e| ConfigError::Compile(e.to_string()))?;
        rustls::ClientConfig::builder().with_root_certificates(roots)
    } else {
        rustls::ClientConfig::builder().with_webpki_roots()
    };

    let client_tls_cfg = wants_auth.with_no_client_auth();

    let mut http = HttpConnector::new();
    let mut builder = Client::builder(TokioExecutor::new());
    apply_upstream_client_options(cfg, &mut http, &mut builder, false);

    let connector_builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(client_tls_cfg)
        .https_or_http();
    let https = finish_https_connector(connector_builder, http, UpstreamProtocolMode::Auto);

    Ok(builder.build(https))
}

/// Hop-by-hop headers defined by RFC 7230 that must not be forwarded by a proxy.
#[inline]
pub fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

/// Extract custom hop-by-hop header names nominated via the `Connection` header (RFC 9110 §7.6.1).
/// Standard connection control tokens (`keep-alive`, `close`, `upgrade`) are ignored here since
/// they are handled explicitly by fixed hop-by-hop checks.
#[inline]
pub fn parse_connection_headers(headers: &HeaderMap) -> SmallVec<[HeaderName; 4]> {
    let mut iter = headers.get_all(CONNECTION).iter();
    let Some(first) = iter.next() else {
        return SmallVec::new();
    };
    let second = iter.next();
    if second.is_none() {
        let b = first.as_bytes();
        if b.eq_ignore_ascii_case(b"keep-alive")
            || b.eq_ignore_ascii_case(b"close")
            || b.eq_ignore_ascii_case(b"upgrade")
        {
            return SmallVec::new();
        }
    }
    parse_connection_headers_slow(first, second, iter)
}

#[cold]
#[inline(never)]
fn parse_connection_headers_slow<'a>(
    first: &'a http::header::HeaderValue,
    second: Option<&'a http::header::HeaderValue>,
    rest: impl Iterator<Item = &'a http::header::HeaderValue>,
) -> SmallVec<[HeaderName; 4]> {
    let mut nominated = SmallVec::new();
    for val in std::iter::once(first).chain(second).chain(rest) {
        // Split at the byte level so a single `obs-text` byte cannot skip the entire Connection header.
        for raw_token in val.as_bytes().split(|&b| b == b',') {
            let t = raw_token.trim_ascii();
            if t.is_empty()
                || t.eq_ignore_ascii_case(b"keep-alive")
                || t.eq_ignore_ascii_case(b"close")
                || t.eq_ignore_ascii_case(b"upgrade")
            {
                continue;
            }
            if let Ok(hn) = HeaderName::from_bytes(t) {
                if !nominated.contains(&hn) {
                    nominated.push(hn);
                }
            }
        }
    }
    nominated
}

/// Client-supplied proxy forwarding and gateway identity headers that must never be forwarded verbatim upstream.
#[inline]
pub fn is_forwarding_header(name: &str) -> bool {
    matches!(
        name,
        "x-forwarded-for"
            | "x-forwarded-proto"
            | "x-forwarded-host"
            | "x-real-ip"
            | "forwarded"
            | "x-client-cert-subject"
            | "x-client-cert-san"
            | "x-forwarded-tls-client-cert"
            | "x-forwarded-tls-client-cert-info"
    )
}
