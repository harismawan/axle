use crate::config::ServerConfig;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, CONNECTION};
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use smallvec::SmallVec;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once};
use std::task::{Context, Poll};

#[derive(Debug)]
pub enum UpstreamBodyError {
    PayloadTooLarge,
    Hyper(hyper::Error),
}

impl fmt::Display for UpstreamBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(f, "request body exceeded max_body_bytes"),
            Self::Hyper(e) => write!(f, "request body stream error: {e}"),
        }
    }
}

impl std::error::Error for UpstreamBodyError {}

/// Zero-Box wrapper around `hyper::body::Incoming` that enforces `max_body_bytes`
/// while streaming DATA frames (and passing TRAILERS straight through).
pub struct LimitedStreamBody {
    inner: Incoming,
    remaining: usize,
    exceeded: Arc<AtomicBool>,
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
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > this.remaining {
                        this.exceeded.store(true, Ordering::Release);
                        return Poll::Ready(Some(Err(UpstreamBodyError::PayloadTooLarge)));
                    }
                    this.remaining -= data.len();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(UpstreamBodyError::Hyper(e)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        let mut hint = self.inner.size_hint();
        if let Some(upper) = hint.upper() {
            if upper > self.remaining as u64 {
                hint.set_upper(self.remaining as u64);
            }
        }
        hint
    }
}

/// Zero-Box upstream request body supporting both buffered `Full<Bytes>` and streamed `Incoming`.
pub enum UpstreamBody {
    Full(Full<Bytes>),
    Stream(LimitedStreamBody),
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
    pub fn stream(inner: Incoming, max_bytes: usize, exceeded: Arc<AtomicBool>) -> Self {
        Self::Stream(LimitedStreamBody {
            inner,
            remaining: max_bytes,
            exceeded,
        })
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
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(full) => full.is_end_stream(),
            Self::Stream(stream) => stream.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(full) => full.size_hint(),
            Self::Stream(stream) => stream.size_hint(),
        }
    }
}

pub type UpstreamClient = Client<HttpsConnector<HttpConnector>, UpstreamBody>;

static INIT_CRYPTO: Once = Once::new();

pub fn build_upstream_client(cfg: &ServerConfig) -> UpstreamClient {
    build_upstream_client_inner(cfg, false)
}

/// Build an upstream client configured for prior-knowledge HTTP/2 (supports h2c on `http://`
/// upstreams as well as HTTP/2-only over `https://`).
pub fn build_upstream_client_h2c(cfg: &ServerConfig) -> UpstreamClient {
    build_upstream_client_inner(cfg, true)
}

fn build_upstream_client_inner(cfg: &ServerConfig, http2_only: bool) -> UpstreamClient {
    #[allow(deprecated)]
    INIT_CRYPTO.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });

    let mut http = HttpConnector::new();
    http.set_nodelay(cfg.tcp_nodelay);
    http.enforce_http(false);
    http.set_connect_timeout(Some(cfg.timeout));

    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);

    let mut builder = Client::builder(TokioExecutor::new());
    builder
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host)
        .pool_idle_timeout(cfg.pool_idle_timeout);
    if http2_only {
        builder.http2_only(true);
    }
    builder.build(https)
}

/// Hop-by-hop headers defined by RFC 7230 that must not be forwarded by a proxy.
#[inline]
pub fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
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
pub fn parse_connection_headers(headers: &HeaderMap) -> SmallVec<[HeaderName; 4]> {
    let mut nominated = SmallVec::new();
    for val in headers.get_all(CONNECTION) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for token in s.split(',') {
            let t = token.trim();
            if t.is_empty()
                || t.eq_ignore_ascii_case("keep-alive")
                || t.eq_ignore_ascii_case("close")
                || t.eq_ignore_ascii_case("upgrade")
            {
                continue;
            }
            if let Ok(hn) = HeaderName::from_bytes(t.as_bytes()) {
                if !nominated.contains(&hn) {
                    nominated.push(hn);
                }
            }
        }
    }
    nominated
}

/// Client-supplied proxy forwarding headers that must never be forwarded verbatim upstream.
#[inline]
pub fn is_forwarding_header(name: &str) -> bool {
    matches!(
        name,
        "x-forwarded-for"
            | "x-forwarded-proto"
            | "x-forwarded-host"
            | "x-real-ip"
            | "forwarded"
    )
}
