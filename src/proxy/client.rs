use crate::config::ServerConfig;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, CONNECTION};
use http_body_util::Full;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use smallvec::SmallVec;
use std::sync::Once;

pub type UpstreamClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

static INIT_CRYPTO: Once = Once::new();

pub fn build_upstream_client(cfg: &ServerConfig) -> UpstreamClient {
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

    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host)
        .pool_idle_timeout(cfg.pool_idle_timeout)
        .build(https)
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
