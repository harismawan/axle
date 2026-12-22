//! Native Traefik `grpcWeb` middleware: translates browser gRPC-Web calls
//! (`application/grpc-web`, `application/grpc-web-text`) to upstream HTTP/2 gRPC and folds the
//! upstream trailers back into the response body as a trailer frame.

use crate::proxy::l7::fast_http1::ProxyBodyError;
use crate::proxy::l7::ProxyBody;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::{BufMut, Bytes, BytesMut};
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCESS_CONTROL_ALLOW_CREDENTIALS,
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_HEADERS,
    CONTENT_LENGTH, CONTENT_TYPE, ORIGIN, SET_COOKIE, TE, TRAILER,
};
use http::Method;
use hyper::body::{Body, Frame};
use std::pin::Pin;
use std::task::{Context, Poll};

/// Upper bound on a buffered base64 `grpc-web-text` request body (gRPC's default message cap is 4 MiB).
pub(crate) const MAX_TEXT_REQUEST_BYTES: usize = 16 * 1024 * 1024;

const GRPC: &str = "application/grpc";
const GRPC_WEB: &str = "application/grpc-web";
const GRPC_WEB_TEXT: &str = "application/grpc-web-text";
/// MSB of the gRPC-Web frame flag marks a trailer frame.
const TRAILER_FRAME_FLAG: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcWebMode {
    Binary,
    Text,
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
        .filter(|rest| rest.is_empty() || rest.starts_with(['+', ';', ' ']))
}

/// Detect a gRPC-Web call, returning its framing mode and the upstream gRPC content type.
pub fn detect(method: &Method, headers: &HeaderMap) -> Option<(GrpcWebMode, HeaderValue)> {
    if *method != Method::POST {
        return None;
    }
    let ct = headers.get(CONTENT_TYPE)?.to_str().ok()?.trim();
    let (mode, rest) = match strip_prefix_ci(ct, GRPC_WEB_TEXT) {
        Some(rest) => (GrpcWebMode::Text, rest),
        None => (GrpcWebMode::Binary, strip_prefix_ci(ct, GRPC_WEB)?),
    };
    let upstream_ct = HeaderValue::from_str(&format!("{GRPC}{rest}")).ok()?;
    Some((mode, upstream_ct))
}

pub fn rewrite_request_headers(headers: &mut HeaderMap, upstream_content_type: HeaderValue) {
    headers.insert(CONTENT_TYPE, upstream_content_type);
    headers.insert(TE, HeaderValue::from_static("trailers"));
    headers.remove(HeaderName::from_static("x-grpc-web"));
    headers.remove(CONTENT_LENGTH);
}

/// Decode a `grpc-web-text` body, which may be several individually padded base64 segments.
pub fn decode_text_body(raw: &[u8]) -> Option<Bytes> {
    let compact: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !compact.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(compact.len() / 4 * 3);
    let mut pos = 0;
    while pos < compact.len() {
        let end = match compact[pos..].iter().position(|&b| b == b'=') {
            Some(i) => pos + (i / 4 + 1) * 4,
            None => compact.len(),
        };
        STANDARD.decode_vec(&compact[pos..end], &mut out).ok()?;
        pos = end;
    }
    Some(Bytes::from(out))
}

/// [`decode_text_body`], moving large bodies to a bounded set of blocking threads.
pub async fn decode_text_body_async(raw: Bytes) -> Option<Bytes> {
    const OFFLOAD_THRESHOLD: usize = 64 * 1024;
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
    if raw.len() < OFFLOAD_THRESHOLD {
        return decode_text_body(&raw);
    }
    let permit = SLOTS.acquire().await.ok()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        decode_text_body(&raw)
    })
    .await
    .ok()?
}

/// `allowOrigins` policy. It covers gRPC-Web calls and their preflights only, so other traffic on
/// the same router keeps its own CORS behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcWebCors {
    any_origin: bool,
    origins: Vec<String>,
}

impl GrpcWebCors {
    pub fn new(origins: &[String]) -> Option<Self> {
        let origins: Vec<String> = origins
            .iter()
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty())
            .collect();
        (!origins.is_empty()).then(|| Self {
            any_origin: origins.iter().any(|o| o == "*"),
            origins,
        })
    }

    /// gRPC-Web clients always announce `x-grpc-web`, which identifies their preflights.
    pub fn is_preflight(headers: &HeaderMap) -> bool {
        headers
            .get_all(ACCESS_CONTROL_REQUEST_HEADERS)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|h| h.trim().eq_ignore_ascii_case("x-grpc-web"))
    }

    /// Whether the request's single `Origin` is covered by this policy.
    pub fn allows(&self, request: &HeaderMap) -> bool {
        let mut origins = request.get_all(ORIGIN).iter();
        let (Some(origin), None) = (origins.next(), origins.next()) else {
            return false;
        };
        self.any_origin
            || origin
                .to_str()
                .is_ok_and(|o| self.origins.iter().any(|allowed| allowed == o))
    }

    pub fn apply(&self, request: &HeaderMap, response: &mut HeaderMap, preflight: bool) {
        for name in [
            ACCESS_CONTROL_ALLOW_ORIGIN,
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            ACCESS_CONTROL_ALLOW_METHODS,
            ACCESS_CONTROL_ALLOW_HEADERS,
            ACCESS_CONTROL_EXPOSE_HEADERS,
            ACCESS_CONTROL_MAX_AGE,
        ] {
            response.remove(name);
        }
        crate::middleware::compression::ensure_vary_token(
            response,
            "origin",
            HeaderValue::from_static("Origin"),
        );
        let mut origins = request.get_all(ORIGIN).iter();
        let (Some(origin), None) = (origins.next(), origins.next()) else {
            return;
        };
        let listed = origin
            .to_str()
            .is_ok_and(|o| self.origins.iter().any(|allowed| allowed == o));
        if listed {
            response.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
            response.insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        } else if self.any_origin {
            // Credentials are never combined with a wildcard origin.
            response.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        } else {
            return;
        }
        if preflight {
            response.insert(
                ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("POST"),
            );
            // gRPC metadata uses arbitrary header names.
            for requested in request.get_all(ACCESS_CONTROL_REQUEST_HEADERS) {
                response.append(ACCESS_CONTROL_ALLOW_HEADERS, requested.clone());
            }
            response.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
            return;
        }
        let mut exposed = String::from("grpc-status, grpc-message, grpc-status-details-bin");
        for name in response.keys().filter(|n| {
            !n.as_str().starts_with("access-control-")
                && !n.as_str().starts_with("grpc-")
                && *n != SET_COOKIE
        }) {
            exposed.push_str(", ");
            exposed.push_str(name.as_str());
        }
        if let Ok(v) = HeaderValue::from_str(&exposed) {
            response.insert(ACCESS_CONTROL_EXPOSE_HEADERS, v);
        }
    }
}

fn encode_trailer_frame(trailers: &HeaderMap) -> Bytes {
    let mut block = BytesMut::with_capacity(5 + 64);
    block.put_u8(TRAILER_FRAME_FLAG);
    block.put_u32(0);
    for (name, value) in trailers {
        block.put_slice(name.as_str().as_bytes());
        block.put_slice(b": ");
        block.put_slice(value.as_bytes());
        block.put_slice(b"\r\n");
    }
    let len = u32::try_from(block.len() - 5).unwrap_or(u32::MAX);
    block[1..5].copy_from_slice(&len.to_be_bytes());
    block.freeze()
}

/// Response body adapter re-framing upstream gRPC messages and trailers as gRPC-Web.
pub struct GrpcWebBody {
    inner: ProxyBody,
    mode: GrpcWebMode,
    done: bool,
}

impl GrpcWebBody {
    fn encode(&self, data: Bytes) -> Bytes {
        match self.mode {
            GrpcWebMode::Binary => data,
            GrpcWebMode::Text => Bytes::from(STANDARD.encode(&data)),
        }
    }

    pub fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
                self.done = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                let data = match frame.into_data() {
                    Ok(data) => data,
                    Err(frame) => {
                        self.done = true;
                        match frame.into_trailers() {
                            Ok(trailers) => encode_trailer_frame(&trailers),
                            Err(_) => return Poll::Ready(None),
                        }
                    }
                };
                Poll::Ready(Some(Ok(Frame::data(self.encode(data)))))
            }
        }
    }

    pub fn is_end_stream(&self) -> bool {
        self.done
    }
}

/// Convert an upstream gRPC response to gRPC-Web. Non-gRPC responses pass through untouched.
pub fn wrap_response(mode: GrpcWebMode, headers: &mut HeaderMap, body: ProxyBody) -> ProxyBody {
    let suffix = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| strip_prefix_ci(ct.trim(), GRPC));
    let Some(suffix) = suffix else {
        return body;
    };
    let base = match mode {
        GrpcWebMode::Binary => GRPC_WEB,
        GrpcWebMode::Text => GRPC_WEB_TEXT,
    };
    if let Ok(ct) = HeaderValue::from_str(&format!("{base}{suffix}")) {
        headers.insert(CONTENT_TYPE, ct);
    }
    headers.remove(CONTENT_LENGTH);
    headers.remove(TRAILER);
    ProxyBody::GrpcWeb(Box::new(GrpcWebBody {
        inner: body,
        mode,
        done: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(ct: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_TYPE, ct.parse().unwrap());
        h
    }

    #[test]
    fn detects_only_grpc_web_posts() {
        let (mode, ct) =
            detect(&Method::POST, &headers("application/grpc-web+proto")).expect("binary");
        assert_eq!(
            (mode, ct.as_bytes()),
            (GrpcWebMode::Binary, &b"application/grpc+proto"[..])
        );
        let (mode, ct) = detect(&Method::POST, &headers("Application/gRPC-Web-Text")).unwrap();
        assert_eq!(
            (mode, ct.as_bytes()),
            (GrpcWebMode::Text, &b"application/grpc"[..])
        );
        assert!(detect(&Method::GET, &headers("application/grpc-web")).is_none());
        assert!(detect(&Method::POST, &headers("application/grpc")).is_none());
        assert!(detect(&Method::POST, &headers("application/grpc-websocket")).is_none());
    }

    #[test]
    fn decodes_concatenated_padded_segments() {
        let mut enc = STANDARD.encode(b"a");
        enc.push_str(&STANDARD.encode(b"bcd"));
        enc.push_str(&STANDARD.encode(b"ef"));
        assert_eq!(
            decode_text_body(enc.as_bytes()).unwrap().as_ref(),
            b"abcdef"
        );
        assert_eq!(decode_text_body(b"").unwrap().len(), 0);
        assert!(decode_text_body(b"abc").is_none());
        assert!(decode_text_body(b"!!!!").is_none());
    }

    #[test]
    fn cors_echoes_metadata_headers_and_never_pairs_wildcard_with_credentials() {
        let mut req = HeaderMap::new();
        req.insert(ORIGIN, "https://a.example.com".parse().unwrap());
        req.insert(
            ACCESS_CONTROL_REQUEST_HEADERS,
            "x-tenant-id, X-Grpc-Web".parse().unwrap(),
        );
        assert!(GrpcWebCors::is_preflight(&req));

        let listed = GrpcWebCors::new(&["https://a.example.com".into()]).unwrap();
        let mut resp = HeaderMap::new();
        listed.apply(&req, &mut resp, true);
        assert_eq!(
            resp[ACCESS_CONTROL_ALLOW_HEADERS],
            "x-tenant-id, X-Grpc-Web"
        );
        assert_eq!(resp[ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");

        let mut resp = HeaderMap::new();
        resp.insert("x-request-cost", "1".parse().unwrap());
        listed.apply(&req, &mut resp, false);
        let exposed = resp[ACCESS_CONTROL_EXPOSE_HEADERS].to_str().unwrap();
        assert!(exposed.contains("grpc-status") && exposed.contains("x-request-cost"));

        let any = GrpcWebCors::new(&["*".into()]).unwrap();
        let mut resp = HeaderMap::new();
        any.apply(&req, &mut resp, false);
        assert_eq!(resp[ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert!(!resp.contains_key(ACCESS_CONTROL_ALLOW_CREDENTIALS));

        let other = GrpcWebCors::new(&["https://b.example.com".into()]).unwrap();
        let mut resp = HeaderMap::new();
        other.apply(&req, &mut resp, true);
        assert!(!resp.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN));
        assert!(GrpcWebCors::new(&[" ".into()]).is_none());
    }

    #[test]
    fn trailer_frame_layout() {
        let mut t = HeaderMap::new();
        t.insert("grpc-status", "0".parse().unwrap());
        let frame = encode_trailer_frame(&t);
        assert_eq!(&frame[..5], &[0x80, 0, 0, 0, 16]);
        assert_eq!(&frame[5..], b"grpc-status: 0\r\n");
    }
}
