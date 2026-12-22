//! Native Traefik `grpcWeb` middleware: translates browser gRPC-Web calls
//! (`application/grpc-web`, `application/grpc-web-text`) to upstream HTTP/2 gRPC and folds the
//! upstream trailers back into the response body as a trailer frame.

use crate::proxy::l7::fast_http1::ProxyBodyError;
use crate::proxy::l7::ProxyBody;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::{BufMut, Bytes, BytesMut};
use http::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_LENGTH, CONTENT_TYPE, TE, TRAILER};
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
    fn trailer_frame_layout() {
        let mut t = HeaderMap::new();
        t.insert("grpc-status", "0".parse().unwrap());
        let frame = encode_trailer_frame(&t);
        assert_eq!(&frame[..5], &[0x80, 0, 0, 0, 16]);
        assert_eq!(&frame[5..], b"grpc-status: 0\r\n");
    }
}
