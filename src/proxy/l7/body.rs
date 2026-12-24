use crate::middleware::health::HostInFlightGuard;
use crate::proxy::l7::fast_http1::{FastHttp1Stream, ProxyBodyError};
use crate::proxy::l7::headers::error_json;
use crate::proxy::l7::passthrough::{self, PassthroughReqBody};
use crate::proxy::l7::static_files;
use crate::proxy::l7::upstream;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::pin::Pin;
use std::task::{Context, Poll};

/// Out-of-line helpers keeping `ProxyBody::StreamTracked` off the hot `Stream`/`Full` icache lines.
#[cold]
#[inline(never)]
fn poll_tracked_stream(
    tracked: &mut (Incoming, HostInFlightGuard),
    cx: &mut Context<'_>,
) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
    match Pin::new(&mut tracked.0).poll_frame(cx) {
        Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
        Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(ProxyBodyError::Hyper(e)))),
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
    }
}

/// Out-of-line boxed streaming body prepending up to two already-read prefix chunks (buffered
/// prefix + spilling frame, avoiding a ~2x `BytesMut` reallocation on spill) before streaming the
/// remaining hyper `Incoming`.
pub struct PrefixedIncomingStream {
    pub prefix: [Option<Bytes>; 2],
    pub incoming: Incoming,
    pub _host_in_flight: Option<HostInFlightGuard>,
}

#[cold]
#[inline(never)]
fn poll_prefixed_stream(
    s: &mut PrefixedIncomingStream,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<Frame<Bytes>, ProxyBodyError>>> {
    if let Some(prefix) = s.prefix[0].take().or_else(|| s.prefix[1].take()) {
        return Poll::Ready(Some(Ok(Frame::data(prefix))));
    }
    match Pin::new(&mut s.incoming).poll_frame(cx) {
        Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
        Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(ProxyBodyError::Hyper(e)))),
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
    }
}

/// Zero-allocation response body (avoids `BoxBody` heap allocation & vtable dispatch).
/// `StreamTracked`, `PrefixedStream`, and `FastStream` box their inner state so `size_of::<ProxyBody>()`
/// remains identical to the 2-variant baseline.
pub enum ProxyBody {
    Full(Full<Bytes>),
    Stream(Incoming),
    /// Streaming upstream body holding an RAII `HostInFlightGuard` for `least_connections` LB.
    StreamTracked(Box<(Incoming, HostInFlightGuard)>),
    /// Streaming upstream body prefixed by an initial sniffed/spilled chunk.
    PrefixedStream(Box<PrefixedIncomingStream>),
    /// Direct thread-local HTTP/1.1 streaming body (recycles socket to pool on EOF).
    FastStream(Box<FastHttp1Stream>),
    /// Chunked 64 KiB file stream for large static assets (`> 4 MiB`).
    FileStream(Box<static_files::StaticFileStream>),
    Metrics(Box<super::ops::MetricsBody>),
    /// Upstream gRPC stream re-framed for a gRPC-Web client.
    #[cfg(feature = "pangolin")]
    GrpcWeb(Box<crate::middleware::traefik_http::grpc_web::GrpcWebBody>),
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = ProxyBodyError;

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
            Self::Stream(incoming) => match Pin::new(incoming).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(ProxyBodyError::Hyper(e)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            Self::StreamTracked(tracked) => poll_tracked_stream(tracked, cx),
            Self::PrefixedStream(stream) => poll_prefixed_stream(stream, cx),
            Self::FastStream(stream) => Pin::new(&mut **stream).poll_frame(cx),
            Self::FileStream(stream) => Pin::new(&mut **stream).poll_frame(cx),
            Self::Metrics(metrics) => {
                Poll::Ready(metrics.next_part().map(|part| Ok(Frame::data(part))))
            }
            #[cfg(feature = "pangolin")]
            Self::GrpcWeb(stream) => stream.poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(full) => full.is_end_stream(),
            Self::Stream(incoming) => incoming.is_end_stream(),
            Self::StreamTracked(tracked) => tracked.0.is_end_stream(),
            Self::PrefixedStream(stream) => {
                stream.prefix[0].is_none()
                    && stream.prefix[1].is_none()
                    && stream.incoming.is_end_stream()
            }
            Self::FastStream(stream) => stream.is_end_stream(),
            Self::FileStream(stream) => stream.is_end_stream(),
            Self::Metrics(_) => false,
            #[cfg(feature = "pangolin")]
            Self::GrpcWeb(stream) => stream.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(full) => full.size_hint(),
            Self::Stream(incoming) => incoming.size_hint(),
            Self::StreamTracked(tracked) => tracked.0.size_hint(),
            Self::PrefixedStream(_) => hyper::body::SizeHint::default(),
            Self::FastStream(stream) => stream.size_hint(),
            Self::FileStream(stream) => stream.size_hint(),
            Self::Metrics(_) => SizeHint::default(),
            #[cfg(feature = "pangolin")]
            Self::GrpcWeb(_) => SizeHint::default(),
        }
    }
}

#[inline]
pub fn full_body(bytes: Bytes) -> ProxyBody {
    ProxyBody::Full(Full::new(bytes))
}

/// Incoming request body abstraction unifying HTTP/1.1 & HTTP/2 (`Incoming`),
/// pre-buffered bodies (e.g. WAF-inspected or bodyless HTTP/3 requests), and
/// streaming HTTP/3 QUIC request bodies (`Channel`).
pub enum IncomingReqBody {
    Incoming(Incoming),
    Buffered(Bytes),
    Channel(passthrough::BodyFrameRx),
    PrefixedStream(Box<(Bytes, Incoming)>),
    PrefixedChannel(Box<(Bytes, passthrough::BodyFrameRx)>),
}

impl IncomingReqBody {
    #[inline]
    pub fn is_end_stream(&self) -> bool {
        match self {
            Self::Incoming(i) => i.is_end_stream(),
            Self::Buffered(b) => b.is_empty(),
            Self::Channel(_) | Self::PrefixedStream(_) | Self::PrefixedChannel(_) => false,
        }
    }

    #[inline]
    pub fn into_passthrough(self) -> PassthroughReqBody {
        match self {
            Self::Incoming(i) => PassthroughReqBody::Stream(i),
            Self::Buffered(b) if b.is_empty() => PassthroughReqBody::Empty,
            Self::Buffered(b) => PassthroughReqBody::Buffered(b),
            Self::Channel(rx) => PassthroughReqBody::Channel(rx),
            Self::PrefixedStream(b) => PassthroughReqBody::PrefixedStream(b),
            Self::PrefixedChannel(b) => PassthroughReqBody::PrefixedChannel(b),
        }
    }
}

pub(super) async fn read_channel_body(
    mut rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, String>>,
    max_body: usize,
) -> Result<Bytes, StatusCode> {
    let mut out = Vec::new();
    while let Some(frame_res) = rx.recv().await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_body {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

#[inline]
pub(super) async fn read_incoming_body_bounded(
    incoming_body: IncomingReqBody,
    max_body: usize,
    endpoint_deadline: tokio::time::Instant,
) -> Result<Bytes, Response<ProxyBody>> {
    match incoming_body {
        IncomingReqBody::Buffered(b) => {
            if b.len() > max_body {
                Err(error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ))
            } else {
                Ok(b)
            }
        }
        IncomingReqBody::Incoming(inc) => {
            match tokio::time::timeout_at(endpoint_deadline, read_incoming_body(inc, max_body))
                .await
            {
                Ok(Ok(b)) => Ok(b),
                Ok(Err(status)) => Err(error_json(status, "request body too large or unreadable")),
                Err(_) => Err(error_json(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                )),
            }
        }
        IncomingReqBody::Channel(rx) => {
            match tokio::time::timeout_at(endpoint_deadline, read_channel_body(rx, max_body)).await
            {
                Ok(Ok(b)) => Ok(b),
                Ok(Err(status)) => Err(error_json(status, "request body too large or unreadable")),
                Err(_) => Err(error_json(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                )),
            }
        }
        IncomingReqBody::PrefixedStream(boxed) => {
            let (prefix, inc) = *boxed;
            if prefix.len() > max_body {
                return Err(error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ));
            }
            let remaining = max_body - prefix.len();
            match tokio::time::timeout_at(endpoint_deadline, read_incoming_body(inc, remaining))
                .await
            {
                Ok(Ok(rest)) => {
                    let mut out = Vec::with_capacity(prefix.len() + rest.len());
                    out.extend_from_slice(&prefix);
                    out.extend_from_slice(&rest);
                    Ok(Bytes::from(out))
                }
                Ok(Err(status)) => Err(error_json(status, "request body too large or unreadable")),
                Err(_) => Err(error_json(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                )),
            }
        }
        IncomingReqBody::PrefixedChannel(boxed) => {
            let (prefix, rx) = *boxed;
            if prefix.len() > max_body {
                return Err(error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ));
            }
            let remaining = max_body - prefix.len();
            match tokio::time::timeout_at(endpoint_deadline, read_channel_body(rx, remaining)).await
            {
                Ok(Ok(rest)) => {
                    let mut out = Vec::with_capacity(prefix.len() + rest.len());
                    out.extend_from_slice(&prefix);
                    out.extend_from_slice(&rest);
                    Ok(Bytes::from(out))
                }
                Ok(Err(status)) => Err(error_json(status, "request body too large or unreadable")),
                Err(_) => Err(error_json(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                )),
            }
        }
    }
}

pub(super) async fn read_incoming_body(
    body: Incoming,
    max_bytes: usize,
) -> Result<Bytes, StatusCode> {
    upstream::read_limited_body_mapped(
        body,
        max_bytes,
        || StatusCode::PAYLOAD_TOO_LARGE,
        |_| StatusCode::BAD_REQUEST,
    )
    .await
}
