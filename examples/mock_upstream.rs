use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CONTENT_TYPE};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use std::env;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::net::{TcpListener, UdpSocket};

const PING_JSON: &[u8] = br#"{"ok":true}"#;
const USER_JSON: &[u8] = br#"{"data":{"id":42,"name":"Budi Santoso","email":"budi@example.com","password_hash":"drop-me","address":{"city":"Jakarta","street":"Jl. Sudirman","geo":{"lat":-6.2088,"lng":106.8456}}}}"#;
const ORDERS_JSON: &[u8] = br#"[{"order_id":101,"total":250000,"status":"paid","internal_cost":120000},{"order_id":102,"total":175000,"status":"shipped","internal_cost":80000},{"order_id":103,"total":99000,"status":"paid","internal_cost":45000}]"#;
// Minimal valid 5-byte length-prefixed gRPC frame (compressed=0, len=4, payload="pong")
const GRPC_PONG: &[u8] = b"\x00\x00\x00\x00\x04pong";
const BADGER_ALLOW_JSON: &[u8] = br#"{"data":{"valid":true,"userId":"u-42","username":"alice","email":"alice@example.com","name":"Alice","role":"admin"}}"#;
const BADGER_DENY_JSON: &[u8] =
    br#"{"data":{"valid":false,"redirectUrl":"https://pangolin.example.com/auth/login"}}"#;

/// Zero-overhead response body supporting both plain HTTP payloads and HTTP/2 gRPC trailers.
struct MockRespBody {
    data: Option<Bytes>,
    send_grpc_trailers: bool,
}

impl Body for MockRespBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(b) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(b))));
        }
        if self.send_grpc_trailers {
            self.send_grpc_trailers = false;
            let mut trailers = HeaderMap::with_capacity(1);
            trailers.insert(
                HeaderName::from_static("grpc-status"),
                HeaderValue::from_static("0"),
            );
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && !self.send_grpc_trailers
    }

    fn size_hint(&self) -> SizeHint {
        if self.send_grpc_trailers {
            SizeHint::default()
        } else {
            let len = self.data.as_ref().map_or(0, Bytes::len) as u64;
            SizeHint::with_exact(len)
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let listen = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:19001".to_string());
    let addr: SocketAddr = listen.parse().expect("valid ip:port");
    let listener = TcpListener::bind(addr).await.expect("bind mock upstream");

    // Optional `--udp-echo <ip:port>` sidecar for L4 UDP proxy benchmarks (runs on same pinned core).
    if let Some(pos) = args.iter().position(|a| a == "--udp-echo") {
        let udp_addr: SocketAddr = args
            .get(pos + 1)
            .expect("missing <ip:port> after --udp-echo")
            .parse()
            .expect("valid udp ip:port");
        let udp_sock = UdpSocket::bind(udp_addr).await.expect("bind mock udp echo");
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                if let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
                    let _ = udp_sock.send_to(&buf[..n], peer).await;
                }
            }
        });
    }

    // Pre-build ~4 KiB JSON payload once (zero allocation per request)
    let large_items: Vec<serde_json::Value> = (0..40)
        .map(|i| {
            serde_json::json!({
                "id": i,
                "sku": format!("AXLE-ITEM-{i:04}"),
                "title": "High Performance Stateless API Gateway Item Payload",
                "category": "infrastructure",
                "price": 150000 + i * 1000,
                "active": true
            })
        })
        .collect();
    let large_bytes =
        Bytes::from(serde_json::to_vec(&serde_json::json!({ "items": large_items })).unwrap());

    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let large = large_bytes.clone();

        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let large = large.clone();
                async move {
                    let path = req.uri().path().to_string();
                    let is_grpc = path.starts_with("/pkg.")
                        || req
                            .headers()
                            .get(CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|ct| ct.starts_with("application/grpc"));

                    // Drain incoming POST/PUT request body so HTTP/1.1 keep-alive connections stay reusable
                    let mut incoming = req.into_body();
                    while let Some(Ok(_)) = incoming.frame().await {}

                    if is_grpc {
                        return Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/grpc")
                                .body(MockRespBody {
                                    data: Some(Bytes::from_static(GRPC_PONG)),
                                    send_grpc_trailers: true,
                                })
                                .unwrap(),
                        );
                    }

                    let body = match path.as_str() {
                        "/ping" => Bytes::from_static(PING_JSON),
                        "/orders" => Bytes::from_static(ORDERS_JSON),
                        "/large" => large,
                        "/api/v1/badger/verify-session" => Bytes::from_static(BADGER_ALLOW_JSON),
                        "/api/v1/deny/badger/verify-session" => {
                            Bytes::from_static(BADGER_DENY_JSON)
                        }
                        _ => Bytes::from_static(USER_JSON),
                    };
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/json")
                            .body(MockRespBody {
                                data: Some(body),
                                send_grpc_trailers: false,
                            })
                            .unwrap(),
                    )
                }
            });
            let mut builder = auto::Builder::new(TokioExecutor::new());
            builder.http1().keep_alive(true);
            let _ = builder.serve_connection(io, svc).await;
        });
    }
}
