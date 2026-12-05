use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::env;
use std::net::SocketAddr;
use tokio::net::TcpListener;

const PING_JSON: &[u8] = br#"{"ok":true}"#;
const USER_JSON: &[u8] = br#"{"data":{"id":42,"name":"Budi Santoso","email":"budi@example.com","password_hash":"drop-me","address":{"city":"Jakarta","street":"Jl. Sudirman","geo":{"lat":-6.2088,"lng":106.8456}}}}"#;
const ORDERS_JSON: &[u8] = br#"[{"order_id":101,"total":250000,"status":"paid","internal_cost":120000},{"order_id":102,"total":175000,"status":"shipped","internal_cost":80000},{"order_id":103,"total":99000,"status":"paid","internal_cost":45000}]"#;

#[tokio::main]
async fn main() {
    let listen = env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:19001".to_string());
    let addr: SocketAddr = listen.parse().expect("valid ip:port");
    let listener = TcpListener::bind(addr).await.expect("bind mock upstream");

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
    let large_bytes = Bytes::from(
        serde_json::to_vec(&serde_json::json!({ "items": large_items })).unwrap(),
    );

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
                    let body = match req.uri().path() {
                        "/ping" => Bytes::from_static(PING_JSON),
                        "/orders" => Bytes::from_static(ORDERS_JSON),
                        "/large" => large,
                        _ => Bytes::from_static(USER_JSON),
                    };
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Full::new(body))
                            .unwrap(),
                    )
                }
            });
            let _ = http1::Builder::new()
                .keep_alive(true)
                .serve_connection(io, svc)
                .await;
        });
    }
}
