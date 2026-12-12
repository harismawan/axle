#![allow(dead_code)]

use arc_swap::ArcSwap;
use axle::config::GatewayConfig;
use axle::proxy::GatewayState;
use axle::server::serve_with_listener;
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Spawn a lightweight mock HTTP/1.1+HTTP/2 upstream server bound to an ephemeral loopback port.
pub async fn spawn_mock_server<F, Fut>(handler: F) -> String
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, Infallible>(h(req).await) }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    format!("http://{addr}")
}

/// Start an Axle gateway bound directly to an already-listening `TcpListener` (no port TOCTOU race
/// and no polling sleeps).
pub async fn start_gateway(yaml: &str) -> (String, oneshot::Sender<()>) {
    let (url, tx, _holder) = start_gateway_with_holder(yaml).await;
    (url, tx)
}

/// Same as [`start_gateway`], also returning the live `Arc<ArcSwap<GatewayState>>` for hot-reload
/// and metrics assertions.
pub async fn start_gateway_with_holder(
    yaml: &str,
) -> (String, oneshot::Sender<()>, Arc<ArcSwap<GatewayState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let patched = yaml.replace("127.0.0.1:0", &addr.to_string());
    let cfg = GatewayConfig::from_yaml_str(&patched).unwrap();
    let state = GatewayState::from_config(&cfg).unwrap();
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let holder_ret = Arc::clone(&holder);

    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, holder, None, async {
            let _ = rx.await;
        })
        .await;
    });

    (format!("http://{addr}"), tx, holder_ret)
}
