use crate::common::{
    build_insecure_tls_connector, spawn_mock_server, start_gateway, start_gateway_with_holder,
    TestCa,
};
use arc_swap::ArcSwap;
use axle::config::{interpolate_env_with, GatewayConfig, TlsConfig};
use axle::proxy::l7::GatewayState;
use axle::server::{build_tls_acceptor, reload_state_from_config, serve_with_listener};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use http::header::{HeaderValue, CONTENT_ENCODING, CONTENT_TYPE};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey;
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Send a raw HTTP/1.1 GET without client-side URL normalization and return the HTTP status code.
async fn raw_http_get_status(gw_addr: &str, raw_target: &str) -> u16 {
    let mut stream = TcpStream::connect(gw_addr).await.unwrap();
    let req = format!("GET {raw_target} HTTP/1.1\r\nHost: {gw_addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let status_line = text.lines().next().unwrap_or("");
    status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

/// Send a POST request whose body is delayed by `body_delay` after headers, returning HTTP status.
async fn raw_slow_post_status(
    gw_addr: &str,
    path: &str,
    body: &[u8],
    body_delay: std::time::Duration,
) -> u16 {
    let mut stream = TcpStream::connect(gw_addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {gw_addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(body_delay).await;
    stream.write_all(body).await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    text.lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

mod auth_cache_resilience;
mod core;
mod regressions;
mod routing_tls_static;
mod streaming_reload;
