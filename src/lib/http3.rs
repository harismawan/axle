//! Native HTTP/3 (QUIC) server built on `quinn` + `h3` + `rustls` (ring, zero OpenSSL).
//!
//! Shares Axle's exact `ArcSwap<GatewayState>` and `TlsAcceptorHolder` so certificate rotations
//! (SIGHUP, Kubernetes TLS Secret updates, ACME renewals) take effect automatically on new QUIC
//! connections without rebinding the UDP socket, and every HTTP/3 stream flows through the full
//! L7 routing, auth, middleware, streaming passthrough, caching, and metrics pipeline.

use crate::middleware::auth::ClientCertIdentity;
use crate::proxy::l7::{handle_h3_request, ip_to_header_value, GatewayState, IncomingReqBody};
use crate::server::TlsAcceptorHolder;
use crate::tls::{build_quinn_server_config_from_rustls, QuicTransportSettings};
use arc_swap::ArcSwap;
use bytes::{Buf, Bytes};
use http::header::{HeaderName, CONTENT_LENGTH};
use http::{Method, Response};
use http_body_util::BodyExt;
use hyper::body::Frame;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, warn};

/// Bind the UDP QUIC endpoint on `addr` using the initial TLS config from `tls_holder`.
pub fn bind_http3_endpoint(
    addr: SocketAddr,
    tls_holder: &TlsAcceptorHolder,
    transport_settings: QuicTransportSettings,
) -> io::Result<quinn::Endpoint> {
    let initial_cfg = {
        let guard = tls_holder.load();
        let acceptor = guard.as_ref().as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/3 requires TLS to be enabled on the listener",
            )
        })?;
        build_quinn_server_config_from_rustls(acceptor.config(), transport_settings)?
    };
    quinn::Endpoint::server((*initial_cfg).clone(), addr)
}

#[inline]
fn is_h3_forbidden_response_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "te"
    )
}

#[inline]
fn request_may_have_body(parts: &http::request::Parts) -> bool {
    if !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .is_some_and(|n| n > 0)
}

/// Accept and serve HTTP/3 (QUIC) connections until `shutdown` resolves.
///
/// - Enforces stateless QUIC Retry (`incoming.retry()`) for unvalidated source addresses before
///   acquiring any semaphore permit, preventing spoofed-UDP Initial floods from exhausting slots.
/// - Uses a dedicated handshake concurrency budget before admitting established connections.
/// - Picks up live TLS certificate rotations from `tls_holder` on every new QUIC connection,
///   retaining the `Arc<rustls::ServerConfig>` in the cache and comparing via `Arc::ptr_eq` so
///   freed addresses can never be reused to serve stale certificates or mTLS verifiers.
/// - Performs true graceful shutdown: sends HTTP/3 GOAWAY, drains in-flight streams up to
///   `shutdown_timeout`, and only then closes the QUIC endpoint.
pub async fn serve_http3_listener(
    endpoint: quinn::Endpoint,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    serve_ops: bool,
    conn_semaphore: Arc<Semaphore>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let (conn_stop_tx, _) = watch::channel(false);
    // Keep a strong Arc<rustls::ServerConfig> in the cache so pointer reuse after deallocation
    // is impossible; `Arc::ptr_eq` is sound only while the original allocation remains alive.
    let mut cached_quic: Option<(Arc<rustls::ServerConfig>, Arc<quinn::ServerConfig>)> = None;

    let handshake_budget = (conn_semaphore.available_permits() / 4).clamp(16, 1024);
    let handshake_sem = Arc::new(Semaphore::new(handshake_budget));
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    tokio::pin!(shutdown);

    loop {
        // Reap finished connection tasks so `conn_tasks` stays bounded under steady traffic.
        while conn_tasks.try_join_next().is_some() {}

        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            incoming_opt = endpoint.accept() => {
                let Some(incoming) = incoming_opt else {
                    break;
                };

                // Stateless address validation before consuming any semaphore permit or spawning
                // a handshake task (mitigates spoofed-source QUIC Initial floods).
                if !incoming.remote_address_validated() {
                    if let Err(e) = incoming.retry() {
                        debug!(error = %e, "failed to send QUIC Retry packet");
                    }
                    continue;
                }

                let Ok(hs_permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                    debug!("HTTP/3 handshake concurrency limit reached; refusing QUIC connection");
                    incoming.refuse();
                    continue;
                };

                let Ok(conn_permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
                    debug!("HTTP/3 max_connections reached; refusing QUIC connection");
                    incoming.refuse();
                    continue;
                };

                let state_snap = state_holder.load();
                let transport_settings = QuicTransportSettings::from_server_config(&state_snap.config.server);
                let handshake_timeout = state_snap.config.server.tls_handshake_timeout;
                let header_read_timeout = state_snap.config.server.header_read_timeout;
                let idle_timeout = state_snap.config.server.idle_timeout;
                let max_field_section_size = state_snap.config.server.http3_max_field_section_size;
                drop(state_snap);

                // Resolve (or lazily refresh) the QUIC ServerConfig from the current TlsAcceptor.
                let quic_cfg = {
                    let guard = tls_holder.load();
                    let Some(acceptor) = guard.as_ref().as_ref() else {
                        incoming.refuse();
                        continue;
                    };
                    let rustls_cfg = acceptor.config();
                    match &cached_quic {
                        Some((cached_tls, cfg)) if Arc::ptr_eq(cached_tls, rustls_cfg) => {
                            Arc::clone(cfg)
                        }
                        _ => match build_quinn_server_config_from_rustls(rustls_cfg, transport_settings) {
                            Ok(new_cfg) => {
                                cached_quic = Some((Arc::clone(rustls_cfg), Arc::clone(&new_cfg)));
                                new_cfg
                            }
                            Err(e) => {
                                warn!(error = %e, "failed to rebuild QUIC TLS config after cert rotation");
                                incoming.refuse();
                                continue;
                            }
                        },
                    }
                };

                let connecting = match incoming.accept_with(quic_cfg) {
                    Ok(c) => c,
                    Err(e) => {
                        debug!(error = %e, "failed to accept incoming QUIC connection");
                        continue;
                    }
                };

                let st_holder = Arc::clone(&state_holder);
                let conn_stop_rx = conn_stop_tx.subscribe();
                conn_tasks.spawn(async move {
                    let _conn_permit = conn_permit;
                    serve_h3_connection(
                        connecting,
                        hs_permit,
                        st_holder,
                        serve_ops,
                        handshake_timeout,
                        header_read_timeout,
                        idle_timeout,
                        max_field_section_size,
                        conn_stop_rx,
                    )
                    .await;
                });
            }
        }
    }

    // Signal every active H3 connection to send GOAWAY and drain in-flight streams.
    let _ = conn_stop_tx.send(true);
    let drain_timeout = state_holder.load().config.server.shutdown_timeout;
    let _ = tokio::time::timeout(drain_timeout, async {
        while conn_tasks.join_next().await.is_some() {}
    })
    .await;
    conn_tasks.abort_all();

    endpoint.close(0u32.into(), b"shutdown");
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve_h3_connection(
    connecting: quinn::Connecting,
    hs_permit: tokio::sync::OwnedSemaphorePermit,
    state_holder: Arc<ArcSwap<GatewayState>>,
    serve_ops: bool,
    handshake_timeout: Duration,
    header_read_timeout: Duration,
    idle_timeout: Duration,
    max_field_section_size: usize,
    mut conn_stop_rx: watch::Receiver<bool>,
) {
    let conn = tokio::select! {
        _ = conn_stop_rx.changed() => {
            debug!("QUIC handshake cancelled by graceful shutdown");
            return;
        }
        res = tokio::time::timeout(handshake_timeout, connecting) => match res {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                debug!(error = %e, "QUIC handshake failed");
                return;
            }
            Err(_) => {
                debug!("QUIC handshake timed out");
                return;
            }
        }
    };
    // Handshake complete; release the handshake slot immediately while keeping `_conn_permit`.
    drop(hs_permit);

    let peer_addr = conn.remote_address();
    let peer_ip_header = Arc::new(ip_to_header_value(peer_addr.ip()));

    #[cfg(feature = "pangolin")]
    let negotiated_sni: Option<Arc<str>> = conn
        .handshake_data()
        .and_then(|hd| hd.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hd| hd.server_name)
        .map(Arc::<str>::from);

    let client_cert: Option<Arc<ClientCertIdentity>> = conn
        .peer_identity()
        .and_then(|id| {
            id.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .ok()
        })
        .and_then(|certs| {
            certs
                .first()
                .and_then(|der| ClientCertIdentity::from_der(der.as_ref()))
        })
        .map(Arc::new);

    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
        match h3::server::builder()
            .max_field_section_size(max_field_section_size as u64)
            .build(h3_quinn::Connection::new(conn))
            .await
        {
            Ok(c) => c,
            Err(e) => {
                debug!(peer = %peer_addr, error = %e, "HTTP/3 connection setup failed");
                return;
            }
        };

    let metrics = Arc::clone(&state_holder.load().metrics);
    metrics.inc_active_connection();
    struct H3ConnGuard(Arc<crate::metrics::Metrics>);
    impl Drop for H3ConnGuard {
        fn drop(&mut self) {
            self.0.dec_active_connection();
        }
    }
    let _conn_guard = H3ConnGuard(metrics);

    let active_streams = Arc::new(AtomicUsize::new(0));
    let mut stream_tasks: JoinSet<()> = JoinSet::new();
    let mut shutting_down = *conn_stop_rx.borrow();
    if shutting_down {
        let _ = h3_conn.shutdown(0).await;
    }

    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        // Reap finished stream tasks; reset idle timer if the last active stream just finished.
        let mut reaped = false;
        while stream_tasks.try_join_next().is_some() {
            reaped = true;
        }
        if reaped && active_streams.load(Ordering::Acquire) == 0 {
            idle_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + idle_timeout);
        }

        if shutting_down {
            // Once GOAWAY has been sent and all in-flight streams have finished, exit promptly
            // rather than blocking indefinitely on `h3_conn.accept()` (which in h3 0.0.8 only
            // yields `Ok(None)` when the *peer* sends GOAWAY).
            if stream_tasks.is_empty() {
                break;
            }
            tokio::select! {
                accept_res = h3_conn.accept() => {
                    match accept_res {
                        Ok(Some(resolver)) => {
                            spawn_h3_stream(
                                &mut stream_tasks,
                                resolver,
                                &state_holder,
                                peer_addr,
                                &peer_ip_header,
                                #[cfg(feature = "pangolin")]
                                negotiated_sni.clone(),
                                client_cert.clone(),
                                serve_ops,
                                header_read_timeout,
                                Arc::clone(&active_streams),
                            );
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
                Some(_) = stream_tasks.join_next() => {}
            }
            continue;
        }

        tokio::select! {
            _ = conn_stop_rx.changed() => {
                shutting_down = true;
                let _ = h3_conn.shutdown(0).await;
            }
            _ = &mut idle_sleep => {
                let mut reaped = false;
                while stream_tasks.try_join_next().is_some() {
                    reaped = true;
                }
                if !reaped && active_streams.load(Ordering::Acquire) == 0 && stream_tasks.is_empty() {
                    debug!(peer = %peer_addr, "HTTP/3 connection idle timeout reached; closing");
                    let _ = h3_conn.shutdown(0).await;
                    break;
                }
                // A stream just completed or streams are still active; re-arm the idle timer.
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
            }
            Some(_) = stream_tasks.join_next(), if !stream_tasks.is_empty() => {
                if active_streams.load(Ordering::Acquire) == 0 {
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                }
            }
            accept_res = h3_conn.accept() => {
                match accept_res {
                    Ok(Some(resolver)) => {
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        spawn_h3_stream(
                            &mut stream_tasks,
                            resolver,
                            &state_holder,
                            peer_addr,
                            &peer_ip_header,
                            #[cfg(feature = "pangolin")]
                            negotiated_sni.clone(),
                            client_cert.clone(),
                            serve_ops,
                            header_read_timeout,
                            Arc::clone(&active_streams),
                        );
                    }
                    Ok(None) => break,
                    Err(e) => {
                        debug!(peer = %peer_addr, error = %e, "HTTP/3 connection closed");
                        break;
                    }
                }
            }
        }
    }

    // Ensure every spawned in-flight stream finishes before `h3_conn` is dropped.
    while stream_tasks.join_next().await.is_some() {}
}

#[allow(clippy::too_many_arguments)]
fn spawn_h3_stream(
    stream_tasks: &mut JoinSet<()>,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    state_holder: &Arc<ArcSwap<GatewayState>>,
    peer_addr: SocketAddr,
    peer_ip_header: &Arc<http::HeaderValue>,
    #[cfg(feature = "pangolin")] negotiated_sni: Option<Arc<str>>,
    client_cert: Option<Arc<ClientCertIdentity>>,
    serve_ops: bool,
    header_read_timeout: Duration,
    active_streams: Arc<AtomicUsize>,
) {
    active_streams.fetch_add(1, Ordering::AcqRel);
    let st_holder = Arc::clone(state_holder);
    let peer_ip_hdr = Arc::clone(peer_ip_header);
    stream_tasks.spawn(async move {
        struct StreamGuard(Arc<AtomicUsize>);
        impl Drop for StreamGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _guard = StreamGuard(active_streams);
        handle_h3_stream(
            resolver,
            st_holder,
            peer_addr,
            peer_ip_hdr,
            #[cfg(feature = "pangolin")]
            negotiated_sni,
            client_cert,
            serve_ops,
            header_read_timeout,
        )
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_h3_stream(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    state_holder: Arc<ArcSwap<GatewayState>>,
    peer_addr: SocketAddr,
    peer_ip_header: Arc<http::HeaderValue>,
    #[cfg(feature = "pangolin")] negotiated_sni: Option<Arc<str>>,
    client_cert: Option<Arc<ClientCertIdentity>>,
    serve_ops: bool,
    header_read_timeout: Duration,
) {
    let (req, stream) =
        match tokio::time::timeout(header_read_timeout, resolver.resolve_request()).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                debug!(peer = %peer_addr, error = %e, "failed to resolve HTTP/3 request");
                return;
            }
            Err(_) => {
                debug!(peer = %peer_addr, "HTTP/3 request header read timed out");
                return;
            }
        };

    let (parts, ()) = req.into_parts();
    let (mut send_stream, mut recv_stream) = stream.split();

    let req_body = if request_may_have_body(&parts) {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, String>>(16);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    res = recv_stream.recv_data() => {
                        match res {
                            Ok(Some(mut chunk)) => {
                                let bytes = chunk.copy_to_bytes(chunk.remaining());
                                if !bytes.is_empty() && tx.send(Ok(Frame::data(bytes))).await.is_err() {
                                    return;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                let _ = tx.send(Err(e.to_string())).await;
                                return;
                            }
                        }
                    }
                }
            }
            tokio::select! {
                biased;
                _ = tx.closed() => {}
                res = recv_stream.recv_trailers() => {
                    if let Ok(Some(trailers)) = res {
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    }
                }
            }
        });
        IncomingReqBody::Channel(rx)
    } else {
        IncomingReqBody::Buffered(Bytes::new())
    };

    let state = state_holder.load_full();
    let write_timeout = state.config.server.write_timeout;
    let is_head = parts.method == http::Method::HEAD;

    let Ok(resp) = handle_h3_request(
        &state,
        parts,
        req_body,
        peer_addr,
        &peer_ip_header,
        #[cfg(feature = "pangolin")]
        negotiated_sni.as_deref(),
        client_cert.as_deref(),
        serve_ops,
    )
    .await;

    let (resp_parts, mut resp_body) = resp.into_parts();
    let mut head_builder = Response::builder().status(resp_parts.status);
    for (name, val) in &resp_parts.headers {
        if !is_h3_forbidden_response_header(name) {
            head_builder = head_builder.header(name, val);
        }
    }
    let head = match head_builder.body(()) {
        Ok(r) => r,
        Err(e) => {
            debug!(peer = %peer_addr, error = %e, "failed to build HTTP/3 response head");
            return;
        }
    };

    match tokio::time::timeout(write_timeout, send_stream.send_response(head)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            debug!(peer = %peer_addr, error = %e, "failed to send HTTP/3 response headers");
            return;
        }
        Err(_) => {
            debug!(peer = %peer_addr, "HTTP/3 response header write timed out");
            return;
        }
    }

    if !is_head {
        while let Some(frame_res) = resp_body.frame().await {
            match frame_res {
                Ok(frame) => match frame.into_data() {
                    Ok(data) => {
                        if !data.is_empty() {
                            match tokio::time::timeout(write_timeout, send_stream.send_data(data))
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    debug!(peer = %peer_addr, error = %e, "HTTP/3 send_data failed");
                                    return;
                                }
                                Err(_) => {
                                    debug!(peer = %peer_addr, "HTTP/3 send_data timed out");
                                    return;
                                }
                            }
                        }
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            match tokio::time::timeout(
                                write_timeout,
                                send_stream.send_trailers(trailers),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    debug!(peer = %peer_addr, error = %e, "HTTP/3 send_trailers failed");
                                    return;
                                }
                                Err(_) => {
                                    debug!(peer = %peer_addr, "HTTP/3 send_trailers timed out");
                                    return;
                                }
                            }
                        }
                    }
                },
                Err(e) => {
                    debug!(peer = %peer_addr, error = %e, "upstream body error while streaming HTTP/3 response");
                    send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                    return;
                }
            }
        }
    }

    let _ = tokio::time::timeout(write_timeout, send_stream.finish()).await;
}
