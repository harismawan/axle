//! Native HTTP/3 (QUIC) server built on `quinn` + `h3` + `rustls` (aws-lc-rs, zero OpenSSL).
//!
//! Shares Axle's exact `ArcSwap<GatewayState>` and `TlsAcceptorHolder` so certificate rotations
//! (SIGHUP, Kubernetes TLS Secret updates, ACME renewals) take effect automatically on new QUIC
//! connections without rebinding the UDP socket, and every HTTP/3 stream flows through the full
//! L7 routing, auth, middleware, streaming passthrough, caching, and metrics pipeline.

use crate::middleware::auth::ClientCertIdentity;
use crate::net::client_auth::{AcceptedClient, ConnectionHandle};
use crate::proxy::l7::{
    handle_h3_request, ip_to_header_value, GatewayState, IncomingReqBody, RequestState,
};
use crate::server::TlsAcceptorHolder;
use crate::tls::{
    build_quinn_server_config_with_token_key, generate_quic_token_key, QuicTransportSettings,
};
use arc_swap::ArcSwap;
use bytes::{Buf, Bytes};
use http::header::HeaderName;
use http::{Method, Response};
use http_body_util::BodyExt;
use hyper::body::Frame;
use parking_lot::Mutex;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, warn};

/// Shared QUIC `ServerConfig` cache across all thread-per-core `SO_REUSEPORT` workers so every
/// worker starts with — and rotates to — the exact same `quinn::ServerConfig` (with a persistent
/// `HandshakeTokenKey` and shared `EndpointConfig` `reset_key`), preventing `NEW_TOKEN` / Retry /
/// stateless-reset mismatches across workers or after TLS reload.
pub struct SharedQuicState {
    token_key: Arc<dyn quinn::crypto::HandshakeTokenKey>,
    endpoint_cfg: quinn::EndpointConfig,
    current: Mutex<Option<(Arc<rustls::ServerConfig>, Arc<quinn::ServerConfig>)>>,
}

pub type SharedQuicServerConfig = Arc<SharedQuicState>;

/// Build the initial `(rustls, quinn)` `ServerConfig` pair from `tls_holder` and wrap it in a
/// `SharedQuicServerConfig` shared across all `SO_REUSEPORT` HTTP/3 workers.
pub fn build_initial_http3_config(
    tls_holder: &TlsAcceptorHolder,
    transport_settings: QuicTransportSettings,
) -> io::Result<(Arc<quinn::ServerConfig>, SharedQuicServerConfig)> {
    let guard = tls_holder.load();
    let acceptor = guard.as_ref().as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP/3 requires TLS to be enabled on the listener",
        )
    })?;
    let rustls_cfg = Arc::clone(acceptor.config());
    let token_key = generate_quic_token_key()?;
    let quic_cfg = build_quinn_server_config_with_token_key(
        &rustls_cfg,
        transport_settings,
        Some(Arc::clone(&token_key)),
    )?;
    let shared = Arc::new(SharedQuicState {
        token_key,
        endpoint_cfg: quinn::EndpointConfig::default(),
        current: Mutex::new(Some((rustls_cfg, Arc::clone(&quic_cfg)))),
    });
    Ok((quic_cfg, shared))
}

/// Bind a `quinn::Endpoint` onto a pre-created non-blocking `std::net::UdpSocket` (e.g. a
/// per-worker `SO_REUSEPORT` socket) attached to the current Tokio runtime, sharing the
/// `EndpointConfig` (and stateless `reset_key`) from `shared_quic`.
pub fn bind_http3_endpoint_from_socket(
    socket: std::net::UdpSocket,
    initial_cfg: &quinn::ServerConfig,
    shared_quic: &SharedQuicServerConfig,
) -> io::Result<quinn::Endpoint> {
    quinn::Endpoint::new(
        shared_quic.endpoint_cfg.clone(),
        Some(initial_cfg.clone()),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

/// Bind a Linux `SO_REUSEPORT` UDP socket for thread-per-core HTTP/3 scaling.
#[cfg(target_os = "linux")]
pub fn bind_reuseport_udp_socket(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    crate::util::bind_reuseport_udp_socket(addr)
}

/// Bind the UDP QUIC endpoint on `addr` using the initial TLS config from `tls_holder`.
pub fn bind_http3_endpoint(
    addr: SocketAddr,
    tls_holder: &TlsAcceptorHolder,
    transport_settings: QuicTransportSettings,
) -> io::Result<(quinn::Endpoint, SharedQuicServerConfig)> {
    let (initial_cfg, shared) = build_initial_http3_config(tls_holder, transport_settings)?;
    let ep = quinn::Endpoint::server((*initial_cfg).clone(), addr)?;
    Ok((ep, shared))
}

const H3_FORBIDDEN_RESPONSE_HEADERS: [HeaderName; 6] = [
    http::header::CONNECTION,
    http::header::TRANSFER_ENCODING,
    http::header::UPGRADE,
    http::header::TE,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
];

const H3_FORBIDDEN_TRAILER_HEADERS: [HeaderName; 12] = [
    http::header::CONNECTION,
    http::header::TRANSFER_ENCODING,
    http::header::UPGRADE,
    http::header::TE,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    http::header::HOST,
    http::header::CONTENT_LENGTH,
    http::header::TRAILER,
    HeaderName::from_static("trailers"),
    http::header::PROXY_AUTHENTICATE,
    http::header::PROXY_AUTHORIZATION,
];

fn validate_h3_request_trailers(trailers: &http::HeaderMap) -> Result<(), &'static str> {
    for forbidden in &H3_FORBIDDEN_TRAILER_HEADERS {
        if trailers.contains_key(forbidden) {
            return Err("HTTP/3 request trailers contain RFC 9114 forbidden header");
        }
    }
    Ok(())
}

/// Poll `fut` once immediately before allocating/registering a Tokio timer wheel entry.
/// On hot QUIC streams where request headers or send window space are already ready, this
/// eliminates two timer wheel insert/remove operations per HTTP/3 request.
#[inline]
async fn timeout_fast<F: Future>(dur: Duration, fut: F) -> Result<F::Output, ()> {
    tokio::pin!(fut);
    let ready = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
        std::task::Poll::Ready(v) => std::task::Poll::Ready(Some(v)),
        std::task::Poll::Pending => std::task::Poll::Ready(None),
    })
    .await;
    if let Some(v) = ready {
        return Ok(v);
    }
    tokio::time::timeout(dur, fut).await.map_err(|_| ())
}

/// Shared immutable per-connection context cloned once per stream via a single `Arc` increment.
struct H3ConnCtx {
    state_holder: Arc<ArcSwap<GatewayState>>,
    peer_addr: SocketAddr,
    peer_ip_header: http::HeaderValue,
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    negotiated_sni: Option<Arc<str>>,
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    handshake_mtls_policy: u64,
    handshake_listener_mtls_policy: u64,
    client_cert: Option<ClientCertIdentity>,
    serve_ops: bool,
    header_read_timeout: Duration,
}

/// Validate RFC 9114 §4.2 forbidden HTTP/3 request headers (`connection`, `keep-alive`,
/// `proxy-connection`, `transfer-encoding`, `upgrade`, `te` != `trailers`) and RFC 9110 §8.6
/// `Content-Length` syntax / consistency in a single linear pass over `headers`.
#[inline]
fn validate_h3_request_headers(headers: &http::HeaderMap) -> Result<Option<u64>, &'static str> {
    let mut content_length: Option<u64> = None;
    for (name, val) in headers.iter() {
        let lower = name.as_str();
        match lower {
            "connection" | "transfer-encoding" | "upgrade" | "keep-alive" | "proxy-connection" => {
                return Err("forbidden connection-specific header in HTTP/3 request");
            }
            "te" => {
                let Ok(s) = val.to_str() else {
                    return Err("invalid TE header in HTTP/3 request");
                };
                if !s.trim().eq_ignore_ascii_case("trailers") {
                    return Err("RFC 9114 forbids TE values other than 'trailers' in HTTP/3");
                }
            }
            "content-length" => {
                let Ok(s) = val.to_str() else {
                    return Err("non-ASCII Content-Length header in HTTP/3 request");
                };
                for part in s.split(',') {
                    let p = part.trim();
                    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                        return Err("malformed Content-Length header in HTTP/3 request");
                    }
                    let parsed: u64 = p
                        .parse()
                        .map_err(|_| "Content-Length overflow in HTTP/3 request")?;
                    if let Some(prev) = content_length {
                        if prev != parsed {
                            return Err("conflicting Content-Length headers in HTTP/3 request");
                        }
                    } else {
                        content_length = Some(parsed);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(content_length)
}

#[inline]
fn should_probe_empty_body(parts: &http::request::Parts, declared_cl: Option<u64>) -> bool {
    declared_cl == Some(0)
        || (declared_cl.is_none()
            && matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS))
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
    shared_quic: SharedQuicServerConfig,
    state_holder: Arc<ArcSwap<GatewayState>>,
    tls_holder: TlsAcceptorHolder,
    serve_ops: bool,
    conn_semaphore: Arc<Semaphore>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    #[cfg(feature = "k8s")]
    let separate_routes = state_holder.load().has_separate_routes();
    let (conn_stop_tx, _) = watch::channel(false);
    // Pre-seed per-worker local cache from `shared_quic` so the very first connection reuses the
    // exact `quinn::ServerConfig` (and `token_key`) bound on `endpoint`. Keeping a strong
    // `Arc<rustls::ServerConfig>` also guarantees `Arc::ptr_eq` cannot hit address reuse.
    let mut cached_quic: Option<(Arc<rustls::ServerConfig>, Arc<quinn::ServerConfig>)> =
        shared_quic.current.lock().clone();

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
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => continue,
            incoming_opt = endpoint.accept() => {
                let Some(incoming) = incoming_opt else {
                    break;
                };

                // Sync endpoint QUIC config BEFORE `incoming.retry()` so TLS rotations propagate
                // to every worker immediately while keeping the persistent `HandshakeTokenKey`.
                let state_snap = state_holder.load();
                let transport_settings = QuicTransportSettings::from_server_config(&state_snap.config.server);
                let handshake_timeout = state_snap.config.server.tls_handshake_timeout;
                let header_read_timeout = state_snap.config.server.header_read_timeout;
                let idle_timeout = state_snap.config.server.idle_timeout;
                let max_field_section_size = state_snap.config.server.http3_max_field_section_size;
                drop(state_snap);

                #[cfg(any(feature = "k8s", feature = "pangolin"))]
                let handshake_mtls_policy: u64;
                let asks_for_certificate: bool;
                let (quic_cfg, handshake_listener_mtls_policy) = {
                    let guard = tls_holder.load();
                    let Some(acceptor) = guard.as_ref().as_ref() else {
                        incoming.refuse();
                        continue;
                    };
                    let rustls_cfg = acceptor.config();
                    let policy_hash = crate::tls::listener_mtls_policy_hash_for_config(rustls_cfg);
                    asks_for_certificate =
                        crate::tls::client_auth_for_config(rustls_cfg).asks_for_certificate();
                    #[cfg(any(feature = "k8s", feature = "pangolin"))]
                    {
                        handshake_mtls_policy =
                            crate::tls::default_mtls_policy_hash_for_config(rustls_cfg);
                    }
                    let quic_cfg = match &cached_quic {
                        Some((cached_tls, cfg)) if Arc::ptr_eq(cached_tls, rustls_cfg) => {
                            Arc::clone(cfg)
                        }
                        _ => {
                            let rotated = {
                                let mut shared = shared_quic.current.lock();
                                match shared.as_ref() {
                                    Some((s_tls, s_cfg)) if Arc::ptr_eq(s_tls, rustls_cfg) => {
                                        Ok(Arc::clone(s_cfg))
                                    }
                                    _ => build_quinn_server_config_with_token_key(
                                        rustls_cfg,
                                        transport_settings,
                                        Some(Arc::clone(&shared_quic.token_key)),
                                    )
                                    .inspect(|new_cfg| {
                                        *shared =
                                            Some((Arc::clone(rustls_cfg), Arc::clone(new_cfg)));
                                    }),
                                }
                            };
                            match rotated {
                                Ok(new_cfg) => {
                                    endpoint.set_server_config(Some((*new_cfg).clone()));
                                    cached_quic =
                                        Some((Arc::clone(rustls_cfg), Arc::clone(&new_cfg)));
                                    new_cfg
                                }
                                Err(e) => {
                                    warn!(error = %e, "failed to rebuild QUIC TLS config after cert rotation");
                                    incoming.refuse();
                                    continue;
                                }
                            }
                        }
                    };
                    (quic_cfg, policy_hash)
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

                let connecting = match incoming.accept_with(quic_cfg) {
                    Ok(c) => c,
                    Err(e) => {
                        debug!(error = %e, "failed to accept incoming QUIC connection");
                        continue;
                    }
                };

                let st_holder = Arc::clone(&state_holder);
                let conn_stop_rx = conn_stop_tx.subscribe();
                let conn_cfg = H3ConnConfig {
                    #[cfg(any(feature = "k8s", feature = "pangolin"))]
                    handshake_mtls_policy,
                    handshake_listener_mtls_policy,
                    asks_for_certificate,
                    serve_ops,
                    handshake_timeout,
                    header_read_timeout,
                    idle_timeout,
                    max_field_section_size,
                };
                conn_tasks.spawn(async move {
                    let _conn_permit = conn_permit;
                    #[cfg(feature = "k8s")]
                    if separate_routes {
                        let conn = serve_h3_connection::<crate::proxy::l7::OwnRoute>(
                            connecting, hs_permit, st_holder, conn_cfg, conn_stop_rx,
                        );
                        Box::pin(conn).await;
                        return;
                    }
                    serve_h3_connection::<Arc<GatewayState>>(
                        connecting, hs_permit, st_holder, conn_cfg, conn_stop_rx,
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

struct H3ConnConfig {
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    handshake_mtls_policy: u64,
    handshake_listener_mtls_policy: u64,
    asks_for_certificate: bool,
    serve_ops: bool,
    handshake_timeout: Duration,
    header_read_timeout: Duration,
    idle_timeout: Duration,
    max_field_section_size: usize,
}

async fn serve_h3_connection<S: RequestState>(
    connecting: quinn::Connecting,
    hs_permit: tokio::sync::OwnedSemaphorePermit,
    state_holder: Arc<ArcSwap<GatewayState>>,
    cfg: H3ConnConfig,
    mut conn_stop_rx: watch::Receiver<bool>,
) {
    let H3ConnConfig {
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        handshake_mtls_policy,
        handshake_listener_mtls_policy,
        asks_for_certificate,
        serve_ops,
        handshake_timeout,
        header_read_timeout,
        idle_timeout,
        max_field_section_size,
    } = cfg;
    let conn = tokio::select! {
        _ = conn_stop_rx.changed() => {
            debug!("QUIC handshake cancelled by graceful shutdown");
            return;
        }
        res = tokio::time::timeout(handshake_timeout, connecting) => match res {
            Ok(Ok(c)) => {
                let st = state_holder.load();
                if st.config.server.metrics_enabled {
                    st.metrics.record_tls_handshake(true);
                }
                c
            }
            Ok(Err(e)) => {
                let st = state_holder.load();
                if st.config.server.metrics_enabled {
                    st.metrics.record_tls_handshake(false);
                }
                debug!(error = %e, "QUIC handshake failed");
                return;
            }
            Err(_) => {
                let st = state_holder.load();
                if st.config.server.metrics_enabled {
                    st.metrics.record_tls_handshake(false);
                }
                debug!("QUIC handshake timed out");
                return;
            }
        }
    };
    // Handshake complete; release the handshake slot immediately while keeping `_conn_permit`.
    drop(hs_permit);

    let peer_addr = conn.remote_address();
    let peer_ip_header = ip_to_header_value(peer_addr.ip());

    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    let negotiated_sni: Option<Arc<str>> = conn
        .handshake_data()
        .and_then(|hd| hd.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hd| hd.server_name)
        .map(Arc::<str>::from);

    let client_chain: Arc<[rustls::pki_types::CertificateDer<'static>]> = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<_>>().ok())
        .map_or_else(Default::default, |certs| (*certs).into());
    let client_cert: Option<ClientCertIdentity> = client_chain
        .first()
        .and_then(|der| ClientCertIdentity::from_der(der.as_ref()));
    let _open_connection = if asks_for_certificate {
        // HTTP/3 only uses the default policy of the listener.
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        let policy = match handshake_listener_mtls_policy {
            0 => handshake_mtls_policy,
            policy => policy,
        };
        #[cfg(not(any(feature = "k8s", feature = "pangolin")))]
        let policy = handshake_listener_mtls_policy;
        let handle = Ok(ConnectionHandle::Quic(conn.clone()));
        let client = AcceptedClient {
            peer: peer_addr,
            name: None,
            chain: client_chain,
            policy,
        };
        let connections = Arc::clone(&state_holder.load().client_connections);
        let Some(guard) = connections.add(client, handle).await else {
            conn.close(0u32.into(), b"client certificate no longer accepted");
            return;
        };
        Some(guard)
    } else {
        None
    };

    let ctx = Arc::new(H3ConnCtx {
        state_holder,
        peer_addr,
        peer_ip_header,
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        negotiated_sni,
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        handshake_mtls_policy,
        handshake_listener_mtls_policy,
        client_cert,
        serve_ops,
        header_read_timeout,
    });

    // Clamp `max_field_section_size` to <= 192 KiB so QPACK header counts stay below 5,958
    // (`196_608 / 33 = 5,957 < 6,554`). In `http 1.6`, `HeaderMap` starts with deterministic
    // `FnvHasher` and when `Danger::Yellow` triggers at `indices.len() == 32_768`, any map with
    // `entries.len() * 5 >= 32_768` (`>= 6,554` entries) attempts `try_grow(65_536)` and panics.
    // Staying <= 192 KiB forces the safe in-place `Danger::Red` SipHash rebuild path instead,
    // and also keeps the value well below `quinn::VarInt::MAX`.
    const MAX_SAFE_H3_FIELD_SECTION_SIZE: usize = 192 * 1024;
    let safe_field_section_size =
        max_field_section_size.clamp(1024, MAX_SAFE_H3_FIELD_SECTION_SIZE) as u64;
    let quic_conn = conn.clone();
    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
        match h3::server::builder()
            .max_field_section_size(safe_field_section_size)
            .send_grease(false)
            .build(h3_quinn::Connection::new(conn))
            .await
        {
            Ok(c) => c,
            Err(e) => {
                debug!(peer = %peer_addr, error = %e, "HTTP/3 connection setup failed");
                return;
            }
        };

    let metrics = Arc::clone(&ctx.state_holder.load().metrics);
    metrics.inc_active_connection();
    #[cfg(feature = "pangolin")]
    let traefik_udp_tracked = if metrics.has_traefik_metrics() {
        metrics.inc_traefik_open_connection(true, "udp");
        true
    } else {
        false
    };
    struct H3ConnGuard {
        metrics: Arc<crate::metrics::Metrics>,
        #[cfg(feature = "pangolin")]
        traefik_udp_tracked: bool,
    }
    impl Drop for H3ConnGuard {
        fn drop(&mut self) {
            self.metrics.dec_active_connection();
            #[cfg(feature = "pangolin")]
            if self.traefik_udp_tracked {
                self.metrics.dec_traefik_open_connection(true, "udp");
            }
        }
    }
    let _conn_guard = H3ConnGuard {
        metrics,
        #[cfg(feature = "pangolin")]
        traefik_udp_tracked,
    };

    let mut stream_tasks: JoinSet<()> = JoinSet::new();
    // Drive the first in-flight stream directly on this connection task with zero `tokio::spawn`,
    // zero `Arc::clone(&ctx)`, and zero `JoinSet` heap node; any additional concurrent streams on
    // the same QUIC connection spawn into `stream_tasks` without head-of-line blocking.
    let mut inline_slot = std::pin::pin!(None);
    const H3_SHUTDOWN_SEND_TIMEOUT: Duration = Duration::from_millis(250);
    if *conn_stop_rx.borrow() {
        let _ = timeout_fast(H3_SHUTDOWN_SEND_TIMEOUT, h3_conn.shutdown(0)).await;
        return;
    }
    let mut shutting_down = false;

    let idle_timeout = idle_timeout.min(crate::config::duration::MAX_SAFE_DURATION);
    let idle_tick = (idle_timeout / 2).max(Duration::from_millis(1));
    let mut fatal_conn_err = false;
    let mut peer_goaway = false;
    let mut served_any_stream = false;
    let mut drained_on_shutdown = false;
    let mut active_since_tick = false;
    let mut quiet_ticks: u8 = 0;
    let idle_sleep = tokio::time::sleep(idle_tick);
    tokio::pin!(idle_sleep);

    loop {
        // Reap finished spawned stream tasks without touching `Instant::now()` on every request.
        while stream_tasks.try_join_next().is_some() {
            active_since_tick = true;
            if shutting_down {
                drained_on_shutdown = true;
            }
        }

        if shutting_down {
            // Once GOAWAY has been sent and all in-flight streams have finished, exit promptly
            // rather than blocking indefinitely on `h3_conn.accept()` (which in h3 0.0.8 only
            // yields `Ok(None)` when the *peer* sends GOAWAY).
            if inline_slot.is_none() && stream_tasks.is_empty() {
                break;
            }
            drained_on_shutdown = true;
            tokio::select! {
                biased;
                _ = poll_inline_slot(inline_slot.as_mut()), if inline_slot.is_some() => {}
                Some(_) = stream_tasks.join_next(), if !stream_tasks.is_empty() => {}
                accept_res = h3_conn.accept() => {
                    match accept_res {
                        Ok(Some(resolver)) => {
                            served_any_stream = true;
                            if inline_slot.is_none() {
                                inline_slot.set(Some(handle_h3_stream_inner::<S>(resolver, &ctx)));
                            } else {
                                let c = Arc::clone(&ctx);
                                stream_tasks.spawn(handle_h3_stream::<S>(resolver, c));
                            }
                        }
                        Ok(None) => {
                            peer_goaway = true;
                            break;
                        }
                        Err(_) => {
                            fatal_conn_err = true;
                            break;
                        }
                    }
                }
            }
            continue;
        }

        tokio::select! {
            biased;
            _ = conn_stop_rx.changed() => {
                shutting_down = true;
                if inline_slot.is_some()
                    || !stream_tasks.is_empty()
                    || active_since_tick
                    || (served_any_stream && quiet_ticks == 0)
                {
                    drained_on_shutdown = true;
                }
                match timeout_fast(H3_SHUTDOWN_SEND_TIMEOUT, h3_conn.shutdown(0)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        fatal_conn_err = true;
                        break;
                    }
                    Err(()) => {
                        // Peer stalled the HTTP/3 control stream: skip further `accept()` polls
                        // and the extra post-drain wait while still finishing in-flight streams.
                        drained_on_shutdown = false;
                        break;
                    }
                }
            }
            _ = poll_inline_slot(inline_slot.as_mut()), if inline_slot.is_some() => {
                active_since_tick = true;
            }
            accept_res = h3_conn.accept() => {
                match accept_res {
                    Ok(Some(resolver)) => {
                        served_any_stream = true;
                        active_since_tick = true;
                        if inline_slot.is_none() {
                            inline_slot.set(Some(handle_h3_stream_inner::<S>(resolver, &ctx)));
                        } else {
                            let c = Arc::clone(&ctx);
                            stream_tasks.spawn(handle_h3_stream::<S>(resolver, c));
                        }
                    }
                    Ok(None) => {
                        peer_goaway = true;
                        break;
                    }
                    Err(e) => {
                        debug!(peer = %peer_addr, error = %e, "HTTP/3 connection closed");
                        fatal_conn_err = true;
                        break;
                    }
                }
            }
            Some(_) = stream_tasks.join_next(), if !stream_tasks.is_empty() => {
                active_since_tick = true;
            }
            _ = &mut idle_sleep => {
                while stream_tasks.try_join_next().is_some() {
                    active_since_tick = true;
                }
                if inline_slot.is_some() || !stream_tasks.is_empty() || active_since_tick {
                    active_since_tick = false;
                    quiet_ticks = 0;
                    idle_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + idle_tick);
                } else {
                    quiet_ticks = quiet_ticks.saturating_add(1);
                    if quiet_ticks >= 2 {
                        debug!(peer = %peer_addr, "HTTP/3 connection idle timeout reached; closing");
                        let _ = timeout_fast(H3_SHUTDOWN_SEND_TIMEOUT, h3_conn.shutdown(0)).await;
                        break;
                    }
                    idle_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + idle_tick);
                }
            }
        }
    }

    // On fatal QUIC connection errors, abort in-flight stream tasks immediately so `_conn_permit`
    // is released promptly; only drain in-flight streams on graceful GOAWAY/shutdown.
    if fatal_conn_err {
        inline_slot.set(None);
        stream_tasks.abort_all();
    } else {
        if inline_slot.is_some() {
            poll_inline_slot(inline_slot.as_mut()).await;
        }
        while stream_tasks.join_next().await.is_some() {}
        // `h3_quinn::SendStream::poll_finish` queues QUIC FIN synchronously before Quinn's
        // driver transmits the UDP datagrams, and dropping `h3_conn` immediately closes QUIC.
        // Give the peer a brief window to receive the final response/FIN before close.
        if (shutting_down && drained_on_shutdown) || (peer_goaway && served_any_stream) {
            let _ = tokio::time::timeout(Duration::from_millis(250), quic_conn.closed()).await;
        }
    }
}

#[inline]
async fn poll_inline_slot<F: Future<Output = ()>>(mut slot: std::pin::Pin<&mut Option<F>>) {
    std::future::poll_fn(|cx| match slot.as_mut().as_pin_mut() {
        Some(fut) => fut.poll(cx),
        None => std::task::Poll::Pending,
    })
    .await;
    slot.set(None);
}

async fn finish_h3_inline_trailers(
    recv_stream: &mut h3::server::RequestStream<
        <h3_quinn::BidiStream<Bytes> as h3::quic::BidiStream<Bytes>>::RecvStream,
        Bytes,
    >,
    send_stream: &mut h3::server::RequestStream<
        <h3_quinn::BidiStream<Bytes> as h3::quic::BidiStream<Bytes>>::SendStream,
        Bytes,
    >,
    peer_addr: SocketAddr,
    body_bytes: Bytes,
    deadline: Option<tokio::time::Instant>,
    body_idle_timeout: Duration,
) -> Option<IncomingReqBody> {
    let trailer_timeout = match deadline {
        Some(dl) => match dl.checked_duration_since(tokio::time::Instant::now()) {
            Some(rem) if !rem.is_zero() => rem,
            _ => {
                debug!(peer = %peer_addr, "HTTP/3 inline request trailers exceeded total deadline");
                recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                send_stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
                return None;
            }
        },
        None => body_idle_timeout,
    };
    match timeout_fast(trailer_timeout, recv_stream.recv_trailers()).await {
        Ok(Ok(None)) => Some(IncomingReqBody::Buffered(body_bytes)),
        Ok(Ok(Some(trailers))) => {
            if let Err(reason) = validate_h3_request_trailers(&trailers) {
                debug!(peer = %peer_addr, reason, "rejecting malformed HTTP/3 request trailers");
                recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
                return None;
            }
            if body_bytes.is_empty() {
                let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, String>>(1);
                let _ = tx.try_send(Ok(Frame::trailers(trailers)));
                Some(IncomingReqBody::Channel(rx))
            } else {
                let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, String>>(2);
                let _ = tx.try_send(Ok(Frame::data(body_bytes)));
                let _ = tx.try_send(Ok(Frame::trailers(trailers)));
                Some(IncomingReqBody::Channel(rx))
            }
        }
        Ok(Err(e)) => {
            debug!(peer = %peer_addr, error = %e, "HTTP/3 request trailers read failed");
            recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
            send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
            None
        }
        Err(()) => {
            debug!(peer = %peer_addr, "HTTP/3 request trailers read timed out");
            recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
            send_stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
            None
        }
    }
}

async fn handle_h3_stream<S: RequestState>(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    ctx: Arc<H3ConnCtx>,
) {
    handle_h3_stream_inner::<S>(resolver, &ctx).await;
}

async fn handle_h3_stream_inner<S: RequestState>(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    ctx: &H3ConnCtx,
) {
    let peer_addr = ctx.peer_addr;
    let (req, stream) =
        match timeout_fast(ctx.header_read_timeout, resolver.resolve_request()).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                debug!(peer = %peer_addr, error = %e, "failed to resolve HTTP/3 request");
                return;
            }
            Err(()) => {
                debug!(peer = %peer_addr, "HTTP/3 request header read timed out");
                return;
            }
        };

    let (parts, ()) = req.into_parts();
    let (mut send_stream, mut recv_stream) = stream.split();

    // Enforce RFC 9114 §4.2 forbidden connection headers and strict Content-Length consistency.
    let declared_cl = match validate_h3_request_headers(&parts.headers) {
        Ok(cl) => cl,
        Err(reason) => {
            debug!(peer = %peer_addr, reason, "rejecting malformed HTTP/3 request");
            recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
            send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
            return;
        }
    };

    // Exempt only streaming gRPC requests (no fixed Content-Length) from per-chunk
    // `header_read_timeout`; fixed-length requests and post-DATA trailers remain bounded.
    let is_grpc_stream_req =
        crate::proxy::l7::is_grpc_content_type(&parts.headers) && declared_cl.is_none();
    let body_idle_timeout = ctx
        .header_read_timeout
        .min(crate::config::duration::MAX_SAFE_DURATION);
    const MAX_CONSECUTIVE_EMPTY_DATA_FRAMES: u8 = 4;
    let spawn_body_pump = |mut recv_stream: h3::server::RequestStream<
        <h3_quinn::BidiStream<Bytes> as h3::quic::BidiStream<Bytes>>::RecvStream,
        Bytes,
    >,
                           initial_received: u64| {
        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, String>>(16);
        tokio::spawn(async move {
            let mut received_bytes: u64 = initial_received;
            let mut empty_frames: u8 = 0;
            loop {
                let next_res = tokio::select! {
                    biased;
                    _ = tx.closed() => {
                        recv_stream.stop_sending(h3::error::Code::H3_NO_ERROR);
                        return;
                    }
                    res = async {
                        if is_grpc_stream_req {
                            // Long-lived gRPC client/bidi streams may pause longer than
                            // `header_read_timeout` between messages; rely on QUIC transport idle
                            // timeout and downstream cancellation (`tx.closed()`).
                            Ok(recv_stream.recv_data().await)
                        } else {
                            timeout_fast(body_idle_timeout, recv_stream.recv_data()).await
                        }
                    } => res,
                };
                match next_res {
                    Ok(Ok(Some(mut chunk))) => {
                        let bytes = chunk.copy_to_bytes(chunk.remaining());
                        if !bytes.is_empty() {
                            empty_frames = 0;
                            received_bytes = received_bytes.saturating_add(bytes.len() as u64);
                            if let Some(expected) = declared_cl {
                                if received_bytes > expected {
                                    recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                                    let _ = tx
                                        .send(Err(
                                            "HTTP/3 request body exceeded Content-Length".into()
                                        ))
                                        .await;
                                    return;
                                }
                            }
                            if tx.send(Ok(Frame::data(bytes))).await.is_err() {
                                recv_stream.stop_sending(h3::error::Code::H3_NO_ERROR);
                                return;
                            }
                        } else {
                            empty_frames = empty_frames.saturating_add(1);
                            if empty_frames > MAX_CONSECUTIVE_EMPTY_DATA_FRAMES {
                                recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                                let _ = tx
                                    .send(Err(
                                        "HTTP/3 too many consecutive empty DATA frames".into()
                                    ))
                                    .await;
                                return;
                            }
                        }
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(e)) => {
                        recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                        let _ = tx.send(Err(e.to_string())).await;
                        return;
                    }
                    Err(()) => {
                        recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                        let _ = tx
                            .send(Err("HTTP/3 request body read timed out".into()))
                            .await;
                        return;
                    }
                }
            }
            if let Some(expected) = declared_cl {
                if received_bytes != expected {
                    recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                    let _ = tx
                        .send(Err("HTTP/3 request body shorter than Content-Length".into()))
                        .await;
                    return;
                }
            }
            let trailer_res = tokio::select! {
                biased;
                _ = tx.closed() => {
                    recv_stream.stop_sending(h3::error::Code::H3_NO_ERROR);
                    return;
                }
                res = timeout_fast(body_idle_timeout, recv_stream.recv_trailers()) => res,
            };
            match trailer_res {
                Ok(Ok(Some(trailers))) => {
                    if let Err(reason) = validate_h3_request_trailers(&trailers) {
                        recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                        let _ = tx.send(Err(reason.into())).await;
                        return;
                    }
                    let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                }
                Ok(Ok(None)) => {}
                Ok(Err(e)) => {
                    recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                    let _ = tx.send(Err(e.to_string())).await;
                }
                Err(()) => {
                    recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                    let _ = tx
                        .send(Err("HTTP/3 request trailers read timed out".into()))
                        .await;
                }
            }
        });
        rx
    };

    // `load_full()` rather than holding an `arc_swap::Guard` across `.await`, so that multiplexed
    // HTTP/3 streams never exhaust `arc_swap`'s 8 per-thread fast debt slots.
    let state = S::KEEP_WHILE_READING.then(|| ctx.state_holder.load_full());
    const INLINE_H3_BODY_LIMIT: usize = 64 * 1024;
    let max_body_bytes = match &state {
        Some(state) => state.config.server.max_body_bytes,
        None => ctx.state_holder.load().config.server.max_body_bytes,
    };
    let inline_body_cap = INLINE_H3_BODY_LIMIT.min(max_body_bytes);

    let req_body = if should_probe_empty_body(&parts, declared_cl) {
        // Probe the receive stream inline using `timeout_fast` (zero timer-wheel / `clock_gettime`
        // overhead when FIN is already buffered, which is the common case for H3 GET/HEAD/OPTIONS)
        // before spawning a channel task so normal bodiless requests stay on
        // `IncomingReqBody::Buffered(Bytes::new())` (preserving `fast_http1`, retries, and clean
        // HTTP/1.1 framing), while still rejecting RFC 9114 §4.1.2 `Content-Length: 0` + DATA
        // violations and malformed trailers.
        let mut empty_frames: u8 = 0;
        let mut probe_deadline: Option<tokio::time::Instant> = None;
        let first_non_empty: Option<Bytes> = loop {
            let step_timeout = match probe_deadline {
                Some(dl) => match dl.checked_duration_since(tokio::time::Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => {
                        debug!(peer = %peer_addr, "HTTP/3 request body probe exceeded total deadline");
                        recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                        send_stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
                        return;
                    }
                },
                None => body_idle_timeout,
            };
            match timeout_fast(step_timeout, recv_stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    let bytes = chunk.copy_to_bytes(chunk.remaining());
                    if !bytes.is_empty() {
                        break Some(bytes);
                    }
                    empty_frames = empty_frames.saturating_add(1);
                    if empty_frames > MAX_CONSECUTIVE_EMPTY_DATA_FRAMES {
                        debug!(peer = %peer_addr, "rejecting HTTP/3 stream with excessive empty DATA frames");
                        recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                        send_stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
                        return;
                    }
                    probe_deadline.get_or_insert_with(|| {
                        crate::proxy::l7::upstream::deadline_after(
                            tokio::time::Instant::now(),
                            body_idle_timeout,
                        )
                    });
                }
                Ok(Ok(None)) => break None,
                Ok(Err(e)) => {
                    debug!(peer = %peer_addr, error = %e, "HTTP/3 request body read failed");
                    recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                    send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
                    return;
                }
                Err(()) => {
                    debug!(peer = %peer_addr, "HTTP/3 request body read timed out");
                    recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                    send_stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
                    return;
                }
            }
        };

        if let Some(first_bytes) = first_non_empty {
            if declared_cl == Some(0) {
                debug!(
                    peer = %peer_addr,
                    "rejecting HTTP/3 request with non-empty DATA and Content-Length: 0"
                );
                recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
                return;
            }
            let rx = spawn_body_pump(recv_stream, first_bytes.len() as u64);
            IncomingReqBody::PrefixedChannel(Box::new((first_bytes, rx)))
        } else {
            let Some(body) = finish_h3_inline_trailers(
                &mut recv_stream,
                &mut send_stream,
                peer_addr,
                Bytes::new(),
                probe_deadline,
                body_idle_timeout,
            )
            .await
            else {
                return;
            };
            body
        }
    } else if let Some(expected_cl) = declared_cl.filter(|&cl| {
        !is_grpc_stream_req
            && !parts.headers.contains_key(http::header::EXPECT)
            && cl > 0
            && cl <= inline_body_cap as u64
    }) {
        // Inline small-body fast path (`0 < Content-Length <= 64 KiB`): collect directly without
        // allocating an `mpsc::channel` or calling `tokio::spawn`, so small HTTP/3 POST/PUT/PATCH
        // requests stay on `IncomingReqBody::Buffered` (enabling `fast_http1` and avoiding per-req
        // task spawn + channel hop overhead) while preserving exact RFC 9114 Content-Length,
        // empty-DATA DoS cap, timeout, and trailer validation semantics.
        let expected = expected_cl as usize;
        let mut single: Option<Bytes> = None;
        let mut multi: Option<bytes::BytesMut> = None;
        let mut received: usize = 0;
        let mut empty_frames: u8 = 0;
        // Lazily arm a total deadline if the small body spans multiple chunks or empty frames so
        // a slowloris peer dribbling 1 byte per chunk cannot exceed `body_idle_timeout` total,
        // while keeping zero `Instant::now()` overhead on the common 1-chunk fast path.
        let mut inline_deadline: Option<tokio::time::Instant> = None;
        loop {
            let step_timeout = match inline_deadline {
                Some(dl) => match dl.checked_duration_since(tokio::time::Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => {
                        debug!(peer = %peer_addr, "HTTP/3 inline request body exceeded total deadline");
                        recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                        send_stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
                        return;
                    }
                },
                None => body_idle_timeout,
            };
            match timeout_fast(step_timeout, recv_stream.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    let bytes = chunk.copy_to_bytes(chunk.remaining());
                    if bytes.is_empty() {
                        empty_frames = empty_frames.saturating_add(1);
                        if empty_frames > MAX_CONSECUTIVE_EMPTY_DATA_FRAMES {
                            debug!(peer = %peer_addr, "rejecting HTTP/3 stream with excessive empty DATA frames");
                            recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                            send_stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
                            return;
                        }
                        inline_deadline.get_or_insert_with(|| {
                            crate::proxy::l7::upstream::deadline_after(
                                tokio::time::Instant::now(),
                                body_idle_timeout,
                            )
                        });
                        continue;
                    }
                    empty_frames = 0;
                    let Some(next_received) = received.checked_add(bytes.len()) else {
                        recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                        send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
                        return;
                    };
                    if next_received > expected {
                        debug!(peer = %peer_addr, "HTTP/3 request body exceeded Content-Length");
                        recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                        send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
                        return;
                    }
                    received = next_received;
                    if let Some(buf) = multi.as_mut() {
                        buf.extend_from_slice(&bytes);
                    } else if single.is_none() && received == expected {
                        // Zero-copy 1-chunk fast path (common case for small QUIC POSTs).
                        single = Some(bytes);
                    } else {
                        // Scale initial capacity with wire bytes actually received (capped at
                        // 4 KiB) so unauthenticated peers advertising `Content-Length: 65536` with
                        // 1-byte chunks cannot amplify pre-auth RAM allocation by 64,000x.
                        let prev_len = single.as_ref().map_or(0, Bytes::len);
                        let received_so_far = prev_len.saturating_add(bytes.len());
                        let init_cap = received_so_far
                            .saturating_mul(2)
                            .clamp(256, 4096)
                            .min(expected)
                            .max(received_so_far);
                        let mut buf = bytes::BytesMut::with_capacity(init_cap);
                        if let Some(prev) = single.take() {
                            buf.extend_from_slice(&prev);
                        }
                        buf.extend_from_slice(&bytes);
                        multi = Some(buf);
                        inline_deadline.get_or_insert_with(|| {
                            crate::proxy::l7::upstream::deadline_after(
                                tokio::time::Instant::now(),
                                body_idle_timeout,
                            )
                        });
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    debug!(peer = %peer_addr, error = %e, "HTTP/3 request body read failed");
                    recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
                    send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
                    return;
                }
                Err(()) => {
                    debug!(peer = %peer_addr, "HTTP/3 request body read timed out");
                    recv_stream.stop_sending(h3::error::Code::H3_REQUEST_INCOMPLETE);
                    send_stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
                    return;
                }
            }
        }
        if received != expected {
            debug!(peer = %peer_addr, "HTTP/3 request body shorter than Content-Length");
            recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
            send_stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
            return;
        }
        let body_bytes = match (single, multi) {
            (Some(b), _) => b,
            (None, Some(buf)) => buf.freeze(),
            (None, None) => Bytes::new(),
        };
        let Some(body) = finish_h3_inline_trailers(
            &mut recv_stream,
            &mut send_stream,
            peer_addr,
            body_bytes,
            inline_deadline,
            body_idle_timeout,
        )
        .await
        else {
            return;
        };
        body
    } else {
        let rx = spawn_body_pump(recv_stream, 0);
        IncomingReqBody::Channel(rx)
    };

    let state = state.unwrap_or_else(|| ctx.state_holder.load_full());
    let held = S::new(state, true, &parts.method, &parts.uri, &parts.headers);
    let state = held.state();
    let write_timeout = state.config.server.write_timeout;
    let idle_timeout = state.config.server.idle_timeout;
    let is_head = parts.method == http::Method::HEAD;

    let conn_ctx = crate::proxy::l7::RequestConnCtx {
        router: held.router(),
        peer_addr,
        peer_ip_header: &ctx.peer_ip_header,
        is_tls: true,
        is_h3: true,
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        negotiated_sni: ctx.negotiated_sni.as_deref(),
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        handshake_mtls_policy: ctx.handshake_mtls_policy,
        handshake_listener_mtls_policy: ctx.handshake_listener_mtls_policy,
        client_cert: ctx.client_cert.as_ref(),
        serve_ops: ctx.serve_ops,
        allow_l7_proxy_trust: true,
        ws_tracker: None,
        check_ws_upgrade: false,
    };
    let Ok(resp) = handle_h3_request(state, parts, req_body, &conn_ctx).await;
    drop(held);

    // Strip forbidden HTTP/1.1 hop-by-hop headers in-place to avoid allocating/cloning a HeaderMap.
    let (mut resp_parts, resp_body) = resp.into_parts();
    if resp_parts
        .headers
        .keys()
        .any(|name| H3_FORBIDDEN_RESPONSE_HEADERS.iter().any(|f| f == name))
    {
        for forbidden in &H3_FORBIDDEN_RESPONSE_HEADERS {
            resp_parts.headers.remove(forbidden);
        }
    }
    let head = Response::from_parts(resp_parts, ());

    // Fast path for buffered `Full` bodies and `HEAD` responses: poll immediately without
    // registering a Tokio timer wheel entry unless QUIC flow-control actually blocks.
    if is_head {
        if timeout_fast(write_timeout, async {
            if send_stream.send_response(head).await.is_ok() {
                let _ = send_stream.finish().await;
            }
        })
        .await
        .is_err()
        {
            debug!(peer = %peer_addr, "HTTP/3 HEAD response write timed out");
            send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        }
        return;
    }
    if let crate::proxy::l7::ProxyBody::Full(mut full) = resp_body {
        let data = match full.frame().await {
            Some(Ok(frame)) => frame.into_data().unwrap_or_default(),
            _ => Bytes::new(),
        };
        if timeout_fast(write_timeout, async {
            if send_stream.send_response(head).await.is_err() {
                return;
            }
            if !data.is_empty() && send_stream.send_data(data).await.is_err() {
                return;
            }
            let _ = send_stream.finish().await;
        })
        .await
        .is_err()
        {
            debug!(peer = %peer_addr, "HTTP/3 buffered response write timed out");
            send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        }
        return;
    }

    Box::pin(stream_h3_response(
        send_stream,
        head,
        resp_body,
        peer_addr,
        write_timeout,
        idle_timeout,
    ))
    .await;
}

#[cold]
async fn stream_h3_response(
    mut send_stream: h3::server::RequestStream<
        <h3_quinn::BidiStream<Bytes> as h3::quic::BidiStream<Bytes>>::SendStream,
        Bytes,
    >,
    head: Response<()>,
    mut resp_body: crate::proxy::l7::ProxyBody,
    peer_addr: SocketAddr,
    write_timeout: Duration,
    idle_timeout: Duration,
) {
    let is_long_lived_stream = crate::proxy::l7::is_grpc_content_type(head.headers())
        || head
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                let t = ct.trim();
                t.len() >= 17 && t[..17].eq_ignore_ascii_case("text/event-stream")
            });
    let upstream_stream_idle = if is_long_lived_stream {
        None
    } else {
        Some(
            idle_timeout
                .max(write_timeout)
                .min(crate::config::duration::MAX_SAFE_DURATION),
        )
    };

    match timeout_fast(write_timeout, send_stream.send_response(head)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            debug!(peer = %peer_addr, error = %e, "failed to send HTTP/3 response headers");
            return;
        }
        Err(()) => {
            debug!(peer = %peer_addr, "HTTP/3 response header write timed out");
            send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return;
        }
    }

    loop {
        let next_frame = if let Some(idle_dur) = upstream_stream_idle {
            match timeout_fast(idle_dur, resp_body.frame()).await {
                Ok(opt) => opt,
                Err(()) => {
                    debug!(peer = %peer_addr, "HTTP/3 upstream response body read idle timeout");
                    send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                    return;
                }
            }
        } else {
            resp_body.frame().await
        };
        let Some(frame_res) = next_frame else {
            break;
        };
        match frame_res {
            Ok(frame) => match frame.into_data() {
                Ok(data) => {
                    if !data.is_empty() {
                        match timeout_fast(write_timeout, send_stream.send_data(data)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => {
                                debug!(peer = %peer_addr, error = %e, "HTTP/3 send_data failed");
                                return;
                            }
                            Err(()) => {
                                debug!(peer = %peer_addr, "HTTP/3 send_data timed out");
                                send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                                return;
                            }
                        }
                    }
                }
                Err(frame) => {
                    if let Ok(mut trailers) = frame.into_trailers() {
                        for forbidden in &H3_FORBIDDEN_TRAILER_HEADERS {
                            trailers.remove(forbidden);
                        }
                        if !trailers.is_empty() {
                            match timeout_fast(write_timeout, send_stream.send_trailers(trailers))
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    debug!(peer = %peer_addr, error = %e, "HTTP/3 send_trailers failed");
                                    send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                                    return;
                                }
                                Err(()) => {
                                    debug!(peer = %peer_addr, "HTTP/3 send_trailers timed out");
                                    send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                                    return;
                                }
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

    if timeout_fast(write_timeout, send_stream.finish())
        .await
        .is_err()
    {
        send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn validate_h3_request_trailers_allows_grpc_and_rejects_forbidden_headers() {
        let mut valid = http::HeaderMap::new();
        valid.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("0"),
        );
        valid.insert(
            HeaderName::from_static("grpc-message"),
            HeaderValue::from_static("ok"),
        );
        assert!(validate_h3_request_trailers(&valid).is_ok());

        for forbidden in &H3_FORBIDDEN_TRAILER_HEADERS {
            let mut bad = valid.clone();
            bad.insert(forbidden.clone(), HeaderValue::from_static("1"));
            assert!(
                validate_h3_request_trailers(&bad).is_err(),
                "expected forbidden trailer '{forbidden}' to be rejected"
            );
        }
    }
}
