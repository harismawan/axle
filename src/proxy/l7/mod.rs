pub mod aggregate;
mod body;
pub(crate) mod byte_range;
mod cache_flow;
pub mod client;
pub(crate) mod fast_http1;
pub(crate) mod fast_http2;
mod headers;
mod mirror;
mod ops;
#[cfg(feature = "pangolin")]
mod pangolin_chain;
pub mod passthrough;
mod state;
pub mod static_files;
pub(crate) mod upstream;
mod ws;

use self::body::read_incoming_body_bounded;
pub use self::body::{full_body, IncomingReqBody, PrefixedIncomingStream, ProxyBody};
pub use self::cache_flow::is_response_cacheable;
use self::cache_flow::*;
pub use self::headers::ip_to_header_value;
use self::headers::{
    build_forwarding_headers, extract_request_host, extract_trusted_xf_host,
    extract_validated_request_host, generate_request_id_header, json_response, os_random_u64,
    rate_limit_response, resolve_effective_scheme,
};
pub(crate) use self::headers::{error_json, is_grpc_content_type, otel_normalized_method};
use self::mirror::{counted_body, spawn_mirror_request};
pub use self::ops::handle_admin_request;
#[cfg(feature = "pangolin")]
pub use self::ops::handle_traefik_api_request;
#[cfg(feature = "pangolin")]
use self::ops::ping_response;
use self::ops::try_serve_operational;
#[cfg(feature = "pangolin")]
pub(crate) use self::pangolin_chain::detect_basic_content_type;
pub use self::state::GatewayState;
#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub use self::state::HostTlsTable;
#[cfg(feature = "k8s")]
pub(crate) use self::state::OwnRoute;
pub(crate) use self::state::RequestState;

use crate::config::compiled::{
    validate_request_path_with_options, validate_route_param, ClientReplaced, CompiledBackend,
    CompiledEndpoint, EndpointSplit, HeaderFilter, SplitPart,
};
use crate::config::OutputEncoding;
use crate::metrics::Metrics;
use crate::middleware::auth::{AuthError, ClientCertIdentity};
use crate::middleware::cache::{CacheLookup, InFlightLeader};
use crate::middleware::rate_limit::{EffectiveRateLimiter, IdentityBucketKey};
#[cfg(feature = "pangolin")]
use crate::middleware::traefik_http::grpc_web::{self, GrpcWebCors};
#[cfg(any(feature = "k8s", feature = "pangolin"))]
use crate::net::tls::PerHostTlsConfig;
use crate::proxy::l7::aggregate::execute_aggregate;
use crate::proxy::l7::client::UpstreamClient;
use crate::proxy::l7::passthrough::{
    execute_passthrough, execute_passthrough_backend, is_h2_websocket_connect,
    is_websocket_upgrade, PassthroughBody, PassthroughOpts, PassthroughReqBody, WsTunnelTracker,
    WsUpgradeMode,
};
use crate::proxy::l7::upstream::{UpstreamRequestCtx, UpstreamRuntime};
use crate::regex_engine::RegexBudget;
use crate::router::{RouteMatch, Router, RoutingLimit};
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCESS_CONTROL_REQUEST_METHOD, ALLOW, ALT_SVC,
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, EXPECT, IF_RANGE, LOCATION, ORIGIN, RANGE,
    WWW_AUTHENTICATE,
};
use http::{Method, Request, Response, StatusCode};
#[cfg(feature = "pangolin")]
use hyper::body::Body;
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use smallvec::SmallVec;
use std::cell::Cell;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, Instrument};
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Maximum incoming request body size pre-buffered for small `no-op` retries (64 KiB).
const MAX_RETRY_BODY_BYTES: usize = 64 * 1024;

/// Parsed RFC 9111 response caching policy extracted from upstream/gateway HTTP headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UpstreamCachePolicy {
    pub cacheable: bool,
    /// Remaining freshness lifetime after subtracting incoming `Age` (derived from `s-maxage`
    /// with precedence over `max-age`). `None` means upstream did not specify a freshness cap.
    pub max_age: Option<Duration>,
    /// Upstream `Age` header value in whole seconds (RFC 9111 §5.1).
    pub initial_age_secs: u64,
    /// RFC 9111 §3.5: response explicitly authorizes shared caching for requests carrying
    /// `Authorization` (`Cache-Control: public`, `s-maxage`, or `must-revalidate` with explicit
    /// freshness lifetime).
    pub allow_shared_with_auth: bool,
    /// RFC 9111 §5.2.2.2 / §5.2.2.8 / §5.2.2.10: `must-revalidate`, `proxy-revalidate`, or
    /// `s-maxage` forbids serving stale entries via `stale-while-revalidate`.
    pub must_revalidate: bool,
}

impl UpstreamCachePolicy {
    #[inline]
    pub(crate) const fn uncacheable() -> Self {
        Self {
            cacheable: false,
            max_age: None,
            initial_age_secs: 0,
            allow_shared_with_auth: false,
            must_revalidate: false,
        }
    }

    /// Combine policies across multiple aggregated upstream backends (most conservative wins).
    #[inline]
    pub(crate) fn merge(self, other: Self) -> Self {
        if !self.cacheable || !other.cacheable {
            return Self::uncacheable();
        }
        let max_age = match (self.max_age, other.max_age) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Self {
            cacheable: true,
            max_age,
            initial_age_secs: self.initial_age_secs.max(other.initial_age_secs),
            allow_shared_with_auth: self.allow_shared_with_auth && other.allow_shared_with_auth,
            must_revalidate: self.must_revalidate || other.must_revalidate,
        }
    }

    /// Combine upstream policy with post-`apply_response_headers` gateway response headers.
    /// Either layer may forbid caching, shorten TTL, or demand revalidation (`must_revalidate`).
    /// For RFC 9111 §3.5 `allow_shared_with_auth`, upstream origin authorization is ALWAYS required
    /// (gateway `set_response_headers` can never widen an un-opted-in upstream response), and if
    /// the final headers carry an explicit `Cache-Control`, both layers must permit it.
    #[inline]
    fn combine_with_final_headers(self, final_hdrs: Self, final_has_cache_control: bool) -> Self {
        if !self.cacheable || !final_hdrs.cacheable {
            return Self::uncacheable();
        }
        let max_age = match (self.max_age, final_hdrs.max_age) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let allow_shared_with_auth = if final_has_cache_control {
            self.allow_shared_with_auth && final_hdrs.allow_shared_with_auth
        } else {
            self.allow_shared_with_auth
        };
        Self {
            cacheable: true,
            max_age,
            initial_age_secs: self.initial_age_secs.max(final_hdrs.initial_age_secs),
            allow_shared_with_auth,
            must_revalidate: self.must_revalidate || final_hdrs.must_revalidate,
        }
    }
}

/// Hard per-request cap for mirroring request bodies so large uploads stream straight to the
/// primary backend without RAM amplification across concurrent background shadow tasks.
const MAX_MIRROR_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
/// Max mirror response bytes drained to keep HTTP/1.1 keep-alive connections reusable.
const MAX_MIRROR_DRAIN_BYTES: usize = 64 * 1024; // 64 KiB

/// RAII guard ensuring `in_flight` is always decremented even if a client disconnects mid-request
/// and hyper drops the service future before `finish_request` runs.
struct InFlightGuard<'a>(Option<&'a Metrics>);

impl Drop for InFlightGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(m) = self.0 {
            m.dec_in_flight();
        }
    }
}

/// Connection-level metadata shared across all L7 request entry points (`server.rs`, `http3.rs`).
#[derive(Clone, Copy)]
pub struct RequestConnCtx<'a> {
    /// The routes to match the request against, usually those of the state it is handled with.
    pub router: &'a Router,
    pub peer_addr: SocketAddr,
    pub peer_ip_header: &'a HeaderValue,
    pub is_tls: bool,
    pub is_h3: bool,
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    pub negotiated_sni: Option<&'a str>,
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    pub handshake_mtls_policy: u64,
    pub handshake_listener_mtls_policy: u64,
    pub client_cert: Option<&'a ClientCertIdentity>,
    pub serve_ops: bool,
    pub allow_l7_proxy_trust: bool,
    pub ws_tracker: Option<&'a WsTunnelTracker>,
    pub check_ws_upgrade: bool,
}

/// Borrowed per-request dispatch metadata passed by `&` into `dispatch_request` and
/// `cache_flow` so async state machines store a single pointer instead of 12+ fields.
#[derive(Clone, Copy)]
pub(super) struct RequestDispatchCtx<'a> {
    router: &'a Router,
    pub peer_ip: IpAddr,
    pub peer_ip_header: &'a HeaderValue,
    pub client_ip: IpAddr,
    pub is_l7_trusted: bool,
    pub validated_host: Option<&'a str>,
    pub is_tls: bool,
    pub client_cert: Option<&'a ClientCertIdentity>,
    pub ws_mode: WsUpgradeMode,
    pub ws_tracker: Option<&'a WsTunnelTracker>,
    pub req_id_header: &'a HeaderName,
    pub request_id_val: &'a HeaderValue,
    pub req_start: Option<Instant>,
    /// Records upstream retries for the Traefik access log (`None` when that log is off).
    pub retry_counter: Option<&'a AtomicU32>,
    pub tracing_enabled: bool,
}

/// RAII guard ensuring client-aborted requests (when hyper drops the service future before a
/// response is produced) still emit a `499` entry in access logs and metrics with the matched
/// route metadata. Zero overhead when `start.is_none()` (all metrics and access logs disabled).
struct RequestFinishGuard<'a> {
    state: &'a GatewayState,
    start: Option<Instant>,
    endpoint: Option<&'a CompiledEndpoint>,
    #[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
    peer_addr: SocketAddr,
    client_ip: IpAddr,
    #[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
    is_tls: bool,
    parts: &'a http::request::Parts,
    request_id: &'a HeaderValue,
    #[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
    retry_counter: Option<&'a AtomicU32>,
    finished: bool,
}

impl<'a> RequestFinishGuard<'a> {
    #[inline]
    fn new(
        state: &'a GatewayState,
        start: Option<Instant>,
        peer_addr: SocketAddr,
        client_ip: IpAddr,
        is_tls: bool,
        parts: &'a http::request::Parts,
        request_id: &'a HeaderValue,
    ) -> Self {
        Self {
            state,
            start,
            endpoint: None,
            peer_addr,
            client_ip,
            is_tls,
            parts,
            request_id,
            retry_counter: None,
            finished: false,
        }
    }

    #[inline]
    fn abort_endpoint_slot(&mut self) -> Option<&mut Option<&'a CompiledEndpoint>> {
        self.start.is_some().then_some(&mut self.endpoint)
    }

    #[inline]
    fn finish_early(
        &mut self,
        mut resp: Response<ProxyBody>,
        ep: Option<&CompiledEndpoint>,
    ) -> Response<ProxyBody> {
        self.finished = true;
        let req_id_header = &self.state.config.request_id_header;
        if !resp.headers().contains_key(req_id_header) {
            let _ = resp
                .headers_mut()
                .try_insert(req_id_header.clone(), self.request_id.clone());
        }
        finish_request(self, resp.status().as_u16(), resp.headers(), ep);
        resp
    }

    #[inline]
    fn finish(
        mut self,
        status: u16,
        resp_headers: &HeaderMap,
        endpoint: Option<&CompiledEndpoint>,
    ) {
        self.finished = true;
        finish_request(&self, status, resp_headers, endpoint);
    }
}

impl Drop for RequestFinishGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if !self.finished && self.start.is_some() {
            drop_finish_aborted(self);
        }
    }
}

#[cold]
#[inline(never)]
fn drop_finish_aborted(g: &RequestFinishGuard<'_>) {
    static EMPTY_HEADERS: std::sync::OnceLock<HeaderMap> = std::sync::OnceLock::new();
    let empty = EMPTY_HEADERS.get_or_init(HeaderMap::new);
    finish_request(g, 499, empty, g.endpoint);
}

thread_local! {
    static THREAD_RNG: Cell<u64> = {
        let seed = os_random_u64();
        Cell::new(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    };
}

/// Zero-alloc, zero-syscall thread-local xorshift64 PRNG for retry backoff jitter.
#[inline]
fn fast_rand_u64() -> u64 {
    THREAD_RNG.with(|cell| {
        let mut x = cell.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        cell.set(x);
        x
    })
}

/// Exponential backoff with equal jitter in `[exp / 2, exp]` to prevent synchronized retry storms.
#[inline]
pub(crate) fn jittered_retry_delay(base: Duration, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(5);
    let exp = base.saturating_mul(1u32 << shift);
    let exp_us = exp.as_micros().min(u64::MAX as u128) as u64;
    if exp_us <= 1 {
        return exp;
    }
    let half = exp_us / 2;
    let span = (exp_us - half) + 1;
    let jittered_us = half + (fast_rand_u64() % span);
    Duration::from_micros(jittered_us)
}

/// Return `Some(delay)` if a retry for `next_attempt` fits before `endpoint_deadline`,
/// or `None` if the deadline is already reached or cannot accommodate the backoff delay.
#[inline]
pub(crate) fn retry_delay_within_deadline(
    retry_backoff: Duration,
    next_attempt: u32,
    endpoint_deadline: tokio::time::Instant,
) -> Option<Duration> {
    let now = tokio::time::Instant::now();
    if now >= endpoint_deadline {
        return None;
    }
    if retry_backoff.is_zero() {
        Some(Duration::ZERO)
    } else {
        let delay = jittered_retry_delay(retry_backoff, next_attempt);
        if delay >= endpoint_deadline.saturating_duration_since(now) {
            None
        } else {
            Some(delay)
        }
    }
}

/// Request entry point for HTTP/1.1 & HTTP/2 connections carrying peer address, TLS/mTLS
/// handshake state, and optional WebSocket upgrade tracking.
pub async fn handle_request(
    state: &GatewayState,
    mut req: Request<Incoming>,
    conn: &RequestConnCtx<'_>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    // Capture WebSocket upgrade handle on HTTP/1.1 GET upgrades (RFC 6455) OR HTTP/2 Extended
    // CONNECT with `:protocol = websocket` (RFC 8441).
    let (client_upgrade, ws_mode) = if conn.check_ws_upgrade {
        if req.method() == Method::GET
            && req.version() == http::Version::HTTP_11
            && is_websocket_upgrade(req.headers())
        {
            (Some(hyper::upgrade::on(&mut req)), WsUpgradeMode::Http1)
        } else if is_h2_websocket_connect(req.method(), req.version(), req.extensions()) {
            (
                Some(hyper::upgrade::on(&mut req)),
                WsUpgradeMode::Http2Connect,
            )
        } else {
            (None, WsUpgradeMode::None)
        }
    } else {
        (None, WsUpgradeMode::None)
    };

    let (parts, body) = req.into_parts();
    handle_request_parts(
        state,
        parts,
        IncomingReqBody::Incoming(body),
        conn,
        (client_upgrade, ws_mode),
    )
    .await
}

/// Request entry point for HTTP/3 (QUIC) streams. Shares the exact same L7 routing, auth,
/// middleware, passthrough, aggregation, caching, and metrics pipeline as HTTP/1.1 & HTTP/2.
pub async fn handle_h3_request(
    state: &GatewayState,
    parts: http::request::Parts,
    body: IncomingReqBody,
    conn: &RequestConnCtx<'_>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    handle_request_parts(state, parts, body, conn, (None, WsUpgradeMode::None)).await
}

async fn handle_request_parts(
    state: &GatewayState,
    parts: http::request::Parts,
    body: IncomingReqBody,
    conn: &RequestConnCtx<'_>,
    ws: (Option<OnUpgrade>, WsUpgradeMode),
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    let (client_upgrade, ws_mode) = ws;
    let router = conn.router;
    let peer_addr = conn.peer_addr;
    let is_tls = conn.is_tls;
    let metrics_enabled = state.config.server.metrics_enabled;
    #[cfg(feature = "pangolin")]
    let has_pangolin_log = state.pangolin_access_log.is_some();
    #[cfg(not(feature = "pangolin"))]
    let has_pangolin_log = false;
    #[cfg(feature = "pangolin")]
    let has_traefik_metrics = state.metrics.has_traefik_metrics();
    #[cfg(not(feature = "pangolin"))]
    let has_traefik_metrics = false;
    let start = if metrics_enabled
        || has_traefik_metrics
        || state.config.any_access_log
        || has_pangolin_log
    {
        Some(Instant::now())
    } else {
        None
    };

    // Built-in operational endpoints are served on the public listener only when no dedicated
    // admin listener was started, never over plain HTTP when required listener mTLS is active,
    // and never over stale/CRL-revoked or SNI-mismatched TLS connections whose handshake policy
    // hash no longer matches the live listener or per-host TLS policy (they fall through to the
    // 400/421 guards below). Short-circuit on `/__` so normal traffic pays zero extra overhead.
    if conn.serve_ops
        && parts.uri.path().starts_with("/__")
        && (is_tls || !state.config.active_mtls_required)
        && (!is_tls
            || state.config.listener_mtls_policy_hash == conn.handshake_listener_mtls_policy)
    {
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        let per_host_ok = !is_tls
            || state.per_host_tls.as_ref().is_none_or(|table| {
                let is_met = table.ask(false, |ph| {
                    !ph.has_mtls_hosts()
                        || extract_validated_request_host(&parts)
                            .ok()
                            .is_some_and(|vh| {
                                ph.verify_host_policy(
                                    conn.negotiated_sni,
                                    vh,
                                    conn.handshake_mtls_policy,
                                )
                            })
                });
                is_met != Some(false)
            });
        #[cfg(not(any(feature = "k8s", feature = "pangolin")))]
        let per_host_ok = true;

        if per_host_ok {
            if let Some(resp) = try_serve_operational(state, &parts.method, parts.uri.path()) {
                return Ok(resp);
            }
        }
    }

    // Opt-in Traefik-compatible `GET`/`HEAD /ping` on plain-HTTP listener (`--ping-on-web`)
    // intercepted before route dispatch and HTTPS redirects so it never leaks to upstream.
    #[cfg(feature = "pangolin")]
    if !is_tls
        && state.ping_on_web
        && parts.uri.path() == "/ping"
        && (parts.method == Method::GET || parts.method == Method::HEAD)
    {
        return Ok(ping_response(state, parts.method == Method::HEAD));
    }

    let _in_flight_guard = if metrics_enabled {
        state.metrics.inc_request_start();
        InFlightGuard(Some(&state.metrics))
    } else {
        InFlightGuard(None)
    };

    // Resolve real client IP honoring trusted_proxies (disabled on PROXY protocol LOCAL/UNKNOWN)
    let peer_ip = peer_addr.ip().to_canonical();
    let is_l7_trusted =
        conn.allow_l7_proxy_trust && state.config.trusted_proxies.is_trusted(peer_ip);
    let client_ip = if is_l7_trusted {
        state
            .config
            .trusted_proxies
            .resolve_client_ip(peer_ip, &parts.headers)
    } else {
        peer_ip
    };

    // Extract or generate correlation Request ID
    let req_id_header = &state.config.request_id_header;
    let request_id_val = match parts.headers.get(req_id_header) {
        Some(existing) => existing.clone(),
        None => generate_request_id_header(),
    };

    let path = parts.uri.path();

    // When plain HTTP arrives while HTTPS redirect or required listener mTLS is active, validate
    // the full request path before evaluating exclude_paths so traversal payloads like
    // `/.well-known/acme-challenge/../../secret` or `OPTIONS *` cannot bypass redirects or mTLS.
    let listener_mtls_required = state.config.active_mtls_required;

    let https_redirect_cfg = if !is_tls {
        state.config.https_redirect.as_ref()
    } else {
        None
    };

    let retry_count = AtomicU32::new(0);
    let retry_counter = has_pangolin_log.then_some(&retry_count);
    let mut finish_guard = RequestFinishGuard::new(
        state,
        start,
        peer_addr,
        client_ip,
        is_tls,
        &parts,
        &request_id_val,
    );
    finish_guard.retry_counter = retry_counter;

    #[cfg(feature = "pangolin")]
    let allow_encoded_slash = state.config.allow_encoded_slash;
    #[cfg(not(feature = "pangolin"))]
    let allow_encoded_slash = false;

    if (!is_tls && (https_redirect_cfg.is_some() || listener_mtls_required))
        && validate_request_path_with_options(path, allow_encoded_slash).is_err()
    {
        return Ok(finish_guard.finish_early(
            error_json(StatusCode::BAD_REQUEST, "invalid request path"),
            None,
        ));
    }

    // Always validate Host / :authority upfront (RFC 9112 §3.2 / RFC 9113 §8.3.1) BEFORE serving
    // ACME HTTP-01 challenges or redirects, so malformed/duplicate hosts always return 400.
    let validated_host = match extract_validated_request_host(&parts) {
        Ok(h) => h,
        Err(msg) => {
            return Ok(finish_guard.finish_early(error_json(StatusCode::BAD_REQUEST, msg), None));
        }
    };

    // Enforce standalone listener mTLS policy consistency across live SIGHUP rotations (CRL
    // revocations, CA rotations, or `optional` -> `required` upgrades): force persistent
    // HTTP/1.1, HTTP/2, and HTTP/3 sessions to re-handshake with `421 Misdirected Request`.
    // Must execute BEFORE ACME HTTP-01 over HTTPS so stale/mismatched TLS sessions never bypass mTLS.
    if is_tls && state.config.listener_mtls_policy_hash != conn.handshake_listener_mtls_policy {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        state.metrics.record_tls_policy_rejection();
        let mut resp = error_json(
            StatusCode::MISDIRECTED_REQUEST,
            "TLS client certificate policy changed; please reconnect",
        );
        if parts.version <= http::Version::HTTP_11 {
            resp.headers_mut()
                .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        }
        return Ok(finish_guard.finish_early(resp, None));
    }

    // Enforce per-host mTLS SNI/Host binding and live CA policy match: reject TLS connection
    // coalescing, domain fronting, or stale keep-alive connections across live CA rotations (RFC 9110 §15.5.22).
    #[cfg(any(feature = "k8s", feature = "pangolin"))]
    if is_tls {
        if let Some(table) = &state.per_host_tls {
            let is_met = table.ask(false, |ph| {
                !ph.has_mtls_hosts()
                    || ph.verify_host_policy(
                        conn.negotiated_sni,
                        validated_host,
                        conn.handshake_mtls_policy,
                    )
            });
            if is_met == Some(false) {
                state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                state.metrics.record_tls_policy_rejection();
                let mut resp = error_json(
                    StatusCode::MISDIRECTED_REQUEST,
                    "TLS SNI or mTLS policy does not match Host header",
                );
                if parts.version <= http::Version::HTTP_11 {
                    resp.headers_mut()
                        .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                }
                return Ok(finish_guard.finish_early(resp, None));
            }
        }
    }

    // Serve active ACME HTTP-01 challenge responses on both HTTP and HTTPS before redirects or
    // routing, bound to the validated request Host and strict RFC 8555 token syntax. Supporting
    // HTTPS as well handles RFC 8555 §8.3 HTTP->HTTPS redirects and CDNs (e.g. Cloudflare SSL
    // Full) that forward `/.well-known/acme-challenge/*` to origin port 443.
    #[cfg(feature = "pangolin")]
    if parts.method == Method::GET || parts.method == Method::HEAD {
        if let Some(store) = &state.acme_challenges {
            if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
                if crate::acme::challenge::is_valid_acme_token_syntax(token) {
                    let key_auth_opt = validated_host.and_then(|raw_host| {
                        crate::router::with_normalized_host(raw_host, |norm| {
                            store.get_for_domain(norm, token)
                        })
                    });
                    if let Some(key_auth) = key_auth_opt {
                        let content_len = key_auth.len();
                        let body = if parts.method == Method::HEAD {
                            Bytes::new()
                        } else {
                            Bytes::from(key_auth)
                        };
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"))
                            .header(
                                "x-content-type-options",
                                HeaderValue::from_static("nosniff"),
                            )
                            .header(CONTENT_LENGTH, HeaderValue::from(content_len))
                            .body(full_body(body))
                            .unwrap();
                        return Ok(finish_guard.finish_early(resp, None));
                    }
                }
            }
        }
    }

    let https_redirect = https_redirect_cfg.filter(|hr| hr.should_redirect(path));

    // Validate request paths before Traefik rule matching so dot-segment traversal (`/public/../admin`),
    // repeated slashes (`//admin`), backslashes, and non-'/' paths (`OPTIONS *`) cannot bypass
    // `PathPrefix` / `Path` rules or Badger auth and reach upstream path normalization.
    #[cfg(feature = "pangolin")]
    if router.has_traefik_routes() {
        if let Err(msg) = validate_request_path_with_options(path, allow_encoded_slash) {
            return Ok(finish_guard.finish_early(error_json(StatusCode::BAD_REQUEST, msg), None));
        }
    }

    if let Some(hr) = https_redirect {
        // Apply global pre-auth rate limit to HTTP->HTTPS redirects to prevent unthrottled floods
        if let Some(rl) = &state.config.global_rate_limit {
            if let Some(resp) =
                enforce_pre_auth_rate_limit(rl, client_ip, &parts.headers, &state.metrics, None)
                    .await
            {
                return Ok(finish_guard.finish_early(resp, None));
            }
        }

        // Prevent open redirects when all configured routes are host-scoped: only redirect known hosts
        if router.has_host_routes() && !router.has_unscoped_routes() {
            let known_host = match validated_host.map(|h| router.host_is_configured(h)) {
                Some(Ok(known)) => known,
                Some(Err(limit)) => {
                    return Ok(finish_guard.finish_early(routing_limit_response(limit), None));
                }
                None => false,
            };
            if !known_host {
                return Ok(finish_guard.finish_early(
                    error_json(StatusCode::NOT_FOUND, "endpoint not found"),
                    None,
                ));
            }
        }

        let Some(location) =
            validated_host.and_then(|h| hr.build_location(h, path, parts.uri.query()))
        else {
            return Ok(finish_guard.finish_early(
                error_json(StatusCode::BAD_REQUEST, "missing or invalid Host header"),
                None,
            ));
        };
        let resp = Response::builder()
            .status(hr.status)
            .header(LOCATION, location)
            .body(full_body(Bytes::new()))
            .unwrap();
        return Ok(finish_guard.finish_early(resp, None));
    }

    // Hard defense-in-depth guard: if listener mTLS is `required`, never allow non-redirected
    // plain-HTTP requests through except validated ACME HTTP-01 challenge paths.
    if !is_tls && listener_mtls_required && !path.starts_with("/.well-known/acme-challenge/") {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return Ok(finish_guard.finish_early(
            error_json(StatusCode::FORBIDDEN, "client TLS certificate required"),
            None,
        ));
    }

    // Handle CORS preflight honoring per-endpoint CORS & rate_limit overrides (including `cors.disabled: true`).
    // Only intercept OPTIONS requests carrying an `Origin` header (and either `Access-Control-Request-Method`
    // or no explicit OPTIONS endpoint), so non-CORS OPTIONS requests route normally.
    let regex_budget = RegexBudget::default();
    if parts.method == Method::OPTIONS && parts.headers.contains_key(ORIGIN) {
        let req_host = if router.has_host_routes() {
            validated_host
        } else {
            None
        };
        let req_method = parts
            .headers
            .get(ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Method::from_bytes(s.as_bytes()).ok());
        #[cfg(feature = "pangolin")]
        let has_traefik = router.has_traefik_routes();
        #[cfg(not(feature = "pangolin"))]
        let has_traefik = false;

        let is_browser_preflight = req_method.is_some()
            || (!has_traefik
                && router
                    .find_for_request(
                        is_tls,
                        req_host,
                        &Method::OPTIONS,
                        path,
                        &parts.headers,
                        parts.uri.query(),
                    )
                    .is_none());
        if is_browser_preflight {
            let preflight_ep = {
                #[cfg(feature = "pangolin")]
                if has_traefik {
                    let query = crate::router::TraefikRouteQuery {
                        is_tls,
                        host: req_host,
                        method: req_method.as_ref().unwrap_or(&Method::OPTIONS),
                        path,
                        headers: &parts.headers,
                        query: parts.uri.query(),
                        client_ip,
                    };
                    match router.find_traefik_route(&query, &regex_budget) {
                        Ok(found) => found.map(|m| m.endpoint),
                        Err(limit) => {
                            let resp =
                                reject_unroutable(state, client_ip, &parts.headers, limit).await;
                            return Ok(finish_guard.finish_early(resp, None));
                        }
                    }
                } else {
                    router.find_for_preflight_protocol(is_tls, req_host, path, req_method.as_ref())
                }
                #[cfg(not(feature = "pangolin"))]
                router.find_for_preflight_protocol(is_tls, req_host, path, req_method.as_ref())
            };
            #[cfg(feature = "pangolin")]
            if let Some((ep, policy)) = preflight_ep.and_then(|ep| {
                if ep.static_status.is_some() {
                    return None;
                }
                let policy = ep.pangolin.as_deref()?.grpc_web_cors.as_ref()?;
                // An origin only the `headers` middleware allows is left to that policy.
                (GrpcWebCors::is_preflight(&parts.headers)
                    && (ep.cors.is_none() || policy.allows(&parts.headers)))
                .then_some((ep, policy))
            }) {
                let limited = match &ep.rate_limit {
                    Some(rl) => {
                        enforce_pre_auth_rate_limit(
                            rl,
                            client_ip,
                            &parts.headers,
                            &state.metrics,
                            None,
                        )
                        .await
                    }
                    None => None,
                };
                let mut resp = limited.unwrap_or_else(|| {
                    let mut resp = Response::new(full_body(Bytes::new()));
                    *resp.status_mut() = StatusCode::NO_CONTENT;
                    resp
                });
                policy.apply(&parts.headers, resp.headers_mut(), true);
                return Ok(finish_guard.finish_early(resp, Some(ep.as_ref())));
            }
            // The default backend of a control plane has settings of its own.
            let default_ep = match preflight_ep {
                Some(_) => None,
                None => router.default_backend_for(is_tls, req_host),
            };
            let effective_cors = match preflight_ep.or(default_ep) {
                Some(ep) if ep.static_status.is_some() => None,
                Some(ep) => ep.cors.as_ref(),
                None => state.config.cors.as_ref(),
            };
            if let Some(cors) = effective_cors {
                // Enforce effective rate limit on preflight requests to prevent unthrottled OPTIONS floods
                let effective_rl = match preflight_ep.or(default_ep) {
                    Some(ep) => ep.rate_limit.as_ref(),
                    None => state.config.global_rate_limit.as_ref(),
                };
                if let Some(rl) = effective_rl {
                    if let Some(mut resp) = enforce_pre_auth_rate_limit(
                        rl,
                        client_ip,
                        &parts.headers,
                        &state.metrics,
                        None,
                    )
                    .await
                    {
                        cors.apply_headers(&parts.headers, resp.headers_mut(), false);
                        return Ok(finish_guard.finish_early(resp, preflight_ep.map(Arc::as_ref)));
                    }
                }

                let mut resp = Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(full_body(Bytes::new()))
                    .unwrap();
                cors.apply_headers(&parts.headers, resp.headers_mut(), true);
                return Ok(finish_guard.finish_early(resp, preflight_ep.map(Arc::as_ref)));
            }
        }
    }

    let dispatch_ctx = RequestDispatchCtx {
        router,
        peer_ip,
        peer_ip_header: conn.peer_ip_header,
        client_ip,
        is_l7_trusted,
        validated_host,
        is_tls,
        client_cert: conn.client_cert,
        ws_mode,
        ws_tracker: conn.ws_tracker,
        req_id_header,
        request_id_val: &request_id_val,
        req_start: start,
        retry_counter,
        tracing_enabled: state.config.tracing_enabled,
    };

    let (mut resp, matched_ep) = if state.config.tracing_enabled {
        // Resolve route once when tracing is enabled and pass into dispatch_request (no double lookup).
        let req_host = if router.has_host_routes() {
            validated_host
        } else {
            None
        };
        let is_h2_websocket = ws_mode == WsUpgradeMode::Http2Connect;
        let routing_method = ws::routing_method(&parts.method, is_h2_websocket);
        let pre_matched = {
            #[cfg(feature = "pangolin")]
            if router.has_traefik_routes() {
                router.find_traefik_route(
                    &crate::router::TraefikRouteQuery {
                        is_tls,
                        host: req_host,
                        method: routing_method,
                        path,
                        headers: &parts.headers,
                        query: parts.uri.query(),
                        client_ip,
                    },
                    &regex_budget,
                )
            } else {
                Ok(router.find_for_request(
                    is_tls,
                    req_host,
                    routing_method,
                    path,
                    &parts.headers,
                    parts.uri.query(),
                ))
            }
            #[cfg(not(feature = "pangolin"))]
            Ok(router.find_for_request(
                is_tls,
                req_host,
                routing_method,
                path,
                &parts.headers,
                parts.uri.query(),
            ))
        };
        #[cfg(feature = "pangolin")]
        let router_tracing_off = pre_matched
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .and_then(|m| m.endpoint.pangolin.as_deref())
            .is_some_and(|p| p.observability.tracing_off);
        #[cfg(not(feature = "pangolin"))]
        let router_tracing_off = false;
        if router_tracing_off {
            let untraced_ctx = RequestDispatchCtx {
                tracing_enabled: false,
                ..dispatch_ctx
            };
            Box::pin(dispatch_request(
                state,
                PreMatch::Resolved(pre_matched),
                &parts,
                body,
                &untraced_ctx,
                client_upgrade,
                finish_guard.abort_endpoint_slot(),
            ))
            .await
        } else {
            let parent_cx = crate::telemetry::extract_parent_context(
                &parts.headers,
                state.config.trust_incoming_trace,
            );
            let rid_raw = request_id_val.to_str().unwrap_or("-");
            let rid = if rid_raw.len() <= 128 && rid_raw.bytes().all(|b| (0x20..=0x7e).contains(&b))
            {
                rid_raw
            } else {
                "-"
            };
            let client_ip_str = client_ip.to_string();
            let server_addr_owned: Option<String> = validated_host.and_then(|raw| {
                crate::router::with_normalized_host(raw, |h| Some(h.to_string()))
                    .or_else(|| Some(raw.to_string()))
            });
            let server_addr = server_addr_owned.as_deref().unwrap_or("");
            let route_template = pre_matched
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .map(|m| m.endpoint.path.as_str())
                .or_else(|| {
                    if router.default_backend_for(is_tls, req_host).is_some()
                        && router
                            .allowed_methods_for_request(
                                is_tls,
                                req_host,
                                path,
                                &parts.headers,
                                parts.uri.query(),
                            )
                            .is_empty()
                    {
                        Some("DEFAULT")
                    } else {
                        None
                    }
                });
            let safe_method = otel_normalized_method(&parts.method);
            let span_name = match route_template {
                Some(route) => format!("{safe_method} {route}"),
                None => safe_method.to_string(),
            };
            let server_span = match route_template {
                Some(route) => tracing::info_span!(
                    "http_request",
                    otel.name = span_name.as_str(),
                    otel.kind = "server",
                    http.request.method = safe_method,
                    http.route = route,
                    server.address = server_addr,
                    http.response.status_code = tracing::field::Empty,
                    client.address = %client_ip_str,
                    request.id = rid,
                ),
                None => tracing::info_span!(
                    "http_request",
                    otel.name = span_name.as_str(),
                    otel.kind = "server",
                    http.request.method = safe_method,
                    server.address = server_addr,
                    http.response.status_code = tracing::field::Empty,
                    client.address = %client_ip_str,
                    request.id = rid,
                ),
            };
            let _ = server_span.set_parent(parent_cx);
            let (resp, matched_ep) = dispatch_request(
                state,
                PreMatch::Resolved(pre_matched),
                &parts,
                body,
                &dispatch_ctx,
                client_upgrade,
                finish_guard.abort_endpoint_slot(),
            )
            .instrument(server_span.clone())
            .await;
            server_span.record("http.response.status_code", resp.status().as_u16() as i64);
            (resp, matched_ep)
        }
    } else {
        dispatch_request(
            state,
            PreMatch::Unresolved(regex_budget),
            &parts,
            body,
            &dispatch_ctx,
            client_upgrade,
            finish_guard.abort_endpoint_slot(),
        )
        .await
    };

    // Attach correlation ID, Alt-Svc (when HTTP/3 is active on HTTPS TCP), & effective CORS headers
    if !resp.headers().contains_key(req_id_header) {
        let _ = resp
            .headers_mut()
            .try_insert(req_id_header.clone(), request_id_val.clone());
    }
    if is_tls && !conn.is_h3 {
        // Suppress Alt-Svc only for hosts with a distinct per-host mTLS policy (different from
        // the listener's default policy already enforced by QUIC) so clients stay on HTTP/2 TCP
        // instead of hitting 421 Misdirected Request over H3.
        #[cfg(any(feature = "k8s", feature = "pangolin"))]
        let host_has_per_host_mtls = state.per_host_tls.as_ref().is_some_and(|table| {
            let has_policy =
                |ph: &PerHostTlsConfig| ph.has_mtls_hosts() && !ph.allows_quic(validated_host);
            table.ask(true, has_policy) == Some(true)
        });
        #[cfg(not(any(feature = "k8s", feature = "pangolin")))]
        let host_has_per_host_mtls = false;

        if !host_has_per_host_mtls && !resp.headers().contains_key(ALT_SVC) {
            let bound_guard = state.bound_http3_alt_svc.load();
            let effective_alt_svc = bound_guard
                .as_ref()
                .as_ref()
                .or(state.config.alt_svc_header.as_ref());
            if let Some(alt_svc) = effective_alt_svc {
                let _ = resp.headers_mut().try_insert(ALT_SVC, alt_svc.clone());
            }
        }
    }
    let effective_cors = match &matched_ep {
        Some(ep) => ep.cors.as_ref(),
        None => {
            let req_host = if router.has_host_routes() {
                validated_host
            } else {
                None
            };
            #[cfg(feature = "pangolin")]
            let fallback_ep = if router.has_traefik_routes() {
                // Its rules were tried already, without a result.
                None
            } else {
                router.find_for_preflight_protocol(is_tls, req_host, path, None)
            };
            #[cfg(not(feature = "pangolin"))]
            let fallback_ep = router.find_for_preflight_protocol(is_tls, req_host, path, None);
            match fallback_ep {
                Some(ep) => ep.cors.as_ref(),
                None => state.config.cors.as_ref(),
            }
        }
    };
    if let Some(cors) = effective_cors {
        cors.apply_headers(&parts.headers, resp.headers_mut(), false);
    }

    #[cfg(feature = "pangolin")]
    if let Some(pg) = matched_ep.and_then(|ep| ep.pangolin.as_deref()) {
        for sh in &pg.secure_headers {
            for (name, value) in sh.ssl_only_headers_for(&parts.headers, is_tls, is_l7_trusted) {
                resp.headers_mut().remove(name);
                let _ = resp.headers_mut().try_insert(name.clone(), value.clone());
            }
        }
        if let Some(policy) = &pg.grpc_web_cors {
            let other_cors = matched_ep.is_some_and(|ep| ep.cors.is_some());
            if grpc_web::detect(&parts.method, &parts.headers).is_some()
                && (!other_cors || policy.allows(&parts.headers))
            {
                policy.apply(&parts.headers, resp.headers_mut(), false);
            }
        }
    }

    finish_guard.finish(resp.status().as_u16(), resp.headers(), matched_ep);
    Ok(resp)
}

#[inline]
fn finish_request(
    g: &RequestFinishGuard<'_>,
    status: u16,
    resp_headers: &HeaderMap,
    endpoint: Option<&CompiledEndpoint>,
) {
    let state = g.state;
    let metrics_enabled = state.config.server.metrics_enabled;
    let log_enabled = endpoint
        .map(|e| e.access_log)
        .unwrap_or(state.config.server.access_log);
    #[cfg(feature = "pangolin")]
    let pangolin_log = state.pangolin_access_log.as_deref();
    #[cfg(not(feature = "pangolin"))]
    let pangolin_log: Option<()> = None;
    #[cfg(feature = "pangolin")]
    let has_traefik_metrics = state.metrics.has_traefik_metrics();
    #[cfg(not(feature = "pangolin"))]
    let has_traefik_metrics = false;
    if !metrics_enabled && !has_traefik_metrics && !log_enabled && pangolin_log.is_none() {
        return;
    }
    let elapsed_ns = g.start.map_or(0, |s| s.elapsed().as_nanos() as u64);
    let elapsed_us = elapsed_ns / 1_000;
    if metrics_enabled {
        state
            .metrics
            .record_response(status, elapsed_us, endpoint.map(|e| e.metrics.as_ref()));
    }
    #[cfg(feature = "pangolin")]
    let observability = endpoint
        .and_then(|e| e.pangolin.as_deref())
        .map(|p| p.observability)
        .unwrap_or_default();
    #[cfg(feature = "pangolin")]
    if has_traefik_metrics && !observability.metrics_off {
        let pg = endpoint.and_then(|e| e.pangolin.as_deref());
        state.metrics.record_traefik_request(
            g.is_tls,
            status,
            &g.parts.method,
            elapsed_us,
            pg.map(|p| &p.router_label),
            pg.map(|p| &p.service_label),
        );
    }
    if log_enabled {
        let rid = g.request_id.to_str().unwrap_or("-");
        let host_str = extract_request_host(g.parts).unwrap_or("-");
        info!(
            request_id = rid,
            client_ip = %g.client_ip,
            host = host_str,
            method = %g.parts.method,
            path = g.parts.uri.path(),
            status = status,
            latency_ms = (elapsed_us as f64) / 1000.0,
            "http_request"
        );
    }
    #[cfg(feature = "pangolin")]
    if let Some(pg_log) = pangolin_log.filter(|_| !observability.access_logs_off) {
        let router_name = endpoint
            .and_then(|e| e.pangolin.as_deref())
            .map(|p| p.router_name.as_str());
        pg_log.record(crate::pangolin::access_log::AccessLogRecord {
            peer_addr: g.peer_addr,
            client_ip: g.client_ip,
            is_tls: g.is_tls,
            parts: g.parts,
            status,
            resp_headers,
            duration_ns: elapsed_ns,
            router_name,
            retry_attempts: g.retry_counter.map_or(0, |c| c.load(Ordering::Relaxed)),
        });
    }
    #[cfg(not(feature = "pangolin"))]
    let _ = resp_headers;
}

#[inline]
fn ensure_endpoint_deadline(
    slot: &mut Option<tokio::time::Instant>,
    req_start: Option<Instant>,
    timeout: Duration,
) -> tokio::time::Instant {
    *slot.get_or_insert_with(|| {
        let base = req_start
            .map(tokio::time::Instant::from_std)
            .unwrap_or_else(tokio::time::Instant::now);
        upstream::deadline_after(base, timeout)
    })
}

/// Enforce a pre-auth rate limiter (`global`, `ip`, `header`) keeping cluster `Exact` Redis I/O
/// boxed out-of-line so `dispatch_request` keeps a compact Future frame on local/batched fast paths.
#[inline]
async fn enforce_pre_auth_rate_limit(
    rl: &EffectiveRateLimiter,
    client_ip: IpAddr,
    headers: &HeaderMap,
    metrics: &Metrics,
    deadline_slot: Option<(&mut Option<tokio::time::Instant>, Option<Instant>, Duration)>,
) -> Option<Response<ProxyBody>> {
    let decision = match rl {
        EffectiveRateLimiter::Local(l) => l.check_pre_auth(client_ip, headers),
        EffectiveRateLimiter::Cluster(c) => match c.try_check_pre_auth_sync(client_ip, headers) {
            Some(d) => d,
            None => {
                let deadline = deadline_slot.map(|(slot, req_start, timeout)| {
                    ensure_endpoint_deadline(slot, req_start, timeout)
                });
                Box::pin(c.check_exact_pre_auth(client_ip, headers, deadline)).await
            }
        },
    };
    if !decision.allowed {
        metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
        Some(rate_limit_response(decision))
    } else {
        None
    }
}

#[inline]
fn auth_error_response(metrics: &Metrics, err: AuthError) -> Response<ProxyBody> {
    metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
    match err {
        AuthError::Unauthorized(reason) => error_json(StatusCode::UNAUTHORIZED, reason),
        AuthError::Forbidden {
            message,
            www_authenticate,
        } => {
            let mut resp = error_json(StatusCode::FORBIDDEN, message);
            if let Some(hdr) = www_authenticate {
                resp.headers_mut().insert(WWW_AUTHENTICATE, hdr);
            }
            resp
        }
        AuthError::ServiceUnavailable(reason) => {
            error_json(StatusCode::SERVICE_UNAVAILABLE, reason)
        }
    }
}

#[inline]
fn finalize_buffered_response(
    status: StatusCode,
    mut headers: HeaderMap,
    out_bytes: Bytes,
    is_head: bool,
) -> Response<ProxyBody> {
    let resp_body = if is_head {
        if !out_bytes.is_empty() || !headers.contains_key(CONTENT_LENGTH) {
            headers.remove(CONTENT_LENGTH);
            let _ = headers.try_insert(CONTENT_LENGTH, HeaderValue::from(out_bytes.len()));
        }
        full_body(Bytes::new())
    } else {
        full_body(out_bytes)
    };
    let mut resp = Response::new(resp_body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

fn routing_limit_response(limit: RoutingLimit) -> Response<ProxyBody> {
    let message = "matching this request against the routes takes too much work";
    error_json(limit.0, message)
}

/// Answer a request whose route is unknown, within the global rate limit.
async fn reject_unroutable(
    state: &GatewayState,
    client_ip: IpAddr,
    headers: &HeaderMap,
    limit: RoutingLimit,
) -> Response<ProxyBody> {
    if let Some(rl) = &state.config.global_rate_limit {
        let limited = enforce_pre_auth_rate_limit(rl, client_ip, headers, &state.metrics, None);
        if let Some(resp) = limited.await {
            return resp;
        }
    }
    routing_limit_response(limit)
}

enum PreMatch<'a> {
    /// With what is left for finding the route.
    Unresolved(RegexBudget),
    /// An error if matching the rules takes too much work, so that the route is unknown.
    Resolved(Result<Option<RouteMatch<'a>>, RoutingLimit>),
}

/// Out-of-line boxed helper for async-IO auth (JWKS/introspection) or `jwt_claim` rate limiting
/// so `dispatch_request` keeps a minimal Future frame for static JWT, API key, and unauthenticated routes.
#[inline(never)]
async fn authenticate_out_of_line(
    auth: &crate::middleware::auth::CompiledAuth,
    headers: &HeaderMap,
    client: &UpstreamClient,
    authz: Option<&crate::middleware::auth::CompiledAuthorization>,
    rl_claim_path: Option<&[String]>,
    deadline: Option<tokio::time::Instant>,
) -> Result<
    Result<
        (
            SmallVec<[(HeaderName, HeaderValue); 4]>,
            Option<IdentityBucketKey>,
        ),
        AuthError,
    >,
    tokio::time::error::Elapsed,
> {
    if let Some(dl) = deadline {
        tokio::time::timeout_at(
            dl,
            auth.authenticate_with_authz_and_rl_claim(headers, client, authz, rl_claim_path),
        )
        .await
    } else {
        Ok(auth
            .authenticate_with_authz_and_rl_claim(headers, client, authz, rl_claim_path)
            .await)
    }
}

/// Cold out-of-line failover execution across `endpoint.backends[0]` + `endpoint.fallback_backends`,
/// keeping the hot single-backend `dispatch_request` Future frame minimal.
#[inline(never)]
async fn execute_failover_passthrough(
    state: &GatewayState,
    up_req: &UpstreamRequestCtx<'_>,
    req_body: PassthroughReqBody,
    opts: PassthroughOpts<'_>,
) -> Result<passthrough::PassthroughResponse, aggregate::BackendCallError> {
    let endpoint = up_req.endpoint;
    let Some(first_backend) = endpoint.backends.first() else {
        return Err(aggregate::BackendCallError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "no upstream backends configured".into(),
        });
    };
    let total_candidates = 1 + endpoint.fallback_backends.len();
    let replay_bytes = match &req_body {
        PassthroughReqBody::Empty => Some(Bytes::new()),
        PassthroughReqBody::Buffered(b) => Some(b.clone()),
        _ => None,
    };
    let mut initial_body = Some(req_body);
    let mut pending_upgrade = opts.client_upgrade;
    let mut final_res: Option<
        Result<passthrough::PassthroughResponse, aggregate::BackendCallError>,
    > = None;

    for (idx, candidate) in std::iter::once(first_backend)
        .chain(endpoint.fallback_backends.iter())
        .enumerate()
    {
        let has_more = idx + 1 < total_candidates;
        if has_more && !candidate.has_available_host() {
            tracing::debug!(
                candidate_idx = idx,
                "failover backend has no available hosts; failing over to fallback"
            );
            continue;
        }
        if has_more && candidate.is_circuit_open() {
            state
                .metrics
                .circuit_open_rejections
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                candidate_idx = idx,
                "failover backend circuit breaker open; failing over to fallback"
            );
            continue;
        }
        let attempt_body = if let Some(b) = initial_body.take() {
            b
        } else if let Some(ref rb) = replay_bytes {
            if rb.is_empty() {
                PassthroughReqBody::Empty
            } else {
                PassthroughReqBody::Buffered(rb.clone())
            }
        } else {
            break;
        };
        let is_ws_req = pending_upgrade.is_some();
        let is_h1_ws_upstream = is_ws_req
            && !candidate.http2_only
            && (opts.ws_mode == WsUpgradeMode::Http2Connect
                || (opts.ws_mode == WsUpgradeMode::Http1 && is_websocket_upgrade(up_req.headers)));
        let upstream_client = if is_h1_ws_upstream {
            candidate.select_ws_client(&state.h1_client)
        } else {
            candidate.select_client(&state.client, &state.h2_client)
        };
        let rt = UpstreamRuntime {
            client: &state.client,
            h2_client: &state.h2_client,
            fast_pool: Some(&state.fast_pool),
            fast_http2_pool: Some(&state.fast_http2_pool),
            metrics: &state.metrics,
            metrics_enabled: state.config.server.metrics_enabled,
        };
        let attempt_upgrade = pending_upgrade.take();
        let res = execute_passthrough_backend(
            upstream_client,
            &rt,
            candidate,
            idx == 0,
            up_req,
            attempt_body,
            PassthroughOpts {
                client_upgrade: attempt_upgrade,
                ws_mode: opts.ws_mode,
                ws_tracker: opts.ws_tracker,
                buffer_for_cache: opts.buffer_for_cache,
                preserve_content_length: opts.preserve_content_length,
            },
        )
        .await;
        let effective_method = candidate.method_override.as_ref().unwrap_or(up_req.method);
        let method_safe_to_failover = candidate.retry_non_idempotent
            || matches!(
                *effective_method,
                Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS
            );
        let can_failover_replay =
            has_more && !is_ws_req && replay_bytes.is_some() && method_safe_to_failover;
        match res {
            Ok(r) => {
                if can_failover_replay && r.status.is_server_error() {
                    tracing::debug!(
                        candidate_idx = idx,
                        status = r.status.as_u16(),
                        "failover primary returned 5xx; failing over to fallback"
                    );
                    // Drop primary response immediately so its socket & HostInFlightGuard
                    // are released before attempting the fallback backend.
                    drop(r);
                    continue;
                }
                final_res = Some(Ok(r));
                break;
            }
            Err(err) => {
                let is_client_err = matches!(
                    err.status,
                    StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE
                );
                if can_failover_replay && !is_client_err {
                    tracing::debug!(
                        candidate_idx = idx,
                        status = err.status.as_u16(),
                        error = %err.message,
                        "failover primary failed; failing over to fallback"
                    );
                    final_res = Some(Err(err));
                    continue;
                }
                final_res = Some(Err(err));
                break;
            }
        }
    }

    final_res.unwrap_or_else(|| {
        Err(aggregate::BackendCallError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "all failover backends unavailable".into(),
        })
    })
}

/// The upstream of a split for one request, with its client if that belongs to the configuration alone.
struct ChosenUpstream<'a> {
    part: &'a SplitPart,
    client: Option<UpstreamClient>,
}

impl<'a> ChosenUpstream<'a> {
    fn choose(
        split: &'a EndpointSplit,
        needs_http1: impl FnOnce(&CompiledBackend) -> bool,
    ) -> Result<Self, ClientReplaced> {
        let part = split.next();
        let client = match part {
            SplitPart::Backend(backend) => backend.client_of_config(needs_http1(backend))?,
            SplitPart::Status(_) => None,
        };
        Ok(Self { part, client })
    }
}

/// Send a request to the upstream of `endpoint.split` whose turn it is, or that was `chosen` before. Out of
/// line like the failover, so that endpoints with a backend of their own do not pay for it.
#[inline(never)]
async fn execute_split_passthrough(
    state: &GatewayState,
    up_req: &UpstreamRequestCtx<'_>,
    req_body: PassthroughReqBody,
    opts: PassthroughOpts<'_>,
    chosen: Option<Box<ChosenUpstream<'_>>>,
) -> Result<passthrough::PassthroughResponse, aggregate::BackendCallError> {
    let Some(split) = &up_req.endpoint.split else {
        return Err(aggregate::BackendCallError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "no upstream backends configured".into(),
        });
    };
    let needs_http1 = |backend: &CompiledBackend| {
        opts.client_upgrade.is_some()
            && !backend.http2_only
            && (opts.ws_mode == WsUpgradeMode::Http2Connect
                || opts.ws_mode == WsUpgradeMode::Http1 && is_websocket_upgrade(up_req.headers))
    };
    let chosen = match chosen {
        Some(chosen) => *chosen,
        None => {
            ChosenUpstream::choose(split, needs_http1).map_err(|_| aggregate::BackendCallError {
                status: StatusCode::SERVICE_UNAVAILABLE,
                message: "upstream TLS settings changed".into(),
            })?
        }
    };
    let backend = match chosen.part {
        SplitPart::Backend(backend) => backend,
        SplitPart::Status(status) => {
            let reason = status.canonical_reason().unwrap_or("backend unavailable");
            let (parts, body) = error_json(*status, reason).into_parts();
            return Ok(passthrough::PassthroughResponse {
                status: parts.status,
                headers: parts.headers,
                body: PassthroughBody::Stream(body),
            });
        }
    };
    let client = match &chosen.client {
        Some(client) => client,
        None if needs_http1(backend) => backend.select_ws_client(&state.h1_client),
        None => backend.select_client(&state.client, &state.h2_client),
    };
    let metrics_enabled = state.config.server.metrics_enabled;
    let rt = UpstreamRuntime {
        client: &state.client,
        h2_client: &state.h2_client,
        fast_pool: Some(&state.fast_pool),
        fast_http2_pool: Some(&state.fast_http2_pool),
        metrics: &state.metrics,
        metrics_enabled,
    };
    let start = metrics_enabled.then(Instant::now);
    let response =
        execute_passthrough_backend(client, &rt, backend, false, up_req, req_body, opts).await;
    if let Some(start) = start {
        split.metrics.record(start.elapsed().as_micros() as u64);
    }
    response
}

async fn dispatch_request<'a>(
    state: &'a GatewayState,
    pre_match: PreMatch<'a>,
    parts: &'a http::request::Parts,
    #[allow(unused_mut)] mut incoming_body: IncomingReqBody,
    ctx: &RequestDispatchCtx<'a>,
    client_upgrade: Option<OnUpgrade>,
    abort_endpoint: Option<&mut Option<&'a CompiledEndpoint>>,
) -> (Response<ProxyBody>, Option<&'a CompiledEndpoint>) {
    // 1. Route matching (reuses pre-resolved match when tracing is enabled; zero extra state when disabled)
    let path = parts.uri.path();
    let is_h2_websocket = ctx.ws_mode == WsUpgradeMode::Http2Connect;
    let routing_method = ws::routing_method(&parts.method, is_h2_websocket);
    let matched_opt = match pre_match {
        PreMatch::Resolved(m) => m,
        #[cfg_attr(not(feature = "pangolin"), allow(unused_variables))]
        PreMatch::Unresolved(regex_budget) => {
            let req_host = if ctx.router.has_host_routes() {
                ctx.validated_host
            } else {
                None
            };
            #[cfg(feature = "pangolin")]
            if ctx.router.has_traefik_routes() {
                ctx.router.find_traefik_route(
                    &crate::router::TraefikRouteQuery {
                        is_tls: ctx.is_tls,
                        host: req_host,
                        method: routing_method,
                        path,
                        headers: &parts.headers,
                        query: parts.uri.query(),
                        client_ip: ctx.client_ip,
                    },
                    &regex_budget,
                )
            } else {
                Ok(ctx.router.find_for_request(
                    ctx.is_tls,
                    req_host,
                    routing_method,
                    path,
                    &parts.headers,
                    parts.uri.query(),
                ))
            }
            #[cfg(not(feature = "pangolin"))]
            Ok(ctx.router.find_for_request(
                ctx.is_tls,
                req_host,
                routing_method,
                path,
                &parts.headers,
                parts.uri.query(),
            ))
        }
    };
    let matched = match matched_opt {
        Ok(Some(m)) => m,
        Err(limit) => {
            let resp = reject_unroutable(state, ctx.client_ip, &parts.headers, limit).await;
            return (resp, None);
        }
        Ok(None) => {
            let req_host = if ctx.router.has_host_routes() {
                ctx.validated_host
            } else {
                None
            };
            let allowed = ctx.router.allowed_methods_for_request(
                ctx.is_tls,
                req_host,
                path,
                &parts.headers,
                parts.uri.query(),
            );
            if !allowed.is_empty() {
                // Apply global rate limit before returning 405 Method Not Allowed
                if let Some(rl) = &state.config.global_rate_limit {
                    if let Some(resp) = enforce_pre_auth_rate_limit(
                        rl,
                        ctx.client_ip,
                        &parts.headers,
                        &state.metrics,
                        None,
                    )
                    .await
                    {
                        return (resp, None);
                    }
                }
                let mut r = error_json(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
                let allow_str = allowed
                    .iter()
                    .map(Method::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                if let Ok(hv) = HeaderValue::from_str(&allow_str) {
                    r.headers_mut().insert(ALLOW, hv);
                }
                return (r, None);
            }

            if let Some(def_ep) = ctx.router.default_backend_for(ctx.is_tls, req_host) {
                RouteMatch {
                    endpoint: def_ep,
                    params: SmallVec::new(),
                    head_fallback_to_get: false,
                }
            } else {
                // Apply global rate limit on unmatched routes to protect against 404 floods
                if let Some(rl) = &state.config.global_rate_limit {
                    if let Some(resp) = enforce_pre_auth_rate_limit(
                        rl,
                        ctx.client_ip,
                        &parts.headers,
                        &state.metrics,
                        None,
                    )
                    .await
                    {
                        return (resp, None);
                    }
                }
                return (
                    error_json(StatusCode::NOT_FOUND, "endpoint not found"),
                    None,
                );
            }
        }
    };

    let endpoint = matched.endpoint;
    let matched_ep = Some(endpoint.as_ref());
    if let Some(slot) = abort_endpoint {
        *slot = matched_ep;
    }
    if ctx.ws_mode == WsUpgradeMode::Http2Connect
        && endpoint.output_encoding != crate::config::OutputEncoding::NoOp
    {
        return (
            error_json(
                StatusCode::METHOD_NOT_ALLOWED,
                "WebSocket over HTTP/2 requires output_encoding: no-op",
            ),
            matched_ep,
        );
    }
    let is_head = parts.method == Method::HEAD;
    let upstream_method = if matched.head_fallback_to_get {
        &Method::GET
    } else {
        &parts.method
    };
    // Capture the shared endpoint deadline lazily on the first async I/O boundary (cluster Exact
    // rate-limit Redis I/O, async auth, cache miss/stale, or body/upstream execution) so local fast
    // paths (redirects, static errors, warm L1 cache hits, sync auth/rate-limit/413 rejections)
    // avoid a clock_gettime syscall.
    let mut endpoint_deadline: Option<tokio::time::Instant> = None;

    // 2. Validate route parameters (Template) or full request path (Prefix / default_backend)
    //    against path traversal, repeated slashes (`//`), and unsafe percent-encodings.
    if endpoint.needs_path_validation {
        #[cfg(feature = "pangolin")]
        let allow_encoded_slash = state.config.allow_encoded_slash;
        #[cfg(not(feature = "pangolin"))]
        let allow_encoded_slash = false;
        if let Err(msg) = validate_request_path_with_options(path, allow_encoded_slash) {
            return (error_json(StatusCode::BAD_REQUEST, msg), matched_ep);
        }
    }
    for &(name, val) in &matched.params {
        if let Err(msg) = validate_route_param(val, endpoint.is_catch_all_param(name)) {
            return (error_json(StatusCode::BAD_REQUEST, msg), matched_ep);
        }
    }

    // 3. Pre-auth rate limit (`global`, `ip`, `header`) — rejects floods before auth crypto/IO
    if let Some(rl) = &endpoint.rate_limit {
        if !rl.local().is_post_auth() {
            #[cfg(feature = "pangolin")]
            let rl_client_ip = endpoint
                .pangolin
                .as_ref()
                .and_then(|pg| pg.rate_limit_ip_strategy.as_ref())
                .and_then(|strat| {
                    strat.extract_ip(
                        ctx.peer_ip,
                        ctx.client_ip,
                        ctx.is_l7_trusted,
                        &parts.headers,
                    )
                })
                .unwrap_or(ctx.client_ip);
            #[cfg(not(feature = "pangolin"))]
            let rl_client_ip = ctx.client_ip;

            #[cfg(feature = "pangolin")]
            let rl_host_override = endpoint
                .pangolin
                .as_ref()
                .is_some_and(|pg| pg.rate_limit_use_host);
            #[cfg(not(feature = "pangolin"))]
            let rl_host_override = false;

            let rl_resp = if rl_host_override {
                let key = ctx
                    .validated_host
                    .and_then(|h| {
                        crate::router::with_normalized_host(h, |norm| {
                            Some(IdentityBucketKey::from_identity_bytes(norm.as_bytes()))
                        })
                    })
                    .unwrap_or_else(|| IdentityBucketKey::from_identity_bytes(b""));
                let decision = match rl {
                    EffectiveRateLimiter::Local(l) => l.check_with_identity(key),
                    EffectiveRateLimiter::Cluster(c) => match c.try_check_identity_sync(key) {
                        Some(d) => d,
                        None => {
                            ensure_endpoint_deadline(
                                &mut endpoint_deadline,
                                ctx.req_start,
                                endpoint.timeout,
                            );
                            Box::pin(c.check_exact_identity(key, endpoint_deadline)).await
                        }
                    },
                };
                if !decision.allowed {
                    state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                    Some(rate_limit_response(decision))
                } else {
                    None
                }
            } else {
                enforce_pre_auth_rate_limit(
                    rl,
                    rl_client_ip,
                    &parts.headers,
                    &state.metrics,
                    Some((&mut endpoint_deadline, ctx.req_start, endpoint.timeout)),
                )
                .await
            };
            if let Some(resp) = rl_resp {
                return (resp, matched_ep);
            }
        }
    }

    // 4. Effective authentication & per-route authorization + post-auth identity rate limit (`api_key` / `jwt_claim`).
    //    `rl_claim_identity` stays scoped inside this block so it never bloats `dispatch_request` across upstream `.await`.
    let mut propagated_headers: SmallVec<[(HeaderName, HeaderValue); 4]> = if let Some(auth) =
        &endpoint.auth
    {
        if let Err(reason) = auth.check_mtls(ctx.client_cert) {
            state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
            return (error_json(StatusCode::FORBIDDEN, reason), matched_ep);
        }
        let rl_claim_path = endpoint
            .rate_limit
            .as_ref()
            .and_then(|rl| rl.local().claim_path());
        let (hdrs, rl_claim_identity) = if auth.has_async_io() || rl_claim_path.is_some() {
            let dl = auth.has_async_io().then(|| {
                ensure_endpoint_deadline(&mut endpoint_deadline, ctx.req_start, endpoint.timeout)
            });
            match Box::pin(authenticate_out_of_line(
                auth,
                &parts.headers,
                &state.client,
                endpoint.authorization.as_ref(),
                rl_claim_path,
                dl,
            ))
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => return (auth_error_response(&state.metrics, err), matched_ep),
                Err(_) => {
                    return (
                        error_json(StatusCode::GATEWAY_TIMEOUT, "endpoint timeout exceeded"),
                        matched_ep,
                    );
                }
            }
        } else {
            match auth
                .authenticate_with_authz(
                    &parts.headers,
                    &state.client,
                    endpoint.authorization.as_ref(),
                )
                .await
            {
                Ok(hdrs) => (hdrs, None),
                Err(err) => return (auth_error_response(&state.metrics, err), matched_ep),
            }
        };

        // 4b. Post-auth identity rate limit (`api_key`, `jwt_claim`) — only verified callers enter the table
        if let Some(rl) = &endpoint.rate_limit {
            if rl.local().is_post_auth() {
                let key = match rl.local().strategy() {
                    crate::config::RateLimitStrategy::ApiKey => auth
                        .api_key_header()
                        .and_then(|hn| parts.headers.get(hn))
                        .map(|v| v.as_bytes().trim_ascii())
                        .filter(|b| !b.is_empty())
                        .map(IdentityBucketKey::from_identity_bytes)
                        .unwrap_or_else(|| IdentityBucketKey::from_ip(ctx.client_ip)),
                    crate::config::RateLimitStrategy::JwtClaim => rl_claim_identity
                        .unwrap_or_else(|| IdentityBucketKey::from_ip(ctx.client_ip)),
                    _ => IdentityBucketKey::from_ip(ctx.client_ip),
                };
                let decision = match rl {
                    EffectiveRateLimiter::Local(l) => l.check_with_identity(key),
                    EffectiveRateLimiter::Cluster(c) => match c.try_check_identity_sync(key) {
                        Some(d) => d,
                        None => {
                            ensure_endpoint_deadline(
                                &mut endpoint_deadline,
                                ctx.req_start,
                                endpoint.timeout,
                            );
                            Box::pin(c.check_exact_identity(key, endpoint_deadline)).await
                        }
                    },
                };
                if !decision.allowed {
                    state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                    return (rate_limit_response(decision), matched_ep);
                }
            }
        }
        hdrs
    } else {
        SmallVec::new()
    };

    // Propagate verified mTLS client identity headers upstream (client-supplied copies are always stripped)
    if let Some(cert) = ctx.client_cert {
        propagated_headers.push((
            HeaderName::from_static("x-client-cert-subject"),
            cert.subject_header.clone(),
        ));
        if let Some(san_hdr) = &cert.san_header {
            propagated_headers.push((
                HeaderName::from_static("x-client-cert-san"),
                san_hdr.clone(),
            ));
        }
    }

    propagated_headers.push((ctx.req_id_header.clone(), ctx.request_id_val.clone()));

    // 4c. Synthetic static error response (e.g. Gateway API RefNotPermitted / BackendNotFound / 0 ready pods)
    if let Some(status) = endpoint.static_status {
        let mut resp = error_json(
            status,
            status.canonical_reason().unwrap_or("backend unavailable"),
        );
        endpoint.apply_response_headers(resp.headers_mut());
        return (resp, matched_ep);
    }

    // 4d. Per-endpoint built-in static file / SPA server
    if let Some(static_files) = &endpoint.static_files {
        if ctx.ws_mode != WsUpgradeMode::None {
            let mut resp = error_json(
                StatusCode::METHOD_NOT_ALLOWED,
                "WebSocket upgrades are not supported on static_files endpoints",
            );
            resp.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            endpoint.apply_response_headers(resp.headers_mut());
            return (resp, matched_ep);
        }
        let mut resp = if let Some(hit) = static_files.try_serve_hot_hit(
            &parts.method,
            path,
            &parts.headers,
            endpoint.compression.as_ref(),
        ) {
            hit
        } else {
            Box::pin(static_files.serve(
                &parts.method,
                path,
                &parts.headers,
                endpoint.compression.as_ref(),
            ))
            .await
        };
        endpoint.apply_response_headers(resp.headers_mut());
        return (resp, matched_ep);
    }

    // Traefik `headers.allowedHosts` runs before redirects so a forged Host is never reflected
    // into `Location`.
    #[cfg(feature = "pangolin")]
    if let Some(pg) = endpoint.pangolin.as_deref() {
        let host_ok = pg
            .secure_headers
            .iter()
            .all(|sh| sh.host_allowed(ctx.validated_host, &parts.headers, ctx.is_l7_trusted));
        if !host_ok {
            let mut resp = error_json(StatusCode::INTERNAL_SERVER_ERROR, "Bad Host");
            endpoint.apply_response_headers(resp.headers_mut());
            return (resp, matched_ep);
        }
    }

    // 4e. Per-endpoint built-in HTTP redirect (Gateway API `RequestRedirect` / Traefik `redirectScheme`)
    if let Some(redirect) = &endpoint.redirect {
        let incoming_scheme = resolve_effective_scheme(parts, ctx.is_tls, ctx.is_l7_trusted);
        if redirect.is_scheme_only_self_redirect(incoming_scheme, ctx.validated_host) {
            if endpoint.backends.is_empty() {
                return (
                    error_json(
                        StatusCode::LOOP_DETECTED,
                        "redirect loop prevented: request already uses target scheme",
                    ),
                    matched_ep,
                );
            }
        } else {
            let need_incoming_host = redirect.hostname.is_none()
                || (redirect.port.is_none()
                    && redirect
                        .scheme
                        .as_deref()
                        .is_none_or(|s| s.eq_ignore_ascii_case(incoming_scheme)));
            let req_host = if need_incoming_host {
                if let Some(h) = ctx.validated_host {
                    Some(h)
                } else if redirect.hostname.is_none() {
                    return (
                        error_json(StatusCode::BAD_REQUEST, "missing Host header for redirect"),
                        matched_ep,
                    );
                } else {
                    None
                }
            } else {
                None
            };
            let Some(location) =
                redirect.build_location(incoming_scheme, req_host, path, parts.uri.query())
            else {
                return (
                    error_json(StatusCode::BAD_REQUEST, "invalid redirect Location target"),
                    matched_ep,
                );
            };
            let mut resp = Response::builder()
                .status(redirect.status)
                .header(LOCATION, location)
                .body(full_body(Bytes::new()))
                .unwrap();
            endpoint.apply_response_headers(resp.headers_mut());
            return (resp, matched_ep);
        }
    }

    // 4f. Optional Pangolin middleware chain boxed out-of-line so non-Pangolin endpoints pay zero
    //     Future-frame overhead.
    #[cfg(feature = "pangolin")]
    let (pangolin_ov, _in_flight_guards) = if let Some(pg) = &endpoint.pangolin {
        match Box::pin(pangolin_chain::execute_pangolin_chain(
            pangolin_chain::PangolinChainCtx {
                state,
                endpoint,
                parts,
                path,
                validated_host: ctx.validated_host,
                peer_ip: ctx.peer_ip,
                client_ip: ctx.client_ip,
                is_l7_trusted: ctx.is_l7_trusted,
                is_tls: ctx.is_tls,
                client_cert: ctx.client_cert,
                req_start: ctx.req_start,
            },
            pg,
            incoming_body,
            &mut endpoint_deadline,
            &mut propagated_headers,
        ))
        .await
        {
            pangolin_chain::PangolinChainOutcome::Continue {
                incoming_body: next_body,
                overrides,
                in_flight_guards,
            } => {
                incoming_body = next_body;
                (overrides, in_flight_guards)
            }
            pangolin_chain::PangolinChainOutcome::Respond(resp) => return (resp, matched_ep),
        }
    } else {
        (None, SmallVec::new())
    };

    #[cfg(feature = "pangolin")]
    let base_req_headers: &HeaderMap =
        pangolin_chain::PangolinOverrides::current_headers(&pangolin_ov, &parts.headers);
    #[cfg(not(feature = "pangolin"))]
    let base_req_headers: &HeaderMap = &parts.headers;

    // RFC 9110 §14.2: `Range` is only defined for `GET`. When a `HEAD` request falls back to a
    // `GET` route (`head_fallback_to_get`, sending `GET` upstream), strip `Range` and `If-Range`
    // so neither the cache key nor the synthesized upstream `GET` can elicit `206 Partial Content`.
    let head_range_stripped_headers: Option<Box<HeaderMap>> = if matched.head_fallback_to_get
        && (base_req_headers.contains_key(RANGE) || base_req_headers.contains_key(IF_RANGE))
    {
        let mut h = base_req_headers.clone();
        h.remove(RANGE);
        h.remove(IF_RANGE);
        Some(Box::new(h))
    } else {
        None
    };
    let effective_req_headers: &HeaderMap = head_range_stripped_headers
        .as_deref()
        .unwrap_or(base_req_headers);

    #[cfg(feature = "pangolin")]
    let effective_path: &str = pangolin_ov
        .as_deref()
        .and_then(|o| o.path.as_deref())
        .unwrap_or(path);
    #[cfg(not(feature = "pangolin"))]
    let effective_path: &str = path;

    // 5. Filtered query string & cache key
    // Bypass cache when endpoint has auth or a verified client cert (prevent cross-identity leaks)
    // or wildcard input_headers "*" (prevent unbounded cache cardinality).
    #[cfg(feature = "pangolin")]
    let raw_query_for_filter = match pangolin_ov.as_deref().and_then(|o| o.query.as_ref()) {
        Some(opt) => opt.as_deref(),
        None => parts.uri.query(),
    };
    #[cfg(not(feature = "pangolin"))]
    let raw_query_for_filter = parts.uri.query();
    let filtered_query = endpoint
        .input_query_strings
        .filter_query(raw_query_for_filter);
    #[cfg(feature = "pangolin")]
    let has_pangolin_auth = endpoint.pangolin.as_ref().is_some_and(|pg| {
        !pg.basic_auths.is_empty()
            || !pg.digest_auths.is_empty()
            || !pg.forward_auths.is_empty()
            || !pg.badgers.is_empty()
            || !pg.crowdsecs.is_empty()
    });
    #[cfg(not(feature = "pangolin"))]
    let has_pangolin_auth = false;
    let is_cacheable = endpoint.cache.is_some()
        && endpoint.auth.is_none()
        && !has_pangolin_auth
        && ctx.client_cert.is_none()
        && !matches!(endpoint.input_headers, HeaderFilter::All)
        && !(endpoint.cache_forwards_range
            && (effective_req_headers.contains_key(RANGE)
                || effective_req_headers.contains_key(IF_RANGE)))
        && client_upgrade.is_none()
        && (parts.method == Method::GET || parts.method == Method::HEAD);
    let req_has_authorization = is_cacheable && effective_req_headers.contains_key(AUTHORIZATION);

    let cache_key = if is_cacheable {
        Some(build_cache_key(
            endpoint,
            upstream_method,
            parts,
            effective_req_headers,
            filtered_query.as_deref(),
            ctx,
        ))
    } else {
        None
    };

    // 6. Check stateless in-memory response cache (Arc<CachedResponse> + memoized compressed body).
    //    Warm HIT runs inline with zero extra allocations; cold STALE / MISS singleflight paths
    //    are boxed out-of-line so uncached routes (`noop`/`transform`/`fanout`/`secure`) keep a
    //    compact `dispatch_request` Future frame.
    let mut coalesce_leader: Option<Box<InFlightLeader>> = None;
    if let (Some(cache), Some(key)) = (&endpoint.cache, &cache_key) {
        if req_has_authorization {
            // RFC 9111 §3.5: when a request carries `Authorization`, only serve an existing
            // cached entry if the stored response explicitly opted into shared caching
            // (`public`, `s-maxage`, or `must-revalidate`). Never coalesce authenticated misses
            // with unauthenticated singleflight waiters or capture credentials in SWR tasks.
            if let CacheLookup::Fresh(cached) = cache.lookup(key) {
                if cached.allow_shared_with_auth {
                    state.metrics.inc_cache_hit();
                    let resp = build_cached_response(
                        endpoint,
                        effective_req_headers,
                        is_head,
                        &cached,
                        "HIT",
                    )
                    .await;
                    return (resp, matched_ep);
                }
            }
        } else {
            match cache.lookup(key) {
                CacheLookup::Fresh(cached) => {
                    state.metrics.inc_cache_hit();
                    let resp = build_cached_response(
                        endpoint,
                        effective_req_headers,
                        is_head,
                        &cached,
                        "HIT",
                    )
                    .await;
                    return (resp, matched_ep);
                }
                initial_miss_or_stale => {
                    let dl = ensure_endpoint_deadline(
                        &mut endpoint_deadline,
                        ctx.req_start,
                        endpoint.timeout,
                    );
                    let miss_req = CacheMissReq {
                        key,
                        parts,
                        effective_path,
                        req_headers: effective_req_headers,
                        upstream_method,
                        propagated_headers: &propagated_headers,
                        params: &matched.params,
                        filtered_query: filtered_query.as_deref(),
                        is_head,
                        endpoint_deadline: dl,
                    };
                    match Box::pin(resolve_cache_miss_or_stale(
                        state,
                        endpoint,
                        cache,
                        initial_miss_or_stale,
                        ctx,
                        &miss_req,
                    ))
                    .await
                    {
                        CacheMissResolution::Serve(resp) => return (resp, matched_ep),
                        CacheMissResolution::FetchAsLeader(leader) => {
                            coalesce_leader = Some(Box::new(leader));
                        }
                        CacheMissResolution::FetchUncoalesced => {}
                    }
                }
            }
        }
    }

    // 7. Prepare incoming request body:
    // - `no-op` mode streams request bodies directly to upstream without buffering (checking
    //   Content-Length up front for fast 413 and enforcing max_body_bytes incrementally while streaming).
    // - `json` mode (or an eligible traffic mirror sample) buffers the incoming body so it can be shared.
    let max_body = endpoint.max_body_bytes;
    let body_not_ended = !incoming_body.is_end_stream();
    let has_incoming_body = client_upgrade.is_none() && body_not_ended;
    // Do NOT gate Content-Length on `client_upgrade.is_none()` so spoofed WebSocket upgrade headers
    // carrying a huge Content-Length still trigger immediate pre-flight 413 rejection before upstream.
    let parsed_content_length = if body_not_ended {
        parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    } else {
        None
    };

    // Always enforce fast pre-flight 413 BEFORE deciding whether to buffer for mirroring
    if let Some(cl) = parsed_content_length {
        if cl > max_body as u64 {
            return (
                error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ),
                matched_ep,
            );
        }
    }

    let endpoint_deadline = endpoint_deadline.unwrap_or_else(|| {
        let base = ctx
            .req_start
            .map(tokio::time::Instant::from_std)
            .unwrap_or_else(tokio::time::Instant::now);
        upstream::deadline_after(base, endpoint.timeout)
    });

    // Never pre-buffer streaming gRPC requests without Content-Length (prevents bidi stream deadlock)
    // or request bodies larger than MAX_MIRROR_BODY_BYTES (prevents mirror RAM amplification).
    // Only inspect Content-Type and mirror permits when the endpoint actually configures a mirror.
    let mut mirror_targets: SmallVec<[(Arc<crate::config::compiled::CompiledMirror>, usize); 2]> =
        SmallVec::new();
    let is_unbounded_grpc_stream = (endpoint.mirror.is_some()
        || !endpoint.extra_mirrors.is_empty()
        || !endpoint.fallback_backends.is_empty())
        && has_incoming_body
        && parsed_content_length.is_none()
        && is_grpc_content_type(&parts.headers);
    if (endpoint.mirror.is_some() || !endpoint.extra_mirrors.is_empty())
        && client_upgrade.is_none()
        && !is_unbounded_grpc_stream
        && state.mirror_limits.has_free_request()
    {
        for mirror in endpoint.mirror.iter().chain(endpoint.extra_mirrors.iter()) {
            let cap = mirror
                .max_body_size
                .map_or(MAX_MIRROR_BODY_BYTES, |s| s.min(MAX_MIRROR_BODY_BYTES));
            let too_large = parsed_content_length.is_some_and(|cl| cl > cap as u64);
            if !too_large && mirror.should_mirror() {
                mirror_targets.push((Arc::clone(mirror), cap));
            }
        }
    }
    let max_selected_mirror_cap = mirror_targets.iter().map(|(_, c)| *c).max().unwrap_or(0);
    let can_buffer_for_failover = !endpoint.fallback_backends.is_empty()
        && client_upgrade.is_none()
        && !is_unbounded_grpc_stream
        && parsed_content_length.is_none_or(|cl| cl <= MAX_MIRROR_BODY_BYTES as u64)
        && (max_body <= MAX_MIRROR_BODY_BYTES || parsed_content_length.is_some());
    // Without a length, a body is only read at once if all that is allowed can be mirrored.
    let is_read_at_once = endpoint.output_encoding == OutputEncoding::Json
        || parsed_content_length.is_some()
        || max_body <= max_selected_mirror_cap
        || can_buffer_for_failover;
    let mut mirror_room = None;
    if has_incoming_body && !mirror_targets.is_empty() {
        // Before it is read, so that clients that send slowly count as well.
        if is_read_at_once {
            let length = parsed_content_length.map_or(usize::MAX, |cl| cl as usize);
            let most = length.min(max_body).min(max_selected_mirror_cap);
            mirror_room = state.mirror_limits.body(most);
        }
        if mirror_room.is_none() {
            mirror_targets.clear();
        }
    }
    let mut count = |body: Bytes| match mirror_room.take() {
        Some(room) if body.len() <= max_selected_mirror_cap => counted_body(body, room),
        _ => body,
    };
    // Pre-buffer small retry-eligible `no-op` bodies (<= 64 KiB with explicit Content-Length and
    // no `Expect: 100-continue`) so retries and `fast_http1` keep-alive replay work seamlessly.
    let can_buffer_for_retry = client_upgrade.is_none()
        && !is_unbounded_grpc_stream
        && endpoint.backends.first().is_some_and(|b| {
            if b.retries == 0 {
                return false;
            }
            let effective_method = b.method_override.as_ref().unwrap_or(upstream_method);
            b.can_retry_method(effective_method)
        })
        && parsed_content_length.is_some_and(|cl| cl <= MAX_RETRY_BODY_BYTES as u64)
        && !parts.headers.contains_key(EXPECT);

    enum PreparedReqBody {
        Buffered(Bytes),
        Passthrough(PassthroughReqBody),
    }

    let mut mirror_body: Option<Bytes> = None;
    let mut chosen_upstream = None;
    let prepared_body = match endpoint.output_encoding {
        OutputEncoding::NoOp => {
            if client_upgrade.is_some() || incoming_body.is_end_stream() {
                if !mirror_targets.is_empty() {
                    mirror_body = Some(Bytes::new());
                }
                PreparedReqBody::Passthrough(PassthroughReqBody::Empty)
            } else {
                let need_mirror_buffer = !mirror_targets.is_empty();
                if need_mirror_buffer || can_buffer_for_failover || can_buffer_for_retry {
                    if need_mirror_buffer {
                        // Before a slow client has sent its body, as the configuration can be replaced
                        // meanwhile, and the client of the upstream with it.
                        let split = endpoint.split.as_ref();
                        let chosen = split
                            .map(|split| ChosenUpstream::choose(split, |_| false).map(Box::new));
                        chosen_upstream = chosen.and_then(Result::ok);
                    }
                    let read_cap = if !need_mirror_buffer && !can_buffer_for_failover {
                        max_body.min(MAX_RETRY_BODY_BYTES)
                    } else {
                        max_body
                    };
                    let req_body = match read_incoming_body_bounded(
                        incoming_body,
                        read_cap,
                        endpoint_deadline,
                    )
                    .await
                    {
                        Ok(b) => count(b),
                        Err(resp) => return (resp, matched_ep),
                    };
                    if !mirror_targets.is_empty() && req_body.len() <= max_selected_mirror_cap {
                        mirror_body = Some(req_body.clone());
                    }
                    PreparedReqBody::Passthrough(PassthroughReqBody::Buffered(req_body))
                } else {
                    PreparedReqBody::Passthrough(incoming_body.into_passthrough())
                }
            }
        }
        OutputEncoding::Json => {
            let req_body = if client_upgrade.is_some() || incoming_body.is_end_stream() {
                Bytes::new()
            } else {
                match read_incoming_body_bounded(incoming_body, max_body, endpoint_deadline).await {
                    Ok(b) => count(b),
                    Err(resp) => return (resp, matched_ep),
                }
            };
            if !mirror_targets.is_empty() && req_body.len() <= max_selected_mirror_cap {
                mirror_body = Some(req_body.clone());
            }
            PreparedReqBody::Buffered(req_body)
        }
    };

    // 8. Build gateway-controlled forwarding headers (client-supplied ones are always stripped)
    let normalize_xf_host = is_cacheable && !endpoint.has_preserve_host;
    let forwarding_headers = build_forwarding_headers(
        parts,
        ctx.peer_ip,
        ctx.peer_ip_header,
        ctx.client_ip,
        ctx.is_l7_trusted,
        ctx.is_tls,
        normalize_xf_host,
    );

    let up_req = UpstreamRequestCtx {
        endpoint,
        method: upstream_method,
        path: effective_path,
        headers: effective_req_headers,
        authority: parts.uri.authority(),
        forwarding_headers: &forwarding_headers,
        propagated_headers: &propagated_headers,
        params: &matched.params,
        filtered_query: filtered_query.as_deref(),
        max_body_bytes: max_body,
        endpoint_deadline,
        tracing_enabled: ctx.tracing_enabled,
        client_ip: ctx.client_ip,
        retry_counter: ctx.retry_counter,
    };

    // 8b. Spawn mirror(s), with a slot for each now that the body is there
    if let Some(m_body) = mirror_body {
        for (mirror, cap) in mirror_targets {
            if m_body.len() > cap {
                continue;
            }
            if let Some(permit) = state.mirror_limits.request() {
                spawn_mirror_request(state, mirror, permit, &up_req, m_body.clone());
            }
        }
    }

    // 9. Execute backend proxy bounded by endpoint_deadline.
    // Inner backend attempts clamp strictly to `endpoint_deadline` so they fire first and
    // record circuit breaker failures deterministically; the outer deadline carries a small
    // safety-net margin so it never races with the inner timer on the same tick.
    enum ExecOutput {
        Buffered {
            status: StatusCode,
            headers: HeaderMap,
            body: Bytes,
            upstream_cache_policy: UpstreamCachePolicy,
        },
        Stream {
            status: StatusCode,
            headers: HeaderMap,
            body: ProxyBody,
        },
    }

    let outer_safety_deadline =
        upstream::deadline_after(endpoint_deadline, Duration::from_millis(50));
    let exec_result = tokio::time::timeout_at(outer_safety_deadline, async {
        match prepared_body {
            PreparedReqBody::Passthrough(req_body) => {
                let pt_opts = PassthroughOpts {
                    client_upgrade,
                    ws_mode: ctx.ws_mode,
                    ws_tracker: ctx.ws_tracker,
                    buffer_for_cache: is_cacheable,
                    preserve_content_length: is_head
                        && !(is_cacheable && matched.head_fallback_to_get),
                };
                let res = if endpoint.fallback_backends.is_empty() {
                    if let Some(first_backend) = endpoint.backends.first() {
                        let is_h1_ws_upstream = pt_opts.client_upgrade.is_some()
                            && !first_backend.http2_only
                            && (ctx.ws_mode == WsUpgradeMode::Http2Connect
                                || (ctx.ws_mode == WsUpgradeMode::Http1
                                    && is_websocket_upgrade(effective_req_headers)));
                        let upstream_client = if is_h1_ws_upstream {
                            first_backend.select_ws_client(&state.h1_client)
                        } else {
                            first_backend.select_client(&state.client, &state.h2_client)
                        };
                        let rt = UpstreamRuntime {
                            client: &state.client,
                            h2_client: &state.h2_client,
                            fast_pool: Some(&state.fast_pool),
                            fast_http2_pool: Some(&state.fast_http2_pool),
                            metrics: &state.metrics,
                            metrics_enabled: state.config.server.metrics_enabled,
                        };
                        execute_passthrough(upstream_client, &rt, &up_req, req_body, pt_opts)
                            .await?
                    } else {
                        Box::pin(execute_split_passthrough(
                            state,
                            &up_req,
                            req_body,
                            pt_opts,
                            chosen_upstream,
                        ))
                        .await?
                    }
                } else {
                    Box::pin(execute_failover_passthrough(
                        state, &up_req, req_body, pt_opts,
                    ))
                    .await?
                };
                match res.body {
                    PassthroughBody::Buffered(body) => {
                        let upstream_cache_policy = evaluate_response_cache_policy_for_endpoint(
                            res.status,
                            &res.headers,
                            endpoint,
                            ctx.req_id_header,
                            effective_req_headers,
                        );
                        Ok::<_, aggregate::BackendCallError>(ExecOutput::Buffered {
                            status: res.status,
                            headers: res.headers,
                            body,
                            upstream_cache_policy,
                        })
                    }
                    PassthroughBody::Stream(body) => Ok(ExecOutput::Stream {
                        status: res.status,
                        headers: res.headers,
                        body,
                    }),
                }
            }
            PreparedReqBody::Buffered(req_body) => {
                let rt = UpstreamRuntime {
                    client: &state.client,
                    h2_client: &state.h2_client,
                    fast_pool: Some(&state.fast_pool),
                    fast_http2_pool: None,
                    metrics: &state.metrics,
                    metrics_enabled: state.config.server.metrics_enabled,
                };
                let res = execute_aggregate(&rt, &up_req, &req_body, ctx.req_id_header).await?;
                let cap = endpoint
                    .response_headers
                    .len()
                    .saturating_add(endpoint.set_response_headers.len())
                    .saturating_add(3)
                    .min(1024);
                let mut headers = HeaderMap::with_capacity(cap);
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                Ok(ExecOutput::Buffered {
                    status: res.status,
                    headers,
                    body: res.body,
                    upstream_cache_policy: res.upstream_cache_policy,
                })
            }
        }
    })
    .await;

    // 9b. Traefik `errors` middleware: intercept matching error status codes (from upstream
    //     responses or backend errors) and serve custom error page from the configured service.
    #[cfg(feature = "pangolin")]
    if let Some(pg) = &endpoint.pangolin {
        if !pg.errors.is_empty()
            && !crate::middleware::traefik_http::errors::CompiledErrors::has_recursion_guard(
                &parts.headers,
            )
        {
            let maybe_status = match &exec_result {
                Ok(Ok(ExecOutput::Buffered { status, .. })) => Some(*status),
                Ok(Ok(ExecOutput::Stream { status, .. })) => Some(*status),
                Ok(Err(err)) => Some(err.status),
                Err(_) => Some(StatusCode::GATEWAY_TIMEOUT),
            };
            if let Some(orig_status) = maybe_status {
                if let Some(err_mw) = pg.errors.iter().find(|e| e.matches_status(orig_status)) {
                    let err_deadline = upstream::deadline_after(
                        tokio::time::Instant::now(),
                        Duration::from_secs(5),
                    );
                    if let Some(mut custom_resp) = Box::pin(err_mw.fetch_error_page(
                        orig_status,
                        ctx.validated_host,
                        &forwarding_headers,
                        &state.client,
                        err_deadline,
                    ))
                    .await
                    {
                        if let Some(leader) = coalesce_leader.take() {
                            leader.complete_uncacheable();
                        }
                        if let Some(ov) = &pangolin_ov {
                            for (k, v) in &ov.resp_headers {
                                let _ = custom_resp.headers_mut().try_append(k.clone(), v.clone());
                            }
                        }
                        endpoint.apply_response_headers(custom_resp.headers_mut());
                        if is_head {
                            let len = custom_resp.body().size_hint().exact().unwrap_or(0);
                            custom_resp.headers_mut().remove(CONTENT_LENGTH);
                            let _ = custom_resp
                                .headers_mut()
                                .try_insert(CONTENT_LENGTH, HeaderValue::from(len));
                            *custom_resp.body_mut() = full_body(Bytes::new());
                        }
                        return (custom_resp, matched_ep);
                    }
                }
            }
        }
    }

    let output = match exec_result {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            if let Some(leader) = coalesce_leader.take() {
                if err.status == StatusCode::GATEWAY_TIMEOUT {
                    // Timeout: drop leader so any waiter with remaining deadline can take over.
                    drop(leader);
                } else {
                    // Upstream error response (e.g. 5xx/4xx/502): do not share; waiters proceed uncoalesced.
                    leader.complete_uncacheable();
                }
            }
            return (error_json(err.status, &err.message), matched_ep);
        }
        Err(_) => {
            // Outer endpoint timeout: drop leader so waiters can take over or time out on their own deadline.
            drop(coalesce_leader.take());
            return (
                error_json(StatusCode::GATEWAY_TIMEOUT, "endpoint timeout exceeded"),
                matched_ep,
            );
        }
    };

    match output {
        ExecOutput::Stream {
            status,
            mut headers,
            body,
        } => {
            if let Some(leader) = coalesce_leader.take() {
                leader.complete_uncacheable();
            }
            #[cfg(feature = "pangolin")]
            let body = match pangolin_ov.as_deref().and_then(|o| o.grpc_web) {
                Some(mode) => grpc_web::wrap_response(mode, &mut headers, body),
                None => body,
            };
            #[cfg(feature = "pangolin")]
            if let Some(ov) = &pangolin_ov {
                for (k, v) in &ov.resp_headers {
                    let _ = headers.try_append(k.clone(), v.clone());
                }
            }
            endpoint.apply_response_headers(&mut headers);
            let resp_body = if is_head {
                drop(body);
                full_body(Bytes::new())
            } else {
                body
            };
            let mut resp = Response::new(resp_body);
            *resp.status_mut() = status;
            *resp.headers_mut() = headers;
            (resp, matched_ep)
        }
        ExecOutput::Buffered {
            status,
            mut headers,
            body,
            upstream_cache_policy,
        } => {
            #[cfg(feature = "pangolin")]
            if let Some(ov) = &pangolin_ov {
                for (k, v) in &ov.resp_headers {
                    let _ = headers.try_append(k.clone(), v.clone());
                }
            }
            endpoint.apply_response_headers(&mut headers);

            // Store uncompressed response in cache only when status is 2xx and neither upstream
            // nor endpoint response headers forbid caching (Set-Cookie, Cache-Control: no-store/private,
            // RFC 9111 §3.5 Authorization rules, and s-maxage/max-age TTL clamping).
            let stored_entry = match (&endpoint.cache, cache_key) {
                (Some(cache), Some(key)) => try_store_cache_entry(
                    endpoint,
                    cache,
                    key,
                    CacheStoreCandidate {
                        status,
                        payload: CachePayload::Borrowed(&headers, &body),
                        upstream_policy: upstream_cache_policy,
                        req_id_header: ctx.req_id_header,
                        req_headers: effective_req_headers,
                        req_has_authorization,
                    },
                ),
                _ => None,
            };
            let stored_ok = stored_entry.is_some();
            if let Some(leader) = coalesce_leader.take() {
                complete_coalesce_leader(*leader, stored_entry);
            }

            let cache_status = if is_cacheable {
                let cs = if req_has_authorization && !stored_ok {
                    "BYPASS"
                } else {
                    "MISS"
                };
                headers.remove("x-axle-cache");
                let _ = headers.try_insert(
                    HeaderName::from_static("x-axle-cache"),
                    HeaderValue::from_static(cs),
                );
                Some(cs)
            } else {
                None
            };

            #[cfg(feature = "pangolin")]
            if endpoint
                .pangolin
                .as_ref()
                .is_some_and(|p| p.content_type_auto_detect == Some(true))
                && !headers.contains_key(CONTENT_TYPE)
                && !body.is_empty()
            {
                let detected = detect_basic_content_type(&body);
                let _ = headers.try_insert(CONTENT_TYPE, HeaderValue::from_static(detected));
            }

            // Only slice byte ranges and advertise `Accept-Ranges: bytes` on a cold MISS when the
            // full `200 OK` representation was actually stored in `ResponseCache`; uncacheable
            // (`no-store`/`private`/`Set-Cookie`/`BYPASS`/oversized) responses must not advertise
            // synthetic range support that would amplify parallel client chunks into full fetches.
            if stored_ok {
                if let Some(range_resp) = try_build_buffered_byte_range_response(
                    endpoint,
                    effective_req_headers,
                    &mut headers,
                    status,
                    &body,
                    is_head,
                    cache_status,
                ) {
                    return (range_resp, matched_ep);
                }
            }

            let out_bytes = maybe_compress_async(
                endpoint.compression.as_ref(),
                status,
                effective_req_headers,
                &mut headers,
                body,
            )
            .await;
            if stored_ok {
                maybe_advertise_accept_ranges(endpoint, status, &mut headers);
            }
            (
                finalize_buffered_response(status, headers, out_bytes, is_head),
                matched_ep,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{AGE, CACHE_CONTROL};

    #[test]
    fn is_grpc_content_type_handles_short_mixed_case_whitespace_and_non_ascii() {
        let check = |val: &[u8]| {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(CONTENT_TYPE, HeaderValue::from_bytes(val).unwrap());
            is_grpc_content_type(&hdrs)
        };

        assert!(check(b"application/grpc"));
        assert!(check(b"application/grpc+proto"));
        assert!(check(b"  \tApplication/gRPC+json; charset=utf-8"));

        assert!(!is_grpc_content_type(&HeaderMap::new()));
        assert!(!check(b""));
        assert!(!check(b"text/plain"));
        assert!(!check(b"application/grp"));
        assert!(!check(b"application/json"));
        // Non-ASCII bytes fail HeaderValue::to_str() cleanly without panicking
        assert!(!check(b"application/grp\xc3\xa9"));
    }

    #[test]
    fn parse_response_cache_control_honors_rfc9111_directives() {
        let eval = |cc: Option<&str>, age: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(c) = cc {
                h.insert(CACHE_CONTROL, HeaderValue::from_str(c).unwrap());
            }
            if let Some(a) = age {
                h.insert(AGE, HeaderValue::from_str(a).unwrap());
            }
            parse_response_cache_control(&h)
        };

        // No directives -> cacheable with endpoint TTL, not authorized for Authorization requests
        let p0 = eval(None, None);
        assert!(p0.cacheable);
        assert_eq!(p0.max_age, None);
        assert!(!p0.allow_shared_with_auth);

        // s-maxage takes precedence over max-age and permits shared auth caching
        let p1 = eval(Some("max-age=60, s-maxage=15"), None);
        assert!(p1.cacheable);
        assert_eq!(p1.max_age, Some(Duration::from_secs(15)));
        assert!(p1.allow_shared_with_auth);

        // s-maxage=60 overrides max-age=0 for shared caches; s-maxage=0 overrides max-age=60
        let p2 = eval(Some("max-age=0, s-maxage=60"), None);
        assert!(p2.cacheable);
        assert_eq!(p2.max_age, Some(Duration::from_secs(60)));
        assert!(!eval(Some("s-maxage=0, max-age=60"), None).cacheable);

        // Incoming Age is subtracted from max-age; already-expired responses are uncacheable
        let p3 = eval(Some("public, max-age=30"), Some("12"));
        assert!(p3.cacheable);
        assert_eq!(p3.max_age, Some(Duration::from_secs(18)));
        assert_eq!(p3.initial_age_secs, 12);
        assert!(p3.allow_shared_with_auth);
        assert!(!eval(Some("public, max-age=10"), Some("10")).cacheable);
        assert!(!eval(Some("public, max-age=10"), Some("25")).cacheable);

        // Quote-aware parsing: no-cache="Set-Cookie, Authorization" and private="X-Secret" forbid caching
        assert!(!eval(Some("public, no-cache=\"Set-Cookie, Authorization\""), None).cacheable);
        assert!(!eval(Some("private=\"X-Token\", max-age=60"), None).cacheable);
        assert!(!eval(Some("no-store, public, max-age=60"), None).cacheable);

        // Duplicate max-age picks conservative minimum
        let p4 = eval(Some("max-age=120, max-age=10"), None);
        assert_eq!(p4.max_age, Some(Duration::from_secs(10)));
        assert!(!p4.must_revalidate);

        // Fail-closed on unterminated quote, negative/malformed max-age/s-maxage, and malformed Age
        assert!(!eval(Some("ext=\"foo, no-store, private"), None).cacheable);
        assert!(!eval(Some("max-age=-1"), None).cacheable);
        assert!(!eval(Some("s-maxage=-5, max-age=60"), None).cacheable);
        assert!(!eval(Some("max-age=0s"), None).cacheable);
        assert!(!eval(Some("max-age"), None).cacheable);
        assert!(!eval(Some("public, max-age=30"), Some("not-a-number")).cacheable);
        // Comma-folded Age takes conservative maximum
        let p_folded = eval(Some("public, max-age=30"), Some("5, 12"));
        assert!(p_folded.cacheable);
        assert_eq!(p_folded.initial_age_secs, 12);
        assert_eq!(p_folded.max_age, Some(Duration::from_secs(18)));

        // must-revalidate / proxy-revalidate / s-maxage enforce must_revalidate (disable SWR);
        // bare must-revalidate without max-age must NOT authorize shared Authorization caching
        let p_mr_bare = eval(Some("must-revalidate"), None);
        assert!(p_mr_bare.cacheable);
        assert!(p_mr_bare.must_revalidate);
        assert!(!p_mr_bare.allow_shared_with_auth);

        let p_mr_fresh = eval(Some("must-revalidate, max-age=20"), None);
        assert!(p_mr_fresh.must_revalidate);
        assert!(p_mr_fresh.allow_shared_with_auth);

        let p_pr = eval(Some("proxy-revalidate, max-age=20"), None);
        assert!(p_pr.must_revalidate);
        assert!(!p_pr.allow_shared_with_auth);

        assert!(p1.must_revalidate); // s-maxage implies proxy-revalidate

        // combine_with_final_headers must NEVER allow gateway `Cache-Control: public` to widen a
        // non-public upstream response into shared auth caching
        let up_no_pub = eval(Some("max-age=30"), None);
        let gw_pub = eval(Some("public, max-age=60"), None);
        let combined = up_no_pub.combine_with_final_headers(gw_pub, true);
        assert!(!combined.allow_shared_with_auth);
        assert_eq!(combined.max_age, Some(Duration::from_secs(30)));
        // Conversely, stripping `public` in gateway Cache-Control narrows allow_shared_with_auth -> false
        let combined_strip = gw_pub.combine_with_final_headers(up_no_pub, true);
        assert!(!combined_strip.allow_shared_with_auth);
        // JSON aggregate fresh HeaderMap (no Cache-Control) preserves origin `public`
        let combined_json = gw_pub.combine_with_final_headers(eval(None, None), false);
        assert!(combined_json.allow_shared_with_auth);
    }
}
