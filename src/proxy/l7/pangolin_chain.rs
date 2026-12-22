use super::{
    ensure_endpoint_deadline, error_json, full_body, read_incoming_body_bounded,
    resolve_effective_scheme, GatewayState, IncomingReqBody, ProxyBody,
};
use crate::config::compiled::{CompiledEndpoint, CompiledPangolinEndpoint};
use crate::middleware::auth::ClientCertIdentity;
use crate::middleware::traefik_http::grpc_web;
use crate::middleware::traefik_http::in_flight::InFlightGuard;
use crate::regex_engine::{RegexBudget, RegexLimit};
use bytes::Bytes;
use http::header::{
    HeaderMap, HeaderName, HeaderValue, CONTENT_LENGTH, LOCATION, RETRY_AFTER, WWW_AUTHENTICATE,
};
use http::{Response, StatusCode};
use smallvec::SmallVec;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Instant;

#[derive(Default)]
pub(super) struct PangolinOverrides {
    pub(super) headers: Option<HeaderMap>,
    pub(super) query: Option<Option<String>>,
    pub(super) path: Option<String>,
    pub(super) resp_headers: Vec<(HeaderName, HeaderValue)>,
    pub(super) grpc_web: Option<grpc_web::GrpcWebMode>,
}

impl PangolinOverrides {
    #[inline]
    pub(super) fn current_headers<'a>(
        ov: &'a Option<Box<Self>>,
        orig: &'a HeaderMap,
    ) -> &'a HeaderMap {
        ov.as_deref()
            .and_then(|o| o.headers.as_ref())
            .unwrap_or(orig)
    }

    fn ensure_headers<'a>(ov: &'a mut Option<Box<Self>>, orig: &HeaderMap) -> &'a mut HeaderMap {
        let b = ov.get_or_insert_with(Box::default);
        b.headers.get_or_insert_with(|| orig.clone())
    }
}

pub(super) struct PangolinChainCtx<'a> {
    pub(super) state: &'a GatewayState,
    pub(super) endpoint: &'a CompiledEndpoint,
    pub(super) parts: &'a http::request::Parts,
    pub(super) path: &'a str,
    pub(super) validated_host: Option<&'a str>,
    pub(super) peer_ip: IpAddr,
    pub(super) client_ip: IpAddr,
    pub(super) is_l7_trusted: bool,
    pub(super) is_tls: bool,
    pub(super) client_cert: Option<&'a ClientCertIdentity>,
    pub(super) req_start: Option<Instant>,
}

pub(super) enum PangolinChainOutcome {
    Continue {
        incoming_body: IncomingReqBody,
        overrides: Option<Box<PangolinOverrides>>,
        in_flight_guards: SmallVec<[InFlightGuard; 2]>,
    },
    Respond(Response<ProxyBody>),
}

#[cold]
/// `too_long` is the message for an overlong result.
fn too_long_response(
    endpoint: &CompiledEndpoint,
    limit: RegexLimit,
    too_long: &str,
) -> PangolinChainOutcome {
    let message = match limit {
        RegexLimit::OutputTooLong => too_long,
        RegexLimit::TooMuchWork => {
            static WARN_THROTTLE: crate::util::LogThrottle = crate::util::LogThrottle::new(60);
            if let Some(suppressed) = WARN_THROTTLE.should_log() {
                let router = endpoint.pangolin.as_ref().map(|p| p.router_name.as_str());
                tracing::warn!(
                    router = router.unwrap_or(""),
                    suppressed,
                    "the regexes that rewrite the URI take too much work for a request; rejecting it"
                );
            }
            "rewriting the request URI takes too much work"
        }
    };
    let mut resp = error_json(StatusCode::URI_TOO_LONG, message);
    endpoint.apply_response_headers(resp.headers_mut());
    PangolinChainOutcome::Respond(resp)
}

fn strip_spoofed_auth_header(
    header_field: Option<&HeaderName>,
    ov: &mut Option<Box<PangolinOverrides>>,
    orig: &HeaderMap,
    propagated_headers: &mut SmallVec<[(HeaderName, HeaderValue); 4]>,
) {
    if let Some(hf) = header_field {
        propagated_headers.retain(|(k, _)| k != hf);
        if PangolinOverrides::current_headers(ov, orig).contains_key(hf) {
            PangolinOverrides::ensure_headers(ov, orig).remove(hf);
        }
    }
}

fn apply_authenticated_user_headers(
    username: &str,
    remove_authorization: bool,
    header_field: Option<HeaderName>,
    ov: &mut Option<Box<PangolinOverrides>>,
    orig: &HeaderMap,
    propagated_headers: &mut SmallVec<[(HeaderName, HeaderValue); 4]>,
) {
    if remove_authorization || header_field.is_some() {
        let hdrs = PangolinOverrides::ensure_headers(ov, orig);
        if remove_authorization {
            hdrs.remove(http::header::AUTHORIZATION);
            propagated_headers.retain(|(k, _)| *k != http::header::AUTHORIZATION);
        }
        if let Some(hf) = header_field {
            hdrs.remove(&hf);
            propagated_headers.retain(|(k, _)| k != &hf);
            if let Ok(hv) = HeaderValue::from_str(username) {
                let _ = hdrs.try_insert(hf.clone(), hv.clone());
                propagated_headers.push((hf, hv));
            }
        }
    }
}

/// Execute the ordered Pangolin middleware chain:
/// `inFlightReq` -> `CrowdSec` -> `GeoBlock` -> `ipAllowList` -> mTLS guard + `passTLSClientCert` ->
/// `basicAuth` -> `digestAuth` -> `forwardAuth` -> `Badger` -> `redirectRegex` -> `noop@internal` -> path ops.
///
/// Called behind `Box::pin(...)` only when `endpoint.pangolin.is_some()` so non-Pangolin routes
/// keep a compact `dispatch_request` Future frame with zero Pangolin stack overhead.
#[inline(never)]
pub(super) async fn execute_pangolin_chain(
    ctx: PangolinChainCtx<'_>,
    pg: &CompiledPangolinEndpoint,
    mut incoming_body: IncomingReqBody,
    endpoint_deadline: &mut Option<tokio::time::Instant>,
    propagated_headers: &mut SmallVec<[(HeaderName, HeaderValue); 4]>,
) -> PangolinChainOutcome {
    let PangolinChainCtx {
        state,
        endpoint,
        parts,
        path,
        validated_host,
        peer_ip,
        client_ip,
        is_l7_trusted,
        is_tls,
        client_cert,
        req_start,
    } = ctx;

    let mut pangolin_ov: Option<Box<PangolinOverrides>> = None;
    let mut in_flight_guards: SmallVec<[InFlightGuard; 2]> = SmallVec::new();

    // Acquire inFlightReq RAII guards first so limits cover downstream middleware & upstream I/O
    // and release automatically on any early return, cancel, or panic.
    if !pg.in_flight_reqs.is_empty() {
        for ifr in &pg.in_flight_reqs {
            match ifr.try_acquire(
                peer_ip,
                client_ip,
                is_l7_trusted,
                &parts.headers,
                validated_host,
            ) {
                Some(guard) => in_flight_guards.push(guard),
                None => {
                    state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                    let mut resp =
                        error_json(StatusCode::TOO_MANY_REQUESTS, "too many in-flight requests");
                    endpoint.apply_response_headers(resp.headers_mut());
                    return PangolinChainOutcome::Respond(resp);
                }
            }
        }
    }

    // CrowdSec LAPI + AppSec WAF runs FIRST (matching Traefik entrypoint middleware order).
    // Enforce fast pre-flight Content-Length 413 BEFORE CrowdSec buffers any request body.
    if !pg.crowdsecs.is_empty() {
        if let Some(cl) = parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            if cl > endpoint.max_body_bytes as u64 {
                return PangolinChainOutcome::Respond(error_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large or unreadable",
                ));
            }
        }
        let host_str = validated_host.unwrap_or("");
        let cs_deadline = ensure_endpoint_deadline(endpoint_deadline, req_start, endpoint.timeout);
        let cs_ctx = crate::middleware::crowdsec::CrowdSecRequestCtx {
            parts,
            req_host: host_str,
            is_tls,
            max_body_bytes: endpoint.max_body_bytes,
            body_read_deadline: cs_deadline,
            read_idle_timeout: state.config.server.write_timeout,
        };
        for cs in &pg.crowdsecs {
            match Box::pin(cs.execute(&cs_ctx, incoming_body, peer_ip, &state.client)).await {
                crate::middleware::crowdsec::CrowdSecOutcome::Allow(returned_body) => {
                    incoming_body = returned_body;
                }
                crate::middleware::crowdsec::CrowdSecOutcome::Block(mut resp) => {
                    endpoint.apply_response_headers(resp.headers_mut());
                    return PangolinChainOutcome::Respond(resp);
                }
            }
        }
    }

    // Native GeoBlock middleware(s) run alongside CrowdSec, before ipAllowList/mTLS/Badger/upstream.
    // Always strip client-supplied `X-IPCountry` and `X-Geoblock-Decision` headers to prevent spoofing.
    if !pg.geoblocks.is_empty() {
        use crate::middleware::geoblock::{
            GeoBlockOutcome, HEADER_GEOBLOCK_DECISION, HEADER_IP_COUNTRY,
        };
        let has_spoofed_geo_hdr = parts.headers.contains_key(&HEADER_IP_COUNTRY)
            || parts.headers.contains_key(&HEADER_GEOBLOCK_DECISION);
        let mut geo_country_hv: Option<HeaderValue> = None;
        let mut geo_decision_hv: Option<HeaderValue> = None;
        for gb in &pg.geoblocks {
            match gb.evaluate(peer_ip, &parts.headers, &state.config.trusted_proxies) {
                GeoBlockOutcome::Allow {
                    country_header,
                    decision_header,
                } => {
                    if let Some(c) = country_header {
                        geo_country_hv = Some(c);
                    }
                    if let Some(d) = decision_header {
                        geo_decision_hv = Some(d);
                    }
                }
                GeoBlockOutcome::Block(mut resp) => {
                    endpoint.apply_response_headers(resp.headers_mut());
                    return PangolinChainOutcome::Respond(resp);
                }
            }
        }
        if has_spoofed_geo_hdr || geo_country_hv.is_some() || geo_decision_hv.is_some() {
            let hdrs = PangolinOverrides::ensure_headers(&mut pangolin_ov, &parts.headers);
            hdrs.remove(&HEADER_IP_COUNTRY);
            hdrs.remove(&HEADER_GEOBLOCK_DECISION);
            if let Some(c) = geo_country_hv {
                let _ = hdrs.try_insert(HEADER_IP_COUNTRY, c.clone());
                propagated_headers.retain(|(k, _)| k != &HEADER_IP_COUNTRY);
                propagated_headers.push((HEADER_IP_COUNTRY, c));
            }
            if let Some(d) = geo_decision_hv {
                let _ = hdrs.try_insert(HEADER_GEOBLOCK_DECISION, d.clone());
                propagated_headers.retain(|(k, _)| k != &HEADER_GEOBLOCK_DECISION);
                propagated_headers.push((HEADER_GEOBLOCK_DECISION, d));
            }
        }
    }

    if !pg.ip_allow_lists.is_empty() {
        for ip_mw in &pg.ip_allow_lists {
            if let Err(reject_status) =
                ip_mw.check(peer_ip, client_ip, is_l7_trusted, &parts.headers)
            {
                let mut resp = error_json(
                    reject_status,
                    reject_status.canonical_reason().unwrap_or("forbidden"),
                );
                endpoint.apply_response_headers(resp.headers_mut());
                return PangolinChainOutcome::Respond(resp);
            }
        }
    }

    // Defense-in-depth: reject requests to mTLS-required routes when no verified client cert is present.
    if pg.require_client_cert && client_cert.is_none() {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return PangolinChainOutcome::Respond(error_json(
            StatusCode::FORBIDDEN,
            "client TLS certificate required",
        ));
    }

    // Always strip client-supplied gateway identity headers before auth/Badger executes
    // so clients cannot spoof TLS client cert or claim headers to auth middlewares or upstreams.
    const XF_TLS_CERT: HeaderName = HeaderName::from_static("x-forwarded-tls-client-cert");
    const XF_TLS_CERT_INFO: HeaderName =
        HeaderName::from_static("x-forwarded-tls-client-cert-info");
    const X_CLIENT_CERT_SUBJECT: HeaderName = HeaderName::from_static("x-client-cert-subject");
    const X_CLIENT_CERT_SAN: HeaderName = HeaderName::from_static("x-client-cert-san");
    const X_AXLE_ERROR_PAGE: HeaderName = HeaderName::from_static("x-axle-error-page");

    let claim_hdrs = endpoint.claim_header_names();
    let has_spoofable_identity_hdr = if parts.headers.len() <= 32 {
        parts.headers.keys().any(|k| {
            let b = k.as_str().as_bytes();
            (b.len() >= 17
                && b[0] == b'x'
                && b[1] == b'-'
                && (*k == XF_TLS_CERT
                    || *k == XF_TLS_CERT_INFO
                    || *k == X_CLIENT_CERT_SUBJECT
                    || *k == X_CLIENT_CERT_SAN
                    || (*k == X_AXLE_ERROR_PAGE
                        && !crate::middleware::traefik_http::errors::CompiledErrors::has_recursion_guard(
                            &parts.headers,
                        ))))
                || (!claim_hdrs.is_empty() && claim_hdrs.iter().any(|ch| ch == k))
        })
    } else {
        parts.headers.contains_key(&XF_TLS_CERT)
            || parts.headers.contains_key(&XF_TLS_CERT_INFO)
            || parts.headers.contains_key(&X_CLIENT_CERT_SUBJECT)
            || parts.headers.contains_key(&X_CLIENT_CERT_SAN)
            || (parts.headers.contains_key(&X_AXLE_ERROR_PAGE)
                && !crate::middleware::traefik_http::errors::CompiledErrors::has_recursion_guard(
                    &parts.headers,
                ))
            || claim_hdrs.iter().any(|h| parts.headers.contains_key(h))
    };
    let (verified_cert_pem, verified_cert_info) = match (&pg.pass_tls_client_cert, client_cert) {
        (Some(ptc), Some(cert)) => cert.format_traefik_cert_headers(ptc),
        _ => (None, None),
    };
    if has_spoofable_identity_hdr || verified_cert_pem.is_some() || verified_cert_info.is_some() {
        let hdrs = PangolinOverrides::ensure_headers(&mut pangolin_ov, &parts.headers);
        hdrs.remove(&XF_TLS_CERT);
        hdrs.remove(&XF_TLS_CERT_INFO);
        hdrs.remove(&X_CLIENT_CERT_SUBJECT);
        hdrs.remove(&X_CLIENT_CERT_SAN);
        if !crate::middleware::traefik_http::errors::CompiledErrors::has_recursion_guard(
            &parts.headers,
        ) {
            hdrs.remove(&X_AXLE_ERROR_PAGE);
        }
        for ch in claim_hdrs {
            hdrs.remove(ch);
        }
        if let Some(pem_hv) = verified_cert_pem {
            let _ = hdrs.try_insert(XF_TLS_CERT, pem_hv.clone());
            propagated_headers.push((XF_TLS_CERT, pem_hv));
        }
        if let Some(info_hv) = verified_cert_info {
            let _ = hdrs.try_insert(XF_TLS_CERT_INFO, info_hv.clone());
            propagated_headers.push((XF_TLS_CERT_INFO, info_hv));
        }
    }

    for ba in &pg.basic_auths {
        strip_spoofed_auth_header(
            ba.header_field(),
            &mut pangolin_ov,
            &parts.headers,
            propagated_headers,
        );
        let cur_hdrs = PangolinOverrides::current_headers(&pangolin_ov, &parts.headers);
        match Box::pin(ba.authenticate(cur_hdrs)).await {
            crate::middleware::traefik_http::basic_auth::BasicAuthResult::Authenticated(ok) => {
                apply_authenticated_user_headers(
                    &ok.username,
                    ok.remove_authorization,
                    ok.header_field,
                    &mut pangolin_ov,
                    &parts.headers,
                    propagated_headers,
                )
            }
            crate::middleware::traefik_http::basic_auth::BasicAuthResult::Unauthorized => {
                state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                let mut resp = error_json(StatusCode::UNAUTHORIZED, "unauthorized");
                let _ = resp
                    .headers_mut()
                    .try_insert(WWW_AUTHENTICATE, ba.www_authenticate().clone());
                endpoint.apply_response_headers(resp.headers_mut());
                return PangolinChainOutcome::Respond(resp);
            }
            crate::middleware::traefik_http::basic_auth::BasicAuthResult::Overloaded => {
                let mut resp = error_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authentication service busy; retry later",
                );
                let _ = resp
                    .headers_mut()
                    .try_insert(RETRY_AFTER, HeaderValue::from_static("1"));
                endpoint.apply_response_headers(resp.headers_mut());
                return PangolinChainOutcome::Respond(resp);
            }
        }
    }

    for da in &pg.digest_auths {
        strip_spoofed_auth_header(
            da.header_field(),
            &mut pangolin_ov,
            &parts.headers,
            propagated_headers,
        );
        let cur_hdrs = PangolinOverrides::current_headers(&pangolin_ov, &parts.headers);
        let req_pq = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or(path);
        match da.authenticate(parts.method.as_str(), req_pq, cur_hdrs) {
            crate::middleware::traefik_http::digest_auth::DigestAuthResult::Authenticated {
                username,
                remove_authorization,
                header_field,
            } => apply_authenticated_user_headers(
                &username,
                remove_authorization,
                header_field,
                &mut pangolin_ov,
                &parts.headers,
                propagated_headers,
            ),
            crate::middleware::traefik_http::digest_auth::DigestAuthResult::Challenge {
                www_authenticate,
            } => {
                state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                let mut resp = error_json(StatusCode::UNAUTHORIZED, "unauthorized");
                for ch in www_authenticate {
                    let _ = resp.headers_mut().try_append(WWW_AUTHENTICATE, ch);
                }
                endpoint.apply_response_headers(resp.headers_mut());
                return PangolinChainOutcome::Respond(resp);
            }
        }
    }

    if !pg.forward_auths.is_empty() {
        let host_str = validated_host.unwrap_or("");
        let effective_scheme = resolve_effective_scheme(parts, is_tls, is_l7_trusted);
        let fa_deadline = ensure_endpoint_deadline(endpoint_deadline, req_start, endpoint.timeout);

        for fa in &pg.forward_auths {
            let forwarded_body = if fa.forward_body() {
                let fa_max = fa
                    .max_body_size()
                    .map_or(endpoint.max_body_bytes, |m| m.min(endpoint.max_body_bytes));
                if let Some(cl) = parts
                    .headers
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                {
                    if cl > fa_max as u64 {
                        return PangolinChainOutcome::Respond(error_json(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "request body too large for forwardAuth",
                        ));
                    }
                }
                let body_bytes = if incoming_body.is_end_stream() {
                    Bytes::new()
                } else {
                    match read_incoming_body_bounded(incoming_body, fa_max, fa_deadline).await {
                        Ok(b) => b,
                        Err(resp) => return PangolinChainOutcome::Respond(resp),
                    }
                };
                incoming_body = IncomingReqBody::Buffered(body_bytes.clone());
                Some(body_bytes)
            } else {
                None
            };

            let cur_hdrs = PangolinOverrides::current_headers(&pangolin_ov, &parts.headers);
            match Box::pin(fa.execute(
                crate::middleware::traefik_http::forward_auth::ForwardAuthRequest {
                    parts,
                    effective_headers: cur_hdrs,
                    forwarded_body,
                    client_ip,
                    is_l7_trusted,
                    host_str,
                    effective_scheme,
                },
                &state.client,
                fa_deadline,
            ))
            .await
            {
                crate::middleware::traefik_http::forward_auth::ForwardAuthOutcome::Allow(
                    mut mut_data,
                ) => {
                    let ov = pangolin_ov.get_or_insert_with(Box::default);
                    let hdrs = ov.headers.get_or_insert_with(|| parts.headers.clone());
                    for rm in &mut_data.remove_request_headers {
                        hdrs.remove(rm);
                        propagated_headers.retain(|(k, _)| k != rm);
                    }
                    // Remove each distinct auth response header name once before appending
                    // all values so multi-value headers from the auth server are preserved.
                    for (k, _) in &mut_data.set_request_headers {
                        hdrs.remove(k);
                        propagated_headers.retain(|(existing, _)| existing != k);
                    }
                    for (k, v) in mut_data.set_request_headers {
                        let _ = hdrs.try_append(k.clone(), v.clone());
                        propagated_headers.push((k, v));
                    }
                    ov.resp_headers
                        .append(&mut mut_data.append_response_headers);
                }
                crate::middleware::traefik_http::forward_auth::ForwardAuthOutcome::Respond(
                    mut resp,
                ) => {
                    endpoint.apply_response_headers(resp.headers_mut());
                    return PangolinChainOutcome::Respond(resp);
                }
            }
        }
    }

    for (badger_idx, badger) in pg.badgers.iter().enumerate() {
        let badger_deadline =
            ensure_endpoint_deadline(endpoint_deadline, req_start, endpoint.timeout);
        let host_str = validated_host.unwrap_or("");
        let custom_hdrs_ref = pangolin_ov.as_deref().and_then(|o| o.headers.as_ref());
        let custom_query_ref = pangolin_ov.as_deref().and_then(|o| o.query.as_ref());
        let outcome = Box::pin(async move {
            if custom_hdrs_ref.is_some() || custom_query_ref.is_some() {
                let mut parts_copy = parts.clone();
                if let Some(custom_hdrs) = custom_hdrs_ref {
                    parts_copy.headers = custom_hdrs.clone();
                }
                if let Some(custom_q) = custom_query_ref {
                    let p = parts_copy.uri.path();
                    let pq = match custom_q.as_deref() {
                        Some(q) if !q.is_empty() => format!("{p}?{q}"),
                        _ => p.to_string(),
                    };
                    let mut uri_parts = parts_copy.uri.clone().into_parts();
                    if let Ok(new_pq) = pq.parse::<http::uri::PathAndQuery>() {
                        uri_parts.path_and_query = Some(new_pq);
                        if let Ok(new_uri) = http::Uri::from_parts(uri_parts) {
                            parts_copy.uri = new_uri;
                        }
                    }
                }
                badger
                    .execute(
                        &parts_copy,
                        peer_ip,
                        host_str,
                        is_tls,
                        &state.client,
                        badger_deadline,
                    )
                    .await
            } else {
                badger
                    .execute(
                        parts,
                        peer_ip,
                        host_str,
                        is_tls,
                        &state.client,
                        badger_deadline,
                    )
                    .await
            }
        })
        .await;

        match outcome {
            crate::middleware::badger::BadgerOutcome::Respond(mut resp) => {
                endpoint.apply_response_headers(resp.headers_mut());
                return PangolinChainOutcome::Respond(resp);
            }
            crate::middleware::badger::BadgerOutcome::Forward(mut mut_data) => {
                let has_more_badgers = badger_idx + 1 < pg.badgers.len();
                let needs_hdr_override = !mut_data.remove_request_headers.is_empty()
                    || mut_data
                        .set_request_headers
                        .iter()
                        .any(|(k, _)| k == http::header::COOKIE)
                    || (has_more_badgers && !mut_data.set_request_headers.is_empty());
                if !mut_data.remove_request_headers.is_empty() {
                    propagated_headers
                        .retain(|(k, _)| !mut_data.remove_request_headers.iter().any(|rm| rm == k));
                }
                if needs_hdr_override
                    || mut_data.rewritten_query.is_some()
                    || !mut_data.append_response_headers.is_empty()
                {
                    let ov = pangolin_ov.get_or_insert_with(Box::default);
                    if needs_hdr_override {
                        let hdrs = ov.headers.get_or_insert_with(|| parts.headers.clone());
                        for rm in &mut_data.remove_request_headers {
                            hdrs.remove(rm);
                        }
                        for (k, v) in &mut_data.set_request_headers {
                            if k == http::header::COOKIE || has_more_badgers {
                                // Remove before `try_insert` so capacity errors fail closed
                                // instead of leaving an unsanitized client header intact.
                                hdrs.remove(k);
                                let _ = hdrs.try_insert(k.clone(), v.clone());
                            }
                        }
                    }
                    if let Some(q) = mut_data.rewritten_query {
                        ov.query = Some(q);
                    }
                    ov.resp_headers
                        .append(&mut mut_data.append_response_headers);
                }
                for (k, v) in mut_data.set_request_headers {
                    if k != http::header::COOKIE {
                        propagated_headers.retain(|(existing, _)| existing != &k);
                        propagated_headers.push((k, v));
                    }
                }
            }
        }
    }

    // Traefik `redirectRegex` middleware(s): match full `scheme://host[:port]/path[?query]`.
    // Uses Badger-sanitized query string when present so stripped auth tokens are never leaked.
    if !pg.redirect_regexes.is_empty() {
        if let Some(req_host) = validated_host {
            let incoming_scheme = resolve_effective_scheme(parts, is_tls, is_l7_trusted);
            let effective_q: Option<&str> =
                match pangolin_ov.as_deref().and_then(|o| o.query.as_ref()) {
                    Some(q) => q.as_deref(),
                    None => parts.uri.query(),
                };
            let pq = match effective_q {
                Some(q) if !q.is_empty() => std::borrow::Cow::Owned(format!("{path}?{q}")),
                _ => std::borrow::Cow::Borrowed(path),
            };
            let full_url = format!("{incoming_scheme}://{req_host}{pq}");
            let budget = RegexBudget::default();
            for rr in &pg.redirect_regexes {
                let redirect = match rr.evaluate(&full_url, pq.as_ref(), &budget) {
                    Ok(redirect) => redirect,
                    Err(limit) => {
                        return too_long_response(endpoint, limit, "redirect target too long");
                    }
                };
                if let Some((status, location)) = redirect {
                    let mut resp = Response::builder()
                        .status(status)
                        .header(LOCATION, location)
                        .body(full_body(Bytes::new()))
                        .unwrap();
                    if let Some(ov) = &pangolin_ov {
                        for (k, v) in &ov.resp_headers {
                            let _ = resp.headers_mut().try_append(k.clone(), v.clone());
                        }
                    }
                    endpoint.apply_response_headers(resp.headers_mut());
                    return PangolinChainOutcome::Respond(resp);
                }
            }
        }
    }

    // Traefik `noop@internal` service (used by Pangolin redirect routers): returns 418 if reached.
    if pg.noop_service {
        let mut resp = Response::builder()
            .status(StatusCode::IM_A_TEAPOT)
            .body(full_body(Bytes::new()))
            .unwrap();
        if let Some(ov) = &pangolin_ov {
            for (k, v) in &ov.resp_headers {
                let _ = resp.headers_mut().try_append(k.clone(), v.clone());
            }
        }
        endpoint.apply_response_headers(resp.headers_mut());
        return PangolinChainOutcome::Respond(resp);
    }

    if pg.grpc_web {
        let detected = grpc_web::detect(
            &parts.method,
            PangolinOverrides::current_headers(&pangolin_ov, &parts.headers),
        );
        if let Some((mode, upstream_ct)) = detected {
            if mode == grpc_web::GrpcWebMode::Text && !incoming_body.is_end_stream() {
                let deadline =
                    ensure_endpoint_deadline(endpoint_deadline, req_start, endpoint.timeout);
                let cap = endpoint
                    .max_body_bytes
                    .min(grpc_web::MAX_TEXT_REQUEST_BYTES);
                let raw = match read_incoming_body_bounded(incoming_body, cap, deadline).await {
                    Ok(b) => b,
                    Err(resp) => return PangolinChainOutcome::Respond(resp),
                };
                let Some(decoded) = grpc_web::decode_text_body_async(raw).await else {
                    let mut resp =
                        error_json(StatusCode::BAD_REQUEST, "invalid grpc-web-text body");
                    endpoint.apply_response_headers(resp.headers_mut());
                    return PangolinChainOutcome::Respond(resp);
                };
                incoming_body = IncomingReqBody::Buffered(decoded);
            }
            grpc_web::rewrite_request_headers(
                PangolinOverrides::ensure_headers(&mut pangolin_ov, &parts.headers),
                upstream_ct,
            );
            pangolin_ov.get_or_insert_with(Box::default).grpc_web = Some(mode);
        }
    }

    // Apply ordered Traefik path rewrite operations (`stripPrefix`, `addPrefix`, `replacePathRegex`).
    match pg.apply_path_ops_with_options(path, state.config.allow_encoded_slash) {
        Ok(None) => {}
        Ok(Some(rewritten)) => {
            pangolin_ov.get_or_insert_with(Box::default).path = Some(rewritten);
        }
        Err(limit) => return too_long_response(endpoint, limit, "rewritten path too long"),
    }

    PangolinChainOutcome::Continue {
        incoming_body,
        overrides: pangolin_ov,
        in_flight_guards,
    }
}

pub(crate) fn detect_basic_content_type(body: &[u8]) -> &'static str {
    let trimmed = body.trim_ascii_start();
    if trimmed.starts_with(b"<!DOCTYPE html")
        || trimmed.starts_with(b"<!doctype html")
        || trimmed.starts_with(b"<html")
        || trimmed.starts_with(b"<HTML")
    {
        "text/html; charset=utf-8"
    } else if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        "application/json"
    } else if std::str::from_utf8(body).is_ok() {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}
