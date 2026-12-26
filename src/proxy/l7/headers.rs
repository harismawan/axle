use super::body::{full_body, ProxyBody};
use crate::middleware::rate_limit::RateLimitDecision;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST, RETRY_AFTER};
use http::{Method, Response, StatusCode};
use smallvec::SmallVec;
use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::BuildHasher;
use std::net::IpAddr;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

struct ThreadReqIdState {
    prefix: [u8; 16],
    counter: Cell<u64>,
}

pub(super) fn os_random_u64() -> u64 {
    RandomState::new().hash_one(0u8)
}

thread_local! {
    static THREAD_REQ_ID: ThreadReqIdState = {
        let raw = os_random_u64();
        let mut prefix = [0u8; 16];
        for (i, chunk) in prefix.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            let byte = ((raw >> (56 - i * 8)) & 0xff) as usize;
            chunk[0] = HEX_LOWER[byte >> 4];
            chunk[1] = HEX_LOWER[byte & 0x0f];
        }
        ThreadReqIdState {
            prefix,
            counter: Cell::new(1),
        }
    };
}

/// Zero-contention, zero-RNG correlation ID: per-thread 64-bit random prefix + thread-local counter (32 hex chars).
#[inline]
pub(super) fn generate_request_id_header() -> HeaderValue {
    THREAD_REQ_ID.with(|st| {
        let seq = st.counter.get();
        st.counter.set(seq.wrapping_add(1));

        let mut buf = [0u8; 32];
        buf[..16].copy_from_slice(&st.prefix);
        for i in 0..8 {
            let byte = ((seq >> (56 - i * 8)) & 0xff) as usize;
            buf[16 + i * 2] = HEX_LOWER[byte >> 4];
            buf[16 + i * 2 + 1] = HEX_LOWER[byte & 0x0f];
        }
        // Safe: all 32 bytes are valid ASCII hex digits
        HeaderValue::from_bytes(&buf).unwrap()
    })
}

#[inline]
pub(super) fn extract_request_host(parts: &http::request::Parts) -> Option<&str> {
    if let Some(hv) = parts.headers.get(HOST) {
        hv.to_str().ok()
    } else {
        parts.uri.authority().map(|a| a.as_str())
    }
}

/// Fast single-pass RFC 9112 §3.2 / RFC 9113 §8.3.1 `Host` / `:authority` validation returning
/// the validated `&str` directly from raw bytes without a redundant UTF-8 pre-scan.
#[inline]
pub(super) fn extract_validated_request_host(
    parts: &http::request::Parts,
) -> Result<Option<&str>, &'static str> {
    validated_request_host(&parts.headers, &parts.uri)
}

#[inline]
pub(super) fn validated_request_host<'a>(
    headers: &'a HeaderMap,
    uri: &'a http::Uri,
) -> Result<Option<&'a str>, &'static str> {
    let mut host_iter = headers.get_all(HOST).iter();
    let host_bytes = match host_iter.next() {
        Some(hv) => {
            if host_iter.next().is_some() {
                return Err("multiple Host headers not permitted");
            }
            Some(hv.as_bytes())
        }
        None => None,
    };
    let uri_auth = uri.authority().map(|a| a.as_str().as_bytes());

    let raw = match (host_bytes, uri_auth) {
        (Some(h), Some(a)) => {
            if !h.eq_ignore_ascii_case(a) {
                return Err("mismatched Host header and request authority");
            }
            Some(h)
        }
        (Some(h), None) => Some(h),
        (None, Some(a)) => Some(a),
        (None, None) => None,
    };

    match raw {
        Some(r) => crate::router::validate_request_host_bytes_str(r)
            .map(Some)
            .ok_or("invalid Host header"),
        None => Ok(None),
    }
}

#[inline]
pub fn ip_to_header_value(ip: IpAddr) -> HeaderValue {
    let mut buf = crate::util::StackBuf::<48>::new();
    let _ = write!(&mut buf, "{ip}");
    HeaderValue::from_bytes(buf.as_bytes()).unwrap()
}

#[inline]
pub(super) fn extract_trusted_xf_host(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all("x-forwarded-host")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && crate::router::is_valid_request_host(s))
}

#[inline]
pub(super) fn resolve_effective_scheme(
    parts: &http::request::Parts,
    is_tls: bool,
    is_trusted: bool,
) -> &'static str {
    let derived = if is_tls { "https" } else { "http" };
    if is_trusted {
        // Respect multi-header / comma-separated X-Forwarded-Proto by taking the rightmost hop.
        let last_proto = parts
            .headers
            .get_all("x-forwarded-proto")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.rsplit(',').next())
            .map(str::trim);
        match last_proto {
            Some(p) if p.eq_ignore_ascii_case("https") => "https",
            Some(p) if p.eq_ignore_ascii_case("http") => "http",
            _ => derived,
        }
    } else {
        derived
    }
}

/// Build gateway-controlled forwarding headers (never forwarding spoofed client values).
/// When `is_trusted` is true (peer is in `trusted_proxies` and not PROXY `LOCAL`/`UNKNOWN`),
/// existing `X-Forwarded-For` chain is extended and valid `X-Forwarded-Proto` (`http`/`https`)
/// and `X-Forwarded-Host` values are preserved.
pub(super) fn build_forwarding_headers(
    parts: &http::request::Parts,
    peer_ip: IpAddr,
    peer_ip_header: &HeaderValue,
    client_ip: IpAddr,
    is_trusted: bool,
    is_tls: bool,
    normalize_xf_host: bool,
) -> SmallVec<[(HeaderName, HeaderValue); 4]> {
    let mut hdrs = SmallVec::new();

    // X-Forwarded-For: combine ALL incoming XFF headers (RFC 9110 §5.3) when peer_ip is trusted,
    // then append peer_ip so a second header appended by an upstream proxy is never dropped.
    let xff_val = if is_trusted {
        let mut xff_iter = parts.headers.get_all("x-forwarded-for").iter();
        match (xff_iter.next(), xff_iter.next()) {
            (None, _) => Some(peer_ip_header.clone()),
            (Some(only), None) => match only.to_str().ok().map(str::trim) {
                Some(existing) if !existing.is_empty() => {
                    let mut stack = crate::util::StackBuf::<256>::new();
                    if write!(&mut stack, "{existing}, {peer_ip}").is_ok() {
                        HeaderValue::from_bytes(stack.as_bytes()).ok()
                    } else {
                        let s = format!("{existing}, {peer_ip}");
                        HeaderValue::from_str(&s).ok()
                    }
                }
                _ => Some(peer_ip_header.clone()),
            },
            (Some(first), Some(second)) => {
                let mut combined = String::new();
                let mut invalid_utf8 = false;
                for hv in std::iter::once(first)
                    .chain(std::iter::once(second))
                    .chain(xff_iter)
                {
                    match hv.to_str() {
                        Ok(s) => {
                            let t = s.trim();
                            if !t.is_empty() {
                                if !combined.is_empty() {
                                    combined.push_str(", ");
                                }
                                combined.push_str(t);
                            }
                        }
                        Err(_) => {
                            invalid_utf8 = true;
                            break;
                        }
                    }
                }
                if invalid_utf8 || combined.is_empty() {
                    Some(peer_ip_header.clone())
                } else {
                    let _ = write!(&mut combined, ", {peer_ip}");
                    HeaderValue::from_str(&combined).ok()
                }
            }
        }
    } else {
        Some(peer_ip_header.clone())
    };
    if let Some(hv) = xff_val {
        hdrs.push((HeaderName::from_static("x-forwarded-for"), hv));
    }

    // X-Forwarded-Proto: trust valid http/https from trusted proxy, otherwise derive from TLS state
    let proto = resolve_effective_scheme(parts, is_tls, is_trusted);
    hdrs.push((
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(proto),
    ));

    // X-Forwarded-Host: preserve validated host from trusted proxy when present, otherwise use Host / authority
    let trusted_xf_host = if is_trusted {
        extract_trusted_xf_host(&parts.headers).and_then(|s| HeaderValue::from_str(s).ok())
    } else {
        None
    };

    if let Some(xf_host) = trusted_xf_host {
        hdrs.push((HeaderName::from_static("x-forwarded-host"), xf_host));
    } else if normalize_xf_host {
        if let Some(raw_host) = extract_request_host(parts) {
            let norm_hv = crate::router::with_normalized_host(raw_host, |norm| {
                HeaderValue::from_str(norm).ok()
            })
            .or_else(|| HeaderValue::from_str(raw_host).ok());
            if let Some(hv) = norm_hv {
                hdrs.push((HeaderName::from_static("x-forwarded-host"), hv));
            }
        }
    } else if let Some(host) = parts.headers.get(HOST) {
        hdrs.push((HeaderName::from_static("x-forwarded-host"), host.clone()));
    } else if let Some(auth) = parts.uri.authority() {
        if let Ok(hv) = HeaderValue::from_str(auth.as_str()) {
            hdrs.push((HeaderName::from_static("x-forwarded-host"), hv));
        }
    }

    // X-Real-IP: resolved client IP (reuse pre-formatted peer_ip_header when client_ip == peer_ip)
    let real_ip_val = if client_ip == peer_ip {
        peer_ip_header.clone()
    } else {
        ip_to_header_value(client_ip)
    };
    hdrs.push((HeaderName::from_static("x-real-ip"), real_ip_val));

    hdrs
}

#[inline]
pub(super) fn json_response(status: StatusCode, body: Bytes) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(full_body(body))
        .unwrap()
}

#[inline]
pub(crate) fn error_json(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    let payload = serde_json::json!({
        "error": msg,
        "status": status.as_u16()
    });
    let bytes =
        serde_json::to_vec(&payload).unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
    json_response(status, Bytes::from(bytes))
}

/// Build a `429 Too Many Requests` response with standard `Retry-After` and `RateLimit-*` headers.
#[inline]
pub(super) fn rate_limit_response(decision: RateLimitDecision) -> Response<ProxyBody> {
    let retry_secs = decision.retry_after_ms.div_ceil(1000).max(1);
    let mut resp = error_json(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    let hdrs = resp.headers_mut();
    hdrs.insert(RETRY_AFTER, HeaderValue::from(retry_secs));
    hdrs.insert(
        HeaderName::from_static("ratelimit-limit"),
        HeaderValue::from(decision.limit),
    );
    hdrs.insert(
        HeaderName::from_static("ratelimit-remaining"),
        HeaderValue::from_static("0"),
    );
    hdrs.insert(
        HeaderName::from_static("ratelimit-reset"),
        HeaderValue::from(retry_secs),
    );
    resp
}

/// Normalize HTTP method names per OpenTelemetry HTTP semantic conventions so attacker-supplied
/// custom HTTP methods cannot cause unbounded span-name cardinality.
#[inline]
pub(crate) fn otel_normalized_method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::CONNECT => "CONNECT",
        Method::OPTIONS => "OPTIONS",
        Method::TRACE => "TRACE",
        Method::PATCH => "PATCH",
        _ => "_OTHER",
    }
}

#[inline]
pub(crate) fn is_grpc_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim_start()
                .get(..16)
                .is_some_and(|p| p.eq_ignore_ascii_case("application/grpc"))
        })
}
