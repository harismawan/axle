use super::*;

fn payload_too_large_response() -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::PAYLOAD_TOO_LARGE)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(full_body(Bytes::from_static(
            br#"{"error":"request body too large or unreadable"}"#,
        )))
        .unwrap()
}

fn bad_request_response(reason: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"))
        .body(full_body(Bytes::from_static(reason.as_bytes())))
        .unwrap()
}

fn client_closed_request_response(version: Version) -> Response<ProxyBody> {
    let mut b = Response::builder()
        .status(StatusCode::from_u16(499).unwrap())
        .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    if version <= Version::HTTP_11 {
        b = b.header(CONNECTION, HeaderValue::from_static("close"));
    }
    b.body(full_body(Bytes::from_static(b"client closed request")))
        .unwrap()
}

fn request_timeout_response(version: Version, reason: &'static str) -> Response<ProxyBody> {
    let mut b = Response::builder()
        .status(StatusCode::REQUEST_TIMEOUT)
        .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    if version <= Version::HTTP_11 {
        b = b.header(CONNECTION, HeaderValue::from_static("close"));
    }
    b.body(full_body(Bytes::from_static(reason.as_bytes())))
        .unwrap()
}

/// Returns `true` when `err` represents a peer transport disconnect/cancellation (TCP FIN/RST,
/// HTTP/1 premature EOF, or HTTP/2 `RST_STREAM`) rather than malformed framing or protocol syntax.
fn is_hyper_client_disconnect(err: &hyper::Error) -> bool {
    if err.is_incomplete_message() || err.is_canceled() || err.is_closed() {
        return true;
    }
    if err.is_parse() || err.is_parse_too_large() || err.is_parse_status() {
        return false;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(src) = cur {
        if let Some(io_err) = src.downcast_ref::<std::io::Error>() {
            return matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected
            );
        }
        // Hyper H1 `dispatch.rs` emits `Error::new_body("connection error")` (leaf StringError)
        // when the socket closes mid-body, and `h2` emits `"stream error received: ..."` on peer
        // `RST_STREAM`. Restrict to leaf non-io/non-hyper sources so nested `hyper::Error(Kind::Io)`
        // continues walking to the underlying `io::Error`.
        if !src.is::<hyper::Error>() && src.source().is_none() {
            let msg = src.to_string();
            if msg == "connection error" || msg.starts_with("stream error received:") {
                return true;
            }
        }
        cur = src.source();
    }
    false
}

pub(super) fn classify_channel_stream_error(msg: &str) -> AppSecReadResult {
    if msg.contains("timed out") {
        return AppSecReadResult::Timeout;
    }
    if msg.contains("Content-Length")
        || msg.contains("empty DATA")
        || msg.contains("trailer")
        || msg.contains("H3_MESSAGE_ERROR")
        || msg.contains("H3_FRAME_UNEXPECTED")
    {
        return AppSecReadResult::ReadError("stream error");
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("reset")
        || lower.contains("closed")
        || lower.contains("connection lost")
        || lower.contains("aborted")
    {
        return AppSecReadResult::ClientAborted;
    }
    AppSecReadResult::ReadError("stream error")
}

fn http_version_code(ver: Version) -> &'static str {
    match ver {
        Version::HTTP_10 => "10",
        Version::HTTP_11 => "11",
        Version::HTTP_2 => "20",
        Version::HTTP_3 => "30",
        _ => "11",
    }
}

pub(super) enum AppSecReadResult {
    Complete(Bytes),
    ExceedsEndpointMax,
    ExceedsAppSecLimit {
        inspect_prefix: Bytes,
        rest: IncomingReqBody,
    },
    ClientAborted,
    Timeout,
    ReadError(&'static str),
}

pub(super) enum AppSecBodySource {
    Incoming(hyper::body::Incoming),
    Channel(crate::proxy::l7::passthrough::BodyFrameRx),
}

enum BodyFrameError {
    Hyper(hyper::Error),
    Channel(String),
}

impl AppSecBodySource {
    async fn next_frame(&mut self) -> Option<Result<hyper::body::Frame<Bytes>, BodyFrameError>> {
        match self {
            Self::Incoming(inc) => inc
                .frame()
                .await
                .map(|res| res.map_err(BodyFrameError::Hyper)),
            Self::Channel(rx) => rx
                .recv()
                .await
                .map(|res| res.map_err(BodyFrameError::Channel)),
        }
    }

    fn into_prefixed(self, prefix: Bytes) -> IncomingReqBody {
        match self {
            Self::Incoming(inc) => IncomingReqBody::PrefixedStream(Box::new((prefix, inc))),
            Self::Channel(rx) => IncomingReqBody::PrefixedChannel(Box::new((prefix, rx))),
        }
    }
}

fn append_bounded_frame(
    out: &mut Vec<u8>,
    frame: hyper::body::Frame<Bytes>,
    max_bytes: usize,
) -> Result<(), &'static str> {
    if let Ok(data) = frame.into_data() {
        if out.len().saturating_add(data.len()) > max_bytes {
            return Err("form body too large");
        }
        out.extend_from_slice(&data);
    }
    Ok(())
}

pub(super) async fn read_body_source_with_prefix(
    prefix: &[u8],
    mut src: AppSecBodySource,
    max_bytes: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, &'static str> {
    if prefix.len() > max_bytes {
        return Err("form body too large");
    }
    let mut out = prefix.to_vec();
    let fut = async move {
        while let Some(frame_res) = src.next_frame().await {
            let frame = frame_res.map_err(|_| "stream error")?;
            append_bounded_frame(&mut out, frame, max_bytes)?;
        }
        Ok(out)
    };
    tokio::time::timeout_at(deadline, fut)
        .await
        .map_err(|_| "timeout")?
}

async fn read_incoming_for_appsec(
    body: IncomingReqBody,
    effective_limit: usize,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
    read_idle_timeout: Duration,
) -> AppSecReadResult {
    let (prefix, src) = match body {
        IncomingReqBody::Buffered(b) => {
            return if b.len() > max_body_bytes {
                AppSecReadResult::ExceedsEndpointMax
            } else if b.len() > effective_limit {
                AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix: b.slice(..effective_limit),
                    rest: IncomingReqBody::Buffered(b),
                }
            } else {
                AppSecReadResult::Complete(b)
            };
        }
        IncomingReqBody::Incoming(inc) => (Bytes::new(), AppSecBodySource::Incoming(inc)),
        IncomingReqBody::PrefixedStream(boxed) => {
            let (prefix, inc) = *boxed;
            (prefix, AppSecBodySource::Incoming(inc))
        }
        IncomingReqBody::Channel(rx) => (Bytes::new(), AppSecBodySource::Channel(rx)),
        IncomingReqBody::PrefixedChannel(boxed) => {
            let (prefix, rx) = *boxed;
            (prefix, AppSecBodySource::Channel(rx))
        }
    };
    if prefix.len() > max_body_bytes {
        return AppSecReadResult::ExceedsEndpointMax;
    }
    if prefix.len() > effective_limit {
        let inspect_prefix = prefix.slice(..effective_limit);
        return AppSecReadResult::ExceedsAppSecLimit {
            inspect_prefix,
            rest: src.into_prefixed(prefix),
        };
    }
    read_source_for_appsec(
        prefix.to_vec(),
        src,
        effective_limit,
        max_body_bytes,
        deadline,
        read_idle_timeout,
    )
    .await
}

#[inline]
fn next_appsec_wait_deadline(
    idle_deadline: &mut Option<tokio::time::Instant>,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
    read_idle_timeout: Duration,
) -> tokio::time::Instant {
    *idle_deadline.get_or_insert_with(|| {
        if read_idle_timeout.is_zero() {
            deadline
        } else {
            crate::proxy::l7::upstream::deadline_after(now, read_idle_timeout).min(deadline)
        }
    })
}

async fn read_source_for_appsec(
    mut out: Vec<u8>,
    mut src: AppSecBodySource,
    effective_limit: usize,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
    read_idle_timeout: Duration,
) -> AppSecReadResult {
    let mut idle_deadline: Option<tokio::time::Instant> = None;
    loop {
        let next_frame = {
            let frame_fut = src.next_frame();
            tokio::pin!(frame_fut);
            let immediate = std::future::poll_fn(|cx| match frame_fut.as_mut().poll(cx) {
                std::task::Poll::Ready(v) => std::task::Poll::Ready(Some(v)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;
            match immediate {
                Some(v) => v,
                None => {
                    let now = tokio::time::Instant::now();
                    if deadline <= now {
                        return AppSecReadResult::Timeout;
                    }
                    let wait_until = next_appsec_wait_deadline(
                        &mut idle_deadline,
                        now,
                        deadline,
                        read_idle_timeout,
                    );
                    if wait_until <= now {
                        return AppSecReadResult::Timeout;
                    }
                    match tokio::time::timeout_at(wait_until, frame_fut).await {
                        Ok(v) => v,
                        Err(_) => return AppSecReadResult::Timeout,
                    }
                }
            }
        };
        let Some(frame_res) = next_frame else {
            return AppSecReadResult::Complete(Bytes::from(out));
        };
        let frame = match frame_res {
            Ok(f) => f,
            Err(BodyFrameError::Hyper(e)) => {
                if is_hyper_client_disconnect(&e) {
                    return AppSecReadResult::ClientAborted;
                }
                return AppSecReadResult::ReadError("stream error");
            }
            Err(BodyFrameError::Channel(msg)) => return classify_channel_stream_error(&msg),
        };
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                let now = tokio::time::Instant::now();
                let _ =
                    next_appsec_wait_deadline(&mut idle_deadline, now, deadline, read_idle_timeout);
                continue;
            }
            idle_deadline = None;
            let next_len = out.len().saturating_add(data.len());
            if next_len > max_body_bytes {
                return AppSecReadResult::ExceedsEndpointMax;
            }
            out.extend_from_slice(&data);
            if out.len() > effective_limit {
                let full_prefix = Bytes::from(out);
                let inspect_prefix = full_prefix.slice(..effective_limit);
                return AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix,
                    rest: src.into_prefixed(full_prefix),
                };
            }
        }
    }
}

impl CompiledCrowdSec {
    pub(super) async fn check_appsec(
        &self,
        ctx: &super::CrowdSecRequestCtx<'_>,
        incoming_body: IncomingReqBody,
        client_ip: IpAddr,
        client: &UpstreamClient,
    ) -> CrowdSecOutcome {
        let super::CrowdSecRequestCtx {
            parts,
            req_host,
            is_tls: _,
            max_body_bytes,
            body_read_deadline,
            read_idle_timeout,
        } = *ctx;
        let declared_cl = parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        // Enforce endpoint max_body_bytes pre-flight before buffering anything for AppSec.
        if let Some(cl) = declared_cl {
            if cl > max_body_bytes as u64 {
                return CrowdSecOutcome::Block(payload_too_large_response());
            }
        }

        let effective_limit = self.appsec_body_limit.min(max_body_bytes);

        let (inspect_bytes, returned_body): (Bytes, IncomingReqBody) = if incoming_body
            .is_end_stream()
            || (declared_cl == Some(0) && matches!(incoming_body, IncomingReqBody::Buffered(_)))
        {
            (Bytes::new(), incoming_body)
        } else {
            match read_incoming_for_appsec(
                incoming_body,
                effective_limit,
                max_body_bytes,
                body_read_deadline,
                read_idle_timeout,
            )
            .await
            {
                AppSecReadResult::Complete(buf) => {
                    // Reject requests whose actual body length mismatches a declared Content-Length.
                    if let Some(cl) = declared_cl {
                        if buf.len() as u64 != cl {
                            return CrowdSecOutcome::Block(bad_request_response(
                                "request body length does not match Content-Length",
                            ));
                        }
                    }
                    (buf.clone(), IncomingReqBody::Buffered(buf))
                }
                AppSecReadResult::ExceedsEndpointMax => {
                    return CrowdSecOutcome::Block(payload_too_large_response());
                }
                AppSecReadResult::ExceedsAppSecLimit {
                    inspect_prefix,
                    rest,
                } => {
                    if self.appsec_unreadable_body_block {
                        return CrowdSecOutcome::Block(self.ban_response());
                    }
                    (inspect_prefix, rest)
                }
                AppSecReadResult::ClientAborted => {
                    debug!(
                        ip = %client_ip,
                        "client disconnected while reading request body for CrowdSec AppSec"
                    );
                    return CrowdSecOutcome::Block(client_closed_request_response(parts.version));
                }
                AppSecReadResult::Timeout => {
                    debug!(
                        ip = %client_ip,
                        "request body read timed out for CrowdSec AppSec"
                    );
                    return CrowdSecOutcome::Block(request_timeout_response(
                        parts.version,
                        "request body read timed out",
                    ));
                }
                AppSecReadResult::ReadError(reason) => {
                    debug!(ip = %client_ip, reason, "failed reading request body for CrowdSec AppSec");
                    if self.appsec_unreadable_body_block {
                        return CrowdSecOutcome::Block(self.ban_response());
                    }
                    return CrowdSecOutcome::Block(bad_request_response("unreadable request body"));
                }
            }
        };

        let Ok(appsec_uri) = self.appsec_url.parse::<http::Uri>() else {
            return if self.appsec_failure_block {
                CrowdSecOutcome::Block(self.ban_response())
            } else {
                CrowdSecOutcome::Allow(returned_body)
            };
        };

        let orig_uri = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or_else(|| parts.uri.path());

        let mut retried_key = false;
        let resp_res = loop {
            let api_key = self.api_key.read().clone();
            let body_len = inspect_bytes.len();
            let req_body = if body_len > 0 {
                UpstreamBody::full(inspect_bytes.clone())
            } else {
                UpstreamBody::empty()
            };

            let mut req = Request::new(req_body);
            *req.method_mut() = Method::POST;
            *req.uri_mut() = appsec_uri.clone();

            // Inject authoritative CrowdSec AppSec control headers FIRST via `try_insert` so
            // they are never displaced or panic even if the client sent thousands of headers.
            let hdrs = req.headers_mut();
            let _ = hdrs.try_insert(
                HeaderName::from_static("x-crowdsec-appsec-api-key"),
                api_key,
            );
            if let Ok(v) = HeaderValue::from_str(&client_ip.to_string()) {
                let _ = hdrs.try_insert(HeaderName::from_static("x-crowdsec-appsec-ip"), v);
            }
            if let Ok(v) = HeaderValue::from_str(orig_uri) {
                let _ = hdrs.try_insert(HeaderName::from_static("x-crowdsec-appsec-uri"), v);
            }
            if !req_host.is_empty() {
                if let Ok(v) = HeaderValue::from_str(req_host) {
                    let _ = hdrs.try_insert(HeaderName::from_static("x-crowdsec-appsec-host"), v);
                }
            }
            if let Ok(v) = HeaderValue::from_str(parts.method.as_str()) {
                let _ = hdrs.try_insert(HeaderName::from_static("x-crowdsec-appsec-verb"), v);
            }
            if let Some(ua) = parts.headers.get(USER_AGENT) {
                let _ = hdrs.try_insert(
                    HeaderName::from_static("x-crowdsec-appsec-user-agent"),
                    ua.clone(),
                );
            }
            let _ = hdrs.try_insert(
                HeaderName::from_static("x-crowdsec-appsec-http-version"),
                HeaderValue::from_static(http_version_code(parts.version)),
            );
            if body_len > 0 {
                let _ = hdrs.try_insert(CONTENT_LENGTH, HeaderValue::from(body_len));
            }

            // Forward original request headers, excluding hop-by-hop, Host, Content-Length, and
            // any client-supplied `X-Crowdsec-Appsec-*` headers (anti-spoofing).
            for (name, val) in &parts.headers {
                let s = name.as_str();
                if *name == HOST
                    || *name == CONTENT_LENGTH
                    || is_hop_by_hop_header(s)
                    || s.starts_with("x-crowdsec-appsec-")
                {
                    continue;
                }
                if hdrs.try_append(name.clone(), val.clone()).is_err() {
                    break;
                }
            }

            let Some(appsec_budget) = self.remaining_lapi_budget(body_read_deadline) else {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        ip = %client_ip,
                        unreachable_block = self.appsec_unreachable_block,
                        suppressed,
                        "CrowdSec AppSec skipped: request deadline exceeded"
                    );
                }
                return if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(self.ban_response())
                } else {
                    CrowdSecOutcome::Allow(returned_body)
                };
            };
            let res = tokio::time::timeout(appsec_budget, client.request(req)).await;
            if let Ok(Ok(ref r)) = res {
                if r.status() == StatusCode::UNAUTHORIZED
                    && !retried_key
                    && self.try_reload_key_file().await
                {
                    retried_key = true;
                    continue;
                }
            }
            break res;
        };

        match resp_res {
            Ok(Ok(resp)) => {
                let status = resp.status();
                if status == StatusCode::OK {
                    CrowdSecOutcome::Allow(returned_body)
                } else if status == StatusCode::FORBIDDEN {
                    debug!(ip = %client_ip, host = req_host, uri = orig_uri, "CrowdSec AppSec blocked request");
                    CrowdSecOutcome::Block(self.ban_response())
                } else {
                    if let Some(suppressed) = self.warn_throttle.should_log() {
                        warn!(
                            ip = %client_ip,
                            status = status.as_u16(),
                            failure_block = self.appsec_failure_block,
                            suppressed,
                            "CrowdSec AppSec returned unexpected status"
                        );
                    }
                    if self.appsec_failure_block {
                        CrowdSecOutcome::Block(self.ban_response())
                    } else {
                        CrowdSecOutcome::Allow(returned_body)
                    }
                }
            }
            Ok(Err(e)) => {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        ip = %client_ip,
                        error = %e,
                        unreachable_block = self.appsec_unreachable_block,
                        suppressed,
                        "CrowdSec AppSec unreachable"
                    );
                }
                if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(self.ban_response())
                } else {
                    CrowdSecOutcome::Allow(returned_body)
                }
            }
            Err(_) => {
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        ip = %client_ip,
                        unreachable_block = self.appsec_unreachable_block,
                        suppressed,
                        "CrowdSec AppSec request timed out"
                    );
                }
                if self.appsec_unreachable_block {
                    CrowdSecOutcome::Block(self.ban_response())
                } else {
                    CrowdSecOutcome::Allow(returned_body)
                }
            }
        }
    }
}
