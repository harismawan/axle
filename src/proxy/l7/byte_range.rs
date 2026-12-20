use crate::proxy::l7::{error_json, ProxyBody};
use crate::util::parse_imf_fixdate_unix;
use http::header::{
    HeaderMap, HeaderValue, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_RANGE, DATE,
    ETAG, IF_RANGE, LAST_MODIFIED, RANGE,
};
use http::{Response, StatusCode};
use std::fmt::{self, Write as _};

/// Fixed-capacity stack string buffer avoiding heap `String` allocation when formatting small
/// response headers (`Content-Range`) on hot paths.
struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    #[inline]
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> fmt::Write for StackBuf<N> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        if end > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Outcome of evaluating a single RFC 9110 §14.1.2 `Range: bytes=...` request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByteRangeOutcome {
    /// No applicable single byte range (absent, non-`GET`, non-`200`, `Content-Encoding` or
    /// `Content-Range` present, `Accept-Ranges: none`, `If-Range` mismatch, non-`bytes` unit,
    /// multi-range, or syntactically invalid — serve full `200 OK`).
    Ignore,
    /// Satisfiable inclusive byte range `[start..=end]` (`start <= end < total`).
    Satisfiable { start: u64, end: u64 },
    /// Syntactically valid single byte range that cannot be satisfied on `total` bytes (`416`).
    Unsatisfiable,
}

#[inline]
pub(crate) fn format_content_range(start: u64, end: u64, total: u64) -> HeaderValue {
    // Max length: "bytes " (6) + u64 (20) + "-" (1) + u64 (20) + "/" (1) + u64 (20) = 68 bytes.
    let mut s = StackBuf::<72>::new();
    let _ = write!(s, "bytes {start}-{end}/{total}");
    HeaderValue::from_bytes(s.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static("bytes */0"))
}

#[inline]
pub(crate) fn format_unsatisfiable_content_range(total: u64) -> HeaderValue {
    // Max length: "bytes */" (8) + u64 (20) = 28 bytes.
    let mut s = StackBuf::<32>::new();
    let _ = write!(s, "bytes */{total}");
    HeaderValue::from_bytes(s.as_bytes()).unwrap_or_else(|_| HeaderValue::from_static("bytes */0"))
}

/// Returns `true` if `headers` explicitly disables range requests via `Accept-Ranges: none`
/// (including conflicting or folded lists such as `Accept-Ranges: bytes, none` or non-UTF-8
/// sibling tokens — fail closed).
#[inline]
pub(crate) fn accept_ranges_is_none(headers: &HeaderMap) -> bool {
    headers.get_all(ACCEPT_RANGES).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"none"))
    })
}

/// Build an RFC 9110 §15.5.17 `416 Range Not Satisfiable` response without attaching the target
/// representation's `Cache-Control` (preventing CDN cache poisoning of `immutable` / `public`
/// URLs), `ETag`, `Last-Modified`, or `Vary`.
pub(crate) fn build_range_not_satisfiable_response(total: u64) -> Response<ProxyBody> {
    let mut resp = error_json(StatusCode::RANGE_NOT_SATISFIABLE, "range not satisfiable");
    let headers = resp.headers_mut();
    headers.insert(CONTENT_RANGE, format_unsatisfiable_content_range(total));
    headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// RFC 9110 §8.8.3 strong entity-tag validation on raw bytes:
/// `entity-tag = DQUOTE *etagc DQUOTE`, where `etagc = %x21 / %x23-7E / obs-text (%x80-FF)`.
#[inline]
fn is_strong_etag(bytes: &[u8]) -> bool {
    bytes.len() >= 2
        && bytes[0] == b'"'
        && bytes[bytes.len() - 1] == b'"'
        && bytes[1..bytes.len() - 1]
            .iter()
            .all(|&c| c == 0x21 || (0x23..=0x7E).contains(&c) || c >= 0x80)
}

/// RFC 9110 §13.1.5 `If-Range` evaluation when the strong ETag and `mtime_secs` are known directly
/// (e.g. `static_files` fingerprint). Matches ONLY on exact strong ETag equality (weak `W/` tags
/// MUST NOT match) OR exact `Last-Modified` HTTP-date equality. Missing `If-Range` matches.
pub(crate) fn if_range_matches_fp(
    req_headers: &HeaderMap,
    strong_etag: &HeaderValue,
    mtime_secs: u64,
) -> bool {
    let mut vals = req_headers.get_all(IF_RANGE).iter();
    let Some(hv) = vals.next() else {
        return true;
    };
    if vals.next().is_some() {
        // Multiple If-Range headers are malformed: fail closed to full 200 OK.
        return false;
    }
    let trimmed = hv.as_bytes().trim_ascii();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed[0] == b'"' {
        return is_strong_etag(trimmed) && strong_etag.as_bytes() == trimmed;
    }
    if trimmed.starts_with(b"W/") || trimmed.starts_with(b"w/") {
        return false;
    }
    let Ok(trimmed_str) = std::str::from_utf8(trimmed) else {
        return false;
    };
    mtime_secs > 0 && parse_imf_fixdate_unix(trimmed_str) == Some(mtime_secs)
}

/// RFC 9110 §13.1.5 + §8.8.2.2 `If-Range` evaluation against arbitrary buffered/cached response
/// headers.
///
/// - Missing `If-Range` matches (`true`).
/// - Duplicate or empty `If-Range` fails closed (`false`).
/// - Entity-tag (`"..."`): requires a single valid strong `ETag` header on `resp_headers` with
///   exact byte equality (weak `W/` tags and invalid `etagc` MUST NOT match).
/// - HTTP-date: requires exact string equality with a single valid IMF-fixdate `Last-Modified`
///   header (`lm_ts > 0`) AND a single valid `Date` header on `resp_headers` with `date_ts > lm_ts`
///   (proving `Last-Modified` is a strong validator under RFC 9110 §8.8.2.2).
pub(crate) fn if_range_matches_headers(req_headers: &HeaderMap, resp_headers: &HeaderMap) -> bool {
    let mut vals = req_headers.get_all(IF_RANGE).iter();
    let Some(hv) = vals.next() else {
        return true;
    };
    if vals.next().is_some() {
        return false;
    }
    let trimmed = hv.as_bytes().trim_ascii();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed[0] == b'"' {
        if !is_strong_etag(trimmed) {
            return false;
        }
        let mut etags = resp_headers.get_all(ETAG).iter();
        let Some(resp_etag) = etags.next() else {
            return false;
        };
        if etags.next().is_some() {
            return false;
        }
        let resp_trimmed = resp_etag.as_bytes().trim_ascii();
        return resp_trimmed == trimmed;
    }
    if trimmed.starts_with(b"W/") || trimmed.starts_with(b"w/") {
        return false;
    }
    let Ok(req_str) = std::str::from_utf8(trimmed) else {
        return false;
    };
    let mut lms = resp_headers.get_all(LAST_MODIFIED).iter();
    let Some(resp_lm) = lms.next() else {
        return false;
    };
    if lms.next().is_some() {
        return false;
    }
    let Ok(lm_raw) = resp_lm.to_str() else {
        return false;
    };
    let lm_trimmed = lm_raw.trim();
    // RFC 9110 §13.1.5 requires exact match against the representation's `Last-Modified` field value.
    if lm_trimmed != req_str {
        return false;
    }
    let Some(lm_ts) = parse_imf_fixdate_unix(lm_trimmed) else {
        return false;
    };
    if lm_ts == 0 {
        return false;
    }
    // RFC 9110 §8.8.2.2: `Last-Modified` is only a strong validator for `If-Range` when the
    // origin's `Date` header is strictly later than `Last-Modified` (at least 1s difference).
    let mut dates = resp_headers.get_all(DATE).iter();
    let Some(resp_date) = dates.next() else {
        return false;
    };
    if dates.next().is_some() {
        return false;
    }
    let Ok(date_raw) = resp_date.to_str() else {
        return false;
    };
    parse_imf_fixdate_unix(date_raw.trim()).is_some_and(|date_ts| date_ts > lm_ts)
}

/// Evaluate whether a buffered/cached upstream response should be served as a single byte range.
#[inline]
pub(crate) fn evaluate_response_byte_range(
    req_headers: &HeaderMap,
    resp_headers: &HeaderMap,
    status: StatusCode,
    total: u64,
    is_head: bool,
) -> ByteRangeOutcome {
    if is_head
        || status != StatusCode::OK
        || !req_headers.contains_key(RANGE)
        || resp_headers.contains_key(CONTENT_ENCODING)
        || resp_headers.contains_key(CONTENT_RANGE)
        || accept_ranges_is_none(resp_headers)
    {
        return ByteRangeOutcome::Ignore;
    }
    if !if_range_matches_headers(req_headers, resp_headers) {
        return ByteRangeOutcome::Ignore;
    }
    parse_single_byte_range(req_headers, total)
}

/// Compare two non-empty ASCII digit strings numerically without overflowing `u64`.
fn decimal_str_gt(a: &str, b: &str) -> bool {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b)).is_gt()
}

/// RFC 9110 §14.1.2 single byte-range parser (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`).
/// Multi-range specs, non-`bytes` units, and syntactically invalid specs return `Ignore` (serve 200).
pub(crate) fn parse_single_byte_range(req_headers: &HeaderMap, total: u64) -> ByteRangeOutcome {
    let mut vals = req_headers.get_all(RANGE).iter();
    let Some(hv) = vals.next() else {
        return ByteRangeOutcome::Ignore;
    };
    if vals.next().is_some() {
        // Multiple Range headers combine with `,` (multi-range): ignore and serve 200 OK.
        return ByteRangeOutcome::Ignore;
    }
    let Ok(raw) = hv.to_str() else {
        return ByteRangeOutcome::Ignore;
    };
    let trimmed = raw.trim();
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return ByteRangeOutcome::Ignore;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return ByteRangeOutcome::Ignore;
    }
    let spec = spec.trim();
    if spec.is_empty() || spec.contains(',') {
        return ByteRangeOutcome::Ignore;
    }
    let Some((first_str, last_str)) = spec.split_once('-') else {
        return ByteRangeOutcome::Ignore;
    };
    if first_str.is_empty() && last_str.is_empty() {
        return ByteRangeOutcome::Ignore;
    }
    if (!first_str.is_empty() && !first_str.bytes().all(|b| b.is_ascii_digit()))
        || (!last_str.is_empty() && !last_str.bytes().all(|b| b.is_ascii_digit()))
    {
        return ByteRangeOutcome::Ignore;
    }

    // Suffix-byte-range: `bytes=-N`
    if first_str.is_empty() {
        let suffix = last_str.parse::<u64>().unwrap_or(u64::MAX);
        if suffix == 0 || total == 0 {
            return ByteRangeOutcome::Unsatisfiable;
        }
        let len = suffix.min(total);
        return ByteRangeOutcome::Satisfiable {
            start: total - len,
            end: total - 1,
        };
    }

    // Open-ended int-range: `bytes=N-`
    if last_str.is_empty() {
        let Ok(start) = first_str.parse::<u64>() else {
            return ByteRangeOutcome::Unsatisfiable;
        };
        if total == 0 || start >= total {
            return ByteRangeOutcome::Unsatisfiable;
        }
        return ByteRangeOutcome::Satisfiable {
            start,
            end: total - 1,
        };
    }

    // Closed int-range: `bytes=M-N`
    match (first_str.parse::<u64>(), last_str.parse::<u64>()) {
        (Ok(start), Ok(end)) => {
            if start > end {
                ByteRangeOutcome::Ignore
            } else if total == 0 || start >= total {
                ByteRangeOutcome::Unsatisfiable
            } else {
                ByteRangeOutcome::Satisfiable {
                    start,
                    end: end.min(total - 1),
                }
            }
        }
        (Ok(start), Err(_)) => {
            // `end` > u64::MAX >= start
            if total == 0 || start >= total {
                ByteRangeOutcome::Unsatisfiable
            } else {
                ByteRangeOutcome::Satisfiable {
                    start,
                    end: total - 1,
                }
            }
        }
        (Err(_), Ok(_)) => {
            // `start` > u64::MAX >= end => start > end => invalid
            ByteRangeOutcome::Ignore
        }
        (Err(_), Err(_)) => {
            if decimal_str_gt(first_str, last_str) {
                ByteRangeOutcome::Ignore
            } else {
                ByteRangeOutcome::Unsatisfiable
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_range_matches_headers_enforces_strong_etag_and_strong_exact_date() {
        let mut resp = HeaderMap::new();
        resp.insert(ETAG, HeaderValue::from_static("\"abc-123\""));
        resp.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        resp.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:01 GMT"),
        );

        // Missing If-Range matches
        assert!(if_range_matches_headers(&HeaderMap::new(), &resp));

        // Exact strong ETag matches
        let mut req = HeaderMap::new();
        req.insert(IF_RANGE, HeaderValue::from_static("\"abc-123\""));
        assert!(if_range_matches_headers(&req, &resp));

        // Weak ETag in request fails closed
        req.insert(IF_RANGE, HeaderValue::from_static("W/\"abc-123\""));
        assert!(!if_range_matches_headers(&req, &resp));

        // Malformed ETag (unclosed quote or illegal SP/HTAB inside etagc) fails closed
        req.insert(IF_RANGE, HeaderValue::from_static("\"abc-123"));
        assert!(!if_range_matches_headers(&req, &resp));
        let mut sp_resp = HeaderMap::new();
        sp_resp.insert(ETAG, HeaderValue::from_static("\"abc 123\""));
        req.insert(IF_RANGE, HeaderValue::from_static("\"abc 123\""));
        assert!(!if_range_matches_headers(&req, &sp_resp));

        // Valid obs-text (0x80..=0xFF) strong ETag matches on raw bytes
        let obs_etag = HeaderValue::from_bytes(b"\"tag-\x80\xff\"").unwrap();
        let mut obs_resp = HeaderMap::new();
        obs_resp.insert(ETAG, obs_etag.clone());
        req.insert(IF_RANGE, obs_etag);
        assert!(if_range_matches_headers(&req, &obs_resp));

        // Exact Last-Modified matches when Date > Last-Modified; non-exact formatting or different timestamp fails
        req.insert(
            IF_RANGE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert!(if_range_matches_headers(&req, &resp));
        req.insert(
            IF_RANGE,
            HeaderValue::from_static("BOGUS, 21 Oct 2015 07:28:00 gmt"),
        );
        assert!(!if_range_matches_headers(&req, &resp));
        req.insert(
            IF_RANGE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:01 GMT"),
        );
        assert!(!if_range_matches_headers(&req, &resp));

        // Leap-second clamp must not alias :60 to :59
        let mut resp_59 = HeaderMap::new();
        resp_59.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:59 GMT"),
        );
        resp_59.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
        );
        req.insert(
            IF_RANGE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:60 GMT"),
        );
        assert!(!if_range_matches_headers(&req, &resp_59));

        // RFC 9110 §8.8.2.2: missing, same-second, earlier, or duplicate Date makes Last-Modified weak
        req.insert(
            IF_RANGE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        let mut no_date = HeaderMap::new();
        no_date.insert(
            LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert!(!if_range_matches_headers(&req, &no_date));

        let mut same_sec = no_date.clone();
        same_sec.insert(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        assert!(!if_range_matches_headers(&req, &same_sec));

        let mut dup_date = resp.clone();
        dup_date.append(
            DATE,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:02 GMT"),
        );
        assert!(!if_range_matches_headers(&req, &dup_date));

        // Duplicate If-Range fails closed
        req.insert(IF_RANGE, HeaderValue::from_static("\"abc-123\""));
        req.append(IF_RANGE, HeaderValue::from_static("\"abc-123\""));
        assert!(!if_range_matches_headers(&req, &resp));

        // Weak ETag on response never satisfies If-Range strong comparison
        let mut weak_resp = HeaderMap::new();
        weak_resp.insert(ETAG, HeaderValue::from_static("W/\"abc-123\""));
        let mut strong_req = HeaderMap::new();
        strong_req.insert(IF_RANGE, HeaderValue::from_static("\"abc-123\""));
        assert!(!if_range_matches_headers(&strong_req, &weak_resp));

        // Duplicate ETag on response fails closed
        let mut dup_resp = HeaderMap::new();
        dup_resp.append(ETAG, HeaderValue::from_static("\"abc-123\""));
        dup_resp.append(ETAG, HeaderValue::from_static("\"abc-123\""));
        assert!(!if_range_matches_headers(&strong_req, &dup_resp));

        // Missing ETag / Last-Modified fails closed when If-Range is supplied
        assert!(!if_range_matches_headers(&strong_req, &HeaderMap::new()));
    }

    #[test]
    fn evaluate_response_byte_range_respects_status_encoding_and_accept_ranges_none() {
        let mut req = HeaderMap::new();
        req.insert(RANGE, HeaderValue::from_static("bytes=0-3"));

        let resp = HeaderMap::new();
        assert_eq!(
            evaluate_response_byte_range(&req, &resp, StatusCode::OK, 10, false),
            ByteRangeOutcome::Satisfiable { start: 0, end: 3 }
        );
        // HEAD or non-200 ignored
        assert_eq!(
            evaluate_response_byte_range(&req, &resp, StatusCode::OK, 10, true),
            ByteRangeOutcome::Ignore
        );
        assert_eq!(
            evaluate_response_byte_range(&req, &resp, StatusCode::CREATED, 10, false),
            ByteRangeOutcome::Ignore
        );

        // Content-Encoding or pre-existing Content-Range present -> ignore
        let mut enc_resp = HeaderMap::new();
        enc_resp.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            evaluate_response_byte_range(&req, &enc_resp, StatusCode::OK, 10, false),
            ByteRangeOutcome::Ignore
        );
        let mut cr_resp = HeaderMap::new();
        cr_resp.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 0-9/100"));
        assert_eq!(
            evaluate_response_byte_range(&req, &cr_resp, StatusCode::OK, 10, false),
            ByteRangeOutcome::Ignore
        );

        // Accept-Ranges: none, folded bytes+none, or non-UTF-8 sibling token + none -> ignore
        let mut none_resp = HeaderMap::new();
        none_resp.insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
        assert_eq!(
            evaluate_response_byte_range(&req, &none_resp, StatusCode::OK, 10, false),
            ByteRangeOutcome::Ignore
        );
        none_resp.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes, NONE"));
        assert!(accept_ranges_is_none(&none_resp));
        assert_eq!(
            evaluate_response_byte_range(&req, &none_resp, StatusCode::OK, 10, false),
            ByteRangeOutcome::Ignore
        );
        none_resp.insert(
            ACCEPT_RANGES,
            HeaderValue::from_bytes(b"\xff, none").unwrap(),
        );
        assert!(accept_ranges_is_none(&none_resp));
        assert_eq!(
            evaluate_response_byte_range(&req, &none_resp, StatusCode::OK, 10, false),
            ByteRangeOutcome::Ignore
        );

        // Stack-formatted Content-Range helpers match exact RFC format
        assert_eq!(
            format_content_range(0, 9, 100),
            HeaderValue::from_static("bytes 0-9/100")
        );
        assert_eq!(
            format_unsatisfiable_content_range(0),
            HeaderValue::from_static("bytes */0")
        );
    }
}
