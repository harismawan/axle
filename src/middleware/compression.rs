use crate::config::CompressionConfig;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::header::{
    HeaderMap, HeaderValue, ACCEPT_ENCODING, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING,
    CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, VARY,
};
use std::io::Write;
use std::sync::Arc;

/// Responses at or above this byte size are compressed on Tokio's blocking thread pool
/// so large gzip workloads do not stall async reactor worker threads.
pub const COMPRESS_OFFLOAD_THRESHOLD: usize = 64 * 1024;
/// Brotli quality 4 does substantially more CPU work per KiB than gzip-fast; offload earlier
/// so 16-64 KiB responses do not block Tokio worker threads for 1-3ms.
pub const BROTLI_OFFLOAD_THRESHOLD: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Brotli,
    Gzip,
}

impl Encoding {
    #[inline]
    pub fn header_value(self) -> HeaderValue {
        match self {
            Self::Brotli => HeaderValue::from_static("br"),
            Self::Gzip => HeaderValue::from_static("gzip"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledCompression {
    pub enabled: bool,
    pub min_bytes: usize,
    pub gzip: bool,
    pub brotli: bool,
    pub excluded_content_types: Arc<[String]>,
    pub included_content_types: Arc<[String]>,
    pub default_encoding: Option<Encoding>,
    pub prefer_gzip: bool,
}

#[inline]
fn matches_media_type_pattern(ct: &str, pattern_lower: &str) -> bool {
    let media = ct.split(';').next().unwrap_or(ct).trim();
    if pattern_lower == "*" || pattern_lower == "*/*" {
        return !media.is_empty();
    }
    if let Some(prefix) = pattern_lower.strip_suffix('*') {
        starts_with_ignore_ascii_case(media, prefix)
    } else {
        media.eq_ignore_ascii_case(pattern_lower)
    }
}

#[inline]
fn is_default_incompressible_ct(ct: &str) -> bool {
    (starts_with_ignore_ascii_case(ct, "image/")
        && !starts_with_ignore_ascii_case(ct, "image/svg+xml"))
        || starts_with_ignore_ascii_case(ct, "video/")
        || starts_with_ignore_ascii_case(ct, "audio/")
        || starts_with_ignore_ascii_case(ct, "font/woff2")
        || starts_with_ignore_ascii_case(ct, "font/woff")
        || starts_with_ignore_ascii_case(ct, "application/zip")
        || starts_with_ignore_ascii_case(ct, "application/gzip")
        || starts_with_ignore_ascii_case(ct, "application/x-gzip")
        || starts_with_ignore_ascii_case(ct, "application/zstd")
        || starts_with_ignore_ascii_case(ct, "application/x-bzip2")
        || starts_with_ignore_ascii_case(ct, "application/x-xz")
        || starts_with_ignore_ascii_case(ct, "application/x-7z-compressed")
        || starts_with_ignore_ascii_case(ct, "application/vnd.rar")
        || starts_with_ignore_ascii_case(ct, "application/pdf")
        || starts_with_ignore_ascii_case(ct, "application/octet-stream")
        || starts_with_ignore_ascii_case(ct, "text/event-stream")
        || starts_with_ignore_ascii_case(ct, "application/grpc")
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Append `canonical` to `Vary` if `Vary` does not already list `*` or `token_lower`.
#[inline]
pub(crate) fn ensure_vary_token(
    resp_headers: &mut HeaderMap,
    token_lower: &str,
    canonical: HeaderValue,
) {
    for val in resp_headers.get_all(VARY) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim();
                if t == "*" || t.eq_ignore_ascii_case(token_lower) {
                    return;
                }
            }
        }
    }
    let _ = resp_headers.try_append(VARY, canonical);
}

/// Append `Vary: Accept-Encoding` if `Vary` does not already list `*` or `Accept-Encoding`.
#[inline]
pub fn ensure_vary_accept_encoding(resp_headers: &mut HeaderMap) {
    ensure_vary_token(
        resp_headers,
        "accept-encoding",
        HeaderValue::from_static("Accept-Encoding"),
    );
}

/// Weaken a strong `ETag` (`"abc"` -> `W/"abc"`) when applying a content-coding (RFC 9110 §8.8.3.3).
/// Operates on raw bytes so ETags containing RFC 9110 `obs-text` bytes are still weakened.
#[inline]
pub fn weaken_strong_etag(resp_headers: &mut HeaderMap) {
    let Some(etag) = resp_headers.get(ETAG) else {
        return;
    };
    let bytes = etag.as_bytes();
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |i| i + 1);
    let trimmed = &bytes[start..end];
    if trimmed.first() == Some(&b'"') {
        let mut weak = Vec::with_capacity(trimmed.len() + 2);
        weak.extend_from_slice(b"W/");
        weak.extend_from_slice(trimmed);
        if let Ok(val) = HeaderValue::from_bytes(&weak) {
            // Remove first so `try_insert` succeeds even at `HeaderMap::MAX_SIZE` (and fails
            // closed by dropping the strong validator rather than leaving it unweakened).
            resp_headers.remove(ETAG);
            let _ = resp_headers.try_insert(ETAG, val);
        }
    }
}

/// Strictly parse RFC 9110 §12.4.2 `qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )`.
/// Returns scaled `0..=1000` or `None` if malformed.
fn parse_rfc9110_qvalue(v: &str) -> Option<u16> {
    let bytes = v.as_bytes();
    match bytes.first().copied()? {
        b'0' => match bytes.get(1) {
            None => Some(0),
            Some(b'.') => {
                let frac = &bytes[2..];
                if frac.len() > 3 || !frac.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                let mut q: u16 = 0;
                let mut scale: u16 = 100;
                for &d in frac {
                    q += u16::from(d - b'0') * scale;
                    scale /= 10;
                }
                Some(q)
            }
            _ => None,
        },
        b'1' => match bytes.get(1) {
            None => Some(1000),
            Some(b'.') => {
                let frac = &bytes[2..];
                if frac.len() > 3 || !frac.iter().all(|&b| b == b'0') {
                    return None;
                }
                Some(1000)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Parse RFC 9110 §12.4.2 quality value `q` from semicolon-separated parameters.
/// Returns `Some(0..=1000)` (scaled by 1000) or `None` if invalid.
fn parse_q_value<'a>(params: impl Iterator<Item = &'a str>) -> Option<u16> {
    let mut q: u16 = 1000;
    for raw in params {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        let Some((k, v)) = p.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("q") {
            q = parse_rfc9110_qvalue(v.trim())?;
        }
    }
    Some(q)
}

impl CompiledCompression {
    pub fn compile(cfg: &CompressionConfig) -> Self {
        let excluded_content_types = cfg
            .excluded_content_types
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let included_content_types = cfg
            .included_content_types
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let default_encoding = cfg
            .default_encoding
            .as_deref()
            .map(str::trim)
            .and_then(|enc| {
                if enc.eq_ignore_ascii_case("br") || enc.eq_ignore_ascii_case("brotli") {
                    cfg.brotli.then_some(Encoding::Brotli)
                } else if enc.eq_ignore_ascii_case("gzip") {
                    cfg.gzip.then_some(Encoding::Gzip)
                } else {
                    None
                }
            });
        Self {
            enabled: cfg.enabled,
            min_bytes: cfg.min_bytes,
            gzip: cfg.gzip,
            brotli: cfg.brotli,
            excluded_content_types,
            included_content_types,
            default_encoding,
            prefer_gzip: cfg.prefer_gzip,
        }
    }

    /// Whether Brotli wins for these effective `q`-values (ties follow `prefer_gzip`).
    #[inline]
    fn brotli_wins(&self, eff_br: u16, eff_gzip: u16) -> bool {
        if self.prefer_gzip {
            eff_br > eff_gzip
        } else {
            eff_br >= eff_gzip
        }
    }

    /// Pick the best enabled encoding accepted by the client, honoring RFC 9110 `q`-weights
    /// across all `Accept-Encoding` headers (ties broken as `br` over `gzip` unless `prefer_gzip`).
    /// Falls back to `default_encoding` only when no `Accept-Encoding` header was sent.
    #[inline]
    pub fn negotiate(&self, req_headers: &HeaderMap) -> Option<Encoding> {
        if !self.enabled {
            return None;
        }
        let mut all = req_headers.get_all(ACCEPT_ENCODING).iter();
        let Some(first) = all.next() else {
            return self.default_encoding;
        };
        let second = all.next();

        // Ultra-fast paths for the two most common single-header single-token cases
        if second.is_none() {
            if let Ok(ae) = first.to_str() {
                if ae.eq_ignore_ascii_case("gzip") {
                    return self.gzip.then_some(Encoding::Gzip);
                }
                if ae.eq_ignore_ascii_case("br") {
                    return self.brotli.then_some(Encoding::Brotli);
                }
            }
        }

        let (eff_br, eff_gzip) =
            self.negotiate_q_values(std::iter::once(first).chain(second).chain(all));

        if eff_br == 0 && eff_gzip == 0 {
            None
        } else if self.brotli_wins(eff_br, eff_gzip) {
            Some(Encoding::Brotli)
        } else {
            Some(Encoding::Gzip)
        }
    }

    /// Return all enabled acceptable encodings sorted by descending client `q`-value
    /// (tie-breaking `Brotli` ahead of `Gzip` unless `prefer_gzip`). Used for pre-compressed sidecar fallback
    /// (e.g. trying `.br` first, then `.gz` when client sends `Accept-Encoding: gzip, deflate, br`).
    pub fn negotiate_ordered(&self, req_headers: &HeaderMap) -> smallvec::SmallVec<[Encoding; 2]> {
        let mut out = smallvec::SmallVec::new();
        if !self.enabled || (!self.gzip && !self.brotli) {
            return out;
        }
        let (eff_br, eff_gzip) =
            self.negotiate_q_values(req_headers.get_all(ACCEPT_ENCODING).iter());

        if eff_br > 0 && eff_gzip > 0 {
            if self.brotli_wins(eff_br, eff_gzip) {
                out.push(Encoding::Brotli);
                out.push(Encoding::Gzip);
            } else {
                out.push(Encoding::Gzip);
                out.push(Encoding::Brotli);
            }
        } else if eff_br > 0 {
            out.push(Encoding::Brotli);
        } else if eff_gzip > 0 {
            out.push(Encoding::Gzip);
        }
        out
    }

    fn negotiate_q_values<'a>(&self, headers: impl Iterator<Item = &'a HeaderValue>) -> (u16, u16) {
        let mut br_q: Option<u16> = None;
        let mut gzip_q: Option<u16> = None;
        let mut star_q: Option<u16> = None;

        for hdr in headers {
            let Ok(ae) = hdr.to_str() else {
                continue;
            };
            for token in ae.split(',') {
                let mut parts = token.trim().split(';');
                let enc = parts.next().unwrap_or("").trim();
                if enc.is_empty() {
                    continue;
                }
                let Some(q) = parse_q_value(parts) else {
                    continue;
                };
                if enc.eq_ignore_ascii_case("br") {
                    br_q = Some(br_q.map_or(q, |prev| prev.min(q)));
                } else if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip") {
                    gzip_q = Some(gzip_q.map_or(q, |prev| prev.min(q)));
                } else if enc == "*" {
                    star_q = Some(star_q.map_or(q, |prev| prev.min(q)));
                }
            }
        }

        let eff_br = if self.brotli {
            br_q.or(star_q).unwrap_or(0)
        } else {
            0
        };
        let eff_gzip = if self.gzip {
            gzip_q.or(star_q).unwrap_or(0)
        } else {
            0
        };
        (eff_br, eff_gzip)
    }

    #[inline]
    fn is_content_type_eligible(&self, ct: Option<&str>) -> bool {
        let ct = ct.map(str::trim);
        // Never buffer or compress streaming protocols (SSE / gRPC), even when `included_content_types`
        // contains broad patterns like `text/*` or `*/*`.
        if let Some(ct) = ct {
            if starts_with_ignore_ascii_case(ct, "text/event-stream")
                || starts_with_ignore_ascii_case(ct, "application/grpc")
            {
                return false;
            }
        }
        if !self.included_content_types.is_empty() {
            let Some(ct) = ct else {
                return false;
            };
            if !self
                .included_content_types
                .iter()
                .any(|pat| matches_media_type_pattern(ct, pat))
            {
                return false;
            }
            if self
                .excluded_content_types
                .iter()
                .any(|pat| matches_media_type_pattern(ct, pat))
            {
                return false;
            }
            return true;
        }
        if let Some(ct) = ct {
            if is_default_incompressible_ct(ct) {
                return false;
            }
            if self
                .excluded_content_types
                .iter()
                .any(|pat| matches_media_type_pattern(ct, pat))
            {
                return false;
            }
        }
        true
    }

    /// Check response headers alone (before reading a streaming body) to decide whether
    /// buffering the response for on-the-fly compression is eligible.
    #[inline]
    pub fn could_compress_headers(&self, resp_headers: &HeaderMap) -> bool {
        if !self.enabled {
            return false;
        }
        if resp_headers.contains_key(CONTENT_ENCODING) || resp_headers.contains_key(CONTENT_RANGE) {
            return false;
        }
        for cc in resp_headers.get_all(CACHE_CONTROL) {
            if let Ok(s) = cc.to_str() {
                if s.split(',')
                    .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
                {
                    return false;
                }
            }
        }
        if let Some(cl) = resp_headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
        {
            if cl < self.min_bytes {
                return false;
            }
        }
        let ct = resp_headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
        self.is_content_type_eligible(ct)
    }

    #[inline]
    pub fn should_compress(&self, body_len: usize, resp_headers: &HeaderMap) -> bool {
        if !self.enabled || body_len < self.min_bytes {
            return false;
        }
        if resp_headers.contains_key(CONTENT_ENCODING) || resp_headers.contains_key(CONTENT_RANGE) {
            return false;
        }
        for cc in resp_headers.get_all(CACHE_CONTROL) {
            if let Ok(s) = cc.to_str() {
                if s.split(',')
                    .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
                {
                    return false;
                }
            }
        }
        let ct = resp_headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
        self.is_content_type_eligible(ct)
    }

    /// Zero-allocation variant of `should_compress` for static files where `Content-Type` and
    /// optional `Cache-Control` are already known without constructing a temporary `HeaderMap`.
    #[inline]
    pub fn should_compress_static(
        &self,
        body_len: usize,
        content_type: &HeaderValue,
        cache_control: Option<&HeaderValue>,
    ) -> bool {
        if !self.enabled || body_len < self.min_bytes {
            return false;
        }
        if let Some(cc) = cache_control.and_then(|v| v.to_str().ok()) {
            if cc
                .split(',')
                .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
            {
                return false;
            }
        }
        self.is_content_type_eligible(content_type.to_str().ok())
    }
}

/// Outcome of a bounded async compression attempt, distinguishing truly incompressible payloads
/// from transient semaphore saturation so callers (e.g. `CachedResponse::get_or_compress_async`)
/// never permanently poison a memoization cell when the compression pool is momentarily busy.
pub(crate) enum CompressOutcome {
    Compressed(Bytes),
    Incompressible,
    Busy,
}

impl CompiledCompression {
    /// Compress raw bytes using `enc`, returning `Some(compressed)` only if strictly smaller.
    #[inline]
    pub fn compress_bytes(&self, enc: Encoding, input: &[u8]) -> Option<Bytes> {
        compress_bytes_raw(enc, input)
    }

    /// Compress `input`, offloading large payloads (`>= 64 KiB` gzip, `>= 16 KiB` brotli)
    /// to `tokio::task::spawn_blocking` under a bounded concurrency semaphore so compression
    /// bursts cannot starve Tokio's blocking pool.
    pub(crate) async fn compress_bytes_async_outcome(
        enc: Encoding,
        input: Bytes,
    ) -> CompressOutcome {
        let threshold = match enc {
            Encoding::Gzip => COMPRESS_OFFLOAD_THRESHOLD,
            Encoding::Brotli => BROTLI_OFFLOAD_THRESHOLD,
        };
        if input.len() < threshold {
            return match compress_bytes_raw(enc, &input) {
                Some(b) => CompressOutcome::Compressed(b),
                None => CompressOutcome::Incompressible,
            };
        }
        static COMPRESS_SEM: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
            std::sync::OnceLock::new();
        let sem = COMPRESS_SEM.get_or_init(|| {
            let cpus = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            std::sync::Arc::new(tokio::sync::Semaphore::new((cpus * 2).clamp(4, 64)))
        });
        let Ok(_permit) = sem.clone().try_acquire_owned() else {
            return CompressOutcome::Busy;
        };
        match tokio::task::spawn_blocking(move || {
            let _guard = _permit;
            compress_bytes_raw(enc, &input)
        })
        .await
        {
            Ok(Some(b)) => CompressOutcome::Compressed(b),
            Ok(None) => CompressOutcome::Incompressible,
            Err(_) => CompressOutcome::Busy,
        }
    }

    /// Compress `input`, falling back to `None` (uncompressed) when incompressible or saturated.
    pub async fn compress_bytes_async(enc: Encoding, input: Bytes) -> Option<Bytes> {
        match Self::compress_bytes_async_outcome(enc, input).await {
            CompressOutcome::Compressed(b) => Some(b),
            CompressOutcome::Incompressible | CompressOutcome::Busy => None,
        }
    }

    /// Check compression eligibility, advertise `Vary: Accept-Encoding` whenever eligible,
    /// and negotiate the client's preferred encoding.
    #[inline]
    pub(crate) fn prepare_compression(
        &self,
        body_len: usize,
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
    ) -> Option<Encoding> {
        if !self.should_compress(body_len, resp_headers) {
            return None;
        }
        // Always advertise Vary: Accept-Encoding when response is eligible for compression,
        // even if the client did not send Accept-Encoding or compressed output was not smaller.
        ensure_vary_accept_encoding(resp_headers);
        self.negotiate(req_headers)
    }

    /// Update response headers (`Content-Encoding`, drop `Content-Length`, strip non-`none`
    /// `Accept-Ranges` values while normalizing any `none` directive to `Accept-Ranges: none`,
    /// weaken strong `ETag`) after applying content-coding `enc`.
    /// Returns `false` if `Content-Encoding` could not be inserted (e.g. `HeaderMap` at max
    /// capacity), leaving `resp_headers` unmodified so the caller falls back to the uncompressed
    /// body.
    #[inline]
    pub(crate) fn apply_compressed_headers(resp_headers: &mut HeaderMap, enc: Encoding) -> bool {
        let prev_cl = resp_headers.remove(CONTENT_LENGTH);
        if resp_headers
            .try_insert(CONTENT_ENCODING, enc.header_value())
            .is_err()
        {
            if let Some(cl) = prev_cl {
                let _ = resp_headers.try_insert(CONTENT_LENGTH, cl);
            }
            return false;
        }
        let mut ar_count = 0usize;
        let mut saw_none = false;
        let mut single_exact_none = false;
        for v in resp_headers.get_all(ACCEPT_RANGES) {
            ar_count += 1;
            let bytes = v.as_bytes();
            if ar_count == 1 && bytes.trim_ascii().eq_ignore_ascii_case(b"none") {
                single_exact_none = true;
            }
            if bytes
                .split(|&b| b == b',')
                .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"none"))
            {
                saw_none = true;
            }
        }
        if ar_count > 0 {
            if saw_none {
                if !(ar_count == 1 && single_exact_none) {
                    resp_headers.remove(ACCEPT_RANGES);
                    let _ =
                        resp_headers.try_insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
                }
            } else {
                resp_headers.remove(ACCEPT_RANGES);
            }
        }
        weaken_strong_etag(resp_headers);
        true
    }

    pub fn compress_body(
        &self,
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        body: Bytes,
    ) -> Bytes {
        let Some(enc) = self.prepare_compression(body.len(), req_headers, resp_headers) else {
            return body;
        };
        if let Some(out) = self.compress_bytes(enc, &body) {
            if Self::apply_compressed_headers(resp_headers, enc) {
                return out;
            }
        }
        body
    }

    pub async fn compress_body_async(
        &self,
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        body: Bytes,
    ) -> Bytes {
        let Some(enc) = self.prepare_compression(body.len(), req_headers, resp_headers) else {
            return body;
        };
        if let Some(out) = Self::compress_bytes_async(enc, body.clone()).await {
            if Self::apply_compressed_headers(resp_headers, enc) {
                return out;
            }
        }
        body
    }
}

#[inline]
fn compress_bytes_raw(enc: Encoding, input: &[u8]) -> Option<Bytes> {
    let compressed = match enc {
        Encoding::Gzip => compress_gzip(input),
        Encoding::Brotli => compress_brotli(input),
    };
    match compressed {
        Ok(out) if out.len() < input.len() => Some(Bytes::from(out)),
        _ => None,
    }
}

#[inline]
fn compress_gzip(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(input.len() / 2), Compression::fast());
    encoder.write_all(input)?;
    encoder.finish()
}

/// Adaptive Brotli window size (`lgwin` in 12..=22) avoids allocating a 4 MiB ring buffer
/// for small JSON payloads while keeping full window size for large responses.
#[inline]
fn adaptive_lgwin(len: usize) -> u32 {
    if len <= 4 * 1024 {
        12 // 4 KiB window
    } else if len <= 16 * 1024 {
        14 // 16 KiB window
    } else if len <= 64 * 1024 {
        16 // 64 KiB window
    } else if len <= 256 * 1024 {
        18 // 256 KiB window
    } else {
        22 // 4 MiB window
    }
}

#[inline]
fn compress_brotli(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 2);
    let lgwin = adaptive_lgwin(input.len());
    let mut writer =
        brotli::CompressorWriter::new(&mut out, input.len().clamp(256, 4096), 4, lgwin);
    writer.write_all(input)?;
    drop(writer);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vary_accept_encoding_added_when_eligible_even_without_compression() {
        let comp = CompiledCompression {
            enabled: true,
            min_bytes: 64,
            gzip: true,
            brotli: true,
            excluded_content_types: Default::default(),
            included_content_types: Default::default(),
            default_encoding: None,
            prefer_gzip: false,
        };

        // Eligible body, no Accept-Encoding from client -> uncompressed, but Vary: Accept-Encoding set
        let req_hdrs = HeaderMap::new();
        let mut resp_hdrs = HeaderMap::new();
        resp_hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let body = Bytes::from(vec![b'a'; 128]);
        let out = comp.compress_body(&req_hdrs, &mut resp_hdrs, body.clone());
        assert_eq!(out, body);
        assert!(resp_hdrs.get(CONTENT_ENCODING).is_none());
        let vary_vals: Vec<&str> = resp_hdrs
            .get_all(VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(vary_vals, vec!["Accept-Encoding"]);

        // Calling ensure_vary_accept_encoding again does not duplicate the header
        ensure_vary_accept_encoding(&mut resp_hdrs);
        assert_eq!(resp_hdrs.get_all(VARY).iter().count(), 1);

        // Below min_bytes -> not eligible -> no Vary header added
        let mut small_hdrs = HeaderMap::new();
        small_hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let _ = comp.compress_body(&req_hdrs, &mut small_hdrs, Bytes::from_static(b"tiny"));
        assert!(small_hdrs.get(VARY).is_none());
    }

    #[tokio::test]
    async fn compress_body_async_offloads_large_bodies_and_roundtrips() {
        use std::io::Read;

        let comp = CompiledCompression {
            enabled: true,
            min_bytes: 64,
            gzip: true,
            brotli: true,
            excluded_content_types: Default::default(),
            included_content_types: Default::default(),
            default_encoding: None,
            prefer_gzip: false,
        };
        let payload = Bytes::from("{\"k\":\"repeating-json-value-0123456789\"}".repeat(2500));
        assert!(payload.len() > COMPRESS_OFFLOAD_THRESHOLD);

        // gzip offload path
        let mut req_gz = HeaderMap::new();
        req_gz.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let mut resp_gz = HeaderMap::new();
        resp_gz.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let gz_out = comp
            .compress_body_async(&req_gz, &mut resp_gz, payload.clone())
            .await;
        assert_eq!(resp_gz.get(CONTENT_ENCODING).unwrap(), "gzip");
        assert!(gz_out.len() < payload.len());
        let mut dec = flate2::read::GzDecoder::new(gz_out.as_ref());
        let mut roundtrip = Vec::new();
        dec.read_to_end(&mut roundtrip).unwrap();
        assert_eq!(roundtrip.as_slice(), payload.as_ref());

        // brotli offload path
        let mut req_br = HeaderMap::new();
        req_br.insert(ACCEPT_ENCODING, HeaderValue::from_static("br"));
        let mut resp_br = HeaderMap::new();
        resp_br.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let br_out = comp
            .compress_body_async(&req_br, &mut resp_br, payload.clone())
            .await;
        assert_eq!(resp_br.get(CONTENT_ENCODING).unwrap(), "br");
        assert!(br_out.len() < payload.len());
        let mut br_dec = brotli::Decompressor::new(br_out.as_ref(), 4096);
        let mut br_roundtrip = Vec::new();
        br_dec.read_to_end(&mut br_roundtrip).unwrap();
        assert_eq!(br_roundtrip.as_slice(), payload.as_ref());
    }

    #[test]
    fn prefer_gzip_only_breaks_ties() {
        let comp = CompiledCompression::compile(&CompressionConfig {
            prefer_gzip: true,
            ..Default::default()
        });
        let negotiate = |ae: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(ACCEPT_ENCODING, HeaderValue::from_static(ae));
            (
                comp.negotiate(&h),
                comp.negotiate_ordered(&h).first().copied(),
            )
        };
        assert_eq!(
            negotiate("br, gzip"),
            (Some(Encoding::Gzip), Some(Encoding::Gzip))
        );
        assert_eq!(
            negotiate("br;q=1, gzip;q=0.5"),
            (Some(Encoding::Brotli), Some(Encoding::Brotli))
        );
    }

    #[test]
    fn honors_included_excluded_content_types_and_default_encoding() {
        let comp = CompiledCompression::compile(&CompressionConfig {
            enabled: true,
            min_bytes: 16,
            gzip: true,
            brotli: true,
            excluded_content_types: vec!["text/csv".into()],
            included_content_types: vec!["application/json".into(), "text/*".into()],
            default_encoding: Some("gzip".into()),
            prefer_gzip: false,
        });

        // No Accept-Encoding falls back to default_encoding (gzip)
        assert_eq!(comp.negotiate(&HeaderMap::new()), Some(Encoding::Gzip));
        // Explicit Accept-Encoding overrides default_encoding
        let mut req_br = HeaderMap::new();
        req_br.insert(ACCEPT_ENCODING, HeaderValue::from_static("br"));
        assert_eq!(comp.negotiate(&req_br), Some(Encoding::Brotli));
        // Explicit identity / q=0 disables compression
        let mut req_id = HeaderMap::new();
        req_id.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        assert_eq!(comp.negotiate(&req_id), None);

        // Included matches application/json and text/plain, excludes text/csv and application/xml
        let mut h_json = HeaderMap::new();
        h_json.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(comp.should_compress(64, &h_json));

        let mut h_csv = HeaderMap::new();
        h_csv.insert(CONTENT_TYPE, HeaderValue::from_static("text/csv"));
        assert!(!comp.should_compress(64, &h_csv));

        let mut h_xml = HeaderMap::new();
        h_xml.insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
        assert!(!comp.should_compress(64, &h_xml));

        // SSE and gRPC must NEVER be compressed even with wildcard included_content_types
        let broad = CompiledCompression::compile(&CompressionConfig {
            enabled: true,
            min_bytes: 16,
            gzip: true,
            brotli: true,
            excluded_content_types: Default::default(),
            included_content_types: vec!["text/*".into(), "*/*".into()],
            default_encoding: None,
            prefer_gzip: false,
        });
        let mut h_sse = HeaderMap::new();
        h_sse.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        assert!(!broad.should_compress(256, &h_sse));
        assert!(!broad.could_compress_headers(&h_sse));

        let mut h_grpc = HeaderMap::new();
        h_grpc.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/grpc+proto"),
        );
        assert!(!broad.should_compress(256, &h_grpc));
        assert!(!broad.could_compress_headers(&h_grpc));
    }

    #[test]
    fn compression_strips_accept_ranges_bytes_but_preserves_none() {
        let comp = CompiledCompression::compile(&CompressionConfig {
            enabled: true,
            min_bytes: 16,
            gzip: true,
            brotli: false,
            excluded_content_types: Default::default(),
            included_content_types: Default::default(),
            default_encoding: None,
            prefer_gzip: false,
        });
        let payload = Bytes::from("compressible response body ".repeat(20));
        let mut req = HeaderMap::new();
        req.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));

        let mut h_bytes = HeaderMap::new();
        h_bytes.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        h_bytes.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h_bytes.insert(ETAG, HeaderValue::from_static("\"v1\""));
        let out = comp.compress_body(&req, &mut h_bytes, payload.clone());
        assert!(out.len() < payload.len());
        assert_eq!(h_bytes.get(CONTENT_ENCODING).unwrap(), "gzip");
        assert!(
            h_bytes.get(ACCEPT_RANGES).is_none(),
            "compressed response must not advertise Accept-Ranges: bytes"
        );
        assert_eq!(h_bytes.get(ETAG).unwrap(), "W/\"v1\"");

        let mut h_none = HeaderMap::new();
        h_none.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        h_none.insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
        let out2 = comp.compress_body(&req, &mut h_none, payload.clone());
        assert!(out2.len() < payload.len());
        assert_eq!(h_none.get(CONTENT_ENCODING).unwrap(), "gzip");
        assert_eq!(h_none.get(ACCEPT_RANGES).unwrap(), "none");

        // Folded/conflicting `none, none`, `bytes, none`, and non-UTF-8 sibling + `none` normalize to `none`
        for raw_val in [
            b"none, none".as_slice(),
            b"bytes, none".as_slice(),
            b"\xff, none".as_slice(),
        ] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            h.insert(ACCEPT_RANGES, HeaderValue::from_bytes(raw_val).unwrap());
            let out_n = comp.compress_body(&req, &mut h, payload.clone());
            assert!(out_n.len() < payload.len());
            assert_eq!(h.get(CONTENT_ENCODING).unwrap(), "gzip");
            assert_eq!(h.get_all(ACCEPT_RANGES).iter().count(), 1);
            assert_eq!(h.get(ACCEPT_RANGES).unwrap(), "none");
        }
    }
}
