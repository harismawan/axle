use crate::config::CompressionConfig;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::header::{HeaderMap, HeaderValue, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, VARY};
use std::io::Write;

/// Responses at or above this byte size are compressed on Tokio's blocking thread pool
/// so large gzip/brotli workloads do not stall async reactor worker threads.
pub const COMPRESS_OFFLOAD_THRESHOLD: usize = 64 * 1024;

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
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Append `Vary: Accept-Encoding` if `Vary` does not already list `*` or `Accept-Encoding`.
#[inline]
pub fn ensure_vary_accept_encoding(resp_headers: &mut HeaderMap) {
    for val in resp_headers.get_all(VARY) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim();
                if t == "*" || t.eq_ignore_ascii_case("accept-encoding") {
                    return;
                }
            }
        }
    }
    resp_headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
}

impl CompiledCompression {
    pub fn compile(cfg: &CompressionConfig) -> Self {
        Self {
            enabled: cfg.enabled,
            min_bytes: cfg.min_bytes,
            gzip: cfg.gzip,
            brotli: cfg.brotli,
        }
    }

    /// Pick the best enabled encoding accepted by the client (`br` preferred over `gzip`).
    #[inline]
    pub fn negotiate(&self, req_headers: &HeaderMap) -> Option<Encoding> {
        if !self.enabled {
            return None;
        }
        let ae = req_headers.get(ACCEPT_ENCODING)?.to_str().ok()?;

        // Ultra-fast paths for the two most common single-token headers
        if ae.eq_ignore_ascii_case("gzip") {
            return self.gzip.then_some(Encoding::Gzip);
        }
        if ae.eq_ignore_ascii_case("br") {
            return self.brotli.then_some(Encoding::Brotli);
        }

        let mut wants_br = false;
        let mut wants_gzip = false;

        for token in ae.split(',') {
            let mut parts = token.trim().split(';');
            let enc = parts.next().unwrap_or("").trim();
            let rejected = parts.any(|p| {
                let p = p.trim();
                (p.starts_with("q=0") && !p.starts_with("q=0."))
                    || p == "q=0.0"
                    || p == "q=0.00"
                    || p == "q=0.000"
            });
            if rejected {
                continue;
            }
            if enc.eq_ignore_ascii_case("br") {
                wants_br = true;
            } else if enc.eq_ignore_ascii_case("gzip") {
                wants_gzip = true;
            }
        }

        if self.brotli && wants_br {
            Some(Encoding::Brotli)
        } else if self.gzip && wants_gzip {
            Some(Encoding::Gzip)
        } else {
            None
        }
    }

    #[inline]
    pub fn should_compress(&self, body_len: usize, resp_headers: &HeaderMap) -> bool {
        if !self.enabled || body_len < self.min_bytes {
            return false;
        }
        if resp_headers.contains_key(CONTENT_ENCODING) {
            return false;
        }
        if let Some(ct) = resp_headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
            if starts_with_ignore_ascii_case(ct, "image/")
                || starts_with_ignore_ascii_case(ct, "video/")
                || starts_with_ignore_ascii_case(ct, "audio/")
                || starts_with_ignore_ascii_case(ct, "application/zip")
                || starts_with_ignore_ascii_case(ct, "application/gzip")
                || starts_with_ignore_ascii_case(ct, "application/octet-stream")
            {
                return false;
            }
        }
        true
    }

    /// Compress raw bytes using `enc`, returning `Some(compressed)` only if strictly smaller.
    #[inline]
    pub fn compress_bytes(&self, enc: Encoding, input: &[u8]) -> Option<Bytes> {
        compress_bytes_raw(enc, input)
    }

    /// Compress `input`, offloading bodies >= `COMPRESS_OFFLOAD_THRESHOLD` (64 KiB)
    /// to `tokio::task::spawn_blocking` while keeping small payloads fast and inline.
    pub async fn compress_bytes_async(enc: Encoding, input: Bytes) -> Option<Bytes> {
        if input.len() < COMPRESS_OFFLOAD_THRESHOLD {
            compress_bytes_raw(enc, &input)
        } else {
            tokio::task::spawn_blocking(move || compress_bytes_raw(enc, &input))
                .await
                .ok()
                .flatten()
        }
    }

    pub fn compress_body(
        &self,
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        body: Bytes,
    ) -> Bytes {
        if !self.should_compress(body.len(), resp_headers) {
            return body;
        }
        // Always advertise Vary: Accept-Encoding when response is eligible for compression,
        // even if the client did not send Accept-Encoding or compressed output was not smaller.
        ensure_vary_accept_encoding(resp_headers);

        let Some(enc) = self.negotiate(req_headers) else {
            return body;
        };

        if let Some(out) = self.compress_bytes(enc, &body) {
            resp_headers.insert(CONTENT_ENCODING, enc.header_value());
            out
        } else {
            body
        }
    }

    pub async fn compress_body_async(
        &self,
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        body: Bytes,
    ) -> Bytes {
        if !self.should_compress(body.len(), resp_headers) {
            return body;
        }
        ensure_vary_accept_encoding(resp_headers);

        let Some(enc) = self.negotiate(req_headers) else {
            return body;
        };

        if let Some(out) = Self::compress_bytes_async(enc, body.clone()).await {
            resp_headers.insert(CONTENT_ENCODING, enc.header_value());
            out
        } else {
            body
        }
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
}
