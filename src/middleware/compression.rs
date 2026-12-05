use crate::config::CompressionConfig;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::header::{
    HeaderMap, HeaderValue, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, VARY,
};
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Brotli,
    Gzip,
}

impl Encoding {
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
    pub fn negotiate(&self, req_headers: &HeaderMap) -> Option<Encoding> {
        if !self.enabled {
            return None;
        }
        let ae = req_headers.get(ACCEPT_ENCODING)?.to_str().ok()?;
        let mut wants_br = false;
        let mut wants_gzip = false;

        for token in ae.split(',') {
            let mut parts = token.trim().split(';');
            let enc = parts.next().unwrap_or("").trim();
            // Respect q=0 rejection
            let rejected = parts.any(|p| {
                let p = p.trim();
                p.starts_with("q=0") && !p.starts_with("q=0.") || p == "q=0.0" || p == "q=0.00" || p == "q=0.000"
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

    pub fn should_compress(&self, body_len: usize, resp_headers: &HeaderMap) -> bool {
        if !self.enabled || body_len < self.min_bytes {
            return false;
        }
        if resp_headers.contains_key(CONTENT_ENCODING) {
            return false;
        }
        if let Some(ct) = resp_headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
            let ct = ct.to_ascii_lowercase();
            if ct.starts_with("image/")
                || ct.starts_with("video/")
                || ct.starts_with("audio/")
                || ct.starts_with("application/zip")
                || ct.starts_with("application/gzip")
                || ct.starts_with("application/octet-stream")
            {
                return false;
            }
        }
        true
    }

    pub fn compress_body(
        &self,
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        body: Bytes,
    ) -> Bytes {
        let Some(enc) = self.negotiate(req_headers) else {
            return body;
        };
        if !self.should_compress(body.len(), resp_headers) {
            return body;
        }

        let compressed = match enc {
            Encoding::Gzip => compress_gzip(&body),
            Encoding::Brotli => compress_brotli(&body),
        };

        match compressed {
            Ok(out) if out.len() < body.len() => {
                resp_headers.insert(CONTENT_ENCODING, enc.header_value());
                resp_headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
                Bytes::from(out)
            }
            _ => body,
        }
    }
}

fn compress_gzip(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(input.len() / 2), Compression::fast());
    encoder.write_all(input)?;
    encoder.finish()
}

fn compress_brotli(input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 2);
    // Quality 4 gives fast CPU latency with strong compression on JSON payloads
    let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
    writer.write_all(input)?;
    drop(writer);
    Ok(out)
}
