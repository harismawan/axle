//! Native Traefik `errors` HTTP middleware (custom error pages fetched from a Traefik service).

use super::is_hop_by_hop_or_framing;
use crate::config::{BackendConfig, ServerConfig};
use crate::pangolin::traefik_types::TraefikErrors;
use crate::proxy::l7::aggregate::read_limited_body;
use crate::proxy::l7::client::{
    parse_connection_headers, ParsedUpstreamTls, UpstreamBody, UpstreamClient, UpstreamProtocolMode,
};
use crate::proxy::l7::{full_body, ProxyBody};
use http::header::{HeaderMap, HeaderName, HeaderValue, HOST};
use http::{Method, Request, Response, StatusCode, Uri};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

const MAX_ERROR_PAGE_BYTES: usize = 1024 * 1024; // 1 MiB
const ERROR_PAGE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct CompiledErrors {
    ranges: Arc<[(u16, u16)]>,
    /// `statusRewrites` sorted narrowest range first so exact codes win over broad ranges.
    rewrites: Arc<[((u16, u16), StatusCode)]>,
    query_template: Arc<str>,
    hosts: Arc<[String]>,
    preserve_host: bool,
    host_header: Option<HeaderValue>,
    rr_counter: Arc<AtomicUsize>,
    tls: Option<Arc<ParsedUpstreamTls>>,
    custom_client: Option<UpstreamClient>,
}

impl std::fmt::Debug for CompiledErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledErrors")
            .field("ranges", &self.ranges)
            .field("query_template", &self.query_template)
            .field("host_count", &self.hosts.len())
            .finish()
    }
}

fn parse_status_range(raw: &str) -> Result<(u16, u16), String> {
    let trimmed = raw.trim();
    if let Some((lo_s, hi_s)) = trimmed.split_once('-') {
        let lo: u16 = lo_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid errors status range start '{trimmed}'"))?;
        let hi: u16 = hi_s
            .trim()
            .parse()
            .map_err(|_| format!("invalid errors status range end '{trimmed}'"))?;
        if !(100..=599).contains(&lo) || !(100..=599).contains(&hi) || lo > hi {
            return Err(format!("invalid errors status range '{trimmed}'"));
        }
        Ok((lo, hi))
    } else {
        let code: u16 = trimmed
            .parse()
            .map_err(|_| format!("invalid errors status code '{trimmed}'"))?;
        if !(100..=599).contains(&code) {
            return Err(format!("invalid errors status code '{trimmed}'"));
        }
        Ok((code, code))
    }
}

impl CompiledErrors {
    /// `tls` holds the parsed `backend.tls`, which several middlewares may share.
    pub(crate) fn compile(
        cfg: &TraefikErrors,
        backend: &BackendConfig,
        tls: Option<Arc<ParsedUpstreamTls>>,
        server_cfg: &ServerConfig,
    ) -> Result<Self, String> {
        if cfg.status.is_empty() {
            return Err("errors.status must not be empty".to_string());
        }
        let mut ranges = Vec::with_capacity(cfg.status.len());
        for s in &cfg.status {
            ranges.push(parse_status_range(s)?);
        }

        let mut rewrites = Vec::with_capacity(cfg.status_rewrites.len());
        for (from, to) in &cfg.status_rewrites {
            let range = parse_status_range(from)?;
            let status = StatusCode::from_u16(*to)
                .ok()
                .filter(|_| (200..=599).contains(to))
                .ok_or_else(|| format!("invalid errors.statusRewrites target '{to}'"))?;
            rewrites.push((range, status));
        }
        rewrites.sort_by_key(|((lo, hi), _)| (hi - lo, *lo));

        let hosts: Vec<String> = backend
            .hosts
            .iter()
            .map(|h| h.url().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if hosts.is_empty() {
            return Err("errors.service has no valid server URLs".to_string());
        }

        let query_raw = cfg.query.trim();
        let query_template = if query_raw.is_empty() {
            "/".to_string()
        } else if query_raw.starts_with('/') {
            query_raw.to_string()
        } else {
            format!("/{query_raw}")
        };
        if query_template
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
        {
            return Err("errors.query contains invalid whitespace or control bytes".to_string());
        }

        let host_header = backend
            .host_header
            .as_deref()
            .and_then(|h| HeaderValue::from_str(h).ok());

        Ok(Self {
            ranges: ranges.into(),
            rewrites: rewrites.into(),
            query_template: query_template.into(),
            hosts: hosts.into(),
            preserve_host: backend.preserve_host,
            host_header,
            rr_counter: Arc::default(),
            tls,
            custom_client: None,
        }
        .with_own_state(server_cfg))
    }

    /// The same settings with a separate round-robin position and connection pool, for another
    /// router.
    pub(crate) fn with_own_state(&self, server_cfg: &ServerConfig) -> Self {
        Self {
            rr_counter: Arc::default(),
            custom_client: self
                .tls
                .as_ref()
                .map(|tls| tls.build_client(server_cfg, UpstreamProtocolMode::Auto)),
            ..self.clone()
        }
    }

    #[inline]
    pub fn matches_status(&self, status: StatusCode) -> bool {
        let code = status.as_u16();
        self.ranges.iter().any(|&(lo, hi)| code >= lo && code <= hi)
    }

    /// Client-facing status for `original` after `statusRewrites`.
    fn rewritten_status(&self, original: StatusCode) -> StatusCode {
        let code = original.as_u16();
        self.rewrites
            .iter()
            .find(|((lo, hi), _)| (*lo..=*hi).contains(&code))
            .map_or(original, |(_, to)| *to)
    }

    /// Fetch the custom error page for `original_status`, returning a complete `Response` with
    /// `original_status` (or its `statusRewrites` target), safe headers from the error service, and its body. Returns `None` if
    /// the error service fails (caller falls back to original error response).
    pub async fn fetch_error_page(
        &self,
        original_status: StatusCode,
        incoming_host: Option<&str>,
        forwarding_headers: &[(HeaderName, HeaderValue)],
        default_client: &UpstreamClient,
        endpoint_deadline: tokio::time::Instant,
    ) -> Option<Response<ProxyBody>> {
        let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % self.hosts.len();
        let base = &self.hosts[idx];
        let client_status = self.rewritten_status(original_status);
        let rendered_path = self
            .query_template
            .replace("{status}", client_status.as_str())
            .replace("{originalStatus}", original_status.as_str());
        let full_url = format!("{base}{rendered_path}");
        let uri: Uri = full_url.parse().ok()?;

        let mut req = Request::new(UpstreamBody::empty());
        *req.method_mut() = Method::GET;
        *req.uri_mut() = uri;

        let hdrs = req.headers_mut();
        if let Some(hh) = &self.host_header {
            let _ = hdrs.try_insert(HOST, hh.clone());
        } else if self.preserve_host {
            if let Some(h) = incoming_host.and_then(|s| HeaderValue::from_str(s).ok()) {
                let _ = hdrs.try_insert(HOST, h);
            }
        }
        for (k, v) in forwarding_headers {
            let _ = hdrs.try_insert(k.clone(), v.clone());
        }
        // Internal per-process secret recursion-guard header so an error service routed back
        // through Axle cannot loop, while external clients cannot spoof `X-Axle-Error-Page: 1`.
        let _ = hdrs.try_insert(
            HeaderName::from_static("x-axle-error-page"),
            recursion_guard_token().clone(),
        );

        let client = self.custom_client.as_ref().unwrap_or(default_client);
        let dl = crate::proxy::l7::upstream::deadline_after(
            tokio::time::Instant::now(),
            ERROR_PAGE_TIMEOUT,
        )
        .min(endpoint_deadline);

        let resp = match tokio::time::timeout_at(dl, client.request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                warn!(status = original_status.as_u16(), error = %e, "errors middleware failed to fetch custom error page");
                return None;
            }
            Err(_) => {
                warn!(
                    status = original_status.as_u16(),
                    "errors middleware timed out fetching custom error page"
                );
                return None;
            }
        };

        let (resp_parts, resp_body) = resp.into_parts();
        let body_bytes =
            match tokio::time::timeout_at(dl, read_limited_body(resp_body, MAX_ERROR_PAGE_BYTES))
                .await
            {
                Ok(Ok(b)) => b,
                _ => return None,
            };

        let resp_conn_nominated = parse_connection_headers(&resp_parts.headers);
        let mut out_resp = Response::new(full_body(body_bytes));
        // The error service's own status is never surfaced.
        *out_resp.status_mut() = client_status;
        let out_hdrs = out_resp.headers_mut();
        for (name, val) in resp_parts.headers.iter() {
            if is_hop_by_hop_or_framing(name.as_str())
                || resp_conn_nominated.iter().any(|c| c == name)
            {
                continue;
            }
            let _ = out_hdrs.try_append(name.clone(), val.clone());
        }
        Some(out_resp)
    }

    pub fn has_recursion_guard(headers: &HeaderMap) -> bool {
        let expected = recursion_guard_token().as_bytes();
        headers
            .get_all("x-axle-error-page")
            .iter()
            .any(|hv| crate::middleware::traefik_http::constant_time_eq(hv.as_bytes(), expected))
    }
}

fn recursion_guard_token() -> &'static HeaderValue {
    static TOKEN: std::sync::OnceLock<HeaderValue> = std::sync::OnceLock::new();
    TOKEN.get_or_init(|| {
        let mut raw = [0u8; 16];
        aws_lc_rs::rand::fill(&mut raw).expect("OS CSPRNG failure generating recursion guard");
        let hex = crate::middleware::traefik_http::bytes_to_lower_hex(&raw);
        HeaderValue::from_str(&hex).expect("hex recursion guard token is valid ASCII")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_range_status_codes() {
        assert_eq!(parse_status_range("404").unwrap(), (404, 404));
        assert_eq!(parse_status_range("500-503").unwrap(), (500, 503));
        assert!(parse_status_range("503-500").is_err());
        assert!(parse_status_range("99").is_err());
        assert!(parse_status_range("600").is_err());
        assert!(parse_status_range("abc").is_err());
    }

    #[test]
    fn recursion_guard_rejects_spoofed_static_header_value() {
        let mut spoofed = HeaderMap::new();
        spoofed.insert("x-axle-error-page", HeaderValue::from_static("1"));
        assert!(!CompiledErrors::has_recursion_guard(&spoofed));

        let mut legit = HeaderMap::new();
        legit.insert("x-axle-error-page", recursion_guard_token().clone());
        assert!(CompiledErrors::has_recursion_guard(&legit));
    }

    #[test]
    fn routers_sharing_an_error_page_keep_their_own_state() {
        let backend = BackendConfig {
            hosts: vec![crate::config::HostEntry::Url("https://127.0.0.1:1".into())].into(),
            tls: Some(crate::config::BackendTlsConfig {
                insecure_skip_verify: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let cfg = TraefikErrors {
            status: vec!["500-599".into()],
            ..Default::default()
        };
        let tls = ParsedUpstreamTls::parse(backend.tls.as_ref().unwrap()).unwrap();
        let a = CompiledErrors::compile(
            &cfg,
            &backend,
            Some(Arc::new(tls)),
            &ServerConfig::default(),
        )
        .unwrap();
        let b = a.with_own_state(&ServerConfig::default());
        assert!(Arc::ptr_eq(&a.hosts, &b.hosts) && Arc::ptr_eq(&a.ranges, &b.ranges));
        assert!(Arc::ptr_eq(
            a.tls.as_ref().unwrap(),
            b.tls.as_ref().unwrap()
        ));
        assert!(a.custom_client.is_some() && b.custom_client.is_some());
        a.rr_counter.fetch_add(1, Ordering::Relaxed);
        assert_eq!(b.rr_counter.load(Ordering::Relaxed), 0);
    }
}
