//! Request-time parts of the Traefik `headers` middleware that cannot be folded into static
//! response headers: `allowedHosts` (+ `hostsProxyHeaders`) host validation and
//! `sslProxyHeaders`-gated `Strict-Transport-Security` / `Public-Key-Pins` on plain-HTTP listeners.

use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::HashMap;
use std::sync::Arc;

const MAX_ALLOWED_HOSTS: usize = 1024;
const MAX_PROXY_HEADERS: usize = 32;

pub struct SecureHeadersSpec<'a> {
    pub allowed_hosts: &'a [String],
    pub hosts_proxy_headers: &'a [String],
    pub ssl_proxy_headers: &'a HashMap<String, String>,
    /// Headers emitted only when `sslProxyHeaders` marks a plain-HTTP request as HTTPS.
    pub ssl_only_response_headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Debug, Clone, Default)]
pub struct CompiledSecureHeaders {
    allowed_hosts: Arc<[String]>,
    hosts_proxy_headers: Arc<[HeaderName]>,
    ssl_proxy_headers: Arc<[(HeaderName, String)]>,
    ssl_only_response_headers: Vec<(HeaderName, HeaderValue)>,
}

impl CompiledSecureHeaders {
    /// Returns `Ok(None)` when no request-time behavior is configured.
    pub fn compile(spec: SecureHeadersSpec<'_>) -> Result<Option<Self>, String> {
        if spec.allowed_hosts.len() > MAX_ALLOWED_HOSTS {
            return Err(format!("allowedHosts exceeds {MAX_ALLOWED_HOSTS} entries"));
        }
        if spec.hosts_proxy_headers.len() > MAX_PROXY_HEADERS
            || spec.ssl_proxy_headers.len() > MAX_PROXY_HEADERS
        {
            return Err(format!(
                "hostsProxyHeaders/sslProxyHeaders exceed {MAX_PROXY_HEADERS} entries"
            ));
        }
        let mut allowed_hosts = Vec::with_capacity(spec.allowed_hosts.len());
        for raw in spec.allowed_hosts {
            let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                return Err("allowedHosts entries must not be empty".to_string());
            }
            if !allowed_hosts.contains(&norm) {
                allowed_hosts.push(norm);
            }
        }
        let mut hosts_proxy_headers = Vec::with_capacity(spec.hosts_proxy_headers.len());
        for raw in spec.hosts_proxy_headers {
            hosts_proxy_headers.push(
                HeaderName::from_bytes(raw.trim().as_bytes())
                    .map_err(|_| format!("invalid hostsProxyHeaders name '{raw}'"))?,
            );
        }
        let mut ssl_keys: Vec<&String> = spec.ssl_proxy_headers.keys().collect();
        ssl_keys.sort();
        let mut ssl_proxy_headers = Vec::with_capacity(ssl_keys.len());
        for k in ssl_keys {
            let name = HeaderName::from_bytes(k.trim().as_bytes())
                .map_err(|_| format!("invalid sslProxyHeaders name '{k}'"))?;
            ssl_proxy_headers.push((name, spec.ssl_proxy_headers[k].trim().to_string()));
        }
        let ssl_only_response_headers = if ssl_proxy_headers.is_empty() {
            Vec::new()
        } else {
            spec.ssl_only_response_headers
        };
        if allowed_hosts.is_empty() && ssl_only_response_headers.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            allowed_hosts: allowed_hosts.into(),
            hosts_proxy_headers: hosts_proxy_headers.into(),
            ssl_proxy_headers: ssl_proxy_headers.into(),
            ssl_only_response_headers,
        }))
    }

    pub fn has_ssl_only_header(&self, name: &HeaderName) -> bool {
        self.ssl_only_response_headers
            .iter()
            .any(|(n, _)| n == name)
    }

    /// Forget an SSL-only header that a later `customResponseHeaders` entry sets or removes.
    pub fn drop_ssl_only_header(&mut self, name: &HeaderName) {
        self.ssl_only_response_headers.retain(|(n, _)| n != name);
    }

    /// `allowedHosts` check. `hostsProxyHeaders` are only honored from trusted L7 peers so a
    /// direct client cannot bypass the allowlist with a forged `X-Forwarded-Host`.
    pub fn host_allowed(
        &self,
        validated_host: Option<&str>,
        headers: &HeaderMap,
        is_l7_trusted: bool,
    ) -> bool {
        if self.allowed_hosts.is_empty() {
            return true;
        }
        let mut host = validated_host;
        if is_l7_trusted {
            if let Some(v) = self.hosts_proxy_headers.iter().find_map(|h| {
                headers
                    .get(h)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
            }) {
                host = Some(v);
            }
        }
        let Some(raw) = host else {
            return false;
        };
        let full = raw.trim().trim_end_matches('.');
        let bare = crate::util::strip_host_port(full).trim_end_matches('.');
        self.allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(full) || h.eq_ignore_ascii_case(bare))
    }

    /// SSL-only headers to append when a trusted proxy marks this plain-HTTP request as HTTPS.
    pub fn ssl_only_headers_for(
        &self,
        headers: &HeaderMap,
        is_tls: bool,
        is_l7_trusted: bool,
    ) -> &[(HeaderName, HeaderValue)] {
        if is_tls || !is_l7_trusted || self.ssl_only_response_headers.is_empty() {
            return &[];
        }
        let is_ssl = self.ssl_proxy_headers.iter().any(|(name, expected)| {
            headers
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.trim().eq_ignore_ascii_case(expected))
        });
        if is_ssl {
            &self.ssl_only_response_headers
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hsts() -> Vec<(HeaderName, HeaderValue)> {
        vec![(
            http::header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=60"),
        )]
    }

    #[test]
    fn allowed_hosts_and_trusted_proxy_headers() {
        let ssl = HashMap::new();
        let sh = CompiledSecureHeaders::compile(SecureHeadersSpec {
            allowed_hosts: &["App.Example.com".to_string()],
            hosts_proxy_headers: &["X-Forwarded-Host".to_string()],
            ssl_proxy_headers: &ssl,
            ssl_only_response_headers: Vec::new(),
        })
        .unwrap()
        .unwrap();
        let mut h = HeaderMap::new();
        assert!(sh.host_allowed(Some("app.example.com:443"), &h, false));
        assert!(!sh.host_allowed(Some("evil.com"), &h, false));
        assert!(!sh.host_allowed(None, &h, false));
        h.insert("x-forwarded-host", "app.example.com".parse().unwrap());
        assert!(!sh.host_allowed(Some("evil.com"), &h, false));
        assert!(sh.host_allowed(Some("evil.com"), &h, true));
        h.insert("x-forwarded-host", "evil.com".parse().unwrap());
        assert!(!sh.host_allowed(Some("app.example.com"), &h, true));
    }

    #[test]
    fn ssl_proxy_headers_gate_ssl_only_headers() {
        let mut ssl = HashMap::new();
        ssl.insert("X-Forwarded-Proto".to_string(), "https".to_string());
        let sh = CompiledSecureHeaders::compile(SecureHeadersSpec {
            allowed_hosts: &[],
            hosts_proxy_headers: &[],
            ssl_proxy_headers: &ssl,
            ssl_only_response_headers: hsts(),
        })
        .unwrap()
        .unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-proto", "HTTPS".parse().unwrap());
        assert_eq!(sh.ssl_only_headers_for(&h, false, true).len(), 1);
        assert!(sh.ssl_only_headers_for(&h, false, false).is_empty());
        assert!(sh.ssl_only_headers_for(&h, true, true).is_empty());
        assert!(sh
            .ssl_only_headers_for(&HeaderMap::new(), false, true)
            .is_empty());
    }

    #[test]
    fn compile_is_none_without_runtime_behavior_and_rejects_bad_input() {
        let ssl = HashMap::new();
        assert!(CompiledSecureHeaders::compile(SecureHeadersSpec {
            allowed_hosts: &[],
            hosts_proxy_headers: &[],
            ssl_proxy_headers: &ssl,
            ssl_only_response_headers: hsts(),
        })
        .unwrap()
        .is_none());
        assert!(CompiledSecureHeaders::compile(SecureHeadersSpec {
            allowed_hosts: &[" ".to_string()],
            hosts_proxy_headers: &[],
            ssl_proxy_headers: &ssl,
            ssl_only_response_headers: Vec::new(),
        })
        .is_err());
        assert!(CompiledSecureHeaders::compile(SecureHeadersSpec {
            allowed_hosts: &["a.example.com".to_string()],
            hosts_proxy_headers: &["bad header".to_string()],
            ssl_proxy_headers: &ssl,
            ssl_only_response_headers: Vec::new(),
        })
        .is_err());
    }
}
