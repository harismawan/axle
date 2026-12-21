use super::*;

/// Pre-compiled per-endpoint HTTP redirect action (Gateway API `RequestRedirect` compatible).
#[derive(Debug, Clone)]
pub struct CompiledRedirect {
    pub status: StatusCode,
    pub scheme: Option<String>,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
    /// Pre-normalized `replace_prefix` pair `(exact_when_no_suffix, trimmed_when_suffix)`
    /// kept private so the normalized representation cannot desync from configuration.
    replace_prefix: Option<(String, String)>,
    /// Normalized matched prefix (preserves explicit trailing `/` on non-root prefixes so
    /// Gateway API `ReplacePrefixMatch` honors `/v1/` vs `/v1` segment semantics).
    pub matched_prefix: String,
}

impl CompiledRedirect {
    pub(super) fn compile(cfg: &RedirectConfig, route_path: &str) -> Result<Self, ConfigError> {
        let status = StatusCode::from_u16(cfg.status_code).map_err(|_| {
            ConfigError::Compile(format!("invalid redirect status_code {}", cfg.status_code))
        })?;
        let hostname = match &cfg.hostname {
            Some(h) => Some(normalize_route_host(h).map_err(|msg| {
                ConfigError::Compile(format!("invalid redirect hostname '{h}': {msg}"))
            })?),
            None => None,
        };
        let matched_prefix = normalize_matched_prefix(route_path);
        let replace_prefix = cfg.replace_prefix.as_deref().map(|rp| {
            let exact = if rp.chars().all(|c| c == '/') {
                "/".to_string()
            } else {
                rp.to_string()
            };
            let trimmed = normalize_k8s_prefix(rp);
            (exact, trimmed)
        });
        Ok(Self {
            status,
            scheme: cfg.scheme.as_deref().map(|s| s.to_ascii_lowercase()),
            hostname,
            port: cfg.port,
            path: cfg.path.clone(),
            replace_prefix,
            matched_prefix,
        })
    }

    /// Returns `true` when this redirect only enforces a scheme (and optional port) and the
    /// incoming request already uses the exact target scheme and effective port with no host or
    /// path change (prevents `https -> https` and `https:8443 -> https:8443` self-redirect loops,
    /// while preserving explicit port redirects like `https://host:8443 -> https://host:443`).
    pub fn is_scheme_only_self_redirect(
        &self,
        incoming_scheme: &str,
        incoming_host: Option<&str>,
    ) -> bool {
        if self.hostname.is_some() || self.path.is_some() || self.replace_prefix.is_some() {
            return false;
        }
        let Some(target_scheme) = self.scheme.as_deref() else {
            return false;
        };
        if !target_scheme.eq_ignore_ascii_case(incoming_scheme) {
            return false;
        }
        match self.port {
            None => true,
            Some(target_port) => {
                let default_port = if target_scheme.eq_ignore_ascii_case("https") {
                    443
                } else {
                    80
                };
                let incoming_port = incoming_host
                    .and_then(extract_host_port)
                    .unwrap_or(default_port);
                target_port == incoming_port
            }
        }
    }

    pub fn build_location(
        &self,
        incoming_scheme: &str,
        incoming_host: Option<&str>,
        req_path: &str,
        req_query: Option<&str>,
    ) -> Option<HeaderValue> {
        if !req_path.starts_with('/') {
            return None;
        }
        let validated_incoming = match incoming_host {
            Some(h) if crate::router::is_valid_request_host(h) => Some(h),
            Some(_) => return None,
            None => None,
        };

        let scheme = self.scheme.as_deref().unwrap_or(incoming_scheme);

        let raw_host = match self.hostname.as_deref() {
            Some(h) => h,
            None => strip_host_port(validated_incoming?)?,
        };

        let mut loc = SmallStr::<256>::new();
        loc.push_str(scheme);
        loc.push_str("://");
        loc.push_str(raw_host);
        let effective_port = self.port.or_else(|| {
            if scheme.eq_ignore_ascii_case(incoming_scheme) {
                validated_incoming.and_then(extract_host_port)
            } else {
                None
            }
        });
        if let Some(p) = effective_port {
            let is_default = (scheme.eq_ignore_ascii_case("https") && p == 443)
                || (scheme.eq_ignore_ascii_case("http") && p == 80);
            if !is_default {
                use std::fmt::Write as _;
                let _ = write!(loc, ":{p}");
            }
        }
        if let Some(full) = &self.path {
            loc.push_str(full);
        } else if let Some((rep_exact, rep_trimmed)) = &self.replace_prefix {
            write_replace_prefix(
                &mut loc,
                req_path,
                &self.matched_prefix,
                rep_exact,
                rep_trimmed,
            );
        } else {
            loc.push_str(req_path);
        }
        if let Some(q) = req_query {
            loc.push_char('?');
            loc.push_str(q);
        }
        HeaderValue::from_str(loc.as_str()).ok()
    }
}

/// Pre-compiled server-wide HTTP -> HTTPS redirect policy.
#[derive(Debug, Clone)]
pub struct CompiledHttpsRedirect {
    pub status: StatusCode,
    pub port: Option<u16>,
    pub exclude_paths: Vec<String>,
}

impl CompiledHttpsRedirect {
    pub(super) fn compile(cfg: &HttpsRedirectConfig) -> Result<Self, ConfigError> {
        let status = StatusCode::from_u16(cfg.status_code).map_err(|_| {
            ConfigError::Compile(format!(
                "invalid server.https_redirect.status_code {}",
                cfg.status_code
            ))
        })?;
        Ok(Self {
            status,
            port: cfg.port,
            exclude_paths: cfg.exclude_paths.clone(),
        })
    }

    #[inline]
    pub fn should_redirect(&self, path: &str) -> bool {
        !self.exclude_paths.iter().any(|prefix| {
            if prefix == "/" {
                true
            } else if prefix.ends_with('/') {
                path.starts_with(prefix.as_str())
            } else {
                path == prefix.as_str()
                    || (path.starts_with(prefix.as_str())
                        && path.as_bytes().get(prefix.len()) == Some(&b'/'))
            }
        })
    }

    pub fn build_location(
        &self,
        incoming_host: &str,
        req_path: &str,
        req_query: Option<&str>,
    ) -> Option<HeaderValue> {
        if !req_path.starts_with('/') || !crate::router::is_valid_request_host(incoming_host) {
            return None;
        }
        let host = strip_host_port(incoming_host)?;
        let mut loc = SmallStr::<256>::new();
        loc.push_str("https://");
        loc.push_str(host);
        if let Some(p) = self.port {
            if p != 443 {
                use std::fmt::Write as _;
                let _ = write!(loc, ":{p}");
            }
        }
        loc.push_str(req_path);
        if let Some(q) = req_query {
            loc.push_char('?');
            loc.push_str(q);
        }
        HeaderValue::from_str(loc.as_str()).ok()
    }
}

pub(crate) fn normalize_k8s_prefix(raw: &str) -> String {
    if raw.len() > 1 {
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    } else {
        raw.to_string()
    }
}

pub(super) fn strip_host_port(raw: &str) -> Option<&str> {
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with('[') {
        let close = raw.find(']')?;
        return Some(&raw[..=close]);
    }
    let host = crate::util::strip_host_port(raw);
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

pub(super) fn extract_host_port(raw: &str) -> Option<u16> {
    if raw.starts_with('[') {
        let close = raw.find(']')?;
        let rest = &raw[close + 1..];
        rest.strip_prefix(':')?.parse::<u16>().ok()
    } else {
        raw.split_once(':')?.1.parse::<u16>().ok()
    }
}

#[inline]
pub(super) fn normalize_matched_prefix(raw: &str) -> String {
    if raw.is_empty() || raw.chars().all(|c| c == '/') {
        "/".to_string()
    } else {
        raw.to_string()
    }
}

#[inline]
pub(super) fn write_replace_prefix<S: StrSink>(
    out: &mut S,
    req_path: &str,
    matched_prefix: &str,
    rep_exact: &str,
    rep_trimmed: &str,
) {
    let suffix = if matched_prefix == "/" {
        if req_path == "/" {
            ""
        } else {
            req_path
        }
    } else if matched_prefix.ends_with('/') {
        if let Some(rest) = req_path.strip_prefix(matched_prefix) {
            rest
        } else if req_path == matched_prefix.trim_end_matches('/') {
            ""
        } else {
            out.push_str(req_path);
            return;
        }
    } else if let Some(rest) = req_path.strip_prefix(matched_prefix) {
        if rest.is_empty() || rest.starts_with('/') {
            rest
        } else {
            out.push_str(req_path);
            return;
        }
    } else {
        out.push_str(req_path);
        return;
    };
    if suffix.is_empty() {
        out.push_str(rep_exact);
        return;
    }
    if rep_trimmed == "/" {
        if !suffix.starts_with('/') {
            out.push_char('/');
        }
        out.push_str(suffix);
    } else {
        out.push_str(rep_trimmed);
        if !suffix.starts_with('/') {
            out.push_char('/');
        }
        out.push_str(suffix);
    }
}
