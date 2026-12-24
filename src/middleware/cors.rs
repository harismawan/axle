use crate::config::{ConfigError, CorsConfig};
use http::header::{
    HeaderMap, HeaderValue, ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS,
    ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
    ACCESS_CONTROL_MAX_AGE, ORIGIN,
};
use std::collections::HashSet;

pub struct CompiledCors {
    allow_any_origin: bool,
    allowed_origins: HashSet<String>,
    allowed_origin_regexes: Vec<crate::regex_engine::SimpleRegex>,
    allow_methods: Option<HeaderValue>,
    allow_headers: Option<HeaderValue>,
    expose_headers: Option<HeaderValue>,
    allow_credentials: bool,
    max_age: HeaderValue,
    add_vary_header: bool,
}

/// Append `Vary: Origin` if `Vary` does not already list `*` or `Origin`.
#[inline]
fn ensure_vary_origin(resp_headers: &mut HeaderMap) {
    crate::middleware::compression::ensure_vary_token(
        resp_headers,
        "origin",
        HeaderValue::from_static("Origin"),
    );
}

impl CompiledCors {
    pub fn compile(cfg: &CorsConfig) -> Result<Self, ConfigError> {
        let allow_any_origin = cfg.allow_origins.iter().any(|o| o.trim() == "*");
        if allow_any_origin && cfg.allow_credentials {
            return Err(ConfigError::Compile(
                "cors allow_credentials=true cannot be combined with wildcard allow_origins=[\"*\"]"
                    .to_string(),
            ));
        }
        let allowed_origins = cfg
            .allow_origins
            .iter()
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty())
            .collect();
        let mut allowed_origin_regexes = Vec::with_capacity(cfg.allow_origin_regexes.len());
        for pat in &cfg.allow_origin_regexes {
            let re = crate::regex_engine::SimpleRegex::new(pat).map_err(|e| {
                ConfigError::Compile(format!("invalid cors allow_origin_regexes '{pat}': {e}"))
            })?;
            allowed_origin_regexes.push(re);
        }

        let allow_methods = if cfg.allow_methods.is_empty() {
            None
        } else {
            Some(
                HeaderValue::from_str(&cfg.allow_methods.join(", ")).map_err(|e| {
                    ConfigError::Compile(format!("invalid cors allow_methods: {e}"))
                })?,
            )
        };
        let allow_headers = if cfg.allow_headers.is_empty() {
            None
        } else {
            Some(
                HeaderValue::from_str(&cfg.allow_headers.join(", ")).map_err(|e| {
                    ConfigError::Compile(format!("invalid cors allow_headers: {e}"))
                })?,
            )
        };
        let expose_headers = if cfg.expose_headers.is_empty() {
            None
        } else {
            Some(
                HeaderValue::from_str(&cfg.expose_headers.join(", ")).map_err(|e| {
                    ConfigError::Compile(format!("invalid cors expose_headers: {e}"))
                })?,
            )
        };
        let max_age = HeaderValue::from_str(&cfg.max_age.as_secs().to_string())
            .map_err(|e| ConfigError::Compile(format!("invalid cors max_age: {e}")))?;

        Ok(Self {
            allow_any_origin,
            allowed_origins,
            allowed_origin_regexes,
            allow_methods,
            allow_headers,
            expose_headers,
            allow_credentials: cfg.allow_credentials,
            max_age,
            add_vary_header: cfg.add_vary_header,
        })
    }

    pub fn apply_headers(
        &self,
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        is_preflight: bool,
    ) {
        // Gateway CORS policy is authoritative: strip any upstream Access-Control-* headers
        // so backends cannot bypass origin restrictions or inject Allow-Credentials.
        resp_headers.remove(ACCESS_CONTROL_ALLOW_ORIGIN);
        resp_headers.remove(ACCESS_CONTROL_ALLOW_CREDENTIALS);
        resp_headers.remove(ACCESS_CONTROL_EXPOSE_HEADERS);
        resp_headers.remove(ACCESS_CONTROL_ALLOW_METHODS);
        resp_headers.remove(ACCESS_CONTROL_ALLOW_HEADERS);
        resp_headers.remove(ACCESS_CONTROL_MAX_AGE);

        // Reject duplicate Origin headers rather than silently inspecting only the first.
        let mut origins = req_headers.get_all(ORIGIN).iter();
        let origin = match (origins.next(), origins.next()) {
            (Some(v), None) => v.to_str().ok(),
            _ => None,
        };
        let varies_by_origin =
            !self.allow_any_origin || self.allow_credentials || self.add_vary_header;

        // Always advertise `Vary: Origin` whenever ACAO varies by request Origin (or add_vary_header is set),
        // even on unmatched/absent Origin, so shared caches/CDNs never serve a non-CORS response to
        // a subsequent allowed-Origin browser request.
        if varies_by_origin {
            ensure_vary_origin(resp_headers);
        }

        let allowed_origin_val = if self.allow_any_origin {
            Some(HeaderValue::from_static("*"))
        } else if let Some(orig) = origin {
            let budget = crate::regex_engine::RegexBudget::small();
            if self.allowed_origins.contains(orig)
                || self
                    .allowed_origin_regexes
                    .iter()
                    .any(|re| re.is_match_within(orig, &budget))
            {
                HeaderValue::from_str(orig).ok()
            } else {
                None
            }
        } else {
            None
        };

        let Some(val) = allowed_origin_val else {
            return;
        };

        let _ = resp_headers.try_insert(ACCESS_CONTROL_ALLOW_ORIGIN, val);

        if self.allow_credentials {
            let _ = resp_headers.try_insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }

        if let Some(expose) = &self.expose_headers {
            let _ = resp_headers.try_insert(ACCESS_CONTROL_EXPOSE_HEADERS, expose.clone());
        }

        if is_preflight {
            if let Some(methods) = &self.allow_methods {
                let _ = resp_headers.try_insert(ACCESS_CONTROL_ALLOW_METHODS, methods.clone());
            }
            if let Some(headers) = &self.allow_headers {
                let _ = resp_headers.try_insert(ACCESS_CONTROL_ALLOW_HEADERS, headers.clone());
            }
            let _ = resp_headers.try_insert(ACCESS_CONTROL_MAX_AGE, self.max_age.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::VARY;
    use std::time::Duration;

    fn strict_cors() -> CompiledCors {
        CompiledCors::compile(&CorsConfig {
            disabled: false,
            allow_origins: vec!["https://allowed.example.com".to_string()],
            allow_methods: vec!["GET".to_string(), "POST".to_string()],
            allow_headers: vec!["Authorization".to_string()],
            expose_headers: vec!["X-Request-Id".to_string()],
            allow_credentials: true,
            max_age: Duration::from_secs(600),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn vary_origin_always_sent_and_deduplicated_and_creds_omitted_for_disallowed_origin() {
        let cors = strict_cors();

        // 1. Disallowed origin: Vary: Origin still emitted for shared caches, but ACAO/ACAC/Expose omitted
        let mut req_bad = HeaderMap::new();
        req_bad.insert(ORIGIN, HeaderValue::from_static("https://evil.example.com"));
        let mut resp_bad = HeaderMap::new();
        cors.apply_headers(&req_bad, &mut resp_bad, true);
        assert!(resp_bad.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
        assert!(resp_bad.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).is_none());
        assert!(resp_bad.get(ACCESS_CONTROL_EXPOSE_HEADERS).is_none());
        assert!(resp_bad.get(ACCESS_CONTROL_ALLOW_METHODS).is_none());
        assert_eq!(resp_bad.get_all(VARY).iter().count(), 1);
        assert_eq!(resp_bad.get(VARY).unwrap(), "Origin");

        // 2. Allowed origin when upstream already set Vary: Origin -> deduplicated
        let mut req_ok = HeaderMap::new();
        req_ok.insert(
            ORIGIN,
            HeaderValue::from_static("https://allowed.example.com"),
        );
        let mut resp_ok = HeaderMap::new();
        resp_ok.insert(VARY, HeaderValue::from_static("Accept-Encoding, Origin"));
        cors.apply_headers(&req_ok, &mut resp_ok, false);
        assert_eq!(
            resp_ok.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "https://allowed.example.com"
        );
        assert_eq!(
            resp_ok.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(),
            "true"
        );
        assert_eq!(
            resp_ok.get(ACCESS_CONTROL_EXPOSE_HEADERS).unwrap(),
            "X-Request-Id"
        );
        assert_eq!(resp_ok.get_all(VARY).iter().count(), 1);
    }

    #[test]
    fn origins_that_take_too_much_work_for_many_simple_regexes_are_not_allowed() {
        let mut patterns: Vec<String> = (0..100).map(|i| format!("x{i}!")).collect();
        patterns.push("ok$".into());
        let cors = CompiledCors::compile(&CorsConfig {
            allow_origins: vec![],
            allow_origin_regexes: patterns,
            ..Default::default()
        })
        .unwrap();
        let is_allowed = |origin: String| {
            let request = HeaderMap::from_iter([(ORIGIN, origin.parse().unwrap())]);
            let mut response = HeaderMap::new();
            cors.apply_headers(&request, &mut response, false);
            response.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN)
        };
        assert!(is_allowed("https://ok".into()));
        // About six million steps, which would be fine for finding a route.
        assert!(!is_allowed(format!("{}ok", "a".repeat(20_000))));
    }

    #[test]
    fn matches_origin_regexes_and_add_vary_header_on_wildcard() {
        let cors = CompiledCors::compile(&CorsConfig {
            disabled: false,
            allow_origins: vec![],
            allow_origin_regexes: vec![r"^https://[a-z0-9-]+\.example\.com$".into()],
            allow_methods: vec!["GET".into(), "POST".into()],
            allow_headers: vec!["X-Custom".into()],
            expose_headers: vec!["X-Exposed".into()],
            allow_credentials: true,
            max_age: Duration::from_secs(300),
            add_vary_header: true,
        })
        .unwrap();

        let mut req_ok = HeaderMap::new();
        req_ok.insert(
            ORIGIN,
            HeaderValue::from_static("https://app-1.example.com"),
        );
        let mut resp_ok = HeaderMap::new();
        cors.apply_headers(&req_ok, &mut resp_ok, true);
        assert_eq!(
            resp_ok.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "https://app-1.example.com"
        );
        assert_eq!(
            resp_ok.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(),
            "true"
        );
        assert_eq!(
            resp_ok.get(ACCESS_CONTROL_ALLOW_METHODS).unwrap(),
            "GET, POST"
        );
        assert_eq!(resp_ok.get(ACCESS_CONTROL_MAX_AGE).unwrap(), "300");

        let mut req_bad = HeaderMap::new();
        req_bad.insert(ORIGIN, HeaderValue::from_static("https://evil.org"));
        let mut resp_bad = HeaderMap::new();
        cors.apply_headers(&req_bad, &mut resp_bad, true);
        assert!(resp_bad.get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

        // Wildcard with add_vary_header: true emits Vary: Origin
        let wc = CompiledCors::compile(&CorsConfig {
            allow_origins: vec!["*".into()],
            add_vary_header: true,
            ..Default::default()
        })
        .unwrap();
        let mut resp_wc = HeaderMap::new();
        wc.apply_headers(&HeaderMap::new(), &mut resp_wc, false);
        assert_eq!(resp_wc.get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "*");
        assert_eq!(resp_wc.get(VARY).unwrap(), "Origin");
    }
}
