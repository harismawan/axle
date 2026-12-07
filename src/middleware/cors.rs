use crate::config::{ConfigError, CorsConfig};
use http::header::{
    HeaderMap, HeaderValue, ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS,
    ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
    ACCESS_CONTROL_MAX_AGE, ORIGIN, VARY,
};
use std::collections::HashSet;

pub struct CompiledCors {
    allow_any_origin: bool,
    allowed_origins: HashSet<String>,
    allow_methods: HeaderValue,
    allow_headers: HeaderValue,
    expose_headers: Option<HeaderValue>,
    allow_credentials: bool,
    max_age: HeaderValue,
}

impl CompiledCors {
    pub fn compile(cfg: &CorsConfig) -> Result<Self, ConfigError> {
        let allow_any_origin = cfg.allow_origins.iter().any(|o| o == "*");
        let allowed_origins = cfg.allow_origins.iter().cloned().collect();

        let allow_methods = HeaderValue::from_str(&cfg.allow_methods.join(", "))
            .map_err(|e| ConfigError::Compile(format!("invalid cors allow_methods: {e}")))?;
        let allow_headers = HeaderValue::from_str(&cfg.allow_headers.join(", "))
            .map_err(|e| ConfigError::Compile(format!("invalid cors allow_headers: {e}")))?;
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
            allow_methods,
            allow_headers,
            expose_headers,
            allow_credentials: cfg.allow_credentials,
            max_age,
        })
    }

    pub fn apply_headers(
        &self,
        req_headers: &HeaderMap,
        resp_headers: &mut HeaderMap,
        is_preflight: bool,
    ) {
        let origin = req_headers.get(ORIGIN).and_then(|v| v.to_str().ok());

        let allowed_origin_val = if self.allow_any_origin && !self.allow_credentials {
            Some(HeaderValue::from_static("*"))
        } else if let Some(orig) = origin {
            if self.allow_any_origin || self.allowed_origins.contains(orig) {
                HeaderValue::from_str(orig).ok()
            } else {
                None
            }
        } else {
            None
        };

        if let Some(val) = allowed_origin_val {
            resp_headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, val);
            if !self.allow_any_origin || self.allow_credentials {
                resp_headers.append(VARY, HeaderValue::from_static("Origin"));
            }
        }

        if self.allow_credentials {
            resp_headers.insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }

        if let Some(expose) = &self.expose_headers {
            resp_headers.insert(ACCESS_CONTROL_EXPOSE_HEADERS, expose.clone());
        }

        if is_preflight {
            resp_headers.insert(ACCESS_CONTROL_ALLOW_METHODS, self.allow_methods.clone());
            resp_headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, self.allow_headers.clone());
            resp_headers.insert(ACCESS_CONTROL_MAX_AGE, self.max_age.clone());
        }
    }
}
