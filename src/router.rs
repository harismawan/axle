use crate::config::compiled::CompiledEndpoint;
use crate::config::ConfigError;
use http::Method;
use smallvec::SmallVec;
use std::collections::HashMap;
use std::sync::Arc;

/// Zero-allocation radix-tree router partitioned by HTTP method, with an `ANY` fallback tree.
pub struct Router {
    by_method: HashMap<Method, matchit::Router<Arc<CompiledEndpoint>>>,
    any_method: Option<matchit::Router<Arc<CompiledEndpoint>>>,
}

pub struct RouteMatch<'a> {
    pub endpoint: &'a Arc<CompiledEndpoint>,
    pub params: SmallVec<[(&'a str, &'a str); 4]>,
    /// True when an incoming `HEAD` request matched a `GET` route via fallback.
    pub head_fallback_to_get: bool,
}

impl Router {
    pub fn build(endpoints: &[Arc<CompiledEndpoint>]) -> Result<Self, ConfigError> {
        let mut by_method: HashMap<Method, matchit::Router<Arc<CompiledEndpoint>>> = HashMap::new();
        let mut any_method: Option<matchit::Router<Arc<CompiledEndpoint>>> = None;

        for ep in endpoints {
            if ep.method == "ANY" {
                let router = any_method.get_or_insert_with(matchit::Router::new);
                router.insert(&ep.path, Arc::clone(ep)).map_err(|e| {
                    ConfigError::Compile(format!("route conflict on ANY {}: {e}", ep.path))
                })?;
            } else {
                let method = Method::from_bytes(ep.method.as_bytes()).map_err(|e| {
                    ConfigError::Compile(format!("invalid method '{}': {e}", ep.method))
                })?;
                let router = by_method.entry(method).or_default();
                router.insert(&ep.path, Arc::clone(ep)).map_err(|e| {
                    ConfigError::Compile(format!(
                        "route conflict on {} {}: {e}",
                        ep.method, ep.path
                    ))
                })?;
            }
        }

        Ok(Self {
            by_method,
            any_method,
        })
    }

    /// Match an incoming request's method and path.
    /// `HEAD` requests automatically fall back to a matching `GET` route when no explicit `HEAD` route exists.
    /// Returns `Some(RouteMatch)` if found, or `None` if not matched.
    #[inline]
    pub fn find<'a>(&'a self, method: &Method, path: &'a str) -> Option<RouteMatch<'a>> {
        if let Some(router) = self.by_method.get(method) {
            if let Ok(matched) = router.at(path) {
                let params: SmallVec<[(&'a str, &'a str); 4]> = matched.params.iter().collect();
                return Some(RouteMatch {
                    endpoint: matched.value,
                    params,
                    head_fallback_to_get: false,
                });
            }
        }

        if *method == Method::HEAD {
            if let Some(router) = self.by_method.get(&Method::GET) {
                if let Ok(matched) = router.at(path) {
                    let params: SmallVec<[(&'a str, &'a str); 4]> = matched.params.iter().collect();
                    return Some(RouteMatch {
                        endpoint: matched.value,
                        params,
                        head_fallback_to_get: true,
                    });
                }
            }
        }

        if let Some(router) = &self.any_method {
            if let Ok(matched) = router.at(path) {
                let params: SmallVec<[(&'a str, &'a str); 4]> = matched.params.iter().collect();
                return Some(RouteMatch {
                    endpoint: matched.value,
                    params,
                    head_fallback_to_get: false,
                });
            }
        }

        None
    }

    /// Return all HTTP methods valid for `path` (used to populate the `Allow` header on 405).
    /// Includes `HEAD` automatically whenever `GET` is valid.
    pub fn allowed_methods_for_path(&self, path: &str) -> Vec<Method> {
        let mut methods: Vec<Method> = self
            .by_method
            .iter()
            .filter_map(|(m, r)| r.at(path).ok().map(|_| m.clone()))
            .collect();
        if methods.contains(&Method::GET) && !methods.contains(&Method::HEAD) {
            methods.push(Method::HEAD);
        }
        methods.sort_by_key(|m| {
            let rank = match *m {
                Method::GET => 0,
                Method::HEAD => 1,
                Method::POST => 2,
                Method::PUT => 3,
                Method::PATCH => 4,
                Method::DELETE => 5,
                Method::OPTIONS => 6,
                _ => 7,
            };
            (rank, m.as_str().to_owned())
        });
        methods
    }

    /// Resolve the target endpoint for an `OPTIONS` CORS preflight request.
    pub fn find_for_preflight(
        &self,
        path: &str,
        requested_method: Option<&Method>,
    ) -> Option<&Arc<CompiledEndpoint>> {
        if let Some(m) = requested_method {
            if let Some(ep) = self.by_method.get(m).and_then(|r| r.at(path).ok()) {
                return Some(ep.value);
            }
            if let Some(ep) = self.any_method.as_ref().and_then(|r| r.at(path).ok()) {
                return Some(ep.value);
            }
        }
        if let Some(ep) = self
            .by_method
            .get(&Method::OPTIONS)
            .and_then(|r| r.at(path).ok())
        {
            return Some(ep.value);
        }
        for router in self.by_method.values() {
            if let Ok(matched) = router.at(path) {
                return Some(matched.value);
            }
        }
        if let Some(router) = &self.any_method {
            if let Ok(matched) = router.at(path) {
                return Some(matched.value);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;
    use crate::metrics::Metrics;

    #[test]
    fn head_falls_back_to_get_and_allowed_methods_includes_head() {
        let yaml = r#"
version: 1
server:
  listen: "127.0.0.1:8080"
endpoints:
  - path: "/items/{id}"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/items/{id}"
  - path: "/items/{id}"
    method: "POST"
    backends:
      - hosts: ["http://127.0.0.1:9001"]
        url_pattern: "/items/{id}"
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let metrics = Arc::new(Metrics::new());
        let compiled = crate::config::compiled::CompiledGateway::compile(&cfg, &metrics).unwrap();
        let router = Router::build(&compiled.endpoints).unwrap();

        let head_match = router.find(&Method::HEAD, "/items/42").unwrap();
        assert!(head_match.head_fallback_to_get);
        assert_eq!(head_match.endpoint.method, "GET");

        let get_match = router.find(&Method::GET, "/items/42").unwrap();
        assert!(!get_match.head_fallback_to_get);

        assert!(router.find(&Method::DELETE, "/items/42").is_none());
        let allowed = router.allowed_methods_for_path("/items/42");
        assert_eq!(allowed, vec![Method::GET, Method::HEAD, Method::POST]);
    }
}
