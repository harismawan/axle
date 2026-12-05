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
    /// Returns `Some(RouteMatch)` if found, or `None` if not matched.
    #[inline]
    pub fn find<'a>(&'a self, method: &Method, path: &'a str) -> Option<RouteMatch<'a>> {
        if let Some(router) = self.by_method.get(method) {
            if let Ok(matched) = router.at(path) {
                let params: SmallVec<[(&'a str, &'a str); 4]> = matched.params.iter().collect();
                return Some(RouteMatch {
                    endpoint: matched.value,
                    params,
                });
            }
        }

        if let Some(router) = &self.any_method {
            if let Ok(matched) = router.at(path) {
                let params: SmallVec<[(&'a str, &'a str); 4]> = matched.params.iter().collect();
                return Some(RouteMatch {
                    endpoint: matched.value,
                    params,
                });
            }
        }

        None
    }

    /// Check if any other HTTP method matches `path` (to return accurate 405 Method Not Allowed).
    pub fn path_exists_for_other_method(&self, path: &str) -> bool {
        self.by_method.values().any(|r| r.at(path).is_ok())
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
