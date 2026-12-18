//! Translates Traefik dynamic configurations from BOTH `@file` (`dynamic_config.yml` /
//! synthesized dashboard routes) and `@http` (polled Pangolin `/api/v1/traefik-config`) while
//! strictly preserving provider namespaces so `@file` and `@http` middlewares (most critically
//! `badger@file` with `disableForwardAuth: true` vs `badger@http` with forward auth enabled),
//! routers, services, transports, and TLS options NEVER collide.

use crate::acme::manager::DesiredCertOrder;
use crate::config::compiled::{CompiledPangolinEndpoint, CompiledPathOp, CompiledStickyCookie};
use crate::config::{
    BackendConfig, BackendTlsConfig, CircuitBreakerConfig, CompressionConfig, CorsConfig,
    EndpointConfig, GatewayConfig, HostEntry, LbStrategy, ListenerProtocol, OutputEncoding,
    PathType, RateLimitConfig, RateLimitStrategy, RedirectConfig, ServerConfig,
};
use crate::middleware::badger::{BadgerConfig, CompiledBadger};
use crate::middleware::crowdsec::CompiledCrowdSec;
use crate::middleware::traefik_http::basic_auth::CompiledBasicAuth;
use crate::middleware::traefik_http::digest_auth::CompiledDigestAuth;
use crate::middleware::traefik_http::errors::CompiledErrors;
use crate::middleware::traefik_http::forward_auth::CompiledForwardAuth;
use crate::middleware::traefik_http::in_flight::CompiledInFlightReq;
use crate::middleware::traefik_http::ip_allow_list::CompiledIpAllowList;
use crate::middleware::traefik_http::{
    parse_safe_header_name, parse_traefik_duration, CompiledIpStrategy, CompiledPassTlsClientCert,
};
use crate::pangolin::regex::SimpleRegex;
use crate::pangolin::rule::TraefikRule;
use crate::pangolin::traefik_types::{
    strip_provider_suffix, TraefikCircuitBreaker, TraefikDynamicConfig, TraefikHttpConfig,
    TraefikHttpMiddleware, TraefikHttpServersTransport, TraefikHttpService,
    TraefikTcpServersTransport, TraefikTlsOption,
};
use crate::proxy::l4::proxy_protocol::ProxyProtocolOutVersion;
use crate::proxy::l4::tcp::TcpTargetSet;
use crate::proxy::l4::udp::UdpTargetSet;
use crate::proxy::l4::L4DesiredState;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use tracing::warn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderScope {
    File,
    Http,
}

impl ProviderScope {
    fn tag(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Http => "http",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TranslatorOptions {
    pub server: ServerConfig,
    pub http_entrypoint: String,
    pub https_entrypoint: String,
    pub web_middlewares: Vec<String>,
    pub websecure_middlewares: Vec<String>,
    pub api_base_url: String,
    pub insecure_skip_verify: bool,
    pub trust_ips: Vec<String>,
    pub disable_default_cf_ips: bool,
    pub allow_raw_resources: bool,
}

/// Reusable CrowdSec instances keyed by `(provider_tag, middleware_name)` so unrelated
/// Pangolin reloads preserve LAPI decision caches and consecutive-failure counters.
pub type CrowdSecStateCache = HashMap<(String, String), Arc<CompiledCrowdSec>>;

pub struct TranslatedPangolin {
    pub gateway_config: GatewayConfig,
    pub pangolin_extras: Vec<Option<CompiledPangolinEndpoint>>,
    pub route_specs: Vec<(String, TraefikRule, i64, Option<ListenerProtocol>)>,
    pub cert_orders: BTreeSet<DesiredCertOrder>,
    pub mtls_hosts: Vec<(String, Vec<String>, bool)>,
    pub default_tls_options: crate::tls::TlsServerOptions,
    pub l4_state: L4DesiredState,
    pub compiled_crowdsecs: CrowdSecStateCache,
}

/// Synthesize Pangolin's standard dashboard routes (`dynamic_config.yml` equivalent) when the
/// user passes `--dashboard-domain` instead of mounting a static `dynamic_config.yml` file.
pub fn synthesize_dashboard_config(
    dashboard_domain: &str,
    next_url: &str,
    api_url: &str,
    http_ep: &str,
    https_ep: &str,
) -> TraefikDynamicConfig {
    use crate::pangolin::traefik_types::{
        TraefikHttpLoadBalancer, TraefikHttpRouter, TraefikHttpServer, TraefikPluginMiddleware,
        TraefikProxyProtocol, TraefikRedirectScheme, TraefikRouterTls, TraefikTcpConfig,
    };

    let mut middlewares = HashMap::new();
    middlewares.insert(
        "badger-dashboard".to_string(),
        TraefikHttpMiddleware {
            plugin: Some(TraefikPluginMiddleware {
                badger: Some(BadgerConfig {
                    disable_forward_auth: true,
                    ..Default::default()
                }),
                crowdsec: None,
                extra: HashMap::new(),
            }),
            ..Default::default()
        },
    );
    middlewares.insert(
        "redirect-to-https".to_string(),
        TraefikHttpMiddleware {
            redirect_scheme: Some(TraefikRedirectScheme {
                scheme: "https".to_string(),
                port: None,
                permanent: None,
            }),
            ..Default::default()
        },
    );

    let mut routers = HashMap::new();
    routers.insert(
        "main-app-router-redirect".to_string(),
        TraefikHttpRouter {
            rule: format!("Host(`{dashboard_domain}`)"),
            service: "next-service".to_string(),
            entry_points: vec![http_ep.to_string()],
            middlewares: vec![
                "redirect-to-https".to_string(),
                "badger-dashboard".to_string(),
            ],
            priority: None,
            tls: None,
        },
    );
    routers.insert(
        "next-router".to_string(),
        TraefikHttpRouter {
            rule: format!("Host(`{dashboard_domain}`) && !PathPrefix(`/api/v1`)"),
            service: "next-service".to_string(),
            entry_points: vec![https_ep.to_string()],
            middlewares: vec!["badger-dashboard".to_string()],
            priority: None,
            tls: Some(TraefikRouterTls {
                cert_resolver: Some("letsencrypt".to_string()),
                options: None,
                domains: Vec::new(),
            }),
        },
    );
    routers.insert(
        "api-router".to_string(),
        TraefikHttpRouter {
            rule: format!("Host(`{dashboard_domain}`) && PathPrefix(`/api/v1`)"),
            service: "api-service".to_string(),
            entry_points: vec![https_ep.to_string()],
            middlewares: vec!["badger-dashboard".to_string()],
            priority: None,
            tls: Some(TraefikRouterTls {
                cert_resolver: Some("letsencrypt".to_string()),
                options: None,
                domains: Vec::new(),
            }),
        },
    );

    let mut services = HashMap::new();
    services.insert(
        "next-service".to_string(),
        TraefikHttpService {
            load_balancer: Some(TraefikHttpLoadBalancer {
                servers: vec![TraefikHttpServer {
                    url: next_url.to_string(),
                    weight: None,
                }],
                ..Default::default()
            }),
        },
    );
    services.insert(
        "api-service".to_string(),
        TraefikHttpService {
            load_balancer: Some(TraefikHttpLoadBalancer {
                servers: vec![TraefikHttpServer {
                    url: api_url.to_string(),
                    weight: None,
                }],
                ..Default::default()
            }),
        },
    );

    let mut tcp_transports = HashMap::new();
    tcp_transports.insert(
        "pp-transport-v1".to_string(),
        TraefikTcpServersTransport {
            proxy_protocol: Some(TraefikProxyProtocol { version: 1 }),
        },
    );
    tcp_transports.insert(
        "pp-transport-v2".to_string(),
        TraefikTcpServersTransport {
            proxy_protocol: Some(TraefikProxyProtocol { version: 2 }),
        },
    );

    TraefikDynamicConfig {
        http: Some(TraefikHttpConfig {
            routers,
            services,
            middlewares,
            servers_transports: HashMap::new(),
        }),
        tcp: Some(TraefikTcpConfig {
            routers: HashMap::new(),
            services: HashMap::new(),
            servers_transports: tcp_transports,
        }),
        udp: None,
        tls: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderRef<'a> {
    Unqualified(&'a str),
    Scoped(&'a str, ProviderScope),
    External(&'a str, &'a str),
}

/// Split `"name@provider"` preserving explicit `@file` / `@http` vs unknown external providers.
fn split_provider_ref(raw: &str) -> ProviderRef<'_> {
    match raw.split_once('@') {
        Some((name, "file")) => ProviderRef::Scoped(name, ProviderScope::File),
        Some((name, "http")) => ProviderRef::Scoped(name, ProviderScope::Http),
        Some((name, other)) => ProviderRef::External(name, other),
        None => ProviderRef::Unqualified(raw),
    }
}

enum BadgerResolution {
    NotBadger,
    Compiled(Arc<CompiledBadger>),
    Failed(String),
}

enum CrowdSecResolution {
    NotCrowdSec,
    Disabled,
    Compiled(Arc<CompiledCrowdSec>),
    Failed(String),
}

struct ScopedRegistry<'a> {
    file: &'a TraefikDynamicConfig,
    http: &'a TraefikDynamicConfig,
    file_badgers: HashMap<String, Result<Arc<CompiledBadger>, String>>,
    http_badgers: HashMap<String, Result<Arc<CompiledBadger>, String>>,
    default_http_badger: Result<Arc<CompiledBadger>, String>,
    file_crowdsecs: HashMap<String, Result<Option<Arc<CompiledCrowdSec>>, String>>,
    http_crowdsecs: HashMap<String, Result<Option<Arc<CompiledCrowdSec>>, String>>,
    file_in_flights: HashMap<String, Result<Arc<CompiledInFlightReq>, String>>,
    http_in_flights: HashMap<String, Result<Arc<CompiledInFlightReq>, String>>,
}

impl<'a> ScopedRegistry<'a> {
    fn new(
        file: &'a TraefikDynamicConfig,
        http: &'a TraefikDynamicConfig,
        opts: &TranslatorOptions,
        prev_crowdsecs: Option<&CrowdSecStateCache>,
    ) -> Self {
        let file_badgers = file
            .http
            .as_ref()
            .map(|h| precompile_badgers(h, opts))
            .unwrap_or_default();
        let http_badgers = http
            .http
            .as_ref()
            .map(|h| precompile_badgers(h, opts))
            .unwrap_or_default();
        let default_http_badger = compile_default_badger(opts).map(Arc::new);
        if let Err(ref e) = default_http_badger {
            warn!(error = %e, "failed to compile default Badger middleware; Badger-protected routes will fail closed");
        }
        let file_crowdsecs = file
            .http
            .as_ref()
            .map(|h| precompile_crowdsecs(h, ProviderScope::File, prev_crowdsecs))
            .unwrap_or_default();
        let http_crowdsecs = http
            .http
            .as_ref()
            .map(|h| precompile_crowdsecs(h, ProviderScope::Http, prev_crowdsecs))
            .unwrap_or_default();
        let file_in_flights = file
            .http
            .as_ref()
            .map(precompile_in_flights)
            .unwrap_or_default();
        let http_in_flights = http
            .http
            .as_ref()
            .map(precompile_in_flights)
            .unwrap_or_default();
        Self {
            file,
            http,
            file_badgers,
            http_badgers,
            default_http_badger,
            file_crowdsecs,
            http_crowdsecs,
            file_in_flights,
            http_in_flights,
        }
    }

    fn resolve_in_flight(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<Result<Arc<CompiledInFlightReq>, String>> {
        let lookup = |scope: ProviderScope, name: &str| match scope {
            ProviderScope::File => self.file_in_flights.get(name).cloned(),
            ProviderScope::Http => self.http_in_flights.get(name).cloned(),
        };
        match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => None,
            ProviderRef::Scoped(n, target) => lookup(target, n),
            ProviderRef::Unqualified(n) => {
                lookup(owner, n).or_else(|| lookup(Self::other_scope(owner), n))
            }
        }
    }

    fn export_crowdsec_cache(&self) -> CrowdSecStateCache {
        let mut out = CrowdSecStateCache::new();
        for (name, res) in &self.file_crowdsecs {
            if let Ok(Some(cs)) = res {
                out.insert(("file".to_string(), name.clone()), Arc::clone(cs));
            }
        }
        for (name, res) in &self.http_crowdsecs {
            if let Ok(Some(cs)) = res {
                out.insert(("http".to_string(), name.clone()), Arc::clone(cs));
            }
        }
        out
    }

    fn http_section(&self, scope: ProviderScope) -> Option<&'a TraefikHttpConfig> {
        match scope {
            ProviderScope::File => self.file.http.as_ref(),
            ProviderScope::Http => self.http.http.as_ref(),
        }
    }

    fn other_scope(scope: ProviderScope) -> ProviderScope {
        match scope {
            ProviderScope::File => ProviderScope::Http,
            ProviderScope::Http => ProviderScope::File,
        }
    }

    /// Resolve a Badger middleware reference honoring exact provider scoping and fail-closed errors:
    /// - `badger@file` (or unqualified `badger` from a `@file` router) resolves ONLY in `@file`.
    /// - `badger@http` (or unqualified `badger` from an `@http` router) resolves in `@http`,
    ///   falling back to the default forward-auth Badger (NEVER to `@file`'s `disableForwardAuth: true`!).
    /// - Any Badger middleware that failed to compile returns `BadgerResolution::Failed` so callers
    ///   fail closed (500) rather than exposing protected routes unauthenticated.
    fn resolve_badger(&self, raw_ref: &str, owner: ProviderScope) -> BadgerResolution {
        let (name, target) = match split_provider_ref(raw_ref) {
            ProviderRef::External(n, _) => {
                if n.eq_ignore_ascii_case("badger") {
                    return BadgerResolution::Failed(format!(
                        "unresolved external Badger middleware '{raw_ref}'"
                    ));
                }
                return BadgerResolution::NotBadger;
            }
            ProviderRef::Scoped(n, s) => (n, s),
            ProviderRef::Unqualified(n) => (n, owner),
        };
        match target {
            ProviderScope::File => match self.file_badgers.get(name) {
                Some(Ok(cb)) => BadgerResolution::Compiled(Arc::clone(cb)),
                Some(Err(e)) => BadgerResolution::Failed(e.clone()),
                None if name.eq_ignore_ascii_case("badger") => BadgerResolution::Failed(format!(
                    "Badger middleware '{raw_ref}' not defined in @file provider"
                )),
                None => BadgerResolution::NotBadger,
            },
            ProviderScope::Http => match self.http_badgers.get(name) {
                Some(Ok(cb)) => BadgerResolution::Compiled(Arc::clone(cb)),
                Some(Err(e)) => BadgerResolution::Failed(e.clone()),
                None if name.eq_ignore_ascii_case("badger") => match &self.default_http_badger {
                    Ok(cb) => BadgerResolution::Compiled(Arc::clone(cb)),
                    Err(e) => BadgerResolution::Failed(e.clone()),
                },
                None => BadgerResolution::NotBadger,
            },
        }
    }

    fn resolve_crowdsec(&self, raw_ref: &str, owner: ProviderScope) -> CrowdSecResolution {
        let lookup = |scope: ProviderScope, name: &str| match scope {
            ProviderScope::File => self.file_crowdsecs.get(name),
            ProviderScope::Http => self.http_crowdsecs.get(name),
        };
        let to_res = |entry: &Result<Option<Arc<CompiledCrowdSec>>, String>| match entry {
            Ok(Some(cs)) => CrowdSecResolution::Compiled(Arc::clone(cs)),
            Ok(None) => CrowdSecResolution::Disabled,
            Err(e) => CrowdSecResolution::Failed(e.clone()),
        };
        match split_provider_ref(raw_ref) {
            ProviderRef::External(n, _) => {
                if n.eq_ignore_ascii_case("crowdsec") {
                    CrowdSecResolution::Failed(format!(
                        "unresolved external CrowdSec middleware '{raw_ref}'"
                    ))
                } else {
                    CrowdSecResolution::NotCrowdSec
                }
            }
            ProviderRef::Scoped(n, target) => match lookup(target, n) {
                Some(entry) => to_res(entry),
                None if n.eq_ignore_ascii_case("crowdsec") => CrowdSecResolution::Failed(format!(
                    "CrowdSec middleware '{raw_ref}' not defined in @{} provider",
                    target.tag()
                )),
                None => CrowdSecResolution::NotCrowdSec,
            },
            ProviderRef::Unqualified(n) => {
                if let Some(entry) = lookup(owner, n) {
                    return to_res(entry);
                }
                if let Some(entry) = lookup(Self::other_scope(owner), n) {
                    return to_res(entry);
                }
                if n.eq_ignore_ascii_case("crowdsec") {
                    CrowdSecResolution::Failed(format!(
                        "CrowdSec middleware '{raw_ref}' not defined in any provider"
                    ))
                } else {
                    CrowdSecResolution::NotCrowdSec
                }
            }
        }
    }

    fn resolve_middleware(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikHttpMiddleware, ProviderScope)> {
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => {
                return self
                    .http_section(target)
                    .and_then(|h| h.middlewares.get(n))
                    .map(|m| (m, target));
            }
            ProviderRef::Unqualified(n) => n,
        };
        // Unqualified: owner provider first; fallback to other provider only for non-badger middlewares.
        if let Some(m) = self
            .http_section(owner)
            .and_then(|h| h.middlewares.get(name))
        {
            return Some((m, owner));
        }
        if name == "badger" {
            return None;
        }
        let other = Self::other_scope(owner);
        self.http_section(other)
            .and_then(|h| h.middlewares.get(name))
            .map(|m| (m, other))
    }

    fn resolve_service(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikHttpService, ProviderScope)> {
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => {
                return self
                    .http_section(target)
                    .and_then(|h| h.services.get(n))
                    .map(|s| (s, target));
            }
            ProviderRef::Unqualified(n) => n,
        };
        if let Some(s) = self.http_section(owner).and_then(|h| h.services.get(name)) {
            return Some((s, owner));
        }
        let other = Self::other_scope(owner);
        self.http_section(other)
            .and_then(|h| h.services.get(name))
            .map(|s| (s, other))
    }

    fn resolve_http_transport(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<&'a TraefikHttpServersTransport> {
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => {
                return self
                    .http_section(target)
                    .and_then(|h| h.servers_transports.get(n));
            }
            ProviderRef::Unqualified(n) => n,
        };
        self.http_section(owner)
            .and_then(|h| h.servers_transports.get(name))
            .or_else(|| {
                self.http_section(Self::other_scope(owner))
                    .and_then(|h| h.servers_transports.get(name))
            })
    }

    fn resolve_tls_option(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikTlsOption, ProviderScope)> {
        let lookup = |scope: ProviderScope, n: &str| {
            let map = match scope {
                ProviderScope::File => self.file.tls.as_ref().map(|t| &t.options),
                ProviderScope::Http => self.http.tls.as_ref().map(|t| &t.options),
            }?;
            map.get(n).map(|o| (o, scope))
        };
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => return lookup(target, n),
            ProviderRef::Unqualified(n) => n,
        };
        lookup(owner, name).or_else(|| lookup(Self::other_scope(owner), name))
    }

    fn resolve_default_tls_option_with_client_auth(
        &self,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikTlsOption, ProviderScope)> {
        let lookup_default = |scope: ProviderScope| {
            let map = match scope {
                ProviderScope::File => self.file.tls.as_ref().map(|t| &t.options),
                ProviderScope::Http => self.http.tls.as_ref().map(|t| &t.options),
            }?;
            map.get("default")
                .or_else(|| {
                    map.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("default"))
                        .map(|(_, v)| v)
                })
                .filter(|o| {
                    o.client_auth.as_ref().is_some_and(|ca| {
                        let t = ca.client_auth_type.trim();
                        !t.is_empty() && !t.eq_ignore_ascii_case("NoClientCert")
                    })
                })
                .map(|o| (o, scope))
        };
        // `@file` operator-configured default.clientAuth takes precedence over `@http` so
        // remote `@http` configs cannot clear or downgrade operator global mTLS defaults.
        lookup_default(ProviderScope::File)
            .or_else(|| lookup_default(owner))
            .or_else(|| lookup_default(Self::other_scope(owner)))
    }

    fn resolve_tcp_transport(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<&'a TraefikTcpServersTransport> {
        let lookup = |scope: ProviderScope, n: &str| match scope {
            ProviderScope::File => self
                .file
                .tcp
                .as_ref()
                .and_then(|t| t.servers_transports.get(n)),
            ProviderScope::Http => self
                .http
                .tcp
                .as_ref()
                .and_then(|t| t.servers_transports.get(n)),
        };
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => return lookup(target, n),
            ProviderRef::Unqualified(n) => n,
        };
        lookup(owner, name).or_else(|| lookup(Self::other_scope(owner), name))
    }

    fn flatten_middlewares(
        &self,
        names: &[String],
        owner: ProviderScope,
        depth: usize,
    ) -> (Vec<(String, ProviderScope)>, bool) {
        if depth > 8 {
            return (Vec::new(), true);
        }
        let mut out = Vec::with_capacity(names.len());
        let mut broken_chain = false;
        for raw in names {
            if let Some((mw, mw_scope)) = self.resolve_middleware(raw, owner) {
                if let Some(chain) = &mw.chain {
                    let has_sibling = mw.has_any_non_chain_field();
                    if chain.middlewares.is_empty() || !mw.extra.is_empty() || has_sibling {
                        broken_chain = true;
                        continue;
                    }
                    let (sub, sub_broken) =
                        self.flatten_middlewares(&chain.middlewares, mw_scope, depth + 1);
                    if sub_broken {
                        broken_chain = true;
                    }
                    out.extend(sub);
                    continue;
                }
            }
            out.push((raw.clone(), owner));
        }
        (out, broken_chain)
    }

    fn refers_to_same_middleware(
        &self,
        router_ref: &str,
        router_scope: ProviderScope,
        cli_ref: &str,
    ) -> bool {
        match (
            self.resolve_middleware(router_ref, router_scope),
            self.resolve_middleware(cli_ref, ProviderScope::File),
        ) {
            (Some((mw_r, _)), Some((mw_c, _))) => std::ptr::eq(mw_r, mw_c),
            (None, None) => {
                fn norm(raw: &str, owner: ProviderScope) -> Option<(&str, ProviderScope)> {
                    match split_provider_ref(raw) {
                        ProviderRef::Scoped(n, s) => Some((n, s)),
                        ProviderRef::Unqualified(n) => Some((n, owner)),
                        ProviderRef::External(_, _) => None,
                    }
                }
                match (
                    norm(router_ref, router_scope),
                    norm(cli_ref, ProviderScope::File),
                ) {
                    (Some(a), Some(b)) => a == b,
                    _ => router_ref == cli_ref,
                }
            }
            _ => false,
        }
    }
}

/// Translate separate `@file` (static `dynamic_config.yml`/dashboard) and `@http` (polled Pangolin
/// `/api/v1/traefik-config`) dynamic configurations into Axle runtime structures without
/// cross-provider name collisions.
pub fn translate_pangolin_configs(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    opts: &TranslatorOptions,
) -> TranslatedPangolin {
    translate_pangolin_configs_with_cache(file_cfg, http_cfg, opts, None)
}

/// Same as `translate_pangolin_configs`, carrying over unchanged `CompiledCrowdSec` instances
/// from `prev_crowdsecs` so LAPI decision caches and failure counters survive unrelated reloads.
pub fn translate_pangolin_configs_with_cache(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    opts: &TranslatorOptions,
    prev_crowdsecs: Option<&CrowdSecStateCache>,
) -> TranslatedPangolin {
    let reg = ScopedRegistry::new(file_cfg, http_cfg, opts, prev_crowdsecs);

    let mut endpoints = Vec::new();
    let mut seen_synthetic_paths: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut pangolin_extras = Vec::new();
    let mut route_specs = Vec::new();
    let mut cert_orders = BTreeSet::new();
    let mut mtls_host_map: BTreeMap<String, (Vec<String>, bool)> = BTreeMap::new();

    for (scope, cfg) in [
        (ProviderScope::File, file_cfg),
        (ProviderScope::Http, http_cfg),
    ] {
        let Some(http) = &cfg.http else {
            continue;
        };

        let mut router_names: Vec<&String> = http.routers.keys().collect();
        router_names.sort();

        for router_name in router_names {
            let router = &http.routers[router_name];
            if router.rule.trim().is_empty() {
                continue;
            }
            let rule = match TraefikRule::parse(&router.rule) {
                Ok(r) => r,
                Err(e) => {
                    warn!(
                        router = %router_name,
                        provider = scope.tag(),
                        rule = %router.rule,
                        error = %e,
                        "skipping Traefik router with unparseable rule"
                    );
                    continue;
                }
            };

            let listener_protocol = resolve_listener_protocol(
                &router.entry_points,
                &opts.http_entrypoint,
                &opts.https_entrypoint,
                router.tls.is_some(),
            );

            let mut require_client_cert = false;
            if let Some(tls) = &router.tls {
                collect_cert_orders(tls, &rule, &mut cert_orders);
                if let Some(req) = collect_mtls_hosts(
                    tls.options.as_deref(),
                    scope,
                    tls,
                    &rule,
                    &reg,
                    &mut mtls_host_map,
                ) {
                    require_client_cert = req;
                }
            }

            // When a router serves BOTH HTTP and HTTPS (`listener_protocol == None`) and the two
            // entrypoints carry different CLI middlewares (e.g. `redirect-to-https` on `web` vs
            // `crowdsec` on `websecure`), OR any applicable middleware (router or CLI) uses
            // `redirectScheme` or HSTS shorthand without `forceSTSHeader`, emit two separate
            // listener-scoped endpoints so HTTP-only redirects never panic/loop on HTTPS and HSTS
            // is emitted on HTTPS only.
            let is_proto_sensitive = |m: &str, s: ProviderScope| {
                reg.resolve_middleware(m, s).is_some_and(|(mw, _)| {
                    mw.redirect_scheme.is_some()
                        || mw.headers.as_ref().is_some_and(|h| {
                            h.sts_seconds.is_some_and(|secs| secs > 0)
                                && h.force_sts_header != Some(true)
                        })
                })
            };
            let split_dual = listener_protocol.is_none()
                && (opts.web_middlewares != opts.websecure_middlewares
                    || reg
                        .flatten_middlewares(&router.middlewares, scope, 0)
                        .0
                        .iter()
                        .any(|(m, s)| is_proto_sensitive(m, *s))
                    || reg
                        .flatten_middlewares(&opts.web_middlewares, ProviderScope::File, 0)
                        .0
                        .iter()
                        .any(|(m, s)| is_proto_sensitive(m, *s))
                    || reg
                        .flatten_middlewares(&opts.websecure_middlewares, ProviderScope::File, 0)
                        .0
                        .iter()
                        .any(|(m, s)| is_proto_sensitive(m, *s)));
            let target_protocols: Vec<Option<ListenerProtocol>> = if split_dual {
                vec![Some(ListenerProtocol::Http), Some(ListenerProtocol::Https)]
            } else {
                vec![listener_protocol]
            };

            for effective_proto in target_protocols {
                // Track `(middleware_ref, owner_scope, is_injected_from_cli_entrypoint)`.
                let mut flat_mws: Vec<(String, ProviderScope, bool)> = Vec::new();
                let mut injected_mw_failed = false;
                let ep_mws_for_router: Vec<&str> = {
                    let mut list = Vec::new();
                    let on_https = effective_proto.is_none()
                        || effective_proto == Some(ListenerProtocol::Https);
                    let on_http = effective_proto.is_none()
                        || effective_proto == Some(ListenerProtocol::Http);
                    if on_https {
                        for mw in &opts.websecure_middlewares {
                            if !list.contains(&mw.as_str()) {
                                list.push(mw.as_str());
                            }
                        }
                    }
                    if on_http {
                        for mw in &opts.web_middlewares {
                            if !list.contains(&mw.as_str()) {
                                list.push(mw.as_str());
                            }
                        }
                    }
                    list
                };
                // Always evaluate CLI-injected middlewares with `is_injected = true` (even if the router
                // also references the same name) and fail closed if a chain (or any nested sub-chain)
                // is empty or cyclic.
                for mw in &ep_mws_for_router {
                    let single = vec![(*mw).to_string()];
                    let (flattened, broken_chain) =
                        reg.flatten_middlewares(&single, ProviderScope::File, 0);
                    if flattened.is_empty() || broken_chain {
                        warn!(
                            router = %router_name,
                            provider = scope.tag(),
                            middleware = %mw,
                            "CLI-injected entrypoint middleware chain is empty or cyclic; failing closed with 500"
                        );
                        injected_mw_failed = true;
                    } else {
                        for (m, s) in flattened {
                            flat_mws.push((m, s, true));
                        }
                    }
                }
                let remaining_router_mws: Vec<String> = router
                    .middlewares
                    .iter()
                    .filter(|r| {
                        !ep_mws_for_router
                            .iter()
                            .any(|cli_mw| reg.refers_to_same_middleware(r, scope, cli_mw))
                    })
                    .cloned()
                    .collect();
                let (router_flattened, router_broken_chain) =
                    reg.flatten_middlewares(&remaining_router_mws, scope, 0);
                if router_broken_chain {
                    warn!(
                        router = %router_name,
                        provider = scope.tag(),
                        "router middleware chain is cyclic or exceeds max depth; failing closed with 500"
                    );
                    injected_mw_failed = true;
                }
                for (m, s) in router_flattened {
                    flat_mws.push((m, s, false));
                }

                let mut crowdsecs: Vec<Arc<CompiledCrowdSec>> = Vec::new();
                let mut crowdsec_failed = false;
                let mut badgers: Vec<Arc<CompiledBadger>> = Vec::new();
                let mut badger_failed = false;
                let mut ip_allow_lists: Vec<Arc<CompiledIpAllowList>> = Vec::new();
                let mut basic_auths: Vec<Arc<CompiledBasicAuth>> = Vec::new();
                let mut digest_auths: Vec<Arc<CompiledDigestAuth>> = Vec::new();
                let mut forward_auths: Vec<Arc<CompiledForwardAuth>> = Vec::new();
                let mut in_flight_reqs: Vec<Arc<CompiledInFlightReq>> = Vec::new();
                let mut errors_mws: Vec<Arc<CompiledErrors>> = Vec::new();
                let mut redirect_cfg: Option<RedirectConfig> = None;
                let mut redirect_regexes: Vec<crate::config::compiled::CompiledRedirectRegex> =
                    Vec::new();
                let mut pass_tls_client_cert: Option<CompiledPassTlsClientCert> = None;
                let mut req_headers: HashMap<String, String> = HashMap::new();
                let mut remove_req_headers: Vec<String> = Vec::new();
                let mut set_resp_headers: HashMap<String, String> = HashMap::new();
                let mut remove_resp_headers: Vec<String> = Vec::new();
                let mut path_ops: Vec<CompiledPathOp> = Vec::new();
                let mut rate_limit: Option<RateLimitConfig> = None;
                let mut rate_limit_ip_strategy: Option<CompiledIpStrategy> = None;
                let mut rate_limit_use_host = false;
                let mut compression: Option<CompressionConfig> = None;
                let mut cors: Option<CorsConfig> = None;
                let mut circuit_breaker: Option<CircuitBreakerConfig> = None;
                let mut retry_cfg: Option<(u32, std::time::Duration)> = None;
                let mut max_request_body_bytes: Option<usize> = None;
                let mut max_response_body_bytes: Option<usize> = None;
                let mut content_type_auto_detect: Option<bool> = None;

                for (mw_ref, mw_owner, is_injected) in &flat_mws {
                    let resolved_mw = reg.resolve_middleware(mw_ref, *mw_owner);
                    if let Some((mw, _)) = resolved_mw {
                        if !mw.extra.is_empty() {
                            let mut unknown_mws: Vec<&str> =
                                mw.extra.keys().map(String::as_str).collect();
                            unknown_mws.sort_unstable();
                            warn!(
                                router = %router_name,
                                provider = scope.tag(),
                                middleware = %mw_ref,
                                unsupported_keys = ?unknown_mws,
                                "middleware uses unsupported Traefik middleware type(s); failing closed with 500"
                            );
                            injected_mw_failed = true;
                            continue;
                        }
                        if let Some(plugin) = &mw.plugin {
                            if !plugin.extra.is_empty() {
                                let mut unknown_keys: Vec<&str> =
                                    plugin.extra.keys().map(String::as_str).collect();
                                unknown_keys.sort_unstable();
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    middleware = %mw_ref,
                                    plugin_keys = ?unknown_keys,
                                    "middleware uses unrecognized Traefik plugin key(s) (expected 'badger' or 'crowdsec'); failing closed with 500"
                                );
                                injected_mw_failed = true;
                                continue;
                            }
                        }
                    }

                    let mut handled_plugin = false;
                    match reg.resolve_crowdsec(mw_ref, *mw_owner) {
                        CrowdSecResolution::Compiled(cs) => {
                            if !crowdsecs.iter().any(|existing| Arc::ptr_eq(existing, &cs)) {
                                crowdsecs.push(cs);
                            }
                            handled_plugin = true;
                        }
                        CrowdSecResolution::Disabled => {
                            handled_plugin = true;
                        }
                        CrowdSecResolution::Failed(err) => {
                            warn!(
                                router = %router_name,
                                provider = scope.tag(),
                                middleware = %mw_ref,
                                error = %err,
                                "CrowdSec middleware failed to compile; failing closed with 500"
                            );
                            crowdsec_failed = true;
                            handled_plugin = true;
                        }
                        CrowdSecResolution::NotCrowdSec => {}
                    }

                    match reg.resolve_badger(mw_ref, *mw_owner) {
                        BadgerResolution::Compiled(cb) => {
                            if !badgers.iter().any(|existing| Arc::ptr_eq(existing, &cb)) {
                                badgers.push(cb);
                            }
                            handled_plugin = true;
                        }
                        BadgerResolution::Failed(err) => {
                            warn!(
                                router = %router_name,
                                provider = scope.tag(),
                                middleware = %mw_ref,
                                error = %err,
                                "Badger middleware failed to compile; failing closed with 500"
                            );
                            badger_failed = true;
                            handled_plugin = true;
                        }
                        BadgerResolution::NotBadger => {}
                    }

                    let Some((mw, mw_scope)) = resolved_mw else {
                        if !handled_plugin {
                            warn!(
                                router = %router_name,
                                provider = scope.tag(),
                                middleware = %mw_ref,
                                injected = *is_injected,
                                "referenced middleware could not be resolved; failing closed with 500"
                            );
                            injected_mw_failed = true;
                        }
                        continue;
                    };

                    let has_recognized_feature = handled_plugin || mw.has_any_non_chain_field();
                    if *is_injected && !has_recognized_feature {
                        warn!(
                            router = %router_name,
                            provider = scope.tag(),
                            middleware = %mw_ref,
                            "CLI-injected entrypoint middleware has no recognized Axle feature; failing closed with 500"
                        );
                        injected_mw_failed = true;
                        continue;
                    }

                    if let Some(rs) = &mw.redirect_scheme {
                        let scheme_raw = if rs.scheme.trim().is_empty() {
                            "https"
                        } else {
                            rs.scheme.trim()
                        };
                        let scheme = if scheme_raw.eq_ignore_ascii_case("https") {
                            Some("https".to_string())
                        } else if scheme_raw.eq_ignore_ascii_case("http") {
                            Some("http".to_string())
                        } else {
                            warn!(
                                router = %router_name,
                                provider = scope.tag(),
                                scheme = %scheme_raw,
                                "rejecting unsafe redirectScheme (only http/https allowed)"
                            );
                            injected_mw_failed = true;
                            None
                        };
                        let port = match rs.port.as_deref().map(str::trim).filter(|p| !p.is_empty())
                        {
                            Some(p) => match p.parse::<u16>() {
                                Ok(n) if n > 0 => Some(n),
                                _ => {
                                    warn!(
                                        router = %router_name,
                                        port = %p,
                                        "ignoring invalid redirectScheme port"
                                    );
                                    None
                                }
                            },
                            None => None,
                        };
                        if let Some(scheme) = scheme {
                            let is_noop_same_scheme_redirect = port.is_none()
                                && ((effective_proto == Some(ListenerProtocol::Https)
                                    && scheme == "https")
                                    || (effective_proto == Some(ListenerProtocol::Http)
                                        && scheme == "http"));
                            if !is_noop_same_scheme_redirect {
                                let status = if rs.permanent == Some(true) { 301 } else { 302 };
                                redirect_cfg = Some(RedirectConfig {
                                    scheme: Some(scheme),
                                    hostname: None,
                                    port,
                                    path: None,
                                    replace_prefix: None,
                                    status_code: status,
                                });
                            }
                        }
                    }

                    if let Some(rr) = &mw.redirect_regex {
                        if !rr.regex.is_empty() {
                            match SimpleRegex::new(&rr.regex) {
                                Ok(compiled) => {
                                    let status = if rr.permanent == Some(true) {
                                        http::StatusCode::MOVED_PERMANENTLY
                                    } else {
                                        http::StatusCode::FOUND
                                    };
                                    redirect_regexes.push(
                                        crate::config::compiled::CompiledRedirectRegex {
                                            regex: compiled,
                                            replacement: rr.replacement.clone(),
                                            status,
                                        },
                                    );
                                }
                                Err(e) => {
                                    warn!(
                                        router = %router_name,
                                        provider = scope.tag(),
                                        middleware = %mw_ref,
                                        regex = %rr.regex,
                                        error = %e,
                                        "invalid redirectRegex middleware pattern"
                                    );
                                    if *is_injected {
                                        injected_mw_failed = true;
                                    }
                                }
                            }
                        }
                    }

                    if let Some(hdrs) = &mw.headers {
                        let mut req_keys: Vec<&String> =
                            hdrs.custom_request_headers.keys().collect();
                        req_keys.sort();
                        for k in req_keys {
                            let v = &hdrs.custom_request_headers[k];
                            let Ok(hn) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
                                warn!(
                                    router = %router_name,
                                    header = %k,
                                    "skipping invalid customRequestHeaders name"
                                );
                                continue;
                            };
                            if is_forbidden_pangolin_header(hn.as_str()) {
                                warn!(
                                    router = %router_name,
                                    header = %k,
                                    "skipping hop-by-hop/framing customRequestHeaders entry"
                                );
                                continue;
                            }
                            if v.is_empty() {
                                remove_case_insensitive(&mut req_headers, k);
                                if !remove_req_headers.iter().any(|x| x.eq_ignore_ascii_case(k)) {
                                    remove_req_headers.push(k.clone());
                                }
                            } else if http::HeaderValue::from_str(v).is_err() {
                                warn!(
                                    router = %router_name,
                                    header = %k,
                                    "skipping invalid customRequestHeaders value"
                                );
                            } else {
                                remove_req_headers.retain(|x| !x.eq_ignore_ascii_case(k));
                                remove_case_insensitive(&mut req_headers, k);
                                req_headers.insert(k.clone(), v.clone());
                            }
                        }
                        // Apply Traefik shorthand security headers before explicit customResponseHeaders
                        // so explicit overrides or deletions in customResponseHeaders win.
                        let mut apply_shorthand_resp = |name: &str, val: String| {
                            if http::HeaderValue::from_str(&val).is_err() {
                                warn!(
                                    router = %router_name,
                                    header = name,
                                    "skipping Traefik shorthand security header with invalid header value"
                                );
                                return;
                            }
                            remove_resp_headers.retain(|x| !x.eq_ignore_ascii_case(name));
                            remove_case_insensitive(&mut set_resp_headers, name);
                            set_resp_headers.insert(name.to_string(), val);
                        };
                        if hdrs.content_type_nosniff == Some(true) {
                            apply_shorthand_resp("X-Content-Type-Options", "nosniff".to_string());
                        }
                        if let Some(ref val) = hdrs.custom_frame_options_value {
                            if !val.trim().is_empty() {
                                apply_shorthand_resp("X-Frame-Options", val.trim().to_string());
                            }
                        } else if hdrs.frame_deny == Some(true) {
                            apply_shorthand_resp("X-Frame-Options", "DENY".to_string());
                        }
                        if let Some(ref val) = hdrs.referrer_policy {
                            if !val.trim().is_empty() {
                                apply_shorthand_resp("Referrer-Policy", val.trim().to_string());
                            }
                        }
                        if let Some(secs) = hdrs.sts_seconds {
                            let emit_hsts = effective_proto == Some(ListenerProtocol::Https)
                                || hdrs.force_sts_header == Some(true);
                            if secs > 0 && emit_hsts {
                                let mut hsts = format!("max-age={secs}");
                                if hdrs.sts_include_subdomains == Some(true) {
                                    hsts.push_str("; includeSubDomains");
                                }
                                if hdrs.sts_preload == Some(true) {
                                    hsts.push_str("; preload");
                                }
                                apply_shorthand_resp("Strict-Transport-Security", hsts);
                            }
                        }
                        if hdrs.browser_xss_filter == Some(true) {
                            apply_shorthand_resp("X-XSS-Protection", "1; mode=block".to_string());
                        }
                        if let Some(ref val) = hdrs.content_security_policy {
                            if !val.trim().is_empty() {
                                apply_shorthand_resp(
                                    "Content-Security-Policy",
                                    val.trim().to_string(),
                                );
                            }
                        }
                        if let Some(ref val) = hdrs.permissions_policy {
                            if !val.trim().is_empty() {
                                apply_shorthand_resp("Permissions-Policy", val.trim().to_string());
                            }
                        }

                        let mut resp_keys: Vec<&String> =
                            hdrs.custom_response_headers.keys().collect();
                        resp_keys.sort();
                        for k in resp_keys {
                            let v = &hdrs.custom_response_headers[k];
                            let Ok(hn) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
                                warn!(
                                    router = %router_name,
                                    header = %k,
                                    "skipping invalid customResponseHeaders name"
                                );
                                continue;
                            };
                            if is_forbidden_pangolin_header(hn.as_str()) {
                                warn!(
                                    router = %router_name,
                                    header = %k,
                                    "skipping hop-by-hop/framing customResponseHeaders entry"
                                );
                                continue;
                            }
                            if v.is_empty() {
                                remove_case_insensitive(&mut set_resp_headers, k);
                                if !remove_resp_headers
                                    .iter()
                                    .any(|x| x.eq_ignore_ascii_case(k))
                                {
                                    remove_resp_headers.push(k.clone());
                                }
                            } else if http::HeaderValue::from_str(v).is_err() {
                                warn!(
                                    router = %router_name,
                                    header = %k,
                                    "skipping invalid customResponseHeaders value"
                                );
                            } else {
                                remove_resp_headers.retain(|x| !x.eq_ignore_ascii_case(k));
                                remove_case_insensitive(&mut set_resp_headers, k);
                                set_resp_headers.insert(k.clone(), v.clone());
                            }
                        }

                        if hdrs.has_cors_fields() {
                            match build_cors_from_traefik_headers(hdrs) {
                                Ok(c) => cors = Some(c),
                                Err(e) => {
                                    warn!(
                                        router = %router_name,
                                        provider = scope.tag(),
                                        middleware = %mw_ref,
                                        error = %e,
                                        "invalid CORS configuration in headers middleware; failing closed with 500"
                                    );
                                    injected_mw_failed = true;
                                }
                            }
                        }
                    }

                    if let Some(sp) = &mw.strip_prefix {
                        let prefixes: Vec<String> = sp
                            .prefixes
                            .iter()
                            .map(|p| p.trim().to_string())
                            .filter(|p| !p.is_empty())
                            .collect();
                        if !prefixes.is_empty() {
                            path_ops.push(CompiledPathOp::StripPrefix(prefixes));
                        }
                    }

                    if let Some(spr) = &mw.strip_prefix_regex {
                        let mut compiled_list = Vec::with_capacity(spr.regex.len());
                        let mut regex_ok = true;
                        for pat in &spr.regex {
                            let trimmed = pat.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let anchored = if trimmed.starts_with('^') {
                                trimmed.to_string()
                            } else {
                                format!("^(?:{trimmed})")
                            };
                            match SimpleRegex::new(&anchored) {
                                Ok(re) => compiled_list.push(re),
                                Err(e) => {
                                    warn!(
                                        router = %router_name,
                                        provider = scope.tag(),
                                        middleware = %mw_ref,
                                        regex = %pat,
                                        error = %e,
                                        "invalid stripPrefixRegex pattern; failing closed with 500"
                                    );
                                    injected_mw_failed = true;
                                    regex_ok = false;
                                    break;
                                }
                            }
                        }
                        if regex_ok && !compiled_list.is_empty() {
                            path_ops.push(CompiledPathOp::StripPrefixRegex(compiled_list));
                        }
                    }

                    if let Some(ap) = &mw.add_prefix {
                        let p = ap.prefix.trim();
                        if !p.is_empty() {
                            path_ops.push(CompiledPathOp::AddPrefix(p.to_string()));
                        }
                    }

                    if let Some(rp) = &mw.replace_path {
                        let p = rp.path.trim();
                        if p.bytes()
                            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
                        {
                            warn!(
                                router = %router_name,
                                provider = scope.tag(),
                                middleware = %mw_ref,
                                "invalid replacePath value containing control/whitespace bytes; failing closed with 500"
                            );
                            injected_mw_failed = true;
                        } else if !p.is_empty() {
                            path_ops.push(CompiledPathOp::ReplacePath(p.to_string()));
                        }
                    }

                    if let Some(rpr) = &mw.replace_path_regex {
                        match SimpleRegex::new(&rpr.regex) {
                            Ok(re) => path_ops.push(CompiledPathOp::ReplacePathRegex {
                                regex: re,
                                replacement: rpr.replacement.clone(),
                            }),
                            Err(e) => warn!(
                                router = %router_name,
                                regex = %rpr.regex,
                                error = %e,
                                "invalid replacePathRegex pattern; skipping rewrite"
                            ),
                        }
                    }

                    if let Some(ptc) = &mw.pass_tls_client_cert {
                        pass_tls_client_cert = Some(CompiledPassTlsClientCert::from_traefik(ptc));
                    }

                    if let Some(rl) = &mw.rate_limit {
                        let period_res = match rl.period.as_deref() {
                            Some(raw) => parse_traefik_duration(raw, false),
                            None => Ok(std::time::Duration::from_secs(1)),
                        };
                        match period_res {
                            Ok(period_dur) => {
                                let per_sec = rl.average / period_dur.as_secs_f64();
                                if per_sec.is_finite() && per_sec > 0.0 {
                                    let mut strategy = RateLimitStrategy::Ip;
                                    let mut header_name: Option<String> = None;
                                    let mut ip_strat: Option<CompiledIpStrategy> = None;
                                    let mut use_host = false;
                                    let mut sc_ok = true;
                                    if let Some(sc) = &rl.source_criterion {
                                        if let Some(hdr) = sc
                                            .request_header_name
                                            .as_deref()
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                        {
                                            match parse_safe_header_name(
                                                hdr,
                                                "rateLimit.sourceCriterion.requestHeaderName",
                                            ) {
                                                Ok(hn) => {
                                                    strategy = RateLimitStrategy::Header;
                                                    header_name = Some(hn.as_str().to_string());
                                                }
                                                Err(e) => {
                                                    warn!(
                                                        router = %router_name,
                                                        middleware = %mw_ref,
                                                        error = %e,
                                                        "invalid rateLimit sourceCriterion header; failing closed with 500"
                                                    );
                                                    injected_mw_failed = true;
                                                    sc_ok = false;
                                                }
                                            }
                                        } else if sc.request_host == Some(true) {
                                            strategy = RateLimitStrategy::Header;
                                            header_name = Some("host".to_string());
                                            use_host = true;
                                        } else if let Some(ips) = &sc.ip_strategy {
                                            match CompiledIpStrategy::compile(Some(ips)) {
                                                Ok(compiled) => ip_strat = Some(compiled),
                                                Err(e) => {
                                                    warn!(
                                                        router = %router_name,
                                                        middleware = %mw_ref,
                                                        error = %e,
                                                        "invalid rateLimit sourceCriterion ipStrategy; failing closed with 500"
                                                    );
                                                    injected_mw_failed = true;
                                                    sc_ok = false;
                                                }
                                            }
                                        }
                                    }
                                    if sc_ok {
                                        rate_limit = Some(RateLimitConfig {
                                            disabled: false,
                                            per_second: per_sec,
                                            burst: rl.burst.filter(|&b| b > 0),
                                            strategy,
                                            header: header_name,
                                            claim: None,
                                            overflow_multiplier: 10,
                                            cluster_mode: None,
                                        });
                                        rate_limit_ip_strategy = ip_strat;
                                        rate_limit_use_host = use_host;
                                    }
                                } else if !rl.average.is_finite() || rl.average < 0.0 {
                                    warn!(
                                        router = %router_name,
                                        middleware = %mw_ref,
                                        average = rl.average,
                                        "invalid rateLimit average; failing closed with 500"
                                    );
                                    injected_mw_failed = true;
                                }
                            }
                            Err(e) => {
                                warn!(
                                    router = %router_name,
                                    middleware = %mw_ref,
                                    error = %e,
                                    "invalid rateLimit period; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                        }
                    }

                    if let Some(comp) = &mw.compress {
                        let def_enc = match comp
                            .default_encoding
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            Some(enc)
                                if enc.eq_ignore_ascii_case("gzip")
                                    || enc.eq_ignore_ascii_case("br")
                                    || enc.eq_ignore_ascii_case("brotli")
                                    || enc.eq_ignore_ascii_case("identity") =>
                            {
                                Some(Some(enc.to_ascii_lowercase()))
                            }
                            Some(bad) => {
                                warn!(
                                    router = %router_name,
                                    middleware = %mw_ref,
                                    default_encoding = %bad,
                                    "unsupported compress defaultEncoding; failing closed with 500"
                                );
                                injected_mw_failed = true;
                                None
                            }
                            None => Some(None),
                        };
                        if let Some(default_encoding) = def_enc {
                            compression = Some(CompressionConfig {
                                enabled: true,
                                min_bytes: comp.min_response_body_bytes.unwrap_or(1024),
                                gzip: true,
                                brotli: true,
                                excluded_content_types: comp.excluded_content_types.clone(),
                                included_content_types: comp.included_content_types.clone(),
                                default_encoding,
                            });
                        }
                    }

                    if let Some(cb) = &mw.circuit_breaker {
                        match parse_circuit_breaker_config(cb) {
                            Ok(cfg) => circuit_breaker = Some(cfg),
                            Err(e) => {
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    middleware = %mw_ref,
                                    error = %e,
                                    "invalid circuitBreaker middleware; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                        }
                    }

                    if let Some(rt) = &mw.retry {
                        let attempts = rt.attempts.unwrap_or(1);
                        if attempts == 0 {
                            warn!(
                                router = %router_name,
                                middleware = %mw_ref,
                                "retry.attempts must be >= 1; failing closed with 500"
                            );
                            injected_mw_failed = true;
                        } else {
                            let backoff_res = match rt.initial_interval.as_deref() {
                                Some(raw) => parse_traefik_duration(raw, true),
                                None => Ok(std::time::Duration::from_millis(100)),
                            };
                            match backoff_res {
                                Ok(backoff) => {
                                    let retries = attempts.saturating_sub(1).min(16);
                                    retry_cfg = Some((retries, backoff));
                                }
                                Err(e) => {
                                    warn!(
                                        router = %router_name,
                                        middleware = %mw_ref,
                                        error = %e,
                                        "invalid retry.initialInterval; failing closed with 500"
                                    );
                                    injected_mw_failed = true;
                                }
                            }
                        }
                    }

                    for ip_cfg in mw.ip_allow_list.iter().chain(mw.ip_white_list.iter()) {
                        match CompiledIpAllowList::compile(ip_cfg) {
                            Ok(compiled) => ip_allow_lists.push(Arc::new(compiled)),
                            Err(e) => {
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    middleware = %mw_ref,
                                    error = %e,
                                    "invalid ipAllowList/ipWhiteList middleware; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                        }
                    }

                    if let Some(ba) = &mw.basic_auth {
                        let allow_users_file = mw_scope == ProviderScope::File;
                        match CompiledBasicAuth::compile(ba, allow_users_file) {
                            Ok(compiled) => basic_auths.push(Arc::new(compiled)),
                            Err(e) => {
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    middleware = %mw_ref,
                                    error = %e,
                                    "invalid basicAuth middleware; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                        }
                    }

                    if let Some(da) = &mw.digest_auth {
                        let allow_users_file = mw_scope == ProviderScope::File;
                        match CompiledDigestAuth::compile(da, allow_users_file) {
                            Ok(compiled) => digest_auths.push(Arc::new(compiled)),
                            Err(e) => {
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    middleware = %mw_ref,
                                    error = %e,
                                    "invalid digestAuth middleware; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                        }
                    }

                    if let Some(fa) = &mw.forward_auth {
                        match CompiledForwardAuth::compile(fa, &opts.server) {
                            Ok(compiled) => forward_auths.push(Arc::new(compiled)),
                            Err(e) => {
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    middleware = %mw_ref,
                                    error = %e,
                                    "invalid forwardAuth middleware; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                        }
                    }

                    if let Some(buf) = &mw.buffering {
                        if let Some(max_req) = buf.max_request_body_bytes {
                            match usize::try_from(max_req) {
                                Err(_) => {
                                    warn!(
                                        router = %router_name,
                                        middleware = %mw_ref,
                                        value = max_req,
                                        "invalid/overflowing buffering.maxRequestBodyBytes; failing closed with 500"
                                    );
                                    injected_mw_failed = true;
                                }
                                Ok(0) => {}
                                Ok(raw_lim) => {
                                    // Remote `@http` config can only tighten (never raise) server max_body_bytes.
                                    let lim = if mw_scope == ProviderScope::Http {
                                        raw_lim.min(opts.server.max_body_bytes)
                                    } else {
                                        raw_lim
                                    };
                                    max_request_body_bytes = Some(
                                        max_request_body_bytes.map_or(lim, |prev| prev.min(lim)),
                                    );
                                }
                            }
                        }
                        if let Some(max_resp) = buf.max_response_body_bytes {
                            match usize::try_from(max_resp) {
                                Err(_) => {
                                    warn!(
                                        router = %router_name,
                                        middleware = %mw_ref,
                                        value = max_resp,
                                        "invalid/overflowing buffering.maxResponseBodyBytes; failing closed with 500"
                                    );
                                    injected_mw_failed = true;
                                }
                                Ok(0) => {}
                                Ok(raw_lim) => {
                                    // Cap response buffering limit at server.max_body_bytes to prevent OOM.
                                    let lim = raw_lim.min(opts.server.max_body_bytes);
                                    max_response_body_bytes = Some(
                                        max_response_body_bytes.map_or(lim, |prev| prev.min(lim)),
                                    );
                                }
                            }
                        }
                    }

                    if mw.in_flight_req.is_some() {
                        match reg.resolve_in_flight(mw_ref, *mw_owner) {
                            Some(Ok(compiled)) => {
                                if !in_flight_reqs
                                    .iter()
                                    .any(|existing| Arc::ptr_eq(existing, &compiled))
                                {
                                    in_flight_reqs.push(compiled);
                                }
                            }
                            Some(Err(e)) => {
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    middleware = %mw_ref,
                                    error = %e,
                                    "invalid inFlightReq middleware; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                            None => {
                                warn!(
                                    router = %router_name,
                                    middleware = %mw_ref,
                                    "inFlightReq middleware could not be resolved; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                        }
                    }

                    if let Some(err_mw) = &mw.errors {
                        match reg.resolve_service(&err_mw.service, mw_scope) {
                            Some((err_svc, err_svc_scope)) => {
                                let (err_backends, _, err_status) = build_backend_for_service(
                                    err_svc,
                                    err_svc_scope,
                                    &reg,
                                    opts,
                                    None,
                                    false,
                                );
                                if let (None, Some(err_backend)) =
                                    (err_status, err_backends.first())
                                {
                                    match CompiledErrors::compile(err_mw, err_backend, &opts.server)
                                    {
                                        Ok(compiled) => errors_mws.push(Arc::new(compiled)),
                                        Err(e) => {
                                            warn!(
                                                router = %router_name,
                                                middleware = %mw_ref,
                                                error = %e,
                                                "invalid errors middleware; failing closed with 500"
                                            );
                                            injected_mw_failed = true;
                                        }
                                    }
                                } else {
                                    warn!(
                                        router = %router_name,
                                        middleware = %mw_ref,
                                        service = %err_mw.service,
                                        "errors middleware references service with no valid servers; failing closed with 500"
                                    );
                                    injected_mw_failed = true;
                                }
                            }
                            None => {
                                warn!(
                                    router = %router_name,
                                    middleware = %mw_ref,
                                    service = %err_mw.service,
                                    "errors middleware references unknown service; failing closed with 500"
                                );
                                injected_mw_failed = true;
                            }
                        }
                    }

                    if let Some(ct) = &mw.content_type {
                        content_type_auto_detect = Some(ct.auto_detect.unwrap_or(false));
                    }
                }

                let host_override = remove_case_insensitive(&mut req_headers, "host");
                let clear_host = remove_req_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case("host"));

                let clean_service = strip_provider_suffix(&router.service);
                let is_noop_service =
                    router.service.eq_ignore_ascii_case("noop@internal") || clean_service == "noop";

                let (mut backends, sticky_cookie, static_status) =
                    if badger_failed || crowdsec_failed || injected_mw_failed {
                        redirect_cfg = None;
                        cors = None;
                        (Vec::new(), None, Some(500))
                    } else if redirect_cfg.is_some() || is_noop_service {
                        (Vec::new(), None, None)
                    } else {
                        match reg.resolve_service(&router.service, scope) {
                            Some((svc, svc_scope)) => build_backend_for_service(
                                svc,
                                svc_scope,
                                &reg,
                                opts,
                                host_override.as_deref(),
                                clear_host,
                            ),
                            None => {
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    service = %router.service,
                                    "router references unknown HTTP service; returning 503"
                                );
                                (Vec::new(), None, Some(503))
                            }
                        }
                    };

                for b in &mut backends {
                    if let Some(ref cb) = circuit_breaker {
                        b.circuit_breaker = Some(cb.clone());
                    }
                    if let Some((retries, backoff)) = retry_cfg {
                        b.retries = retries;
                        b.retry_backoff = backoff;
                    }
                }

                let priority = router.priority.unwrap_or_else(|| rule.default_priority());
                let safe_router = sanitize_synthetic_path_segment(router_name);
                let qualified_name = format!("{}@{}", safe_router, scope.tag());
                let proto_suffix = if split_dual {
                    match effective_proto {
                        Some(ListenerProtocol::Http) => "__http",
                        Some(ListenerProtocol::Https) => "__https",
                        None => "",
                    }
                } else {
                    ""
                };
                let mut synthetic_path = format!("/__pangolin/{qualified_name}{proto_suffix}");
                if !seen_synthetic_paths.insert(synthetic_path.clone()) {
                    let mut disambig = endpoints.len();
                    loop {
                        let cand = format!(
                            "/__pangolin/{safe_router}~{disambig}@{}{proto_suffix}",
                            scope.tag()
                        );
                        if seen_synthetic_paths.insert(cand.clone()) {
                            synthetic_path = cand;
                            break;
                        }
                        disambig += 1;
                    }
                }

                let effective_static_status = if !is_noop_service
                    && backends.is_empty()
                    && static_status.is_none()
                    && redirect_cfg.is_none()
                {
                    Some(503)
                } else {
                    static_status
                };

                let ep = EndpointConfig {
                    path: synthetic_path,
                    path_type: PathType::Exact,
                    listener_protocol: effective_proto,
                    method: "ANY".to_string(),
                    max_body_bytes: max_request_body_bytes,
                    compression,
                    cors,
                    output_encoding: OutputEncoding::NoOp,
                    rate_limit,
                    input_headers: Some(vec!["*".to_string()]),
                    input_query_strings: Some(vec!["*".to_string()]),
                    request_headers: req_headers,
                    remove_request_headers: remove_req_headers,
                    set_response_headers: set_resp_headers,
                    remove_response_headers: remove_resp_headers,
                    redirect: redirect_cfg,
                    static_status: effective_static_status,
                    backends,
                    ..Default::default()
                };

                let extra = CompiledPangolinEndpoint {
                    router_name: qualified_name.clone(),
                    crowdsecs,
                    badgers,
                    ip_allow_lists,
                    basic_auths,
                    digest_auths,
                    forward_auths,
                    in_flight_reqs,
                    errors: errors_mws,
                    pass_tls_client_cert,
                    require_client_cert,
                    redirect_regexes,
                    path_ops,
                    sticky_cookie,
                    noop_service: is_noop_service,
                    max_response_body_bytes,
                    content_type_auto_detect,
                    rate_limit_ip_strategy,
                    rate_limit_use_host,
                };

                endpoints.push(ep);
                pangolin_extras.push(Some(extra));
                route_specs.push((qualified_name, rule.clone(), priority, effective_proto));
            }
        }
    }

    let l4_state = if opts.allow_raw_resources {
        translate_l4_state(file_cfg, http_cfg, &reg)
    } else {
        L4DesiredState::default()
    };

    let mtls_hosts: Vec<(String, Vec<String>, bool)> = mtls_host_map
        .into_iter()
        .map(|(h, (cas, req))| (h, cas, req))
        .collect();

    let gateway_config = GatewayConfig {
        version: 1,
        name: "axle-pangolin".to_string(),
        server: opts.server.clone(),
        logging: Default::default(),
        metrics: Default::default(),
        tracing: Default::default(),
        cluster: None,
        cors: None,
        rate_limit: None,
        auth: None,
        input_headers: vec!["*".to_string()],
        input_query_strings: vec!["*".to_string()],
        request_headers: HashMap::new(),
        remove_request_headers: Vec::new(),
        response_headers: HashMap::new(),
        set_response_headers: HashMap::new(),
        remove_response_headers: Vec::new(),
        default_backend: None,
        endpoints,
        l4: Default::default(),
    };

    let compiled_crowdsecs = reg.export_crowdsec_cache();
    let default_tls_options = extract_default_tls_options(file_cfg, http_cfg);

    TranslatedPangolin {
        gateway_config,
        pangolin_extras,
        route_specs,
        cert_orders,
        mtls_hosts,
        default_tls_options,
        l4_state,
        compiled_crowdsecs,
    }
}

fn sanitize_synthetic_path_segment(raw: &str) -> String {
    let is_safe = !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':'))
        && !raw.contains("..");
    if is_safe {
        return raw.to_string();
    }
    use sha2::{Digest as _, Sha256};
    let mut sanitized = String::with_capacity(raw.len().min(64) + 18);
    for ch in raw.chars().take(64) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '~' | ':') {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
        }
    }
    let digest = Sha256::digest(raw.as_bytes());
    let hash_hex = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
    );
    format!("{sanitized}_{hash_hex}")
}

/// Filter `caFiles` from `ProviderScope::Http` so remote configs can only supply inline PEM
/// certificates (never arbitrary local filesystem paths like `/dev/zero` or `/etc/shadow`).
/// Returns `Ok(entries)` when valid, or `Err(reason)` when any remote entry is a local path.
fn validate_ca_entries_for_scope(
    ca_files: &[String],
    scope: ProviderScope,
) -> Result<Vec<String>, &'static str> {
    if scope == ProviderScope::Http {
        for entry in ca_files {
            if !entry.contains("-----BEGIN ") {
                return Err("remote @http tls.options.clientAuth.caFiles may only contain inline PEM certificates, not local file paths");
            }
        }
    }
    Ok(ca_files.to_vec())
}

fn extract_default_tls_options(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
) -> crate::tls::TlsServerOptions {
    let mut out = crate::tls::TlsServerOptions::default();
    let mut file_set_min_version = false;
    let mut file_set_curves = false;
    let mut file_set_client_auth = false;
    for (cfg, scope) in [
        (file_cfg, ProviderScope::File),
        (http_cfg, ProviderScope::Http),
    ] {
        let Some(opt) = cfg.tls.as_ref().and_then(|t| {
            t.options.get("default").or_else(|| {
                t.options
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("default"))
                    .map(|(_, v)| v)
            })
        }) else {
            continue;
        };
        if let Some(min_v) = opt.min_version.as_deref() {
            if !(scope == ProviderScope::Http && file_set_min_version) {
                match crate::tls::parse_tls_min_version_is_13(min_v) {
                    Ok(is_13) => {
                        out.min_tls13 = is_13;
                        if scope == ProviderScope::File {
                            file_set_min_version = true;
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "ignoring invalid tls.options.default.minVersion")
                    }
                }
            }
        }
        if !opt.curve_preferences.is_empty() && !(scope == ProviderScope::Http && file_set_curves) {
            out.curve_preferences = opt.curve_preferences.clone();
            if scope == ProviderScope::File {
                file_set_curves = true;
            }
        }
        if let Some(ca) = &opt.client_auth {
            let auth_type = ca.client_auth_type.trim();
            if auth_type.is_empty() || auth_type.eq_ignore_ascii_case("NoClientCert") {
                // Never allow `@http` to clear operator-configured `@file` default.clientAuth.
                continue;
            }
            if scope == ProviderScope::Http && file_set_client_auth {
                // Keep operator `@file` default.clientAuth authoritative over `@http`.
                continue;
            }
            let require = if auth_type.eq_ignore_ascii_case("RequireAndVerifyClientCert")
                || auth_type.eq_ignore_ascii_case("RequireAnyClientCert")
            {
                true
            } else if auth_type.eq_ignore_ascii_case("VerifyClientCertIfGiven")
                || auth_type.eq_ignore_ascii_case("RequestClientCert")
            {
                false
            } else {
                warn!(
                    client_auth_type = %auth_type,
                    provider = scope.tag(),
                    "unrecognized tls.options.default.clientAuthType; failing closed"
                );
                out.default_client_auth = Some((Vec::new(), true));
                if scope == ProviderScope::File {
                    file_set_client_auth = true;
                }
                continue;
            };
            match validate_ca_entries_for_scope(&ca.ca_files, scope) {
                Ok(entries) if !entries.is_empty() => {
                    out.default_client_auth = Some((entries, require));
                    if scope == ProviderScope::File {
                        file_set_client_auth = true;
                    }
                }
                Ok(_) if require => {
                    warn!(
                        provider = scope.tag(),
                        "tls.options.default requires client cert but caFiles is empty; failing closed"
                    );
                    out.default_client_auth = Some((Vec::new(), true));
                    if scope == ProviderScope::File {
                        file_set_client_auth = true;
                    }
                }
                Ok(_) => {}
                Err(reason) => {
                    warn!(
                        provider = scope.tag(),
                        reason,
                        "rejecting invalid tls.options.default.clientAuth.caFiles; failing closed"
                    );
                    out.default_client_auth = Some((Vec::new(), true));
                    if scope == ProviderScope::File {
                        file_set_client_auth = true;
                    }
                }
            }
        }
    }
    out
}

fn compile_default_badger(opts: &TranslatorOptions) -> Result<CompiledBadger, String> {
    let cfg = BadgerConfig {
        api_base_url: opts.api_base_url.clone(),
        trust_ip: opts.trust_ips.clone(),
        disable_default_cf_ips: opts.disable_default_cf_ips,
        ..Default::default()
    };
    CompiledBadger::compile(&cfg, Some(&opts.api_base_url))
}

#[inline]
fn is_forbidden_pangolin_header(lower: &str) -> bool {
    matches!(
        lower,
        "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

/// Validate RFC 6265 §4.1.1 cookie-name (HTTP token: printable ASCII excluding separators).
#[inline]
fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn precompile_in_flights(
    http: &TraefikHttpConfig,
) -> HashMap<String, Result<Arc<CompiledInFlightReq>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        if let Some(ifr) = &mw.in_flight_req {
            match CompiledInFlightReq::compile(ifr) {
                Ok(compiled) => {
                    map.insert(name.clone(), Ok(Arc::new(compiled)));
                }
                Err(e) => {
                    warn!(middleware = %name, error = %e, "failed to compile inFlightReq middleware; referencing routes will fail closed");
                    map.insert(name.clone(), Err(e));
                }
            }
        }
    }
    map
}

fn build_cors_from_traefik_headers(
    hdrs: &crate::pangolin::traefik_types::TraefikHeadersMiddleware,
) -> Result<CorsConfig, String> {
    let allow_credentials = hdrs.access_control_allow_credentials.unwrap_or(false);
    let allow_origins: Vec<String> = hdrs
        .access_control_allow_origin_list
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if allow_credentials && allow_origins.iter().any(|o| o == "*") {
        return Err(
            "cannot combine accessControlAllowOriginList '*' with accessControlAllowCredentials: true"
                .to_string(),
        );
    }
    let mut allow_origin_regexes =
        Vec::with_capacity(hdrs.access_control_allow_origin_list_regex.len());
    for pat in &hdrs.access_control_allow_origin_list_regex {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        SimpleRegex::new(trimmed)
            .map_err(|e| format!("invalid accessControlAllowOriginListRegex '{trimmed}': {e}"))?;
        allow_origin_regexes.push(trimmed.to_string());
    }
    let allow_methods: Vec<String> = hdrs
        .access_control_allow_methods
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !allow_methods.is_empty() && http::HeaderValue::from_str(&allow_methods.join(", ")).is_err()
    {
        return Err("invalid accessControlAllowMethods header value".to_string());
    }
    let allow_headers: Vec<String> = hdrs
        .access_control_allow_headers
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !allow_headers.is_empty() && http::HeaderValue::from_str(&allow_headers.join(", ")).is_err()
    {
        return Err("invalid accessControlAllowHeaders header value".to_string());
    }
    let expose_headers: Vec<String> = hdrs
        .access_control_expose_headers
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !expose_headers.is_empty()
        && http::HeaderValue::from_str(&expose_headers.join(", ")).is_err()
    {
        return Err("invalid accessControlExposeHeaders header value".to_string());
    }
    let max_age = match hdrs.access_control_max_age {
        Some(n) if n < 0 => return Err("accessControlMaxAge must be >= 0".to_string()),
        Some(n) => std::time::Duration::from_secs(n as u64),
        None => std::time::Duration::from_secs(0),
    };
    Ok(CorsConfig {
        disabled: false,
        allow_origins,
        allow_origin_regexes,
        allow_methods,
        allow_headers,
        expose_headers,
        allow_credentials,
        max_age,
        add_vary_header: hdrs.add_vary_header.unwrap_or(false),
    })
}

/// Map a Traefik `circuitBreaker` middleware expression + durations to Axle's `CircuitBreakerConfig`.
fn parse_circuit_breaker_config(
    cb: &TraefikCircuitBreaker,
) -> Result<CircuitBreakerConfig, String> {
    let expr = cb.expression.trim();
    if expr.is_empty() {
        return Err("circuitBreaker.expression must not be empty".to_string());
    }
    let has_network_ratio = expr.contains("NetworkErrorRatio(");
    let has_code_ratio = expr.contains("ResponseCodeRatio(");
    let has_latency = expr.contains("LatencyAtQuantileMS(");
    if !has_network_ratio && !has_code_ratio && !has_latency {
        return Err(format!(
            "unrecognized circuitBreaker.expression '{expr}' (expected NetworkErrorRatio, ResponseCodeRatio, or LatencyAtQuantileMS)"
        ));
    }

    if let Some(cp) = cb.check_period.as_deref() {
        parse_traefik_duration(cp, false)?;
    }

    let parsed_recovery = match cb.recovery_duration.as_deref() {
        Some(rec) => Some(parse_traefik_duration(rec, false)?),
        None => None,
    };
    let timeout = if let Some(fb) = cb.fallback_duration.as_deref() {
        parse_traefik_duration(fb, false)?
    } else if let Some(rec) = parsed_recovery {
        rec
    } else {
        std::time::Duration::from_secs(10)
    };

    if let Some(code) = cb.response_code {
        if !(100..=599).contains(&code) {
            return Err(format!("invalid circuitBreaker.responseCode '{code}'"));
        }
    }

    // Extract the lowest ratio threshold from NetworkErrorRatio / ResponseCodeRatio clauses
    // (e.g. `> 0.30` -> 3 consecutive errors, `> 0.25` -> 3, `> 0.10` -> 1, `> 0.50` -> 5).
    let mut min_ratio: Option<f64> = None;
    for marker in ["NetworkErrorRatio(", "ResponseCodeRatio("] {
        let mut search = expr;
        while let Some(idx) = search.find(marker) {
            let after_marker = &search[idx + marker.len()..];
            if let Some(close_paren) = after_marker.find(')') {
                let after_paren = after_marker[close_paren + 1..].trim_start();
                let after_op = after_paren
                    .strip_prefix(">=")
                    .or_else(|| after_paren.strip_prefix('>'))
                    .map(str::trim_start);
                if let Some(num_start) = after_op {
                    let num_end = num_start
                        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                        .unwrap_or(num_start.len());
                    if let Ok(r) = num_start[..num_end].parse::<f64>() {
                        if r.is_finite() && (0.0..=1.0).contains(&r) {
                            min_ratio = Some(min_ratio.map_or(r, |prev| prev.min(r)));
                        }
                    }
                }
                search = &after_marker[close_paren + 1..];
            } else {
                break;
            }
        }
    }

    let max_errors = match min_ratio {
        Some(r) if r <= 0.0 => 1,
        Some(r) => ((r * 10.0).ceil() as u32).clamp(1, 20),
        None => 5,
    };

    Ok(CircuitBreakerConfig {
        max_errors,
        timeout,
        response_code: cb.response_code,
    })
}

fn precompile_badgers(
    http: &TraefikHttpConfig,
    opts: &TranslatorOptions,
) -> HashMap<String, Result<Arc<CompiledBadger>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        if let Some(bcfg) = mw.plugin.as_ref().and_then(|p| p.badger.as_ref()) {
            let mut merged = bcfg.clone();
            if merged.trust_ip.is_empty() && !opts.trust_ips.is_empty() {
                merged.trust_ip = opts.trust_ips.clone();
            }
            if opts.disable_default_cf_ips {
                merged.disable_default_cf_ips = true;
            }
            match CompiledBadger::compile(&merged, Some(&opts.api_base_url)) {
                Ok(compiled) => {
                    map.insert(name.clone(), Ok(Arc::new(compiled)));
                }
                Err(e) => {
                    warn!(middleware = %name, error = %e, "failed to compile Badger middleware; referencing routes will fail closed");
                    map.insert(name.clone(), Err(e));
                }
            }
        }
    }
    map
}

fn precompile_crowdsecs(
    http: &TraefikHttpConfig,
    scope: ProviderScope,
    prev_crowdsecs: Option<&CrowdSecStateCache>,
) -> HashMap<String, Result<Option<Arc<CompiledCrowdSec>>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        if let Some(cfg) = mw.plugin.as_ref().and_then(|p| p.crowdsec.as_ref()) {
            // Never allow remotely polled `@http` config to specify local `crowdsecLapiKeyFile`
            // paths (prevents remote arbitrary local file reads / `/dev/zero` hangs).
            if scope == ProviderScope::Http && !cfg.crowdsec_lapi_key_file.trim().is_empty() {
                let err = "crowdsecLapiKeyFile is disallowed in remote @http config (configure in local @file or pass crowdsecLapiKey)".to_string();
                warn!(middleware = %name, error = %err, "rejecting remote crowdsecLapiKeyFile; failing closed");
                map.insert(name.clone(), Err(err));
                continue;
            }
            if let Some(prev_cs) = prev_crowdsecs
                .and_then(|cache| cache.get(&(scope.tag().to_string(), name.clone())))
                .filter(|existing| existing.matches_config(cfg))
            {
                map.insert(name.clone(), Ok(Some(Arc::clone(prev_cs))));
                continue;
            }
            match CompiledCrowdSec::compile(cfg) {
                Ok(compiled) => {
                    map.insert(name.clone(), Ok(compiled.map(Arc::new)));
                }
                Err(e) => {
                    warn!(middleware = %name, error = %e, "failed to compile CrowdSec middleware; referencing routes will fail closed");
                    map.insert(name.clone(), Err(e));
                }
            }
        }
    }
    map
}

fn resolve_listener_protocol(
    entry_points: &[String],
    http_ep: &str,
    https_ep: &str,
    has_tls: bool,
) -> Option<ListenerProtocol> {
    if entry_points.is_empty() {
        return if has_tls {
            Some(ListenerProtocol::Https)
        } else {
            None
        };
    }
    let has_http = entry_points.iter().any(|e| e == http_ep);
    let has_https = entry_points.iter().any(|e| e == https_ep);
    match (has_http, has_https) {
        (true, false) => Some(ListenerProtocol::Http),
        (false, true) => Some(ListenerProtocol::Https),
        (true, true) => None,
        (false, false) => {
            if has_tls {
                Some(ListenerProtocol::Https)
            } else {
                Some(ListenerProtocol::Http)
            }
        }
    }
}

fn collect_cert_orders(
    tls: &crate::pangolin::traefik_types::TraefikRouterTls,
    rule: &TraefikRule,
    out: &mut BTreeSet<DesiredCertOrder>,
) {
    if !tls.domains.is_empty() {
        for d in &tls.domains {
            let main = d.main.trim().trim_end_matches('.').to_ascii_lowercase();
            if main.is_empty() {
                continue;
            }
            let sans: Vec<String> = d
                .sans
                .iter()
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty() && s != &main)
                .collect();
            out.insert(DesiredCertOrder { main, sans });
        }
        return;
    }

    let domains = rule.extract_domains();
    if let Some(first) = domains.first() {
        let sans = domains[1..].to_vec();
        out.insert(DesiredCertOrder {
            main: first.clone(),
            sans,
        });
    }
}

fn merge_mtls_host_entry(
    out: &mut BTreeMap<String, (Vec<String>, bool)>,
    domain: String,
    ca_files: Vec<String>,
    require: bool,
) {
    match out.get_mut(&domain) {
        None => {
            out.insert(domain, (ca_files, require));
        }
        Some((existing_cas, existing_req)) => {
            if *existing_cas == ca_files && *existing_req == require {
                return;
            }
            // Never silently downgrade a required mTLS host or replace an incompatible CA bundle
            // when multiple routers share the same hostname: fail closed on conflict.
            if *existing_req || require {
                warn!(
                    host = %domain,
                    "conflicting per-host mTLS tls.options across routers on shared host; failing closed"
                );
                *existing_cas = Vec::new();
                *existing_req = true;
            }
        }
    }
}

fn collect_mtls_hosts(
    explicit_opt: Option<&str>,
    owner: ProviderScope,
    tls: &crate::pangolin::traefik_types::TraefikRouterTls,
    rule: &TraefikRule,
    reg: &ScopedRegistry<'_>,
    out: &mut BTreeMap<String, (Vec<String>, bool)>,
) -> Option<bool> {
    let mut domains = rule.extract_domains();
    for d in &tls.domains {
        let main = d.main.trim().trim_end_matches('.').to_ascii_lowercase();
        if !main.is_empty() && !domains.contains(&main) {
            domains.push(main);
        }
        for s in &d.sans {
            let norm = s.trim().trim_end_matches('.').to_ascii_lowercase();
            if !norm.is_empty() && !domains.contains(&norm) {
                domains.push(norm);
            }
        }
    }

    let trimmed_opt = explicit_opt.map(str::trim).filter(|s| !s.is_empty());
    let (opt, opt_scope, opt_label): (&TraefikTlsOption, ProviderScope, &str) = match trimmed_opt {
        None => {
            // Implicit default: only enforce if `@file` or `@http` defines default.clientAuth.
            let (o, sc) = reg.resolve_default_tls_option_with_client_auth(owner)?;
            (o, sc, "default")
        }
        Some(raw) if raw.eq_ignore_ascii_case("default") => {
            // Bare `"default"` is common Traefik boilerplate; apply merged default.clientAuth if
            // defined, otherwise treat as no per-host mTLS.
            let (o, sc) = reg.resolve_default_tls_option_with_client_auth(owner)?;
            (o, sc, raw)
        }
        Some(raw) => match reg.resolve_tls_option(raw, owner) {
            Some((o, sc)) => (o, sc, raw),
            None => {
                warn!(
                    option = %raw,
                    provider = owner.tag(),
                    "router references unknown tls.options; failing closed with RejectAllClientCertVerifier"
                );
                for domain in domains {
                    merge_mtls_host_entry(out, domain, Vec::new(), true);
                }
                return Some(true);
            }
        },
    };

    let ca = opt.client_auth.as_ref()?;
    let auth_type = ca.client_auth_type.trim();
    if auth_type.eq_ignore_ascii_case("NoClientCert") {
        return None;
    }
    let require = if auth_type.eq_ignore_ascii_case("RequireAndVerifyClientCert")
        || auth_type.eq_ignore_ascii_case("RequireAnyClientCert")
    {
        true
    } else if auth_type.eq_ignore_ascii_case("VerifyClientCertIfGiven")
        || auth_type.eq_ignore_ascii_case("RequestClientCert")
    {
        false
    } else {
        warn!(
            option = %opt_label,
            client_auth_type = %auth_type,
            "unrecognized mTLS clientAuthType; failing closed"
        );
        for domain in domains {
            merge_mtls_host_entry(out, domain, Vec::new(), true);
        }
        return Some(true);
    };

    let validated_cas = match validate_ca_entries_for_scope(&ca.ca_files, opt_scope) {
        Ok(cas) => cas,
        Err(reason) => {
            warn!(
                option = %opt_label,
                provider = opt_scope.tag(),
                reason,
                "rejecting invalid mTLS caFiles; failing closed"
            );
            for domain in domains {
                merge_mtls_host_entry(out, domain, Vec::new(), true);
            }
            return Some(true);
        }
    };

    if validated_cas.is_empty() {
        if require {
            warn!(
                option = %opt_label,
                "mTLS tls.options requires client cert but caFiles is empty; failing closed"
            );
            for domain in domains {
                merge_mtls_host_entry(out, domain, Vec::new(), true);
            }
            return Some(true);
        }
        return None;
    }

    for domain in domains {
        merge_mtls_host_entry(out, domain, validated_cas.clone(), require);
    }
    Some(require)
}

fn build_backend_for_service(
    svc: &TraefikHttpService,
    svc_scope: ProviderScope,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    host_override: Option<&str>,
    clear_host: bool,
) -> (
    Vec<BackendConfig>,
    Option<CompiledStickyCookie>,
    Option<u16>,
) {
    let Some(lb) = &svc.load_balancer else {
        return (Vec::new(), None, Some(503));
    };

    let mut plain_host_urls = Vec::new();
    let weighted_hosts: Vec<HostEntry> = lb
        .servers
        .iter()
        .filter_map(|s| {
            let raw = s.url.trim().trim_end_matches('/');
            if raw.is_empty() || raw.contains('#') || raw.bytes().any(|b| b.is_ascii_whitespace()) {
                if !raw.is_empty() {
                    warn!(url = %crate::config::redact_url_userinfo(raw), "skipping malformed Pangolin backend server URL");
                }
                return None;
            }
            let Ok(u) = raw.parse::<http::Uri>() else {
                warn!(url = %crate::config::redact_url_userinfo(raw), "skipping malformed Pangolin backend server URL");
                return None;
            };
            let scheme_lower = match u.scheme_str() {
                Some(sc) if sc.eq_ignore_ascii_case("http") => "http",
                Some(sc) if sc.eq_ignore_ascii_case("https") => "https",
                _ => {
                    warn!(url = %crate::config::redact_url_userinfo(raw), "skipping unsupported Pangolin backend server URL scheme");
                    return None;
                }
            };
            if u.authority().is_none() || u.query().is_some() {
                warn!(url = %crate::config::redact_url_userinfo(raw), "skipping malformed Pangolin backend server URL (missing authority or has query)");
                return None;
            }
            // Normalize scheme to lowercase so `GatewayConfig::validate` never rejects uppercase `HTTP://`/`HTTPS://`.
            let rest = raw.split_once("://").map(|(_, r)| r).unwrap_or("");
            let url = format!("{scheme_lower}://{rest}");
            plain_host_urls.push(url.clone());
            Some(match s.weight {
                Some(w) if w > 0 => HostEntry::Weighted { url, weight: w },
                _ => HostEntry::Url(url),
            })
        })
        .collect();

    if weighted_hosts.is_empty() {
        return (Vec::new(), None, Some(503));
    }

    let lb_strategy = match lb.strategy.as_deref() {
        Some("p2c") | Some("leasttime") | Some("leastconn") => LbStrategy::LeastConnections,
        _ => LbStrategy::RoundRobin,
    };

    let (preserve_host, host_header) = if let Some(explicit_host) = host_override {
        let trimmed = explicit_host.trim();
        if !trimmed.is_empty()
            && http::HeaderValue::from_str(trimmed).is_ok()
            && trimmed.parse::<http::uri::Authority>().is_ok()
        {
            (false, Some(trimmed.to_string()))
        } else {
            warn!(host = %explicit_host, "ignoring invalid Host header override");
            (true, None)
        }
    } else if clear_host || lb.pass_host_header == Some(false) {
        (false, None)
    } else {
        (true, None)
    };

    let any_https = plain_host_urls.iter().any(|u| u.starts_with("https://"));
    let tls_cfg = if any_https {
        let transport = lb
            .servers_transport
            .as_deref()
            .and_then(|n| reg.resolve_http_transport(n, svc_scope));
        let insecure = transport
            .and_then(|t| t.insecure_skip_verify)
            .unwrap_or(opts.insecure_skip_verify);
        let server_name = transport
            .and_then(|t| t.server_name.as_deref())
            .map(str::trim)
            .filter(|sn| {
                if sn.is_empty() {
                    return false;
                }
                if rustls::pki_types::ServerName::try_from((*sn).to_string()).is_ok() {
                    true
                } else {
                    warn!(server_name = %sn, "ignoring invalid Pangolin serversTransport serverName");
                    false
                }
            })
            .map(String::from);
        if insecure || server_name.is_some() {
            Some(BackendTlsConfig {
                ca_file: None,
                client_cert_file: None,
                client_key_file: None,
                server_name,
                insecure_skip_verify: insecure,
            })
        } else {
            None
        }
    } else {
        None
    };

    let sticky_cookie = lb.sticky.as_ref().and_then(|s| s.cookie.as_ref()).map(|c| {
        let valid_name = c
            .name
            .as_deref()
            .filter(|n| is_valid_cookie_name(n))
            .map(String::from)
            .unwrap_or_else(|| "p_sticky".to_string());
        CompiledStickyCookie::compile(
            valid_name,
            c.secure.unwrap_or(false),
            c.http_only.unwrap_or(true),
            &plain_host_urls,
        )
    });

    let backend = BackendConfig {
        hosts: weighted_hosts,
        lb_strategy,
        url_pattern: None,
        strip_prefix: None,
        add_prefix: None,
        method: None,
        preserve_host,
        host_header,
        http2_only: false,
        tls: tls_cfg,
        ..Default::default()
    };

    (vec![backend], sticky_cookie, None)
}

fn translate_l4_state(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    reg: &ScopedRegistry<'_>,
) -> L4DesiredState {
    let mut state = L4DesiredState::default();

    let resolve_tcp_svc = |raw: &str, owner: ProviderScope| {
        let lookup = |s: ProviderScope, name: &str| match s {
            ProviderScope::File => file_cfg.tcp.as_ref().and_then(|t| t.services.get(name)),
            ProviderScope::Http => http_cfg.tcp.as_ref().and_then(|t| t.services.get(name)),
        };
        match split_provider_ref(raw) {
            ProviderRef::External(_, _) => None,
            ProviderRef::Scoped(name, target) => lookup(target, name),
            ProviderRef::Unqualified(name) => {
                lookup(owner, name).or_else(|| lookup(ScopedRegistry::other_scope(owner), name))
            }
        }
    };

    let resolve_udp_svc = |raw: &str, owner: ProviderScope| {
        let lookup = |s: ProviderScope, name: &str| match s {
            ProviderScope::File => file_cfg.udp.as_ref().and_then(|u| u.services.get(name)),
            ProviderScope::Http => http_cfg.udp.as_ref().and_then(|u| u.services.get(name)),
        };
        match split_provider_ref(raw) {
            ProviderRef::External(_, _) => None,
            ProviderRef::Scoped(name, target) => lookup(target, name),
            ProviderRef::Unqualified(name) => {
                lookup(owner, name).or_else(|| lookup(ScopedRegistry::other_scope(owner), name))
            }
        }
    };

    for (scope, cfg) in [
        (ProviderScope::File, file_cfg),
        (ProviderScope::Http, http_cfg),
    ] {
        if let Some(tcp) = &cfg.tcp {
            let mut tcp_names: Vec<&String> = tcp.routers.keys().collect();
            tcp_names.sort();
            for router_name in tcp_names {
                let router = &tcp.routers[router_name];
                let Some(lb) =
                    resolve_tcp_svc(&router.service, scope).and_then(|s| s.load_balancer.as_ref())
                else {
                    continue;
                };
                let servers: Vec<String> = lb
                    .servers
                    .iter()
                    .map(|s| s.address.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                if servers.is_empty() {
                    continue;
                }

                let proxy_protocol = lb.servers_transport.as_deref().and_then(|t_name| {
                    if let Some(t) = reg.resolve_tcp_transport(t_name, scope) {
                        return match t.proxy_protocol.as_ref().map(|p| p.version) {
                            Some(1) => Some(ProxyProtocolOutVersion::V1),
                            Some(2) => Some(ProxyProtocolOutVersion::V2),
                            _ => None,
                        };
                    }
                    let clean = strip_provider_suffix(t_name);
                    if clean.ends_with("v2") {
                        Some(ProxyProtocolOutVersion::V2)
                    } else if clean.ends_with("v1") {
                        Some(ProxyProtocolOutVersion::V1)
                    } else {
                        None
                    }
                });

                let target_set = TcpTargetSet {
                    servers,
                    proxy_protocol,
                    sticky_ip: lb.sticky.is_some(),
                };

                for ep in &router.entry_points {
                    if let Some(port) = parse_l4_entrypoint_port(ep, "tcp-") {
                        state.tcp_ports.insert(port, target_set.clone());
                    } else {
                        warn!(router = %router_name, entrypoint = %ep, "ignoring TCP entrypoint without valid port number");
                    }
                }
            }
        }

        if let Some(udp) = &cfg.udp {
            let mut udp_names: Vec<&String> = udp.routers.keys().collect();
            udp_names.sort();
            for router_name in udp_names {
                let router = &udp.routers[router_name];
                let Some(lb) =
                    resolve_udp_svc(&router.service, scope).and_then(|s| s.load_balancer.as_ref())
                else {
                    continue;
                };
                let servers: Vec<String> = lb
                    .servers
                    .iter()
                    .map(|s| s.address.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                if servers.is_empty() {
                    continue;
                }
                let target_set = UdpTargetSet {
                    servers,
                    sticky_ip: lb.sticky.is_some(),
                };
                for ep in &router.entry_points {
                    if let Some(port) = parse_l4_entrypoint_port(ep, "udp-") {
                        state.udp_ports.insert(port, target_set.clone());
                    } else {
                        warn!(router = %router_name, entrypoint = %ep, "ignoring UDP entrypoint without valid port number");
                    }
                }
            }
        }
    }

    state
}

fn parse_l4_entrypoint_port(ep: &str, prefix: &str) -> Option<u16> {
    let parsed = if let Some(rest) = ep.strip_prefix(prefix) {
        rest.parse::<u16>().ok()
    } else {
        ep.rsplit_once('-').and_then(|(_, p)| p.parse::<u16>().ok())
    };
    parsed.filter(|&p| p > 0)
}

fn remove_case_insensitive(map: &mut HashMap<String, String>, key_lower: &str) -> Option<String> {
    let found_key = map
        .keys()
        .find(|k| k.eq_ignore_ascii_case(key_lower))
        .cloned()?;
    map.remove(&found_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_file_vs_http_badger_namespaces_preventing_auth_bypass_and_lockout() {
        // Real Pangolin `dynamic_config.yml` defines `http.middlewares.badger` with
        // `disableForwardAuth: true` for dashboard routes!
        let file_yaml = r#"
http:
  middlewares:
    badger:
      plugin:
        badger:
          disableForwardAuth: true
  routers:
    next-router:
      rule: "Host(`dash.example.com`)"
      service: next-service
      entryPoints: [websecure]
      middlewares: [badger]
      tls: {}
  services:
    next-service:
      loadBalancer:
        servers:
          - url: "http://pangolin:3002"
"#;
        let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(file_yaml).unwrap();

        // Polled `/api/v1/traefik-config` references `badger` (forward auth enabled) without
        // redefining `http.middlewares.badger`!
        let http_json = r#"{
            "http": {
                "routers": {
                    "app-router": {
                        "entryPoints": ["websecure"],
                        "middlewares": ["badger"],
                        "service": "app-service",
                        "rule": "Host(`app.example.com`)",
                        "tls": {}
                    }
                },
                "services": {
                    "app-service": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://100.89.128.2:8080" }]
                        }
                    }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();

        let opts = TranslatorOptions {
            server: ServerConfig::default(),
            http_entrypoint: "web".into(),
            https_entrypoint: "websecure".into(),
            web_middlewares: Vec::new(),
            websecure_middlewares: Vec::new(),
            api_base_url: "http://pangolin:3001/api/v1".into(),
            insecure_skip_verify: true,
            trust_ips: vec![],
            disable_default_cf_ips: false,
            allow_raw_resources: true,
        };

        let out = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);
        let dash_idx = out
            .route_specs
            .iter()
            .position(|(n, _, _, _)| n == "next-router@file")
            .unwrap();
        let app_idx = out
            .route_specs
            .iter()
            .position(|(n, _, _, _)| n == "app-router@http")
            .unwrap();

        let dash_badger = out.pangolin_extras[dash_idx]
            .as_ref()
            .unwrap()
            .badgers
            .first()
            .unwrap();
        let app_badger = out.pangolin_extras[app_idx]
            .as_ref()
            .unwrap()
            .badgers
            .first()
            .unwrap();

        assert!(
            dash_badger.is_forward_auth_disabled(),
            "dashboard badger@file MUST keep disableForwardAuth: true"
        );
        assert!(
            !app_badger.is_forward_auth_disabled(),
            "resource badger@http MUST enforce forward auth and NEVER inherit badger@file"
        );
    }

    #[test]
    fn preserves_ordered_path_ops_across_strip_add_and_regex() {
        let ep = CompiledPangolinEndpoint {
            path_ops: vec![
                CompiledPathOp::StripPrefix(vec!["/v1".into(), "/v2".into()]),
                CompiledPathOp::AddPrefix("/internal".into()),
                CompiledPathOp::ReplacePathRegex {
                    regex: SimpleRegex::new(r"^/internal/users/(.*)$").unwrap(),
                    replacement: "/u/$1".into(),
                },
            ],
            ..Default::default()
        };
        assert_eq!(ep.apply_path_ops("/v2/users/42").as_deref(), Some("/u/42"));
        assert_eq!(ep.apply_path_ops("/v1").as_deref(), Some("/internal/"));
        // Segment-aware: /v10 must not strip /v1
        assert_eq!(
            ep.apply_path_ops("/v10/other").as_deref(),
            Some("/internal/v10/other")
        );

        // stripPrefixRegex and replacePath in ordered path_ops
        let ep2 = CompiledPangolinEndpoint {
            path_ops: vec![
                CompiledPathOp::StripPrefixRegex(vec![SimpleRegex::new(
                    r"^(?:/api/v[0-9]+/[a-z]+)",
                )
                .unwrap()]),
                CompiledPathOp::AddPrefix("/svc".into()),
            ],
            ..Default::default()
        };
        assert_eq!(
            ep2.apply_path_ops("/api/v2/tenant/items").as_deref(),
            Some("/svc/items")
        );

        let ep3 = CompiledPangolinEndpoint {
            path_ops: vec![CompiledPathOp::ReplacePath("/fixed/target".into())],
            ..Default::default()
        };
        assert_eq!(
            ep3.apply_path_ops("/anything/here").as_deref(),
            Some("/fixed/target")
        );
    }

    #[test]
    fn parses_circuit_breaker_expressions_and_rejects_remote_users_file() {
        let cb1 = parse_circuit_breaker_config(&TraefikCircuitBreaker {
            expression: "NetworkErrorRatio() > 0.30".into(),
            check_period: Some("100ms".into()),
            fallback_duration: Some("15s".into()),
            recovery_duration: Some("10s".into()),
            response_code: Some(429),
        })
        .unwrap();
        assert_eq!(cb1.max_errors, 3);
        assert_eq!(cb1.timeout, std::time::Duration::from_secs(15));
        assert_eq!(cb1.response_code, Some(429));

        let cb2 = parse_circuit_breaker_config(&TraefikCircuitBreaker {
            expression: "ResponseCodeRatio(500, 600, 0, 600) > 0.25".into(),
            fallback_duration: Some("5s".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(cb2.max_errors, 3);
        assert_eq!(cb2.timeout, std::time::Duration::from_secs(5));

        assert!(parse_circuit_breaker_config(&TraefikCircuitBreaker {
            expression: "UnknownMetric() > 0.5".into(),
            ..Default::default()
        })
        .is_err());

        // Malformed recoveryDuration must fail closed even when fallbackDuration is also set
        assert!(parse_circuit_breaker_config(&TraefikCircuitBreaker {
            expression: "NetworkErrorRatio() > 0.3".into(),
            fallback_duration: Some("10s".into()),
            recovery_duration: Some("not-a-duration".into()),
            ..Default::default()
        })
        .is_err());

        // Remote @http basicAuth.usersFile MUST fail closed (static_status == Some(500))
        let http_json = r#"{
            "http": {
                "middlewares": {
                    "remote-ba": {
                        "basicAuth": { "usersFile": "/etc/passwd" }
                    },
                    "remote-da": {
                        "digestAuth": { "usersFile": "/etc/passwd" }
                    }
                },
                "routers": {
                    "r-ba": { "rule": "Host(`ba.example.com`)", "service": "s1", "middlewares": ["remote-ba"] },
                    "r-da": { "rule": "Host(`da.example.com`)", "service": "s1", "middlewares": ["remote-da"] }
                },
                "services": {
                    "s1": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:9001" }] } }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let opts = TranslatorOptions {
            server: ServerConfig::default(),
            http_entrypoint: "web".into(),
            https_entrypoint: "websecure".into(),
            web_middlewares: Vec::new(),
            websecure_middlewares: Vec::new(),
            api_base_url: "http://127.0.0.1:3001/api/v1".into(),
            insecure_skip_verify: true,
            trust_ips: vec![],
            disable_default_cf_ips: false,
            allow_raw_resources: false,
        };
        let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
        assert_eq!(out.gateway_config.endpoints.len(), 2);
        for ep in &out.gateway_config.endpoints {
            assert_eq!(
                ep.static_status,
                Some(500),
                "remote @http usersFile must fail closed with 500"
            );
        }

        // Remote @http buffering MUST NOT raise maxRequestBodyBytes or maxResponseBodyBytes
        // above server.max_body_bytes.
        let http_buf_json = r#"{
            "http": {
                "middlewares": {
                    "huge-buf": {
                        "buffering": {
                            "maxRequestBodyBytes": 999999999,
                            "maxResponseBodyBytes": 999999999
                        }
                    }
                },
                "routers": {
                    "r-buf": { "rule": "Host(`buf.example.com`)", "service": "s1", "middlewares": ["huge-buf"] }
                },
                "services": {
                    "s1": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:9001" }] } }
                }
            }
        }"#;
        let http_buf_cfg: TraefikDynamicConfig = serde_json::from_str(http_buf_json).unwrap();
        let mut bounded_opts = opts.clone();
        bounded_opts.server.max_body_bytes = 4096;
        let out_buf = translate_pangolin_configs(
            &TraefikDynamicConfig::default(),
            &http_buf_cfg,
            &bounded_opts,
        );
        assert_eq!(
            out_buf.gateway_config.endpoints[0].max_body_bytes,
            Some(4096)
        );
        assert_eq!(
            out_buf.pangolin_extras[0]
                .as_ref()
                .unwrap()
                .max_response_body_bytes,
            Some(4096)
        );
    }
}
