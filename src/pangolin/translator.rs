//! Translates Traefik dynamic configurations from BOTH `@file` (`dynamic_config.yml` /
//! synthesized dashboard routes) and `@http` (polled Pangolin `/api/v1/traefik-config`) while
//! strictly preserving provider namespaces so `@file` and `@http` middlewares (most critically
//! `badger@file` with `disableForwardAuth: true` vs `badger@http` with forward auth enabled),
//! routers, services, transports, and TLS options NEVER collide.

use crate::acme::manager::{DesiredCertOrder, FileTlsCertRef};
use crate::config::compiled::{
    CompiledPangolinEndpoint, CompiledPathOp, CompiledStickyCookie, CookieSameSite,
};
use crate::config::{
    BackendConfig, BackendTlsConfig, CircuitBreakerConfig, CompressionConfig, CorsConfig,
    EndpointConfig, GatewayConfig, HealthCheckConfig, HostEntry, LbStrategy, ListenerProtocol,
    MirrorConfig, OutputEncoding, PathType, RateLimitConfig, RateLimitStrategy, RedirectConfig,
    ServerConfig,
};
use crate::middleware::badger::{canonicalize_ip_net, BadgerConfig, CompiledBadger};
use crate::middleware::crowdsec::CompiledCrowdSec;
use crate::middleware::geoblock::CompiledGeoBlock;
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
use crate::pangolin::tcp_rule::TraefikTcpRule;
use crate::pangolin::traefik_types::{
    strip_provider_suffix, TraefikCircuitBreaker, TraefikDynamicConfig, TraefikHealthCheck,
    TraefikHttpConfig, TraefikHttpLoadBalancer, TraefikHttpMiddleware, TraefikHttpServersTransport,
    TraefikHttpService, TraefikHttpSticky, TraefikTcpMiddleware, TraefikTcpServersTransport,
    TraefikTlsDomain, TraefikTlsOption,
};
use crate::proxy::l4::proxy_protocol::ProxyProtocolOutVersion;
use crate::proxy::l4::tcp::{
    CompiledTcpMiddleware, TcpInFlightLimiter, TcpRoute, TcpTargetSet, TcpTlsMode,
};
use crate::proxy::l4::udp::UdpTargetSet;
use crate::proxy::l4::L4DesiredState;
use crate::tls::TcpRouteTlsAuth;
use ipnet::IpNet;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, warn};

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
    /// Custom TCP entrypoint name -> port mappings (e.g. `ssh=2222`, `postgres=5432`).
    pub tcp_entrypoints: BTreeMap<String, u16>,
    /// Custom UDP entrypoint name -> port mappings (e.g. `wg=51820`).
    pub udp_entrypoints: BTreeMap<String, u16>,
}

/// Reusable CrowdSec instances keyed by `(provider_tag, middleware_name)` so unrelated
/// Pangolin reloads preserve LAPI decision caches, stream state, and consecutive-failure counters.
pub type CrowdSecStateCache = HashMap<(String, String), Arc<CompiledCrowdSec>>;

/// Reusable GeoBlock instances keyed by `(provider_tag, middleware_name)` so unrelated
/// Pangolin reloads avoid re-reading multi-megabyte `.mmdb` databases from disk.
pub type GeoBlockStateCache = HashMap<(String, String), Arc<CompiledGeoBlock>>;

pub struct TranslatedPangolin {
    pub gateway_config: GatewayConfig,
    pub pangolin_extras: Vec<Option<CompiledPangolinEndpoint>>,
    pub route_specs: Vec<(String, TraefikRule, i64, Option<ListenerProtocol>)>,
    pub cert_orders: BTreeSet<DesiredCertOrder>,
    pub mtls_hosts: Vec<(String, Vec<String>, bool)>,
    pub host_tls_entries: Vec<crate::tls::PerHostTlsEntry>,
    pub default_tls_options: crate::tls::TlsServerOptions,
    pub file_tls_certs: Vec<FileTlsCertRef>,
    pub l4_state: L4DesiredState,
    /// TCP TLS passthrough routes bound to the HTTPS entrypoint (e.g. `websecure` on `:443`),
    /// sorted by priority descending.
    pub https_tcp_passthrough: Vec<TcpRoute>,
    pub compiled_crowdsecs: CrowdSecStateCache,
    pub compiled_geoblocks: GeoBlockStateCache,
    pub api_snapshot: crate::pangolin::traefik_api::TraefikApiSnapshot,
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
                geoblock: None,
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
                    preserve_path: None,
                }],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    services.insert(
        "api-service".to_string(),
        TraefikHttpService {
            load_balancer: Some(TraefikHttpLoadBalancer {
                servers: vec![TraefikHttpServer {
                    url: api_url.to_string(),
                    weight: None,
                    preserve_path: None,
                }],
                ..Default::default()
            }),
            ..Default::default()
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
            middlewares: HashMap::new(),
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

enum GeoBlockResolution {
    NotGeoBlock,
    Disabled,
    Compiled(Arc<CompiledGeoBlock>),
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
    file_geoblocks: HashMap<String, Result<Option<Arc<CompiledGeoBlock>>, String>>,
    http_geoblocks: HashMap<String, Result<Option<Arc<CompiledGeoBlock>>, String>>,
}

impl<'a> ScopedRegistry<'a> {
    fn new(
        file: &'a TraefikDynamicConfig,
        http: &'a TraefikDynamicConfig,
        opts: &TranslatorOptions,
        prev_crowdsecs: Option<&CrowdSecStateCache>,
        prev_geoblocks: Option<&GeoBlockStateCache>,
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
            .map(|h| precompile_crowdsecs(h, ProviderScope::File, &opts.server, prev_crowdsecs))
            .unwrap_or_default();
        let http_crowdsecs = http
            .http
            .as_ref()
            .map(|h| precompile_crowdsecs(h, ProviderScope::Http, &opts.server, prev_crowdsecs))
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
        let file_geoblocks = file
            .http
            .as_ref()
            .map(|h| precompile_geoblocks(h, ProviderScope::File, prev_geoblocks))
            .unwrap_or_default();
        let http_geoblocks = http
            .http
            .as_ref()
            .map(|h| precompile_geoblocks(h, ProviderScope::Http, prev_geoblocks))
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
            file_geoblocks,
            http_geoblocks,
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

    fn export_geoblock_cache(&self) -> GeoBlockStateCache {
        let mut out = GeoBlockStateCache::new();
        for (name, res) in &self.file_geoblocks {
            if let Ok(Some(gb)) = res {
                out.insert(("file".to_string(), name.clone()), Arc::clone(gb));
            }
        }
        for (name, res) in &self.http_geoblocks {
            if let Ok(Some(gb)) = res {
                out.insert(("http".to_string(), name.clone()), Arc::clone(gb));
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

    fn resolve_geoblock(&self, raw_ref: &str, owner: ProviderScope) -> GeoBlockResolution {
        let lookup = |scope: ProviderScope, name: &str| match scope {
            ProviderScope::File => self.file_geoblocks.get(name),
            ProviderScope::Http => self.http_geoblocks.get(name),
        };
        let to_res = |entry: &Result<Option<Arc<CompiledGeoBlock>>, String>| match entry {
            Ok(Some(gb)) => GeoBlockResolution::Compiled(Arc::clone(gb)),
            Ok(None) => GeoBlockResolution::Disabled,
            Err(e) => GeoBlockResolution::Failed(e.clone()),
        };
        match split_provider_ref(raw_ref) {
            ProviderRef::External(n, _) => {
                if n.eq_ignore_ascii_case("geoblock") {
                    GeoBlockResolution::Failed(format!(
                        "unresolved external GeoBlock middleware '{raw_ref}'"
                    ))
                } else {
                    GeoBlockResolution::NotGeoBlock
                }
            }
            ProviderRef::Scoped(n, target) => match lookup(target, n) {
                Some(entry) => to_res(entry),
                None if n.eq_ignore_ascii_case("geoblock") => GeoBlockResolution::Failed(format!(
                    "GeoBlock middleware '{raw_ref}' not defined in @{} provider",
                    target.tag()
                )),
                None => GeoBlockResolution::NotGeoBlock,
            },
            ProviderRef::Unqualified(n) => {
                if let Some(entry) = lookup(owner, n) {
                    return to_res(entry);
                }
                if let Some(entry) = lookup(Self::other_scope(owner), n) {
                    return to_res(entry);
                }
                if n.eq_ignore_ascii_case("geoblock") {
                    GeoBlockResolution::Failed(format!(
                        "GeoBlock middleware '{raw_ref}' not defined in any provider"
                    ))
                } else {
                    GeoBlockResolution::NotGeoBlock
                }
            }
        }
    }

    fn export_middleware_errors(&self) -> HashMap<String, Vec<String>> {
        let mut errs: HashMap<String, Vec<String>> = HashMap::new();
        let mut push_err = |scope: &str, name: &str, msg: &str| {
            errs.entry(format!("{name}@{scope}"))
                .or_default()
                .push(msg.to_string());
        };
        for (k, v) in &self.file_badgers {
            if let Err(e) = v {
                push_err("file", k, e);
            }
        }
        for (k, v) in &self.http_badgers {
            if let Err(e) = v {
                push_err("http", k, e);
            }
        }
        for (k, v) in &self.file_crowdsecs {
            if let Err(e) = v {
                push_err("file", k, e);
            }
        }
        for (k, v) in &self.http_crowdsecs {
            if let Err(e) = v {
                push_err("http", k, e);
            }
        }
        for (k, v) in &self.file_geoblocks {
            if let Err(e) = v {
                push_err("file", k, e);
            }
        }
        for (k, v) in &self.http_geoblocks {
            if let Err(e) = v {
                push_err("http", k, e);
            }
        }
        for (k, v) in &self.file_in_flights {
            if let Err(e) = v {
                push_err("file", k, e);
            }
        }
        for (k, v) in &self.http_in_flights {
            if let Err(e) = v {
                push_err("http", k, e);
            }
        }
        errs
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
    ) -> Option<(&'a TraefikHttpServersTransport, ProviderScope)> {
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => {
                return self
                    .http_section(target)
                    .and_then(|h| h.servers_transports.get(n))
                    .map(|t| (t, target));
            }
            ProviderRef::Unqualified(n) => n,
        };
        if let Some(t) = self
            .http_section(owner)
            .and_then(|h| h.servers_transports.get(name))
        {
            return Some((t, owner));
        }
        let other = Self::other_scope(owner);
        self.http_section(other)
            .and_then(|h| h.servers_transports.get(name))
            .map(|t| (t, other))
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
        // Never allow untrusted remote `@http` to backfill an unqualified `@file` TLS option.
        match owner {
            ProviderScope::File => lookup(ProviderScope::File, name),
            ProviderScope::Http => {
                lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
            }
        }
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

    fn resolve_tcp_middleware(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikTcpMiddleware, ProviderScope, String)> {
        let lookup = |scope: ProviderScope, n: &str| {
            let map = match scope {
                ProviderScope::File => self.file.tcp.as_ref().map(|t| &t.middlewares),
                ProviderScope::Http => self.http.tcp.as_ref().map(|t| &t.middlewares),
            }?;
            map.get(n).map(|m| (m, scope, n.to_string()))
        };
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => return lookup(target, n),
            ProviderRef::Unqualified(n) => n,
        };
        // Never allow untrusted remote `@http` to backfill an unqualified `@file` TCP middleware.
        match owner {
            ProviderScope::File => lookup(ProviderScope::File, name),
            ProviderScope::Http => {
                lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
            }
        }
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
        // Never allow untrusted remote `@http` to backfill an unqualified `@file` TCP transport.
        match owner {
            ProviderScope::File => lookup(ProviderScope::File, name),
            ProviderScope::Http => {
                lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
            }
        }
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
    translate_pangolin_configs_with_caches(file_cfg, http_cfg, opts, None, None)
}

/// Same as `translate_pangolin_configs`, carrying over unchanged `CompiledCrowdSec` instances
/// from `prev_crowdsecs` so LAPI decision caches, stream state, and failure counters survive
/// unrelated reloads.
pub fn translate_pangolin_configs_with_cache(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    opts: &TranslatorOptions,
    prev_crowdsecs: Option<&CrowdSecStateCache>,
) -> TranslatedPangolin {
    translate_pangolin_configs_with_caches(file_cfg, http_cfg, opts, prev_crowdsecs, None)
}

/// Same as `translate_pangolin_configs_with_cache`, also carrying over unchanged
/// `CompiledGeoBlock` instances so `.mmdb` databases are not re-read on unrelated reloads.
pub fn translate_pangolin_configs_with_caches(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    opts: &TranslatorOptions,
    prev_crowdsecs: Option<&CrowdSecStateCache>,
    prev_geoblocks: Option<&GeoBlockStateCache>,
) -> TranslatedPangolin {
    let reg = ScopedRegistry::new(file_cfg, http_cfg, opts, prev_crowdsecs, prev_geoblocks);

    let mut endpoints = Vec::new();
    let mut seen_synthetic_paths: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut pangolin_extras = Vec::new();
    let mut route_specs = Vec::new();
    let mut cert_orders = BTreeSet::new();
    let mut mtls_host_map: BTreeMap<String, (Vec<String>, bool)> = BTreeMap::new();
    let mut host_tls_map: BTreeMap<String, crate::tls::TlsServerOptions> = BTreeMap::new();
    let default_tls_options = extract_default_tls_options(file_cfg, http_cfg);
    let file_tls_certs =
        extract_file_tls_certs_and_store_orders(file_cfg, http_cfg, &mut cert_orders);
    let mut router_errors: HashMap<String, Vec<String>> = HashMap::new();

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
            let api_router_key = format!("{}@{}", router_name, scope.tag());
            if router.rule.trim().is_empty() {
                router_errors
                    .entry(api_router_key)
                    .or_default()
                    .push("empty router rule".to_string());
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
                    router_errors
                        .entry(api_router_key)
                        .or_default()
                        .push(format!("invalid rule: {e}"));
                    continue;
                }
            };

            let listener_protocol = match resolve_listener_protocol(
                &router.entry_points,
                &opts.http_entrypoint,
                &opts.https_entrypoint,
                router.tls.is_some(),
            ) {
                ResolvedEntryPoints::Http => Some(ListenerProtocol::Http),
                ResolvedEntryPoints::Https => Some(ListenerProtocol::Https),
                ResolvedEntryPoints::Both => None,
                ResolvedEntryPoints::Unmatched => {
                    warn!(
                        router = %router_name,
                        provider = scope.tag(),
                        entry_points = ?router.entry_points,
                        http_entrypoint = %opts.http_entrypoint,
                        https_entrypoint = %opts.https_entrypoint,
                        "skipping Traefik HTTP router targeting unknown/non-public entryPoints (fail-closed)"
                    );
                    router_errors
                        .entry(api_router_key)
                        .or_default()
                        .push(format!(
                            "entryPoint(s) {:?} do not match configured HTTP/HTTPS entryPoints",
                            router.entry_points
                        ));
                    continue;
                }
            };

            let mut require_client_cert = false;
            if let Some(tls) = &router.tls {
                collect_cert_orders(tls, &rule, &mut cert_orders);
                if let Some(req) = collect_host_tls_options(
                    tls.options.as_deref(),
                    scope,
                    tls,
                    &rule,
                    &reg,
                    &default_tls_options,
                    &mut mtls_host_map,
                    &mut host_tls_map,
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
                let mut geoblocks: Vec<Arc<CompiledGeoBlock>> = Vec::new();
                let mut geoblock_failed = false;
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
                let mut rate_limit_from_file = false;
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
                            let unknown_keys = plugin.unknown_plugin_keys();
                            if !unknown_keys.is_empty() {
                                warn!(
                                    router = %router_name,
                                    provider = scope.tag(),
                                    middleware = %mw_ref,
                                    plugin_keys = ?unknown_keys,
                                    "middleware uses unrecognized Traefik plugin key(s) (expected 'badger', 'crowdsec', or 'geoblock'); failing closed with 500"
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

                    match reg.resolve_geoblock(mw_ref, *mw_owner) {
                        GeoBlockResolution::Compiled(gb) => {
                            if !geoblocks.iter().any(|existing| Arc::ptr_eq(existing, &gb)) {
                                geoblocks.push(gb);
                            }
                            handled_plugin = true;
                        }
                        GeoBlockResolution::Disabled => {
                            handled_plugin = true;
                        }
                        GeoBlockResolution::Failed(err) => {
                            warn!(
                                router = %router_name,
                                provider = scope.tag(),
                                middleware = %mw_ref,
                                error = %err,
                                "GeoBlock middleware failed to compile; failing closed with 500"
                            );
                            geoblock_failed = true;
                            handled_plugin = true;
                        }
                        GeoBlockResolution::NotGeoBlock => {}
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
                            // Keep explicit `port` intact (e.g. `https:443` or `https:8443`) so
                            // explicit port redirects from non-default ports like `:8443 -> :443`
                            // work per spec while runtime `is_scheme_only_self_redirect` prevents
                            // same-scheme+same-port loops (with `router.service` retained below).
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
                                        "invalid redirectRegex middleware pattern; failing closed"
                                    );
                                    injected_mw_failed = true;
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
                            Err(e) => {
                                warn!(
                                    router = %router_name,
                                    regex = %rpr.regex,
                                    error = %e,
                                    "invalid replacePathRegex pattern; failing closed"
                                );
                                injected_mw_failed = true;
                            }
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
                                        let candidate = RateLimitConfig {
                                            disabled: false,
                                            per_second: per_sec,
                                            burst: rl.burst.filter(|&b| b > 0),
                                            strategy,
                                            header: header_name,
                                            claim: None,
                                            overflow_multiplier: 10,
                                            cluster_mode: None,
                                        };
                                        let cand_from_file = mw_scope == ProviderScope::File;
                                        match &mut rate_limit {
                                            None => {
                                                rate_limit = Some(candidate);
                                                rate_limit_from_file = cand_from_file;
                                                rate_limit_ip_strategy = ip_strat;
                                                rate_limit_use_host = use_host;
                                            }
                                            Some(existing) => {
                                                let eff_existing_burst =
                                                    crate::middleware::rate_limit::effective_burst(
                                                        existing,
                                                    );
                                                let eff_cand_burst =
                                                    crate::middleware::rate_limit::effective_burst(
                                                        &candidate,
                                                    );
                                                // Always clamp BOTH rate and effective burst to the
                                                // stricter minimum so chained limiters cannot weaken
                                                // either dimension (including `burst: None` vs large
                                                // explicit burst, or slightly lower rate + huge burst).
                                                let merged_per_second =
                                                    existing.per_second.min(candidate.per_second);
                                                let merged_burst = Some(
                                                    eff_existing_burst
                                                        .min(eff_cand_burst)
                                                        .min(u32::MAX as u64)
                                                        as u32,
                                                );

                                                // Keying strategy precedence:
                                                // - Operator `@file` strategy ALWAYS wins over remote `@http`
                                                //   regardless of middleware ordering (prevents remote `@http`
                                                //   from hijacking a `@file` per-IP limit with a spoofable
                                                //   `requestHeaderName` sourceCriterion).
                                                // - Within the same provider scope, adopt the stricter
                                                //   rate's keying strategy (tie-break on smaller burst).
                                                let adopt_cand_keying = if rate_limit_from_file
                                                    && !cand_from_file
                                                {
                                                    false
                                                } else if !rate_limit_from_file && cand_from_file {
                                                    true
                                                } else {
                                                    candidate.per_second < existing.per_second
                                                        || (candidate.per_second
                                                            == existing.per_second
                                                            && eff_cand_burst <= eff_existing_burst)
                                                };

                                                if adopt_cand_keying {
                                                    existing.strategy = candidate.strategy;
                                                    existing.header = candidate.header;
                                                    rate_limit_ip_strategy = ip_strat;
                                                    rate_limit_use_host = use_host;
                                                }
                                                existing.per_second = merged_per_second;
                                                existing.burst = merged_burst;
                                                rate_limit_from_file =
                                                    rate_limit_from_file || cand_from_file;
                                            }
                                        }
                                    }
                                } else if !rl.average.is_finite()
                                    || rl.average < 0.0
                                    || !per_sec.is_finite()
                                    || (rl.average != 0.0 && per_sec <= 0.0)
                                {
                                    warn!(
                                        router = %router_name,
                                        middleware = %mw_ref,
                                        average = rl.average,
                                        "invalid or overflowing rateLimit average/period; failing closed with 500"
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
                                let err_plan = build_backend_for_service(
                                    err_svc,
                                    err_svc_scope,
                                    &reg,
                                    opts,
                                    None,
                                    false,
                                );
                                if let (None, Some(err_backend)) =
                                    (err_plan.static_status, err_plan.backends.first())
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
                let qualified_service = if is_noop_service {
                    "noop@internal".to_string()
                } else if let Some((_, svc_scope)) = reg.resolve_service(&router.service, scope) {
                    format!("{}@{}", clean_service, svc_scope.tag())
                } else if router.service.contains('@') {
                    router.service.clone()
                } else if router.service.is_empty() {
                    String::new()
                } else {
                    format!("{}@{}", router.service, scope.tag())
                };

                let service_plan =
                    if badger_failed || crowdsec_failed || geoblock_failed || injected_mw_failed {
                        let errs = router_errors.entry(api_router_key.clone()).or_default();
                        let msg = "middleware configuration error (fail-closed)".to_string();
                        if !errs.contains(&msg) {
                            errs.push(msg);
                        }
                        redirect_cfg = None;
                        cors = None;
                        ServicePlan::status(500)
                    } else if is_noop_service {
                        ServicePlan::empty()
                    } else if redirect_cfg.is_some() {
                        // Still compile `router.service` backends when resolvable so a plain-HTTP
                        // router behind a TLS-terminating trusted proxy (`X-Forwarded-Proto: https`)
                        // falls through to the app on self-scheme requests instead of returning 508,
                        // while still tolerating stub/omitted services on pure redirect routers.
                        match reg.resolve_service(&router.service, scope) {
                            Some((svc, svc_scope)) => {
                                let mut plan = build_backend_for_service(
                                    svc,
                                    svc_scope,
                                    &reg,
                                    opts,
                                    host_override.as_deref(),
                                    clear_host,
                                );
                                if plan.backends.is_empty() {
                                    ServicePlan::empty()
                                } else {
                                    plan.static_status = None;
                                    plan
                                }
                            }
                            None => ServicePlan::empty(),
                        }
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
                                let errs = router_errors.entry(api_router_key.clone()).or_default();
                                let msg =
                                    format!("the service \"{}\" does not exist", router.service);
                                if !errs.contains(&msg) {
                                    errs.push(msg);
                                }
                                ServicePlan::status(503)
                            }
                        }
                    };
                let ServicePlan {
                    mut backends,
                    mut fallback_backends,
                    mirror,
                    extra_mirrors,
                    sticky_cookie,
                    endpoint_timeout,
                    static_status,
                    ..
                } = service_plan;

                for b in backends.iter_mut().chain(fallback_backends.iter_mut()) {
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
                    timeout: endpoint_timeout,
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
                    mirror,
                    extra_mirrors,
                    backends,
                    fallback_backends,
                    ..Default::default()
                };

                let extra = CompiledPangolinEndpoint {
                    router_name: qualified_name.clone(),
                    service_name: qualified_service.clone(),
                    router_label: Arc::from(api_router_key.as_str()),
                    service_label: Arc::from(qualified_service.as_str()),
                    crowdsecs,
                    geoblocks,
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

    let mut tcp_router_errors: HashMap<String, Vec<String>> = HashMap::new();
    let mut udp_router_errors: HashMap<String, Vec<String>> = HashMap::new();
    let (l4_state, https_tcp_passthrough) = if opts.allow_raw_resources {
        translate_l4_state(
            file_cfg,
            http_cfg,
            &reg,
            opts,
            &mut cert_orders,
            &mut tcp_router_errors,
            &mut udp_router_errors,
        )
    } else {
        for (scope, cfg) in [
            (ProviderScope::File, file_cfg),
            (ProviderScope::Http, http_cfg),
        ] {
            if let Some(tcp) = &cfg.tcp {
                for router_name in tcp.routers.keys() {
                    tcp_router_errors
                        .entry(format!("{router_name}@{}", scope.tag()))
                        .or_default()
                        .push("raw TCP resources are disabled (--disable-raw-resources)".into());
                }
            }
            if let Some(udp) = &cfg.udp {
                for router_name in udp.routers.keys() {
                    udp_router_errors
                        .entry(format!("{router_name}@{}", scope.tag()))
                        .or_default()
                        .push("raw UDP resources are disabled (--disable-raw-resources)".into());
                }
            }
        }
        (L4DesiredState::default(), Vec::new())
    };

    let mtls_hosts: Vec<(String, Vec<String>, bool)> = mtls_host_map
        .into_iter()
        .map(|(h, (cas, req))| (h, cas, req))
        .collect();
    let host_tls_entries: Vec<crate::tls::PerHostTlsEntry> = host_tls_map
        .into_iter()
        .map(|(host, options)| crate::tls::PerHostTlsEntry { host, options })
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
    let compiled_geoblocks = reg.export_geoblock_cache();
    let middleware_errors = reg.export_middleware_errors();
    let api_snapshot = crate::pangolin::traefik_api::TraefikApiSnapshot::build_with_errors(
        file_cfg,
        http_cfg,
        opts,
        &l4_state,
        &router_errors,
        &middleware_errors,
        &tcp_router_errors,
        &udp_router_errors,
    );

    TranslatedPangolin {
        gateway_config,
        pangolin_extras,
        route_specs,
        cert_orders,
        mtls_hosts,
        host_tls_entries,
        default_tls_options,
        file_tls_certs,
        l4_state,
        https_tcp_passthrough,
        compiled_crowdsecs,
        compiled_geoblocks,
        api_snapshot,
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

/// Extract `@file`-only `tls.certificates` and `tls.stores.default.defaultCertificate`,
/// warn & reject any remote `@http` local certificate/key paths, and feed `defaultGeneratedCert`
/// domains into `cert_orders`.
fn extract_file_tls_certs_and_store_orders(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    cert_orders: &mut BTreeSet<DesiredCertOrder>,
) -> Vec<FileTlsCertRef> {
    let mut out = Vec::new();

    // Strict @file vs @http isolation: NEVER load local certFile/keyFile paths from remote @http!
    if let Some(http_tls) = &http_cfg.tls {
        if !http_tls.certificates.is_empty() {
            warn!(
                count = http_tls.certificates.len(),
                "ignoring tls.certificates from remote @http provider (local certFile/keyFile paths are only allowed in @file)"
            );
        }
        for (store_name, store) in &http_tls.stores {
            if let Some(def_cert) = &store.default_certificate {
                if !def_cert.cert_file.trim().is_empty() || !def_cert.key_file.trim().is_empty() {
                    warn!(
                        store = %store_name,
                        "ignoring tls.stores.{store_name}.defaultCertificate from remote @http provider (local paths are only allowed in @file)"
                    );
                }
            }
            if let Some(gen) = &store.default_generated_cert {
                collect_default_generated_cert_order(gen, cert_orders);
            }
        }
    }

    if let Some(file_tls) = &file_cfg.tls {
        // 1. Default store defaultCertificate (highest default fallback priority)
        for (store_name, store) in &file_tls.stores {
            if store_name.eq_ignore_ascii_case("default") {
                if let Some(def_cert) = &store.default_certificate {
                    let cf = def_cert.cert_file.trim();
                    let kf = def_cert.key_file.trim();
                    if !cf.is_empty() && !kf.is_empty() {
                        out.push(FileTlsCertRef {
                            cert_file: cf.to_string(),
                            key_file: kf.to_string(),
                            is_default: true,
                        });
                    } else if !cf.is_empty() || !kf.is_empty() {
                        warn!(
                            store = %store_name,
                            "ignoring incomplete tls.stores.{store_name}.defaultCertificate (both certFile and keyFile required)"
                        );
                    }
                }
            }
            if let Some(gen) = &store.default_generated_cert {
                collect_default_generated_cert_order(gen, cert_orders);
            }
        }

        // 2. Static tls.certificates entries targeting default store (or unspecified stores)
        for cert in &file_tls.certificates {
            let targets_default = cert.stores.is_empty()
                || cert
                    .stores
                    .iter()
                    .any(|s| s.trim().eq_ignore_ascii_case("default"));
            if !targets_default {
                continue;
            }
            let cf = cert.cert_file.trim();
            let kf = cert.key_file.trim();
            if cf.is_empty() || kf.is_empty() {
                warn!("ignoring incomplete @file tls.certificates entry (both certFile and keyFile required)");
                continue;
            }
            out.push(FileTlsCertRef {
                cert_file: cf.to_string(),
                key_file: kf.to_string(),
                is_default: false,
            });
        }
    }

    out
}

fn collect_default_generated_cert_order(
    gen: &crate::pangolin::traefik_types::TraefikDefaultGeneratedCert,
    out: &mut BTreeSet<DesiredCertOrder>,
) {
    let Some(domain) = &gen.domain else {
        return;
    };
    let main = domain
        .main
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if main.is_empty() {
        return;
    }
    let sans: Vec<String> = domain
        .sans
        .iter()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != &main)
        .collect();
    let resolver = gen
        .resolver
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    out.insert(DesiredCertOrder {
        main,
        sans,
        resolver,
    });
}

fn extract_default_tls_options(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
) -> crate::tls::TlsServerOptions {
    let mut out = crate::tls::TlsServerOptions::default();
    let mut file_set_min_version = false;
    let mut file_set_max_version = false;
    let mut file_set_ciphers = false;
    let mut file_set_curves = false;
    let mut file_set_sni_strict = false;
    let mut file_set_alpn = false;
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
                        warn!(
                            error = %e,
                            provider = scope.tag(),
                            "invalid tls.options.default.minVersion; failing closed"
                        );
                        out.fail_closed = true;
                        if scope == ProviderScope::File {
                            file_set_min_version = true;
                        }
                    }
                }
            }
        }
        if let Some(max_v) = opt.max_version.as_deref() {
            if !(scope == ProviderScope::Http && file_set_max_version) {
                match crate::tls::parse_tls_max_version_is_12(max_v) {
                    Ok(is_12) => {
                        out.max_tls12 = is_12;
                        if scope == ProviderScope::File {
                            file_set_max_version = true;
                        }
                    }
                    Err(e) => {
                        warn!(
                            error = %e,
                            provider = scope.tag(),
                            "invalid tls.options.default.maxVersion; failing closed"
                        );
                        out.fail_closed = true;
                        if scope == ProviderScope::File {
                            file_set_max_version = true;
                        }
                    }
                }
            }
        }
        if !opt.cipher_suites.is_empty() && !(scope == ProviderScope::Http && file_set_ciphers) {
            out.cipher_suites = opt.cipher_suites.clone();
            if scope == ProviderScope::File {
                file_set_ciphers = true;
            }
        }
        if !opt.curve_preferences.is_empty() && !(scope == ProviderScope::Http && file_set_curves) {
            out.curve_preferences = opt.curve_preferences.clone();
            if scope == ProviderScope::File {
                file_set_curves = true;
            }
        }
        if let Some(strict) = opt.sni_strict {
            if !(scope == ProviderScope::Http && file_set_sni_strict) {
                out.sni_strict = strict;
                if scope == ProviderScope::File {
                    file_set_sni_strict = true;
                }
            }
        }
        if !opt.alpn_protocols.is_empty() && !(scope == ProviderScope::Http && file_set_alpn) {
            out.alpn_protocols = opt.alpn_protocols.clone();
            if scope == ProviderScope::File {
                file_set_alpn = true;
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
            let Some(require) = parse_client_auth_type(auth_type) else {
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
    if out.min_tls13 && out.max_tls12 {
        warn!("tls.options.default has minVersion=1.3 > maxVersion=1.2; failing closed");
        out.fail_closed = true;
    }
    if !out.cipher_suites.is_empty()
        && !out
            .cipher_suites
            .iter()
            .any(|s| crate::tls::resolve_cipher_suite(s).is_some())
    {
        warn!(
            cipher_suites = ?out.cipher_suites,
            "tls.options.default cipherSuites contains no supported suites; failing closed"
        );
        out.fail_closed = true;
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
        if !(200..=599).contains(&code) {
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
    server_cfg: &crate::config::ServerConfig,
    prev_crowdsecs: Option<&CrowdSecStateCache>,
) -> HashMap<String, Result<Option<Arc<CompiledCrowdSec>>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        let Some(cfg_res) = mw.plugin.as_ref().and_then(|p| p.extract_crowdsec()) else {
            continue;
        };
        let cfg = match cfg_res {
            Ok(c) => c,
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to parse CrowdSec plugin config; referencing routes will fail closed");
                map.insert(name.clone(), Err(e));
                continue;
            }
        };
        // Never allow remotely polled `@http` config to specify arbitrary local filesystem paths
        // or custom `captchaVerifyUrl` endpoints (prevents remote local file reads, `/dev/zero`
        // hangs, SSRF, or secret exfiltration).
        if scope == ProviderScope::Http {
            let disallowed_field = if !cfg.crowdsec_lapi_key_file.trim().is_empty() {
                Some("crowdsecLapiKeyFile")
            } else if !cfg.ban_html_file_path.trim().is_empty() {
                Some("banHTMLFilePath")
            } else if !cfg.captcha_html_file_path.trim().is_empty() {
                Some("captchaHTMLFilePath")
            } else if !cfg
                .crowdsec_lapi_tls_certificate_authority_file
                .trim()
                .is_empty()
            {
                Some("crowdsecLapiTLSCertificateAuthorityFile")
            } else if !cfg.captcha_verify_url.trim().is_empty() {
                Some("captchaVerifyUrl")
            } else {
                None
            };
            if let Some(field) = disallowed_field {
                let err = format!(
                    "{field} is disallowed in remote @http config (configure in local @file only)"
                );
                warn!(middleware = %name, field, error = %err, "rejecting disallowed remote CrowdSec setting; failing closed");
                map.insert(name.clone(), Err(err));
                continue;
            }
        }
        if let Some(prev_cs) = prev_crowdsecs
            .and_then(|cache| cache.get(&(scope.tag().to_string(), name.clone())))
            .filter(|existing| existing.matches_config(&cfg))
        {
            map.insert(name.clone(), Ok(Some(Arc::clone(prev_cs))));
            continue;
        }
        match CompiledCrowdSec::compile_with_server_cfg(&cfg, server_cfg) {
            Ok(compiled) => {
                map.insert(name.clone(), Ok(compiled.map(Arc::new)));
            }
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to compile CrowdSec middleware; referencing routes will fail closed");
                map.insert(name.clone(), Err(e));
            }
        }
    }
    map
}

fn precompile_geoblocks(
    http: &TraefikHttpConfig,
    scope: ProviderScope,
    prev_geoblocks: Option<&GeoBlockStateCache>,
) -> HashMap<String, Result<Option<Arc<CompiledGeoBlock>>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        let Some(cfg_res) = mw.plugin.as_ref().and_then(|p| p.extract_geoblock()) else {
            continue;
        };
        let cfg = match cfg_res {
            Ok(c) => c,
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to parse GeoBlock plugin config; referencing routes will fail closed");
                map.insert(name.clone(), Err(e));
                continue;
            }
        };
        // Never allow remotely polled `@http` config to read arbitrary local filesystem paths.
        if scope == ProviderScope::Http && !cfg.database_file_path.trim().is_empty() {
            let err = "geoblock databaseFilePath is disallowed in remote @http config (configure in local @file only)".to_string();
            warn!(middleware = %name, error = %err, "rejecting remote geoblock databaseFilePath; failing closed");
            map.insert(name.clone(), Err(err));
            continue;
        }
        if let Some(prev_gb) = prev_geoblocks
            .and_then(|cache| cache.get(&(scope.tag().to_string(), name.clone())))
            .filter(|existing| existing.matches_config(&cfg))
        {
            map.insert(name.clone(), Ok(Some(Arc::clone(prev_gb))));
            continue;
        }
        match CompiledGeoBlock::compile(&cfg) {
            Ok(compiled) => {
                map.insert(name.clone(), Ok(compiled.map(Arc::new)));
            }
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to compile GeoBlock middleware; referencing routes will fail closed");
                map.insert(name.clone(), Err(e));
            }
        }
    }
    map
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedEntryPoints {
    Http,
    Https,
    Both,
    Unmatched,
}

fn resolve_listener_protocol(
    entry_points: &[String],
    http_ep: &str,
    https_ep: &str,
    has_tls: bool,
) -> ResolvedEntryPoints {
    if entry_points.is_empty() {
        return if has_tls {
            ResolvedEntryPoints::Https
        } else {
            ResolvedEntryPoints::Both
        };
    }
    let has_http = entry_points
        .iter()
        .any(|e| e.trim().eq_ignore_ascii_case(http_ep));
    let has_https = entry_points
        .iter()
        .any(|e| e.trim().eq_ignore_ascii_case(https_ep));
    match (has_http, has_https) {
        (true, false) => ResolvedEntryPoints::Http,
        (false, true) => ResolvedEntryPoints::Https,
        (true, true) => ResolvedEntryPoints::Both,
        (false, false) => ResolvedEntryPoints::Unmatched,
    }
}

fn collect_cert_orders_from_domains(
    tls_domains: &[TraefikTlsDomain],
    cert_resolver: Option<&str>,
    rule_domains: &[String],
    out: &mut BTreeSet<DesiredCertOrder>,
) {
    let resolver = cert_resolver
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if !tls_domains.is_empty() {
        for d in tls_domains {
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
            out.insert(DesiredCertOrder {
                main,
                sans,
                resolver: resolver.clone(),
            });
        }
        return;
    }

    if let Some(first) = rule_domains.first() {
        let sans = rule_domains[1..].to_vec();
        out.insert(DesiredCertOrder {
            main: first.clone(),
            sans,
            resolver,
        });
    }
}

fn collect_cert_orders(
    tls: &crate::pangolin::traefik_types::TraefikRouterTls,
    rule: &TraefikRule,
    out: &mut BTreeSet<DesiredCertOrder>,
) {
    let domains = rule.extract_domains();
    collect_cert_orders_from_domains(&tls.domains, tls.cert_resolver.as_deref(), &domains, out);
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

fn merge_host_tls_entry(
    out: &mut BTreeMap<String, crate::tls::TlsServerOptions>,
    domain: String,
    opts: crate::tls::TlsServerOptions,
) {
    match out.get_mut(&domain) {
        None => {
            out.insert(domain, opts);
        }
        Some(existing) => {
            if *existing == opts {
                return;
            }
            warn!(
                host = %domain,
                "conflicting per-host tls.options across routers on shared host; failing closed"
            );
            existing.fail_closed = true;
            existing.default_client_auth = Some((Vec::new(), true));
        }
    }
}

fn translate_named_tls_option(
    opt: &TraefikTlsOption,
    opt_scope: ProviderScope,
    opt_label: &str,
) -> (crate::tls::TlsServerOptions, Option<bool>) {
    let mut compiled = crate::tls::TlsServerOptions::default();

    if let Some(min_v) = opt.min_version.as_deref() {
        match crate::tls::parse_tls_min_version_is_13(min_v) {
            Ok(is_13) => compiled.min_tls13 = is_13,
            Err(e) => {
                warn!(option = %opt_label, error = %e, "invalid tls.options minVersion; failing closed");
                compiled.fail_closed = true;
            }
        }
    }
    if let Some(max_v) = opt.max_version.as_deref() {
        match crate::tls::parse_tls_max_version_is_12(max_v) {
            Ok(is_12) => compiled.max_tls12 = is_12,
            Err(e) => {
                warn!(option = %opt_label, error = %e, "invalid tls.options maxVersion; failing closed");
                compiled.fail_closed = true;
            }
        }
    }
    if compiled.min_tls13 && compiled.max_tls12 {
        warn!(option = %opt_label, "tls.options minVersion > maxVersion; failing closed");
        compiled.fail_closed = true;
    }
    if !opt.cipher_suites.is_empty() {
        if !opt
            .cipher_suites
            .iter()
            .any(|s| crate::tls::resolve_cipher_suite(s).is_some())
        {
            warn!(
                option = %opt_label,
                cipher_suites = ?opt.cipher_suites,
                "tls.options cipherSuites has no supported suites; failing closed"
            );
            compiled.fail_closed = true;
        }
        compiled.cipher_suites = opt.cipher_suites.clone();
    }
    if !opt.curve_preferences.is_empty() {
        if !opt
            .curve_preferences
            .iter()
            .any(|c| crate::tls::is_supported_kx_group(c))
        {
            warn!(
                option = %opt_label,
                curve_preferences = ?opt.curve_preferences,
                "tls.options curvePreferences has no supported groups; failing closed"
            );
            compiled.fail_closed = true;
        }
        compiled.curve_preferences = opt.curve_preferences.clone();
    }
    if let Some(strict) = opt.sni_strict {
        compiled.sni_strict = strict;
    }
    if !opt.alpn_protocols.is_empty() {
        compiled.alpn_protocols = opt.alpn_protocols.clone();
    }

    let mut mtls_req = None;
    if let Some(ca) = &opt.client_auth {
        let auth_type = ca.client_auth_type.trim();
        if !auth_type.is_empty() && !auth_type.eq_ignore_ascii_case("NoClientCert") {
            let Some(require) = parse_client_auth_type(auth_type) else {
                warn!(
                    option = %opt_label,
                    client_auth_type = %auth_type,
                    "unrecognized mTLS clientAuthType; failing closed"
                );
                compiled.default_client_auth = Some((Vec::new(), true));
                compiled.fail_closed = true;
                return (compiled, Some(true));
            };

            match validate_ca_entries_for_scope(&ca.ca_files, opt_scope) {
                Ok(validated_cas) if !validated_cas.is_empty() => {
                    compiled.default_client_auth = Some((validated_cas, require));
                    mtls_req = Some(require);
                }
                Ok(_) if require => {
                    warn!(
                        option = %opt_label,
                        "mTLS tls.options requires client cert but caFiles is empty; failing closed"
                    );
                    compiled.default_client_auth = Some((Vec::new(), true));
                    compiled.fail_closed = true;
                    mtls_req = Some(true);
                }
                Ok(_) => {}
                Err(reason) => {
                    warn!(
                        option = %opt_label,
                        provider = opt_scope.tag(),
                        reason,
                        "rejecting invalid mTLS caFiles; failing closed"
                    );
                    compiled.default_client_auth = Some((Vec::new(), true));
                    compiled.fail_closed = true;
                    mtls_req = Some(true);
                }
            }
        }
    }

    (compiled, mtls_req)
}

/// Parse Traefik `clientAuthType` into `Some(require_client_cert)`, or `None` if unrecognized.
fn parse_client_auth_type(auth_type: &str) -> Option<bool> {
    if auth_type.eq_ignore_ascii_case("RequireAndVerifyClientCert")
        || auth_type.eq_ignore_ascii_case("RequireAnyClientCert")
    {
        Some(true)
    } else if auth_type.eq_ignore_ascii_case("VerifyClientCertIfGiven")
        || auth_type.eq_ignore_ascii_case("RequestClientCert")
    {
        Some(false)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_host_tls_options(
    explicit_opt: Option<&str>,
    owner: ProviderScope,
    tls: &crate::pangolin::traefik_types::TraefikRouterTls,
    rule: &TraefikRule,
    reg: &ScopedRegistry<'_>,
    default_tls_options: &crate::tls::TlsServerOptions,
    mtls_out: &mut BTreeMap<String, (Vec<String>, bool)>,
    host_tls_out: &mut BTreeMap<String, crate::tls::TlsServerOptions>,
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
    let is_implicit_default = match trimmed_opt {
        None => true,
        Some(raw) if raw.eq_ignore_ascii_case("default") => true,
        Some(_) => false,
    };

    if is_implicit_default {
        // Implicit default: apply default.clientAuth if defined (non-clientAuth fields of
        // `tls.options.default` are already applied to the default ServerConfig).
        let (o, sc) = reg.resolve_default_tls_option_with_client_auth(owner)?;
        let (mut compiled, mtls_req) = translate_named_tls_option(o, sc, "default");
        // Keep listener-level default protocol/curve/cipher/sni settings alongside default clientAuth.
        compiled.min_tls13 = default_tls_options.min_tls13;
        compiled.max_tls12 = default_tls_options.max_tls12;
        compiled.cipher_suites = default_tls_options.cipher_suites.clone();
        compiled.curve_preferences = default_tls_options.curve_preferences.clone();
        compiled.sni_strict = default_tls_options.sni_strict;
        compiled.alpn_protocols = default_tls_options.alpn_protocols.clone();
        compiled.fail_closed |= default_tls_options.fail_closed;
        if let Some((ref cas, req)) = compiled.default_client_auth {
            for domain in &domains {
                merge_mtls_host_entry(mtls_out, domain.clone(), cas.clone(), req);
                merge_host_tls_entry(host_tls_out, domain.clone(), compiled.clone());
            }
        }
        return mtls_req;
    }

    let raw = trimmed_opt.unwrap();
    let Some((opt, opt_scope)) = reg.resolve_tls_option(raw, owner) else {
        warn!(
            option = %raw,
            provider = owner.tag(),
            "router references unknown tls.options; failing closed"
        );
        let fail_opts = crate::tls::TlsServerOptions {
            default_client_auth: Some((Vec::new(), true)),
            fail_closed: true,
            ..Default::default()
        };
        for domain in domains {
            merge_mtls_host_entry(mtls_out, domain.clone(), Vec::new(), true);
            merge_host_tls_entry(host_tls_out, domain, fail_opts.clone());
        }
        return Some(true);
    };

    let (compiled, mtls_req) = translate_named_tls_option(opt, opt_scope, raw);
    for domain in domains {
        if let Some((ref cas, req)) = compiled.default_client_auth {
            merge_mtls_host_entry(mtls_out, domain.clone(), cas.clone(), req);
        }
        merge_host_tls_entry(host_tls_out, domain, compiled.clone());
    }
    mtls_req
}

#[derive(Default)]
struct ServicePlan {
    backends: Vec<BackendConfig>,
    fallback_backends: Vec<BackendConfig>,
    mirror: Option<MirrorConfig>,
    extra_mirrors: Vec<MirrorConfig>,
    sticky_cookie: Option<CompiledStickyCookie>,
    endpoint_timeout: Option<Duration>,
    static_status: Option<u16>,
    cyclic: bool,
}

impl ServicePlan {
    fn empty() -> Self {
        Self::default()
    }

    fn status(code: u16) -> Self {
        Self {
            static_status: Some(code),
            ..Default::default()
        }
    }

    fn cyclic_error() -> Self {
        Self {
            static_status: Some(503),
            cyclic: true,
            ..Default::default()
        }
    }
}

const MAX_SERVICE_RESOLUTION_DEPTH: usize = 8;

/// Parse a Traefik duration string into a bounded `Duration` (logging a warning on failure).
fn parse_traefik_duration_opt(raw: &str, allow_zero: bool, label: &str) -> Option<Duration> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match parse_traefik_duration(trimmed, allow_zero) {
        Ok(d) => Some(d),
        Err(err) => {
            warn!(label, value = %trimmed, error = %err, "ignoring invalid Traefik duration");
            None
        }
    }
}

/// Validate RFC 6265 §4.1.1 cookie `Path` attribute (must start with `/`, printable ASCII, no `;` or CTLs).
#[inline]
fn is_valid_cookie_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && path.starts_with('/')
        && path
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b';')
}

/// Validate RFC 6265 §5.2.3 cookie `Domain` attribute (DNS labels only, optional leading `.`, no `;`/CRLF/whitespace).
fn is_valid_cookie_domain(raw: &str) -> bool {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('.').unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > 253 {
        return false;
    }
    if stripped.starts_with('.') || stripped.ends_with('.') {
        return false;
    }
    for label in stripped.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

fn compile_sticky_cookie(
    sticky: &TraefikHttpSticky,
    plain_host_urls: &[String],
) -> Option<CompiledStickyCookie> {
    let c = sticky.cookie.as_ref()?;
    let valid_name = c
        .name
        .as_deref()
        .filter(|n| is_valid_cookie_name(n))
        .map(String::from)
        .unwrap_or_else(|| "p_sticky".to_string());

    let same_site = c
        .same_site
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| {
            if s.eq_ignore_ascii_case("none") {
                Some(CookieSameSite::None)
            } else if s.eq_ignore_ascii_case("lax") {
                Some(CookieSameSite::Lax)
            } else if s.eq_ignore_ascii_case("strict") {
                Some(CookieSameSite::Strict)
            } else {
                warn!(same_site = %s, "ignoring invalid sticky.cookie.sameSite value");
                None
            }
        });

    let mut secure = c.secure.unwrap_or(false);
    if same_site == Some(CookieSameSite::None) && !secure {
        warn!(
            cookie = %valid_name,
            "sticky.cookie.sameSite=none requires Secure; automatically enabling Secure attribute"
        );
        secure = true;
    }

    let path = match c.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) if is_valid_cookie_path(p) => p.to_string(),
        Some(bad) => {
            warn!(
                cookie = %valid_name,
                path = %bad,
                "rejecting unsafe sticky.cookie.path; falling back to '/'"
            );
            "/".to_string()
        }
        None => "/".to_string(),
    };

    let domain = match c.domain.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) if is_valid_cookie_domain(d) => Some(d.to_string()),
        Some(bad) => {
            warn!(
                cookie = %valid_name,
                domain = %bad,
                "rejecting unsafe sticky.cookie.domain; omitting Domain attribute"
            );
            None
        }
        None => None,
    };

    Some(CompiledStickyCookie::compile(
        valid_name,
        secure,
        c.http_only.unwrap_or(true),
        same_site,
        c.max_age,
        path,
        domain,
        plain_host_urls,
    ))
}

fn translate_health_check(hc: &TraefikHealthCheck) -> Option<HealthCheckConfig> {
    if let Some(mode) = hc.mode.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        if !mode.eq_ignore_ascii_case("http") {
            warn!(
                mode = %mode,
                "unsupported Traefik loadBalancer.healthCheck.mode (only 'http' is supported); skipping active health check"
            );
            return None;
        }
    }
    let path = hc
        .path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())?;
    if !path.starts_with('/') || path.contains('#') || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        warn!(path = %path, "ignoring invalid Traefik loadBalancer.healthCheck.path");
        return None;
    }

    let interval = hc
        .interval
        .as_deref()
        .and_then(|s| parse_traefik_duration_opt(s, false, "healthCheck.interval"))
        .unwrap_or(Duration::from_secs(30));
    let timeout = hc
        .timeout
        .as_deref()
        .and_then(|s| parse_traefik_duration_opt(s, false, "healthCheck.timeout"))
        .unwrap_or(Duration::from_secs(5));

    let scheme = hc
        .scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| {
            if s.eq_ignore_ascii_case("http") {
                Some("http".to_string())
            } else if s.eq_ignore_ascii_case("https") {
                Some("https".to_string())
            } else {
                warn!(scheme = %s, "ignoring invalid Traefik healthCheck.scheme");
                None
            }
        });

    let port = hc.port.filter(|&p| p > 0);
    let hostname = hc
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .and_then(|h| {
            if h.parse::<http::uri::Authority>().is_ok() && http::HeaderValue::from_str(h).is_ok() {
                Some(h.to_string())
            } else {
                warn!(hostname = %h, "ignoring invalid Traefik healthCheck.hostname");
                None
            }
        });

    let mut headers = HashMap::new();
    let mut header_keys: Vec<&String> = hc.headers.keys().collect();
    header_keys.sort();
    for k in header_keys {
        let v = &hc.headers[k];
        let Ok(hn) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
            warn!(header = %k, "skipping invalid Traefik healthCheck.headers name");
            continue;
        };
        if is_forbidden_pangolin_header(hn.as_str()) {
            warn!(header = %k, "skipping forbidden hop-by-hop Traefik healthCheck.headers entry");
            continue;
        }
        if hn == http::header::HOST {
            let trimmed = v.trim();
            if trimmed.is_empty()
                || trimmed.parse::<http::uri::Authority>().is_err()
                || http::HeaderValue::from_str(trimmed).is_err()
            {
                warn!(header = %k, value = %v, "skipping invalid Host entry in Traefik healthCheck.headers");
                continue;
            }
            headers.insert(hn.as_str().to_string(), trimmed.to_string());
            continue;
        }
        if http::HeaderValue::from_str(v).is_err() {
            warn!(header = %k, "skipping invalid Traefik healthCheck.headers value");
            continue;
        }
        headers.insert(hn.as_str().to_string(), v.clone());
    }

    let (expected_status, accept_2xx_3xx) = match hc.status {
        Some(code) if (100..=599).contains(&code) => (code, false),
        Some(bad) => {
            warn!(status = bad, "ignoring invalid Traefik healthCheck.status");
            (200, true)
        }
        None => (200, true),
    };

    Some(HealthCheckConfig {
        path: path.to_string(),
        interval,
        timeout,
        healthy_threshold: 1,
        unhealthy_threshold: 1,
        expected_status,
        scheme,
        port,
        hostname,
        headers,
        accept_2xx_3xx,
        follow_redirects: hc.follow_redirects.unwrap_or(true),
    })
}

fn validate_transport_client_cert_pair(cert_path: &str, key_path: &str) -> Result<(), String> {
    let cert_bytes = crate::tls::read_bounded_tls_file(
        cert_path,
        "serversTransport.certificates.certFile",
        crate::tls::MAX_TLS_FILE_BYTES,
    )
    .map_err(|e| e.to_string())?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("failed to parse PEM cert '{cert_path}': {e}"))?;
    if certs.is_empty() {
        return Err(format!("no certificates found in '{cert_path}'"));
    }

    let key_bytes = crate::tls::read_bounded_private_key_file(
        key_path,
        "serversTransport.certificates.keyFile",
        crate::tls::MAX_TLS_FILE_BYTES,
    )
    .map_err(|e| e.to_string())?;
    PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("failed to parse PEM private key '{key_path}': {e}"))?;
    Ok(())
}

#[inline]
fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

#[inline]
fn lcm_u128(a: u128, b: u128) -> Option<u128> {
    if a == 0 || b == 0 {
        return Some(1);
    }
    let g = gcd_u128(a, b);
    (a / g).checked_mul(b)
}

fn build_backend_for_service(
    svc: &TraefikHttpService,
    svc_scope: ProviderScope,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    host_override: Option<&str>,
    clear_host: bool,
) -> ServicePlan {
    let mut visited = Vec::with_capacity(MAX_SERVICE_RESOLUTION_DEPTH + 1);
    resolve_service_plan(
        svc,
        svc_scope,
        reg,
        opts,
        host_override,
        clear_host,
        0,
        &mut visited,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_service_plan(
    svc: &TraefikHttpService,
    svc_scope: ProviderScope,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    host_override: Option<&str>,
    clear_host: bool,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> ServicePlan {
    let svc_ptr = svc as *const TraefikHttpService;
    if depth > MAX_SERVICE_RESOLUTION_DEPTH || visited.contains(&svc_ptr) {
        warn!(
            depth,
            provider = svc_scope.tag(),
            "cyclic or overly deep Traefik HTTP service reference; failing closed with 503"
        );
        return ServicePlan::cyclic_error();
    }

    let active_kinds = usize::from(svc.load_balancer.is_some())
        + usize::from(svc.weighted.is_some())
        + usize::from(svc.mirroring.is_some())
        + usize::from(svc.failover.is_some());
    if active_kinds != 1 {
        if active_kinds > 1 {
            warn!(
                provider = svc_scope.tag(),
                "Traefik HTTP service specifies multiple conflicting service types; failing closed with 503"
            );
        }
        return ServicePlan::status(503);
    }

    visited.push(svc_ptr);
    let plan = if let Some(lb) = &svc.load_balancer {
        build_load_balancer_plan(lb, svc_scope, reg, opts, host_override, clear_host)
    } else if let Some(weighted) = &svc.weighted {
        build_weighted_plan(
            weighted,
            svc_scope,
            reg,
            opts,
            host_override,
            clear_host,
            depth,
            visited,
        )
    } else if let Some(mirroring) = &svc.mirroring {
        build_mirroring_plan(
            mirroring,
            svc_scope,
            reg,
            opts,
            host_override,
            clear_host,
            depth,
            visited,
        )
    } else if let Some(failover) = &svc.failover {
        build_failover_plan(
            failover,
            svc_scope,
            reg,
            opts,
            host_override,
            clear_host,
            depth,
            visited,
        )
    } else {
        ServicePlan::status(503)
    };
    visited.pop();
    plan
}

fn build_load_balancer_plan(
    lb: &TraefikHttpLoadBalancer,
    svc_scope: ProviderScope,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    host_override: Option<&str>,
    clear_host: bool,
) -> ServicePlan {
    let mut plain_host_urls = Vec::new();
    let mut saw_h2c = false;
    let mut saw_http = false;
    let mut saw_https = false;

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
            let (scheme_lower, is_h2c, is_https) = match u.scheme_str() {
                Some(sc) if sc.eq_ignore_ascii_case("http") => ("http", false, false),
                Some(sc) if sc.eq_ignore_ascii_case("https") => ("https", false, true),
                Some(sc) if sc.eq_ignore_ascii_case("h2c") => ("http", true, false),
                _ => {
                    warn!(url = %crate::config::redact_url_userinfo(raw), "skipping unsupported Pangolin backend server URL scheme");
                    return None;
                }
            };
            let Some(auth) = u.authority() else {
                warn!(url = %crate::config::redact_url_userinfo(raw), "skipping malformed Pangolin backend server URL (missing authority)");
                return None;
            };
            if u.query().is_some() {
                warn!(url = %crate::config::redact_url_userinfo(raw), "skipping malformed Pangolin backend server URL (query not permitted)");
                return None;
            }
            let base_path = if s.preserve_path == Some(true) {
                let p = u.path().trim_end_matches('/');
                if !p.is_empty() {
                    if crate::config::compiled::validate_request_path(p).is_err() {
                        warn!(
                            url = %crate::config::redact_url_userinfo(raw),
                            "skipping Pangolin backend server URL with unsafe preservePath base path"
                        );
                        return None;
                    }
                    p
                } else {
                    ""
                }
            } else {
                ""
            };
            if is_h2c {
                saw_h2c = true;
            } else if is_https {
                saw_https = true;
            } else {
                saw_http = true;
            }
            let url = format!("{scheme_lower}://{}{base_path}", auth.as_str());
            plain_host_urls.push(url.clone());
            Some(match s.weight {
                Some(w) if w > 0 => HostEntry::Weighted { url, weight: w },
                _ => HostEntry::Url(url),
            })
        })
        .collect();

    if weighted_hosts.is_empty() {
        return ServicePlan::status(503);
    }

    if saw_h2c && (saw_http || saw_https) {
        warn!(
            provider = svc_scope.tag(),
            "loadBalancer mixes h2c:// with http:// or https:// servers; failing closed with 503"
        );
        return ServicePlan::status(503);
    }

    if let Some(rf) = &lb.response_forwarding {
        if let Some(fi) = rf
            .flush_interval
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !matches!(fi, "-1" | "-1ms" | "-1ns" | "0" | "0s") {
                let _ = parse_traefik_duration_opt(fi, true, "responseForwarding.flushInterval");
            }
        }
    }

    let resolved_transport = match lb
        .servers_transport
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_ref) => match reg.resolve_http_transport(raw_ref, svc_scope) {
            Some(pair) => Some(pair),
            None => {
                if strip_provider_suffix(raw_ref).eq_ignore_ascii_case("default") {
                    None
                } else {
                    warn!(
                        transport = %raw_ref,
                        provider = svc_scope.tag(),
                        "service references unknown HTTP serversTransport; failing closed with 503"
                    );
                    return ServicePlan::status(503);
                }
            }
        },
        None => None,
    };

    let mut ca_files: Vec<String> = Vec::new();
    let mut ca_pems: Vec<String> = Vec::new();
    let mut client_cert_file: Option<String> = None;
    let mut client_key_file: Option<String> = None;
    let mut server_name: Option<String> = None;
    let mut explicit_insecure: Option<bool> = None;
    let mut http1_only = false;
    let mut pool_max_idle_per_host: Option<usize> = None;
    let mut connect_timeout: Option<Duration> = None;
    let mut backend_timeout: Option<Duration> = None;
    let mut endpoint_timeout: Option<Duration> = None;
    let mut pool_idle_timeout: Option<Duration> = None;
    let mut http2_keep_alive_interval: Option<Duration> = None;
    let mut http2_keep_alive_timeout: Option<Duration> = None;

    if let Some((t, t_scope)) = resolved_transport {
        explicit_insecure = t.insecure_skip_verify;

        server_name = t
            .server_name
            .as_deref()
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

        for raw_ca in &t.root_cas {
            let entry = raw_ca.trim();
            if entry.is_empty() {
                warn!(
                    provider = t_scope.tag(),
                    "empty entry in serversTransport.rootCAs; failing closed with 503"
                );
                return ServicePlan::status(503);
            }
            if entry.contains("-----BEGIN ") {
                if let Err(e) = crate::tls::load_root_cert_store_from_bytes(
                    entry.as_bytes(),
                    "inline rootCA",
                    "serversTransport.rootCAs",
                ) {
                    warn!(
                        provider = t_scope.tag(),
                        error = %e,
                        "invalid inline PEM in serversTransport.rootCAs; failing closed with 503"
                    );
                    return ServicePlan::status(503);
                }
                ca_pems.push(entry.to_string());
            } else {
                if t_scope == ProviderScope::Http {
                    warn!(
                        provider = t_scope.tag(),
                        "remote @http serversTransport.rootCAs may only contain inline PEM certificates, not local file paths; failing closed with 503"
                    );
                    return ServicePlan::status(503);
                }
                if let Err(e) = crate::tls::load_root_cert_store(entry, "serversTransport.rootCAs")
                {
                    warn!(
                        provider = t_scope.tag(),
                        path = %entry,
                        error = %e,
                        "failed to load @file serversTransport.rootCAs file; failing closed with 503"
                    );
                    return ServicePlan::status(503);
                }
                ca_files.push(entry.to_string());
            }
        }

        if !t.certificates.is_empty() {
            if t_scope == ProviderScope::Http {
                warn!(
                    provider = t_scope.tag(),
                    "remote @http serversTransport.certificates is disallowed (local filesystem paths); failing closed with 503"
                );
                return ServicePlan::status(503);
            }
            for cert in &t.certificates {
                let cf = cert.cert_file.trim();
                let kf = cert.key_file.trim();
                if cf.is_empty() || kf.is_empty() {
                    warn!(
                        provider = t_scope.tag(),
                        "serversTransport.certificates entry missing certFile or keyFile; failing closed with 503"
                    );
                    return ServicePlan::status(503);
                }
                if let Err(e) = validate_transport_client_cert_pair(cf, kf) {
                    warn!(
                        provider = t_scope.tag(),
                        error = %e,
                        "invalid @file serversTransport.certificates pair; failing closed with 503"
                    );
                    return ServicePlan::status(503);
                }
                if client_cert_file.is_none() {
                    client_cert_file = Some(cf.to_string());
                    client_key_file = Some(kf.to_string());
                } else {
                    debug!(
                        cert_file = %cf,
                        "multiple serversTransport.certificates entries configured; using first client certificate pair"
                    );
                }
            }
        }

        if t.disable_http2 == Some(true) {
            if saw_h2c {
                warn!(
                    provider = svc_scope.tag(),
                    "serversTransport.disableHTTP2=true conflicts with h2c:// backend; failing closed with 503"
                );
                return ServicePlan::status(503);
            }
            http1_only = true;
        }

        pool_max_idle_per_host = t.max_idle_conns_per_host;

        if let Some(ft) = &t.forwarding_timeouts {
            if let Some(ref raw) = ft.dial_timeout {
                connect_timeout =
                    parse_traefik_duration_opt(raw, false, "forwardingTimeouts.dialTimeout");
            }
            if let Some(ref raw) = ft.response_header_timeout {
                if let Some(d) = parse_traefik_duration_opt(
                    raw,
                    false,
                    "forwardingTimeouts.responseHeaderTimeout",
                ) {
                    backend_timeout = Some(d);
                    if d > opts.server.timeout {
                        endpoint_timeout = Some(d);
                    }
                }
            }
            if let Some(ref raw) = ft.idle_conn_timeout {
                pool_idle_timeout =
                    parse_traefik_duration_opt(raw, true, "forwardingTimeouts.idleConnTimeout");
            }
            if let Some(ref raw) = ft.read_idle_timeout {
                http2_keep_alive_interval =
                    parse_traefik_duration_opt(raw, true, "forwardingTimeouts.readIdleTimeout");
            }
            if let Some(ref raw) = ft.ping_timeout {
                http2_keep_alive_timeout =
                    parse_traefik_duration_opt(raw, false, "forwardingTimeouts.pingTimeout");
            }
        }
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

    let health_check = lb.health_check.as_ref().and_then(translate_health_check);
    let any_https = saw_https
        || health_check
            .as_ref()
            .and_then(|hc| hc.scheme.as_deref())
            .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    let has_custom_root_cas = !ca_files.is_empty() || !ca_pems.is_empty();
    let tls_cfg = if any_https {
        let insecure = match explicit_insecure {
            Some(v) => v,
            None => {
                if has_custom_root_cas {
                    false
                } else {
                    opts.insecure_skip_verify
                }
            }
        };
        if insecure || server_name.is_some() || has_custom_root_cas || client_cert_file.is_some() {
            Some(BackendTlsConfig {
                ca_file: None,
                ca_files,
                ca_pems,
                client_cert_file,
                client_key_file,
                server_name,
                insecure_skip_verify: insecure,
            })
        } else {
            None
        }
    } else {
        None
    };

    let sticky_cookie = lb
        .sticky
        .as_ref()
        .and_then(|s| compile_sticky_cookie(s, &plain_host_urls));

    let backend = BackendConfig {
        hosts: weighted_hosts,
        lb_strategy,
        url_pattern: None,
        strip_prefix: None,
        add_prefix: None,
        method: None,
        timeout: backend_timeout,
        preserve_host,
        host_header,
        http2_only: saw_h2c,
        http1_only,
        connect_timeout,
        pool_max_idle_per_host,
        pool_idle_timeout,
        http2_keep_alive_interval,
        http2_keep_alive_timeout,
        tls: tls_cfg,
        health_check,
        ..Default::default()
    };

    ServicePlan {
        backends: vec![backend],
        fallback_backends: Vec::new(),
        mirror: None,
        extra_mirrors: Vec::new(),
        sticky_cookie,
        endpoint_timeout,
        static_status: None,
        cyclic: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_weighted_plan(
    weighted: &crate::pangolin::traefik_types::TraefikWeightedService,
    svc_scope: ProviderScope,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    host_override: Option<&str>,
    clear_host: bool,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> ServicePlan {
    let mut resolved_children: Vec<(u32, BackendConfig, Option<Duration>)> = Vec::new();
    for entry in &weighted.services {
        let child_weight = entry.weight.unwrap_or(1);
        if child_weight == 0 {
            continue;
        }
        let Some((child_svc, child_scope)) = reg.resolve_service(&entry.name, svc_scope) else {
            warn!(
                child = %entry.name,
                provider = svc_scope.tag(),
                "weighted service references unknown child service; skipping child"
            );
            continue;
        };
        let child_plan = resolve_service_plan(
            child_svc,
            child_scope,
            reg,
            opts,
            host_override,
            clear_host,
            depth + 1,
            visited,
        );
        if child_plan.cyclic {
            return ServicePlan::cyclic_error();
        }
        if let Some(backend) = child_plan.backends.into_iter().next() {
            if !backend.hosts.is_empty() {
                resolved_children.push((child_weight, backend, child_plan.endpoint_timeout));
            }
        }
    }

    if resolved_children.is_empty() {
        return ServicePlan::status(503);
    }

    // Fail closed if weighted children have incompatible transport/TLS/Host policies so we never
    // silently downgrade TLS verification, drop custom rootCAs/mTLS, or mix protocol modes.
    let first = &resolved_children[0].1;
    if resolved_children.iter().skip(1).any(|(_, b, _)| {
        b.http2_only != first.http2_only
            || b.http1_only != first.http1_only
            || b.tls != first.tls
            || b.preserve_host != first.preserve_host
            || b.host_header != first.host_header
    }) {
        warn!(
            provider = svc_scope.tag(),
            "weighted service mixes incompatible child transport/TLS/Host policies; failing closed with 503"
        );
        return ServicePlan::status(503);
    }

    // Exact relative weight preservation across children with differing host counts/weights:
    // Each child i has service weight W_i and internal host weight sum S_i.
    // Let L = lcm(S_1, ..., S_k). Then each host j in child i receives raw weight:
    //   raw_{i,j} = W_i * w_{i,j} * (L / S_i)
    // so sum_j(raw_{i,j}) = W_i * L (exact W_i / sum(W) share!) and within child i each host keeps
    // exact w_{i,j} / S_i share. Finally divide all raw weights by their overall GCD.
    let child_sums: Vec<u128> = resolved_children
        .iter()
        .map(|(_, b, _)| {
            b.hosts
                .iter()
                .map(|h| h.weight().max(1) as u128)
                .sum::<u128>()
                .max(1)
        })
        .collect();
    let mut common_lcm: u128 = 1;
    let mut lcm_overflowed = false;
    for &s in &child_sums {
        match lcm_u128(common_lcm, s) {
            Some(v) => common_lcm = v,
            None => {
                lcm_overflowed = true;
                break;
            }
        }
    }

    let exact_entries: Option<Vec<(String, u128)>> = if !lcm_overflowed {
        let mut entries = Vec::new();
        let mut overflowed = false;
        'exact: for ((child_weight, backend, _), child_sum) in
            resolved_children.iter().zip(child_sums.iter().copied())
        {
            let factor = common_lcm / child_sum;
            for h in &backend.hosts {
                let hw = h.weight().max(1) as u128;
                match (*child_weight as u128)
                    .checked_mul(hw)
                    .and_then(|v| v.checked_mul(factor))
                {
                    Some(raw) => entries.push((h.url().to_string(), raw.max(1))),
                    None => {
                        overflowed = true;
                        break 'exact;
                    }
                }
            }
        }
        (!overflowed).then_some(entries)
    } else {
        None
    };

    let raw_entries: Vec<(String, u128)> = match exact_entries {
        Some(entries) => entries,
        None => {
            // Uniform scaled fallback so no child is asymmetrically clamped on u128 overflow.
            let mut entries = Vec::new();
            for ((child_weight, backend, _), child_sum) in
                resolved_children.iter().zip(child_sums.iter().copied())
            {
                for h in &backend.hosts {
                    let hw = h.weight().max(1) as u128;
                    let raw = ((*child_weight as u128)
                        .saturating_mul(hw)
                        .saturating_mul(1_000_000)
                        / child_sum)
                        .max(1);
                    entries.push((h.url().to_string(), raw));
                }
            }
            entries
        }
    };

    let mut overall_gcd = raw_entries[0].1;
    for (_, w) in &raw_entries[1..] {
        overall_gcd = gcd_u128(overall_gcd, *w);
    }
    let reduced: Vec<(String, u128)> = raw_entries
        .into_iter()
        .map(|(url, w)| (url, (w / overall_gcd).max(1)))
        .collect();
    let max_w = reduced.iter().map(|(_, w)| *w).max().unwrap_or(1);
    let scale_down = if max_w > u32::MAX as u128 {
        (max_w / (u32::MAX as u128)) + 1
    } else {
        1
    };

    let mut plain_host_urls = Vec::with_capacity(reduced.len());
    let mut combined_hosts = Vec::with_capacity(reduced.len());
    for (url, w) in reduced {
        let final_w = ((w / scale_down).max(1)).min(u32::MAX as u128) as u32;
        plain_host_urls.push(url.clone());
        combined_hosts.push(HostEntry::Weighted {
            url,
            weight: final_w,
        });
    }

    let endpoint_timeout = resolved_children.iter().filter_map(|(_, _, t)| *t).max();
    let mut combined_backend = resolved_children.remove(0).1;
    combined_backend.hosts = combined_hosts;

    let sticky_cookie = weighted
        .sticky
        .as_ref()
        .and_then(|s| compile_sticky_cookie(s, &plain_host_urls));

    ServicePlan {
        backends: vec![combined_backend],
        fallback_backends: Vec::new(),
        mirror: None,
        extra_mirrors: Vec::new(),
        sticky_cookie,
        endpoint_timeout,
        static_status: None,
        cyclic: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_mirroring_plan(
    mirroring: &crate::pangolin::traefik_types::TraefikMirroringService,
    svc_scope: ProviderScope,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    host_override: Option<&str>,
    clear_host: bool,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> ServicePlan {
    let Some((primary_svc, primary_scope)) = reg.resolve_service(&mirroring.service, svc_scope)
    else {
        warn!(
            service = %mirroring.service,
            provider = svc_scope.tag(),
            "mirroring service references unknown primary service; returning 503"
        );
        return ServicePlan::status(503);
    };
    let mut plan = resolve_service_plan(
        primary_svc,
        primary_scope,
        reg,
        opts,
        host_override,
        clear_host,
        depth + 1,
        visited,
    );
    if plan.cyclic || plan.backends.is_empty() {
        return if plan.cyclic {
            ServicePlan::cyclic_error()
        } else {
            ServicePlan::status(503)
        };
    }

    const MAX_MIRROR_CAP: usize = 1024 * 1024;
    let max_body_size = match mirroring.max_body_size {
        None | Some(-1) => None,
        Some(n) if n >= 0 => Some(
            usize::try_from(n)
                .unwrap_or(MAX_MIRROR_CAP)
                .min(MAX_MIRROR_CAP),
        ),
        Some(bad) => {
            warn!(
                max_body_size = bad,
                "ignoring invalid negative mirroring.maxBodySize (expected -1 or >= 0)"
            );
            None
        }
    };

    for m in &mirroring.mirrors {
        if m.percent == 0 {
            continue;
        }
        let Some((mirror_svc, mirror_scope)) = reg.resolve_service(&m.name, svc_scope) else {
            warn!(
                mirror = %m.name,
                provider = svc_scope.tag(),
                "mirroring service references unknown mirror service; skipping mirror"
            );
            continue;
        };
        let mirror_plan = resolve_service_plan(
            mirror_svc,
            mirror_scope,
            reg,
            opts,
            host_override,
            clear_host,
            depth + 1,
            visited,
        );
        if mirror_plan.cyclic {
            return ServicePlan::cyclic_error();
        }
        if let Some(mirror_backend) = mirror_plan.backends.into_iter().next() {
            let cfg = MirrorConfig {
                backend: mirror_backend,
                percentage: (m.percent.min(100)) as f64,
                max_body_size,
            };
            if plan.mirror.is_none() {
                plan.mirror = Some(cfg);
            } else {
                plan.extra_mirrors.push(cfg);
            }
        }
    }

    plan
}

#[allow(clippy::too_many_arguments)]
fn build_failover_plan(
    failover: &crate::pangolin::traefik_types::TraefikFailoverService,
    svc_scope: ProviderScope,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    host_override: Option<&str>,
    clear_host: bool,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> ServicePlan {
    let primary_plan = reg
        .resolve_service(&failover.service, svc_scope)
        .map(|(s, sc)| {
            resolve_service_plan(
                s,
                sc,
                reg,
                opts,
                host_override,
                clear_host,
                depth + 1,
                visited,
            )
        });
    if primary_plan.as_ref().is_some_and(|p| p.cyclic) {
        return ServicePlan::cyclic_error();
    }

    let fallback_plan = reg
        .resolve_service(&failover.fallback, svc_scope)
        .map(|(s, sc)| {
            resolve_service_plan(
                s,
                sc,
                reg,
                opts,
                host_override,
                clear_host,
                depth + 1,
                visited,
            )
        });
    if fallback_plan.as_ref().is_some_and(|p| p.cyclic) {
        return ServicePlan::cyclic_error();
    }

    match (primary_plan, fallback_plan) {
        (Some(mut primary), Some(fallback)) if !primary.backends.is_empty() => {
            primary.fallback_backends.extend(fallback.backends);
            primary.fallback_backends.extend(fallback.fallback_backends);
            if let Some(fb_to) = fallback.endpoint_timeout {
                primary.endpoint_timeout = Some(match primary.endpoint_timeout {
                    Some(p_to) => p_to.max(fb_to),
                    None => fb_to,
                });
            }
            primary.static_status = None;
            primary
        }
        (_, Some(fallback)) if !fallback.backends.is_empty() => fallback,
        (Some(primary), _) if !primary.backends.is_empty() => primary,
        _ => {
            warn!(
                primary = %failover.service,
                fallback = %failover.fallback,
                provider = svc_scope.tag(),
                "failover service has neither resolvable primary nor fallback service; returning 503"
            );
            ServicePlan::status(503)
        }
    }
}

fn compile_tcp_ip_allow_list(
    source_range: &[String],
    router_name: &str,
    mw_ref: &str,
) -> CompiledTcpMiddleware {
    if source_range.is_empty() {
        warn!(
            router = %router_name,
            middleware = %mw_ref,
            "TCP ipAllowList/ipWhiteList has empty sourceRange; failing closed"
        );
        return CompiledTcpMiddleware::RejectAll;
    }
    let mut nets = Vec::with_capacity(source_range.len());
    for raw in source_range {
        let trimmed = raw.trim();
        let net = if let Ok(n) = trimmed.parse::<IpNet>() {
            canonicalize_ip_net(n)
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            IpNet::from(ip.to_canonical())
        } else {
            warn!(
                router = %router_name,
                middleware = %mw_ref,
                entry = %raw,
                "TCP ipAllowList/ipWhiteList contains invalid IP/CIDR; failing closed"
            );
            return CompiledTcpMiddleware::RejectAll;
        };
        nets.push(net);
    }
    CompiledTcpMiddleware::IpAllowList(nets)
}

fn compile_tcp_middlewares(
    mw_refs: &[String],
    owner: ProviderScope,
    reg: &ScopedRegistry<'_>,
    router_name: &str,
    inflight_cache: &mut HashMap<(String, String), Arc<TcpInFlightLimiter>>,
) -> Vec<CompiledTcpMiddleware> {
    let mut out = Vec::with_capacity(mw_refs.len());
    for mw_ref in mw_refs {
        let Some((mw, mw_scope, mw_name)) = reg.resolve_tcp_middleware(mw_ref, owner) else {
            warn!(
                router = %router_name,
                provider = owner.tag(),
                middleware = %mw_ref,
                "referenced TCP middleware could not be resolved; failing closed"
            );
            out.push(CompiledTcpMiddleware::RejectAll);
            continue;
        };
        if !mw.extra.is_empty() {
            let mut unknown: Vec<&str> = mw.extra.keys().map(String::as_str).collect();
            unknown.sort_unstable();
            warn!(
                router = %router_name,
                provider = mw_scope.tag(),
                middleware = %mw_ref,
                unsupported_keys = ?unknown,
                "TCP middleware uses unsupported type(s); failing closed"
            );
            out.push(CompiledTcpMiddleware::RejectAll);
            continue;
        }
        let mut matched_any = false;
        if let Some(ref al) = mw.ip_allow_list {
            matched_any = true;
            out.push(compile_tcp_ip_allow_list(
                &al.source_range,
                router_name,
                mw_ref,
            ));
        }
        if let Some(ref wl) = mw.ip_white_list {
            matched_any = true;
            out.push(compile_tcp_ip_allow_list(
                &wl.source_range,
                router_name,
                mw_ref,
            ));
        }
        if let Some(ref ifc) = mw.in_flight_conn {
            matched_any = true;
            if ifc.amount == 0 {
                warn!(
                    router = %router_name,
                    provider = mw_scope.tag(),
                    middleware = %mw_ref,
                    "TCP inFlightConn has amount=0; failing closed"
                );
                out.push(CompiledTcpMiddleware::RejectAll);
            } else {
                let key = (mw_scope.tag().to_string(), mw_name);
                let limiter = inflight_cache
                    .entry(key)
                    .or_insert_with(|| Arc::new(TcpInFlightLimiter::new(ifc.amount)));
                out.push(CompiledTcpMiddleware::InFlightConn(Arc::clone(limiter)));
            }
        }
        if !matched_any {
            warn!(
                router = %router_name,
                provider = mw_scope.tag(),
                middleware = %mw_ref,
                "TCP middleware has no recognized configuration; failing closed"
            );
            out.push(CompiledTcpMiddleware::RejectAll);
        }
    }
    out
}

fn resolve_tcp_route_tls(
    explicit_opt: Option<&str>,
    owner: ProviderScope,
    reg: &ScopedRegistry<'_>,
    router_name: &str,
) -> (TcpRouteTlsAuth, Option<crate::tls::TlsServerOptions>) {
    let trimmed = explicit_opt.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        None => (TcpRouteTlsAuth::InheritDefault, None),
        Some(raw) if raw.eq_ignore_ascii_case("default") => (TcpRouteTlsAuth::InheritDefault, None),
        Some(raw) => {
            let Some((opt, opt_scope)) = reg.resolve_tls_option(raw, owner) else {
                warn!(
                    router = %router_name,
                    option = %raw,
                    provider = owner.tag(),
                    "TCP router references unknown tls.options; failing closed"
                );
                return (TcpRouteTlsAuth::FailClosed, None);
            };
            let (compiled_opts, _) = translate_named_tls_option(opt, opt_scope, raw);
            if compiled_opts.fail_closed {
                return (TcpRouteTlsAuth::FailClosed, Some(compiled_opts));
            }
            let auth = match &compiled_opts.default_client_auth {
                Some((cas, req)) => TcpRouteTlsAuth::ClientAuth {
                    ca_entries: cas.clone(),
                    require: *req,
                },
                None => TcpRouteTlsAuth::NoClientAuth,
            };
            (auth, Some(compiled_opts))
        }
    }
}

fn translate_l4_state(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    cert_orders: &mut BTreeSet<DesiredCertOrder>,
    tcp_router_errors: &mut HashMap<String, Vec<String>>,
    udp_router_errors: &mut HashMap<String, Vec<String>>,
) -> (L4DesiredState, Vec<TcpRoute>) {
    let mut state = L4DesiredState::default();
    let mut tcp_routes_by_port: BTreeMap<u16, Vec<TcpRoute>> = BTreeMap::new();
    let mut https_passthrough_routes: Vec<TcpRoute> = Vec::new();
    let mut inflight_cache: HashMap<(String, String), Arc<TcpInFlightLimiter>> = HashMap::new();

    let resolve_tcp_svc = |raw: &str, owner: ProviderScope| {
        let lookup = |s: ProviderScope, name: &str| {
            let map = match s {
                ProviderScope::File => file_cfg.tcp.as_ref().map(|t| &t.services),
                ProviderScope::Http => http_cfg.tcp.as_ref().map(|t| &t.services),
            }?;
            map.get(name).map(|svc| (svc, s))
        };
        match split_provider_ref(raw) {
            ProviderRef::External(_, _) => None,
            ProviderRef::Scoped(name, target) => lookup(target, name),
            ProviderRef::Unqualified(name) => match owner {
                ProviderScope::File => lookup(ProviderScope::File, name),
                ProviderScope::Http => {
                    lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
                }
            },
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
            ProviderRef::Unqualified(name) => match owner {
                ProviderScope::File => lookup(ProviderScope::File, name),
                ProviderScope::Http => {
                    lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
                }
            },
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
                let qualified_name = format!("{router_name}@{}", scope.tag());
                if router.rule.trim().is_empty() {
                    warn!(
                        router = %router_name,
                        provider = scope.tag(),
                        "skipping Traefik TCP router with empty rule"
                    );
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push("empty TCP router rule".into());
                    continue;
                }
                let rule = match TraefikTcpRule::parse(&router.rule) {
                    Ok(r) => r,
                    Err(e) => {
                        warn!(
                            router = %router_name,
                            provider = scope.tag(),
                            rule = %router.rule,
                            error = %e,
                            "skipping Traefik TCP router with unparseable rule"
                        );
                        tcp_router_errors
                            .entry(qualified_name)
                            .or_default()
                            .push(format!("invalid TCP router rule: {e}"));
                        continue;
                    }
                };
                let Some((svc, svc_scope)) = resolve_tcp_svc(&router.service, scope) else {
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("the service \"{}\" does not exist", router.service));
                    continue;
                };
                let Some(lb) = svc.load_balancer.as_ref() else {
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!(
                            "service \"{}\" has no loadBalancer",
                            router.service
                        ));
                    continue;
                };
                let servers: Vec<String> = lb
                    .servers
                    .iter()
                    .map(|s| s.address.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                if servers.is_empty() {
                    tcp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("service \"{}\" has no servers", router.service));
                    continue;
                }

                let proxy_protocol = lb.servers_transport.as_deref().and_then(|t_name| {
                    if let Some(t) = reg.resolve_tcp_transport(t_name, svc_scope) {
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

                let tls_mode = match &router.tls {
                    None => TcpTlsMode::None,
                    Some(t) if t.passthrough => TcpTlsMode::Passthrough,
                    Some(_) => TcpTlsMode::Terminate,
                };
                let (tls_auth, tcp_tls_opts) = if tls_mode == TcpTlsMode::Terminate {
                    resolve_tcp_route_tls(
                        router.tls.as_ref().and_then(|t| t.options.as_deref()),
                        scope,
                        reg,
                        router_name,
                    )
                } else {
                    (TcpRouteTlsAuth::InheritDefault, None)
                };
                if matches!(tls_auth, TcpRouteTlsAuth::FailClosed) {
                    tcp_router_errors
                        .entry(qualified_name.clone())
                        .or_default()
                        .push("TCP tls.options invalid or missing (router failing closed)".into());
                }
                let priority = router.priority.unwrap_or_else(|| rule.default_priority());
                let compiled_mws = compile_tcp_middlewares(
                    &router.middlewares,
                    scope,
                    reg,
                    router_name,
                    &mut inflight_cache,
                );
                if compiled_mws
                    .iter()
                    .any(|m| matches!(m, CompiledTcpMiddleware::RejectAll))
                {
                    tcp_router_errors
                        .entry(qualified_name.clone())
                        .or_default()
                        .push("TCP middleware failed to compile (router failing closed)".into());
                }

                let mut bound_any_ep = false;
                let mut bound_terminating_tcp_port = false;
                for ep in &router.entry_points {
                    if ep == &opts.https_entrypoint {
                        if tls_mode == TcpTlsMode::Passthrough {
                            if !rule.needs_sni() {
                                warn!(
                                    router = %router_name,
                                    entrypoint = %ep,
                                    rule = %router.rule,
                                    "rejecting wildcard/non-SNI TCP passthrough router on HTTPS entrypoint (must match concrete HostSNI/HostSNIRegexp)"
                                );
                                tcp_router_errors
                                    .entry(qualified_name.clone())
                                    .or_default()
                                    .push("wildcard/non-SNI TCP passthrough router rejected on HTTPS entrypoint".into());
                                continue;
                            }
                            bound_any_ep = true;
                            https_passthrough_routes.push(TcpRoute::new(
                                qualified_name.clone(),
                                ep.clone(),
                                rule.clone(),
                                priority,
                                servers.clone(),
                                proxy_protocol,
                                lb.sticky.is_some(),
                                TcpTlsMode::Passthrough,
                                TcpRouteTlsAuth::InheritDefault,
                                compiled_mws.clone(),
                            ));
                        } else {
                            warn!(
                                router = %router_name,
                                entrypoint = %ep,
                                "ignoring non-passthrough TCP router on HTTPS entrypoint (set tls.passthrough: true to multiplex on HTTPS port)"
                            );
                            tcp_router_errors
                                .entry(qualified_name.clone())
                                .or_default()
                                .push(
                                    "non-passthrough TCP router ignored on HTTPS entrypoint".into(),
                                );
                        }
                    } else if let Some(port) =
                        resolve_l4_entrypoint_port(ep, "tcp-", &opts.tcp_entrypoints)
                    {
                        bound_any_ep = true;
                        if tls_mode == TcpTlsMode::Terminate {
                            bound_terminating_tcp_port = true;
                        }
                        tcp_routes_by_port.entry(port).or_default().push(
                            TcpRoute::new(
                                qualified_name.clone(),
                                ep.clone(),
                                rule.clone(),
                                priority,
                                servers.clone(),
                                proxy_protocol,
                                lb.sticky.is_some(),
                                tls_mode,
                                tls_auth.clone(),
                                compiled_mws.clone(),
                            )
                            .with_tls_options(tcp_tls_opts.clone()),
                        );
                    } else {
                        warn!(
                            router = %router_name,
                            entrypoint = %ep,
                            "ignoring TCP entrypoint without valid port number or --tcp-entrypoint mapping"
                        );
                    }
                }
                if !bound_any_ep && !tcp_router_errors.contains_key(&qualified_name) {
                    tcp_router_errors
                        .entry(qualified_name.clone())
                        .or_default()
                        .push("TCP router matched no valid entrypoint".into());
                }

                if bound_terminating_tcp_port {
                    if let Some(ref tcp_tls) = router.tls {
                        let rule_domains = rule.extract_domains();
                        collect_cert_orders_from_domains(
                            &tcp_tls.domains,
                            tcp_tls.cert_resolver.as_deref(),
                            &rule_domains,
                            cert_orders,
                        );
                    }
                }
            }
        }

        if let Some(udp) = &cfg.udp {
            let mut udp_names: Vec<&String> = udp.routers.keys().collect();
            udp_names.sort();
            for router_name in udp_names {
                let router = &udp.routers[router_name];
                let qualified_name = format!("{router_name}@{}", scope.tag());
                let Some(svc) = resolve_udp_svc(&router.service, scope) else {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("the service \"{}\" does not exist", router.service));
                    continue;
                };
                let Some(lb) = svc.load_balancer.as_ref() else {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!(
                            "service \"{}\" has no loadBalancer",
                            router.service
                        ));
                    continue;
                };
                let servers: Vec<String> = lb
                    .servers
                    .iter()
                    .map(|s| s.address.trim().to_string())
                    .filter(|a| !a.is_empty())
                    .collect();
                if servers.is_empty() {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push(format!("service \"{}\" has no servers", router.service));
                    continue;
                }
                let mut bound_any_udp = false;
                for ep in &router.entry_points {
                    if let Some(port) =
                        resolve_l4_entrypoint_port(ep, "udp-", &opts.udp_entrypoints)
                    {
                        bound_any_udp = true;
                        let target_set = UdpTargetSet {
                            servers: servers.clone(),
                            sticky_ip: lb.sticky.is_some(),
                            router_name: Some(qualified_name.clone()),
                            entrypoint: Some(ep.clone()),
                        };
                        state.udp_ports.insert(port, target_set);
                    } else {
                        warn!(
                            router = %router_name,
                            entrypoint = %ep,
                            "ignoring UDP entrypoint without valid port number or --udp-entrypoint mapping"
                        );
                    }
                }
                if !bound_any_udp {
                    udp_router_errors
                        .entry(qualified_name)
                        .or_default()
                        .push("UDP router matched no valid entrypoint".into());
                }
            }
        }
    }

    https_passthrough_routes.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.router_name.cmp(&b.router_name))
    });

    for (port, mut routes) in tcp_routes_by_port {
        routes.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.router_name.cmp(&b.router_name))
        });
        let target_set = if routes.len() == 1
            && routes[0].rule.is_unconditional_wildcard()
            && routes[0].tls_mode == TcpTlsMode::None
            && routes[0].middlewares.is_empty()
        {
            let r = routes.pop().unwrap();
            TcpTargetSet {
                servers: r.servers,
                proxy_protocol: r.proxy_protocol,
                sticky_ip: r.sticky_ip,
                router_name: Some(r.router_name),
                entrypoint: Some(r.entrypoint),
                routes: Vec::new(),
            }
        } else {
            TcpTargetSet {
                servers: Vec::new(),
                proxy_protocol: None,
                sticky_ip: false,
                router_name: None,
                entrypoint: None,
                routes,
            }
        };
        state.tcp_ports.insert(port, target_set);
    }

    (state, https_passthrough_routes)
}

fn resolve_l4_entrypoint_port(
    ep: &str,
    prefix: &str,
    custom_map: &BTreeMap<String, u16>,
) -> Option<u16> {
    if let Some(&port) = custom_map.get(ep) {
        if port > 0 {
            return Some(port);
        }
    }
    parse_l4_entrypoint_port(ep, prefix)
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
            tcp_entrypoints: BTreeMap::new(),
            udp_entrypoints: BTreeMap::new(),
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
            tcp_entrypoints: Default::default(),
            udp_entrypoints: Default::default(),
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

    fn test_opts() -> TranslatorOptions {
        TranslatorOptions {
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
            tcp_entrypoints: Default::default(),
            udp_entrypoints: Default::default(),
        }
    }

    #[test]
    fn h2c_normalization_and_mixed_scheme_fail_closed() {
        let http_json = r#"{
            "http": {
                "routers": {
                    "grpc-ok": {
                        "entryPoints": ["web"],
                        "rule": "Host(`grpc.example.com`)",
                        "service": "grpc-svc"
                    },
                    "mixed-bad": {
                        "entryPoints": ["web"],
                        "rule": "Host(`mixed.example.com`)",
                        "service": "mixed-svc"
                    },
                    "h2c-disabled-bad": {
                        "entryPoints": ["web"],
                        "rule": "Host(`conflict.example.com`)",
                        "service": "conflict-svc"
                    }
                },
                "serversTransports": {
                    "no-h2": { "disableHTTP2": true }
                },
                "services": {
                    "grpc-svc": {
                        "loadBalancer": {
                            "servers": [{ "url": "H2C://127.0.0.1:50051" }]
                        }
                    },
                    "mixed-svc": {
                        "loadBalancer": {
                            "servers": [
                                { "url": "h2c://127.0.0.1:50051" },
                                { "url": "http://127.0.0.1:8080" }
                            ]
                        }
                    },
                    "conflict-svc": {
                        "loadBalancer": {
                            "serversTransport": "no-h2",
                            "servers": [{ "url": "h2c://127.0.0.1:50051" }]
                        }
                    }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let out =
            translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

        let idx = |name: &str| {
            out.route_specs
                .iter()
                .position(|(n, _, _, _)| n == name)
                .unwrap()
        };
        let ep_ok = &out.gateway_config.endpoints[idx("grpc-ok@http")];
        assert_eq!(ep_ok.static_status, None);
        assert_eq!(ep_ok.backends.len(), 1);
        assert!(ep_ok.backends[0].http2_only);
        assert_eq!(ep_ok.backends[0].hosts[0].url(), "http://127.0.0.1:50051");

        let ep_mixed = &out.gateway_config.endpoints[idx("mixed-bad@http")];
        assert_eq!(ep_mixed.static_status, Some(503));
        assert!(ep_mixed.backends.is_empty());

        let ep_conflict = &out.gateway_config.endpoints[idx("h2c-disabled-bad@http")];
        assert_eq!(ep_conflict.static_status, Some(503));
        assert!(ep_conflict.backends.is_empty());
    }

    #[test]
    fn remote_http_transport_rejects_local_file_root_cas_and_certificates() {
        let http_json = r#"{
            "http": {
                "serversTransports": {
                    "bad-ca-file": { "rootCAs": ["/etc/ssl/certs/ca.pem"] },
                    "bad-mtls": {
                        "certificates": [{ "certFile": "/etc/client.crt", "keyFile": "/etc/client.key" }]
                    },
                    "bad-inline": { "rootCAs": ["-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----"] }
                },
                "routers": {
                    "r-ca": { "entryPoints": ["web"], "rule": "Host(`a.example.com`)", "service": "s-ca" },
                    "r-mtls": { "entryPoints": ["web"], "rule": "Host(`b.example.com`)", "service": "s-mtls" },
                    "r-inline": { "entryPoints": ["web"], "rule": "Host(`c.example.com`)", "service": "s-inline" }
                },
                "services": {
                    "s-ca": { "loadBalancer": { "serversTransport": "bad-ca-file", "servers": [{ "url": "https://127.0.0.1:8443" }] } },
                    "s-mtls": { "loadBalancer": { "serversTransport": "bad-mtls", "servers": [{ "url": "https://127.0.0.1:8443" }] } },
                    "s-inline": { "loadBalancer": { "serversTransport": "bad-inline", "servers": [{ "url": "https://127.0.0.1:8443" }] } }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let out =
            translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

        for name in ["r-ca@http", "r-mtls@http", "r-inline@http"] {
            let idx = out
                .route_specs
                .iter()
                .position(|(n, _, _, _)| n == name)
                .unwrap();
            assert_eq!(
                out.gateway_config.endpoints[idx].static_status,
                Some(503),
                "{name} must fail closed with 503"
            );
            assert!(out.gateway_config.endpoints[idx].backends.is_empty());
        }
    }

    #[test]
    fn sticky_cookie_attributes_and_injection_sanitization() {
        let http_json = r#"{
            "http": {
                "routers": {
                    "r-good": { "entryPoints": ["web"], "rule": "Host(`good.example.com`)", "service": "s-good" },
                    "r-inject": { "entryPoints": ["web"], "rule": "Host(`inj.example.com`)", "service": "s-inject" }
                },
                "services": {
                    "s-good": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:1" }, { "url": "http://127.0.0.1:2" }],
                            "sticky": {
                                "cookie": {
                                    "name": "affinity",
                                    "secure": false,
                                    "httpOnly": true,
                                    "sameSite": "NONE",
                                    "maxAge": 3600,
                                    "path": "/app",
                                    "domain": "sticky.example.com"
                                }
                            }
                        }
                    },
                    "s-inject": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:1" }, { "url": "http://127.0.0.1:2" }],
                            "sticky": {
                                "cookie": {
                                    "name": "bad;name",
                                    "sameSite": "strict",
                                    "path": "/app; Evil=1\r\nX-Inject: yes",
                                    "domain": "evil.com; HttpOnly=false"
                                }
                            }
                        }
                    }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let out =
            translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

        let good_idx = out
            .route_specs
            .iter()
            .position(|(n, _, _, _)| n == "r-good@http")
            .unwrap();
        let good_sc = out.pangolin_extras[good_idx]
            .as_ref()
            .unwrap()
            .sticky_cookie
            .as_ref()
            .unwrap();
        let good_hdr = good_sc
            .build_set_cookie_for_index(0)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(good_hdr.starts_with("affinity="));
        assert!(good_hdr.contains("; Path=/app"));
        assert!(good_hdr.contains("; Domain=sticky.example.com"));
        assert!(good_hdr.contains("; Max-Age=3600"));
        assert!(good_hdr.contains("; HttpOnly"));
        assert!(
            good_hdr.contains("; Secure"),
            "SameSite=None must auto-enable Secure: {good_hdr}"
        );
        assert!(good_hdr.contains("; SameSite=None"));

        let inj_idx = out
            .route_specs
            .iter()
            .position(|(n, _, _, _)| n == "r-inject@http")
            .unwrap();
        let inj_sc = out.pangolin_extras[inj_idx]
            .as_ref()
            .unwrap()
            .sticky_cookie
            .as_ref()
            .unwrap();
        let inj_hdr = inj_sc
            .build_set_cookie_for_index(0)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(inj_hdr.starts_with("p_sticky="));
        assert!(inj_hdr.contains("; Path=/"));
        assert!(!inj_hdr.contains("Evil"));
        assert!(!inj_hdr.contains("Domain="));
        assert!(inj_hdr.contains("; SameSite=Strict"));
    }

    #[test]
    fn weighted_and_failover_cycle_guards_and_exact_weights() {
        let http_json = r#"{
            "http": {
                "routers": {
                    "r-weighted": { "entryPoints": ["web"], "rule": "Host(`w.example.com`)", "service": "w-svc" },
                    "r-w-cycle": { "entryPoints": ["web"], "rule": "Host(`wc.example.com`)", "service": "wc-a" },
                    "r-f-cycle": { "entryPoints": ["web"], "rule": "Host(`fc.example.com`)", "service": "fc-a" }
                },
                "services": {
                    "child-a": {
                        "loadBalancer": {
                            "servers": [
                                { "url": "http://127.0.0.1:1001" },
                                { "url": "http://127.0.0.1:1002" }
                            ]
                        }
                    },
                    "child-b": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:1003" }]
                        }
                    },
                    "child-zero": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:1004" }]
                        }
                    },
                    "w-svc": {
                        "weighted": {
                            "services": [
                                { "name": "child-a", "weight": 3 },
                                { "name": "child-b", "weight": 1 },
                                { "name": "child-zero", "weight": 0 }
                            ]
                        }
                    },
                    "wc-a": { "weighted": { "services": [{ "name": "wc-b", "weight": 1 }] } },
                    "wc-b": { "weighted": { "services": [{ "name": "wc-a", "weight": 1 }] } },
                    "fc-a": { "failover": { "service": "fc-b", "fallback": "child-b" } },
                    "fc-b": { "failover": { "service": "fc-a", "fallback": "child-b" } }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let out =
            translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

        let idx = |name: &str| {
            out.route_specs
                .iter()
                .position(|(n, _, _, _)| n == name)
                .unwrap()
        };
        let ep_w = &out.gateway_config.endpoints[idx("r-weighted@http")];
        assert_eq!(ep_w.static_status, None);
        let hosts = &ep_w.backends[0].hosts;
        assert_eq!(hosts.len(), 3, "zero-weight child must be excluded");
        // child-a has 2 servers and total weight 3 -> each gets weight 3; child-b has 1 server and weight 1 -> gets weight 2!
        // Total child-a = 6, child-b = 2 => exact 3:1 ratio!
        let w_a1 = hosts
            .iter()
            .find(|h| h.url() == "http://127.0.0.1:1001")
            .unwrap()
            .weight();
        let w_a2 = hosts
            .iter()
            .find(|h| h.url() == "http://127.0.0.1:1002")
            .unwrap()
            .weight();
        let w_b1 = hosts
            .iter()
            .find(|h| h.url() == "http://127.0.0.1:1003")
            .unwrap()
            .weight();
        assert_eq!(w_a1, w_a2);
        assert_eq!(w_a1 + w_a2, w_b1 * 3);

        assert_eq!(
            out.gateway_config.endpoints[idx("r-w-cycle@http")].static_status,
            Some(503)
        );
        assert_eq!(
            out.gateway_config.endpoints[idx("r-f-cycle@http")].static_status,
            Some(503)
        );
    }

    #[test]
    fn preserve_path_keeps_valid_base_path_and_strips_when_false() {
        let http_json = r#"{
            "http": {
                "routers": {
                    "r-keep": { "entryPoints": ["web"], "rule": "Host(`keep.example.com`)", "service": "s-keep" },
                    "r-strip": { "entryPoints": ["web"], "rule": "Host(`strip.example.com`)", "service": "s-strip" },
                    "r-trav": { "entryPoints": ["web"], "rule": "Host(`trav.example.com`)", "service": "s-trav" }
                },
                "services": {
                    "s-keep": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080/base/v1/", "preservePath": true }]
                        }
                    },
                    "s-strip": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080/base/v1" }]
                        }
                    },
                    "s-trav": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080/base/../secret", "preservePath": true }]
                        }
                    }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let out =
            translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

        let idx = |name: &str| {
            out.route_specs
                .iter()
                .position(|(n, _, _, _)| n == name)
                .unwrap()
        };
        assert_eq!(
            out.gateway_config.endpoints[idx("r-keep@http")].backends[0].hosts[0].url(),
            "http://127.0.0.1:8080/base/v1"
        );
        assert_eq!(
            out.gateway_config.endpoints[idx("r-strip@http")].backends[0].hosts[0].url(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            out.gateway_config.endpoints[idx("r-trav@http")].static_status,
            Some(503)
        );
    }

    #[test]
    fn weighted_rejects_incompatible_child_tls_and_disable_http2() {
        let http_json = r#"{
            "http": {
                "serversTransports": {
                    "t-strict": { "insecureSkipVerify": false, "serverName": "a.internal" },
                    "t-insecure": { "insecureSkipVerify": true },
                    "t-h1": { "disableHTTP2": true }
                },
                "routers": {
                    "r-mixed-tls": { "entryPoints": ["web"], "rule": "Host(`mtls.example.com`)", "service": "w-mixed-tls" },
                    "r-mixed-h1": { "entryPoints": ["web"], "rule": "Host(`mh1.example.com`)", "service": "w-mixed-h1" },
                    "r-mixed-host": { "entryPoints": ["web"], "rule": "Host(`mhost.example.com`)", "service": "w-mixed-host" }
                },
                "services": {
                    "s-strict": {
                        "loadBalancer": {
                            "serversTransport": "t-strict",
                            "servers": [{ "url": "https://127.0.0.1:8443" }]
                        }
                    },
                    "s-insecure": {
                        "loadBalancer": {
                            "serversTransport": "t-insecure",
                            "servers": [{ "url": "https://127.0.0.1:8444" }]
                        }
                    },
                    "s-h1": {
                        "loadBalancer": {
                            "serversTransport": "t-h1",
                            "servers": [{ "url": "http://127.0.0.1:8081" }]
                        }
                    },
                    "s-auto": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8082" }]
                        }
                    },
                    "s-no-pass-host": {
                        "loadBalancer": {
                            "passHostHeader": false,
                            "servers": [{ "url": "http://127.0.0.1:8083" }]
                        }
                    },
                    "w-mixed-tls": {
                        "weighted": {
                            "services": [
                                { "name": "s-strict", "weight": 1 },
                                { "name": "s-insecure", "weight": 1 }
                            ]
                        }
                    },
                    "w-mixed-h1": {
                        "weighted": {
                            "services": [
                                { "name": "s-h1", "weight": 1 },
                                { "name": "s-auto", "weight": 1 }
                            ]
                        }
                    },
                    "w-mixed-host": {
                        "weighted": {
                            "services": [
                                { "name": "s-auto", "weight": 1 },
                                { "name": "s-no-pass-host", "weight": 1 }
                            ]
                        }
                    }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let out =
            translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

        for name in ["r-mixed-tls@http", "r-mixed-h1@http", "r-mixed-host@http"] {
            let idx = out
                .route_specs
                .iter()
                .position(|(n, _, _, _)| n == name)
                .unwrap();
            assert_eq!(
                out.gateway_config.endpoints[idx].static_status,
                Some(503),
                "{name} must fail closed with 503 on incompatible child policies"
            );
            assert!(out.gateway_config.endpoints[idx].backends.is_empty());
        }
    }

    #[test]
    fn health_check_headers_deduplicates_validates_host_and_preserves_https_probe_tls() {
        let http_json = r#"{
            "http": {
                "serversTransports": {
                    "hc-tls": {
                        "insecureSkipVerify": false,
                        "serverName": "probe.internal"
                    }
                },
                "routers": {
                    "r-hc": { "entryPoints": ["web"], "rule": "Host(`hc.example.com`)", "service": "s-hc" },
                    "r-bad-host": { "entryPoints": ["web"], "rule": "Host(`bh.example.com`)", "service": "s-bad-host" }
                },
                "services": {
                    "s-hc": {
                        "loadBalancer": {
                            "serversTransport": "hc-tls",
                            "servers": [{ "url": "http://127.0.0.1:8080" }],
                            "healthCheck": {
                                "path": "/health",
                                "scheme": "https",
                                "port": 8443,
                                "headers": {
                                    "Host": "first.example.com",
                                    "host": "second.example.com",
                                    "X-Check": "ok"
                                }
                            }
                        }
                    },
                    "s-bad-host": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080" }],
                            "healthCheck": {
                                "path": "/health",
                                "headers": {
                                    "Host": "bad host/with/path"
                                }
                            }
                        }
                    }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let out =
            translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

        let idx = |name: &str| {
            out.route_specs
                .iter()
                .position(|(n, _, _, _)| n == name)
                .unwrap()
        };

        let b_hc = &out.gateway_config.endpoints[idx("r-hc@http")].backends[0];
        let hc = b_hc.health_check.as_ref().unwrap();
        // Case-insensitive Host keys must be normalized/deduplicated into a single "host" entry
        let host_entries: Vec<_> = hc
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
            .collect();
        assert_eq!(host_entries.len(), 1);
        assert_eq!(host_entries[0].0, "host");
        assert_eq!(hc.headers.get("x-check").map(String::as_str), Some("ok"));
        // http:// backend with https healthCheck.scheme must retain serversTransport TLS config
        let tls = b_hc
            .tls
            .as_ref()
            .expect("HTTPS healthCheck must preserve backend TLS config");
        assert_eq!(tls.server_name.as_deref(), Some("probe.internal"));
        assert!(!tls.insecure_skip_verify);

        let b_bad = &out.gateway_config.endpoints[idx("r-bad-host@http")].backends[0];
        let hc_bad = b_bad.health_check.as_ref().unwrap();
        assert!(
            !hc_bad
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("host")),
            "invalid Host value in healthCheck.headers must be rejected"
        );
    }

    #[test]
    fn unmatched_entrypoints_fail_closed_redirect_default_port_and_chained_rate_limit() {
        let file_yaml = r#"
tls:
  options:
    bad-curves:
      curvePreferences:
        - "NotARealCurve"
http:
  middlewares:
    file-strict-rl:
      rateLimit:
        average: 10
        burst: 20
        period: "1s"
    file-default-burst-rl:
      rateLimit:
        average: 10
        period: "1s"
    redir-443:
      redirectScheme:
        scheme: "https"
        port: "443"
        permanent: true
"#;
        let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(file_yaml).unwrap();
        let http_json = r#"{
            "http": {
                "middlewares": {
                    "remote-loose-rl": {
                        "rateLimit": { "average": 10000, "burst": 20000, "period": "1s" }
                    },
                    "remote-huge-burst-rl": {
                        "rateLimit": { "average": 10, "burst": 1000000, "period": "1s" }
                    },
                    "remote-hijack-rl": {
                        "rateLimit": {
                            "average": 9,
                            "burst": 1000000,
                            "period": "1s",
                            "sourceCriterion": { "requestHeaderName": "X-Bypass" }
                        }
                    },
                    "overflow-rl": {
                        "rateLimit": { "average": 1e308, "period": "1ns" }
                    }
                },
                "routers": {
                    "internal-only": {
                        "entryPoints": ["traefik", "metrics"],
                        "rule": "Host(`internal.example.com`)",
                        "service": "app-svc"
                    },
                    "case-ep": {
                        "entryPoints": ["WEB"],
                        "rule": "Host(`case.example.com`)",
                        "service": "app-svc"
                    },
                    "https-redir-443": {
                        "entryPoints": ["websecure"],
                        "rule": "Host(`redir443.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["redir-443@file"],
                        "tls": {}
                    },
                    "http-redir-with-svc": {
                        "entryPoints": ["web"],
                        "rule": "Host(`behind-proxy.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["redir-443@file"]
                    },
                    "rl-chained": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["file-strict-rl@file", "remote-loose-rl"]
                    },
                    "rl-default-burst": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl-defburst.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["file-default-burst-rl@file", "remote-huge-burst-rl"]
                    },
                    "rl-hijack-after": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl-hijack-after.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["file-strict-rl@file", "remote-hijack-rl"]
                    },
                    "rl-hijack-before": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl-hijack-before.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["remote-hijack-rl", "file-strict-rl@file"]
                    },
                    "rl-overflow": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl-overflow.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["overflow-rl"]
                    },
                    "bad-tls-curves": {
                        "entryPoints": ["websecure"],
                        "rule": "Host(`badcurves.example.com`)",
                        "service": "app-svc",
                        "tls": { "options": "bad-curves@file" }
                    }
                },
                "services": {
                    "app-svc": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080" }]
                        }
                    }
                }
            }
        }"#;
        let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
        let out = translate_pangolin_configs(&file_cfg, &http_cfg, &test_opts());

        // 1. Unmatched entryPoints ["traefik", "metrics"] MUST NOT bind publicly and MUST report error
        assert!(
            !out.route_specs
                .iter()
                .any(|(n, _, _, _)| n == "internal-only@http"),
            "router targeting non-public entryPoints must not be exposed on public listeners"
        );
        let internal_api = out
            .api_snapshot
            .http_routers
            .get("internal-only@http")
            .expect("internal router should appear in Traefik API snapshot with error");
        assert_eq!(internal_api.status, "disabled");
        assert!(!internal_api.error.is_empty());

        // 2. Case-insensitive entryPoint ("WEB") binds to HTTP listener
        let case_spec = out
            .route_specs
            .iter()
            .find(|(n, _, _, _)| n == "case-ep@http")
            .expect("case-insensitive WEB entrypoint must bind");
        assert_eq!(case_spec.3, Some(ListenerProtocol::Http));

        // 3. redirectScheme { scheme: "https", port: "443" } preserves explicit port 443 AND
        //    retains resolvable backends so runtime `is_scheme_only_self_redirect` passes through
        //    on default port 443 while still redirecting `:8443` -> `:443`.
        let idx = |name: &str| {
            out.route_specs
                .iter()
                .position(|(n, _, _, _)| n == name)
                .unwrap()
        };
        let ep_https_443 = &out.gateway_config.endpoints[idx("https-redir-443@http")];
        assert_eq!(
            ep_https_443.redirect.as_ref().and_then(|r| r.port),
            Some(443)
        );
        assert_eq!(ep_https_443.backends.len(), 1);

        // 4. Plain-HTTP redirectScheme router retains resolvable service backends for self-scheme
        //    requests behind TLS-terminating proxies (prevents 508 Loop Detected)
        let ep_http_redir = &out.gateway_config.endpoints[idx("http-redir-with-svc@http")];
        assert_eq!(
            ep_http_redir.redirect.as_ref().and_then(|r| r.port),
            Some(443)
        );
        assert_eq!(ep_http_redir.backends.len(), 1);

        // 5. Remote @http loose rateLimit MUST NOT weaken @file strict rateLimit
        let ep_rl = &out.gateway_config.endpoints[idx("rl-chained@http")];
        let rl = ep_rl.rate_limit.as_ref().expect("rate limit present");
        assert!((rl.per_second - 10.0).abs() < 1e-6);
        assert_eq!(rl.burst, Some(20));

        // 5b. @file with `burst: None` (effective burst 10) must NOT be weakened by @http `burst: 1_000_000`
        let ep_rl_def = &out.gateway_config.endpoints[idx("rl-default-burst@http")];
        let rl_def = ep_rl_def.rate_limit.as_ref().expect("rate limit present");
        assert!((rl_def.per_second - 10.0).abs() < 1e-6);
        assert_eq!(rl_def.burst, Some(10));

        // 5c. Remote @http with lower average + huge burst + spoofable header MUST NOT weaken burst
        //     OR hijack @file's IP keying strategy (in either middleware ordering)
        for name in ["rl-hijack-after@http", "rl-hijack-before@http"] {
            let ep_hj = &out.gateway_config.endpoints[idx(name)];
            let rl_hj = ep_hj.rate_limit.as_ref().expect("rate limit present");
            assert!(
                (rl_hj.per_second - 9.0).abs() < 1e-6,
                "{name}: rate clamped"
            );
            assert_eq!(
                rl_hj.burst,
                Some(20),
                "{name}: burst must stay clamped to @file's 20"
            );
            assert_eq!(
                rl_hj.strategy,
                RateLimitStrategy::Ip,
                "{name}: remote @http must not hijack @file per-IP strategy to Header"
            );
            assert!(rl_hj.header.is_none());
        }

        // 6. Overflowing rateLimit average/period fails closed with 500
        let ep_ov = &out.gateway_config.endpoints[idx("rl-overflow@http")];
        assert_eq!(ep_ov.static_status, Some(500));

        // 7. Unsupported curvePreferences in tls.options fails closed
        let curve_entry = out
            .host_tls_entries
            .iter()
            .find(|e| e.host == "badcurves.example.com")
            .expect("per-host TLS entry for badcurves.example.com");
        assert!(curve_entry.options.fail_closed);
    }
}
