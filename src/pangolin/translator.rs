//! Translates Traefik dynamic configurations from BOTH `@file` (`dynamic_config.yml` /
//! synthesized dashboard routes) and `@http` (polled Pangolin `/api/v1/traefik-config`) while
//! strictly preserving provider namespaces so `@file` and `@http` middlewares (most critically
//! `badger@file` with `disableForwardAuth: true` vs `badger@http` with forward auth enabled),
//! routers, services, transports, and TLS options NEVER collide.

use crate::acme::manager::DesiredCertOrder;
use crate::config::compiled::{CompiledPangolinEndpoint, CompiledPathOp, CompiledStickyCookie};
use crate::config::{
    BackendConfig, BackendTlsConfig, EndpointConfig, GatewayConfig, HostEntry, LbStrategy,
    ListenerProtocol, OutputEncoding, PathType, RateLimitConfig, RateLimitStrategy, RedirectConfig,
    ServerConfig,
};
use crate::middleware::badger::{canonicalize_ip_net, BadgerConfig, CompiledBadger};
use crate::middleware::crowdsec::CompiledCrowdSec;
use crate::pangolin::regex::SimpleRegex;
use crate::pangolin::rule::TraefikRule;
use crate::pangolin::tcp_rule::TraefikTcpRule;
use crate::pangolin::traefik_types::{
    strip_provider_suffix, TraefikDynamicConfig, TraefikHttpConfig, TraefikHttpMiddleware,
    TraefikHttpServersTransport, TraefikHttpService, TraefikTcpMiddleware,
    TraefikTcpServersTransport, TraefikTlsDomain, TraefikTlsOption,
};
use crate::proxy::l4::proxy_protocol::ProxyProtocolOutVersion;
use crate::proxy::l4::tcp::{
    CompiledTcpMiddleware, TcpInFlightLimiter, TcpRoute, TcpTargetSet, TcpTlsMode,
};
use crate::proxy::l4::udp::UdpTargetSet;
use crate::proxy::l4::L4DesiredState;
use crate::tls::TcpRouteTlsAuth;
use ipnet::IpNet;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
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
    /// Custom TCP entrypoint name -> port mappings (e.g. `ssh=2222`, `postgres=5432`).
    pub tcp_entrypoints: BTreeMap<String, u16>,
    /// Custom UDP entrypoint name -> port mappings (e.g. `wg=51820`).
    pub udp_entrypoints: BTreeMap<String, u16>,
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
    /// TCP TLS passthrough routes bound to the HTTPS entrypoint (e.g. `websecure` on `:443`),
    /// sorted by priority descending.
    pub https_tcp_passthrough: Vec<TcpRoute>,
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

struct ScopedRegistry<'a> {
    file: &'a TraefikDynamicConfig,
    http: &'a TraefikDynamicConfig,
    file_badgers: HashMap<String, Result<Arc<CompiledBadger>, String>>,
    http_badgers: HashMap<String, Result<Arc<CompiledBadger>, String>>,
    default_http_badger: Result<Arc<CompiledBadger>, String>,
    file_crowdsecs: HashMap<String, Result<Option<Arc<CompiledCrowdSec>>, String>>,
    http_crowdsecs: HashMap<String, Result<Option<Arc<CompiledCrowdSec>>, String>>,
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
        Self {
            file,
            http,
            file_badgers,
            http_badgers,
            default_http_badger,
            file_crowdsecs,
            http_crowdsecs,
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
                    let has_sibling = mw.plugin.is_some()
                        || mw.redirect_scheme.is_some()
                        || mw.redirect_regex.is_some()
                        || mw.headers.is_some()
                        || mw.strip_prefix.is_some()
                        || mw.add_prefix.is_some()
                        || mw.replace_path_regex.is_some()
                        || mw.pass_tls_client_cert.is_some()
                        || mw.rate_limit.is_some();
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
                let mut redirect_cfg: Option<RedirectConfig> = None;
                let mut redirect_regexes: Vec<crate::config::compiled::CompiledRedirectRegex> =
                    Vec::new();
                let mut pass_tls_client_cert = false;
                let mut req_headers: HashMap<String, String> = HashMap::new();
                let mut remove_req_headers: Vec<String> = Vec::new();
                let mut set_resp_headers: HashMap<String, String> = HashMap::new();
                let mut remove_resp_headers: Vec<String> = Vec::new();
                let mut path_ops: Vec<CompiledPathOp> = Vec::new();
                let mut rate_limit: Option<RateLimitConfig> = None;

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

                    let Some((mw, _)) = resolved_mw else {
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

                    let has_recognized_feature = handled_plugin
                        || mw.redirect_scheme.is_some()
                        || mw.redirect_regex.is_some()
                        || mw.headers.is_some()
                        || mw.strip_prefix.is_some()
                        || mw.add_prefix.is_some()
                        || mw.replace_path_regex.is_some()
                        || mw.pass_tls_client_cert.is_some()
                        || mw.rate_limit.is_some();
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

                    if let Some(ap) = &mw.add_prefix {
                        let p = ap.prefix.trim();
                        if !p.is_empty() {
                            path_ops.push(CompiledPathOp::AddPrefix(p.to_string()));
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

                    if mw.pass_tls_client_cert.is_some() {
                        pass_tls_client_cert = true;
                    }

                    if let Some(rl) = &mw.rate_limit {
                        if rl.average.is_finite() && rl.average > 0.0 {
                            rate_limit = Some(RateLimitConfig {
                                disabled: false,
                                per_second: rl.average,
                                burst: rl.burst.filter(|&b| b > 0),
                                strategy: RateLimitStrategy::Ip,
                                header: None,
                                claim: None,
                                overflow_multiplier: 10,
                                cluster_mode: None,
                            });
                        }
                    }
                }

                let host_override = remove_case_insensitive(&mut req_headers, "host");
                let clear_host = remove_req_headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case("host"));

                let clean_service = strip_provider_suffix(&router.service);
                let is_noop_service =
                    router.service.eq_ignore_ascii_case("noop@internal") || clean_service == "noop";

                let (backends, sticky_cookie, static_status) =
                    if badger_failed || crowdsec_failed || injected_mw_failed {
                        redirect_cfg = None;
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
                    pass_tls_client_cert,
                    require_client_cert,
                    redirect_regexes,
                    path_ops,
                    sticky_cookie,
                    noop_service: is_noop_service,
                };

                endpoints.push(ep);
                pangolin_extras.push(Some(extra));
                route_specs.push((qualified_name, rule.clone(), priority, effective_proto));
            }
        }
    }

    let (l4_state, https_tcp_passthrough) = if opts.allow_raw_resources {
        translate_l4_state(file_cfg, http_cfg, &reg, opts, &mut cert_orders)
    } else {
        (L4DesiredState::default(), Vec::new())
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
        https_tcp_passthrough,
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

fn collect_cert_orders_from_domains(
    tls_domains: &[TraefikTlsDomain],
    rule_domains: &[String],
    out: &mut BTreeSet<DesiredCertOrder>,
) {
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
            out.insert(DesiredCertOrder { main, sans });
        }
        return;
    }

    if let Some(first) = rule_domains.first() {
        let sans = rule_domains[1..].to_vec();
        out.insert(DesiredCertOrder {
            main: first.clone(),
            sans,
        });
    }
}

fn collect_cert_orders(
    tls: &crate::pangolin::traefik_types::TraefikRouterTls,
    rule: &TraefikRule,
    out: &mut BTreeSet<DesiredCertOrder>,
) {
    let domains = rule.extract_domains();
    collect_cert_orders_from_domains(&tls.domains, &domains, out);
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
    let rule_domains = rule.extract_domains();
    collect_mtls_hosts_for_domains(explicit_opt, owner, &tls.domains, rule_domains, reg, out)
}

fn collect_mtls_hosts_for_domains(
    explicit_opt: Option<&str>,
    owner: ProviderScope,
    tls_domains: &[TraefikTlsDomain],
    mut domains: Vec<String>,
    reg: &ScopedRegistry<'_>,
    out: &mut BTreeMap<String, (Vec<String>, bool)>,
) -> Option<bool> {
    for d in tls_domains {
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

fn resolve_tcp_route_tls_auth(
    explicit_opt: Option<&str>,
    owner: ProviderScope,
    reg: &ScopedRegistry<'_>,
    router_name: &str,
) -> TcpRouteTlsAuth {
    let trimmed = explicit_opt.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        None => TcpRouteTlsAuth::InheritDefault,
        Some(raw) if raw.eq_ignore_ascii_case("default") => TcpRouteTlsAuth::InheritDefault,
        Some(raw) => {
            let Some((opt, opt_scope)) = reg.resolve_tls_option(raw, owner) else {
                warn!(
                    router = %router_name,
                    option = %raw,
                    provider = owner.tag(),
                    "TCP router references unknown tls.options; failing closed"
                );
                return TcpRouteTlsAuth::FailClosed;
            };
            let Some(ca) = &opt.client_auth else {
                return TcpRouteTlsAuth::NoClientAuth;
            };
            let auth_type = ca.client_auth_type.trim();
            if auth_type.is_empty() || auth_type.eq_ignore_ascii_case("NoClientCert") {
                return TcpRouteTlsAuth::NoClientAuth;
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
                    router = %router_name,
                    option = %raw,
                    client_auth_type = %auth_type,
                    "unrecognized TCP mTLS clientAuthType; failing closed"
                );
                return TcpRouteTlsAuth::FailClosed;
            };
            let validated_cas = match validate_ca_entries_for_scope(&ca.ca_files, opt_scope) {
                Ok(cas) => cas,
                Err(reason) => {
                    warn!(
                        router = %router_name,
                        option = %raw,
                        provider = opt_scope.tag(),
                        reason,
                        "rejecting invalid TCP mTLS caFiles; failing closed"
                    );
                    return TcpRouteTlsAuth::FailClosed;
                }
            };
            if validated_cas.is_empty() {
                if require {
                    warn!(
                        router = %router_name,
                        option = %raw,
                        "TCP mTLS tls.options requires client cert but caFiles is empty; failing closed"
                    );
                    return TcpRouteTlsAuth::FailClosed;
                }
                return TcpRouteTlsAuth::NoClientAuth;
            }
            TcpRouteTlsAuth::ClientAuth {
                ca_entries: validated_cas,
                require,
            }
        }
    }
}

fn translate_l4_state(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    cert_orders: &mut BTreeSet<DesiredCertOrder>,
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
                if router.rule.trim().is_empty() {
                    warn!(
                        router = %router_name,
                        provider = scope.tag(),
                        "skipping Traefik TCP router with empty rule"
                    );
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
                        continue;
                    }
                };
                let Some((svc, svc_scope)) = resolve_tcp_svc(&router.service, scope) else {
                    continue;
                };
                let Some(lb) = svc.load_balancer.as_ref() else {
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
                let tls_auth = if tls_mode == TcpTlsMode::Terminate {
                    resolve_tcp_route_tls_auth(
                        router.tls.as_ref().and_then(|t| t.options.as_deref()),
                        scope,
                        reg,
                        router_name,
                    )
                } else {
                    TcpRouteTlsAuth::InheritDefault
                };
                let priority = router.priority.unwrap_or_else(|| rule.default_priority());
                let qualified_name = format!("{router_name}@{}", scope.tag());
                let compiled_mws = compile_tcp_middlewares(
                    &router.middlewares,
                    scope,
                    reg,
                    router_name,
                    &mut inflight_cache,
                );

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
                                continue;
                            }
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
                        }
                    } else if let Some(port) =
                        resolve_l4_entrypoint_port(ep, "tcp-", &opts.tcp_entrypoints)
                    {
                        if tls_mode == TcpTlsMode::Terminate {
                            bound_terminating_tcp_port = true;
                        }
                        tcp_routes_by_port
                            .entry(port)
                            .or_default()
                            .push(TcpRoute::new(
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
                            ));
                    } else {
                        warn!(
                            router = %router_name,
                            entrypoint = %ep,
                            "ignoring TCP entrypoint without valid port number or --tcp-entrypoint mapping"
                        );
                    }
                }

                if bound_terminating_tcp_port {
                    if let Some(ref tcp_tls) = router.tls {
                        let rule_domains = rule.extract_domains();
                        collect_cert_orders_from_domains(
                            &tcp_tls.domains,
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
                let qualified_name = format!("{router_name}@{}", scope.tag());
                for ep in &router.entry_points {
                    if let Some(port) =
                        resolve_l4_entrypoint_port(ep, "udp-", &opts.udp_entrypoints)
                    {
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
    }
}
