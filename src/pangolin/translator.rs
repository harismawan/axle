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
use crate::middleware::badger::{BadgerConfig, CompiledBadger};
use crate::middleware::crowdsec::CompiledCrowdSec;
use crate::pangolin::regex::SimpleRegex;
use crate::pangolin::rule::TraefikRule;
use crate::pangolin::traefik_types::{
    strip_provider_suffix, TraefikDynamicConfig, TraefikHttpConfig, TraefikHttpMiddleware,
    TraefikHttpServersTransport, TraefikHttpService, TraefikTcpServersTransport, TraefikTlsOption,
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
    ) -> Option<&'a TraefikTlsOption> {
        let lookup = |scope: ProviderScope, n: &str| match scope {
            ProviderScope::File => self.file.tls.as_ref().and_then(|t| t.options.get(n)),
            ProviderScope::Http => self.http.tls.as_ref().and_then(|t| t.options.get(n)),
        };
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => return lookup(target, n),
            ProviderRef::Unqualified(n) => n,
        };
        lookup(owner, name).or_else(|| lookup(Self::other_scope(owner), name))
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
                    if chain.middlewares.is_empty() {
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
                if let Some(opt_name) = tls.options.as_deref() {
                    if let Some(req) =
                        collect_mtls_hosts(opt_name, scope, tls, &rule, &reg, &mut mtls_host_map)
                    {
                        require_client_cert = req;
                    }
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
                let (router_flattened, _) =
                    reg.flatten_middlewares(&remaining_router_mws, scope, 0);
                for (m, s) in router_flattened {
                    flat_mws.push((m, s, false));
                }

                let mut crowdsecs: Vec<Arc<CompiledCrowdSec>> = Vec::new();
                let mut crowdsec_failed = false;
                let mut badger: Option<Arc<CompiledBadger>> = None;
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
                    match reg.resolve_crowdsec(mw_ref, *mw_owner) {
                        CrowdSecResolution::Compiled(cs) => {
                            if !crowdsecs.iter().any(|existing| Arc::ptr_eq(existing, &cs)) {
                                crowdsecs.push(cs);
                            }
                            continue;
                        }
                        CrowdSecResolution::Disabled => {
                            continue;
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
                            continue;
                        }
                        CrowdSecResolution::NotCrowdSec => {}
                    }

                    match reg.resolve_badger(mw_ref, *mw_owner) {
                        BadgerResolution::Compiled(cb) => {
                            badger = Some(cb);
                            continue;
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
                            continue;
                        }
                        BadgerResolution::NotBadger => {}
                    }

                    let Some((mw, _)) = reg.resolve_middleware(mw_ref, *mw_owner) else {
                        if *is_injected {
                            warn!(
                                router = %router_name,
                                provider = scope.tag(),
                                middleware = %mw_ref,
                                "CLI-injected entrypoint middleware could not be resolved; failing closed with 500"
                            );
                            injected_mw_failed = true;
                        }
                        continue;
                    };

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
                                "middleware uses unrecognized Traefik plugin key(s) (expected 'badger' or 'crowdsec')"
                            );
                            if *is_injected {
                                injected_mw_failed = true;
                                continue;
                            }
                        }
                    }

                    let has_recognized_feature = mw.redirect_scheme.is_some()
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
                        let scheme = if rs.scheme.is_empty() {
                            "https".to_string()
                        } else {
                            rs.scheme.clone()
                        };
                        let port = rs.port.as_deref().and_then(|p| p.parse::<u16>().ok());
                        let is_noop_same_scheme_redirect = port.is_none()
                            && ((effective_proto == Some(ListenerProtocol::Https)
                                && scheme.eq_ignore_ascii_case("https"))
                                || (effective_proto == Some(ListenerProtocol::Http)
                                    && scheme.eq_ignore_ascii_case("http")));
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
                            if v.is_empty() {
                                remove_case_insensitive(&mut req_headers, k);
                                if !remove_req_headers.iter().any(|x| x.eq_ignore_ascii_case(k)) {
                                    remove_req_headers.push(k.clone());
                                }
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
                            if v.is_empty() {
                                remove_case_insensitive(&mut set_resp_headers, k);
                                if !remove_resp_headers
                                    .iter()
                                    .any(|x| x.eq_ignore_ascii_case(k))
                                {
                                    remove_resp_headers.push(k.clone());
                                }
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
                        if rl.average > 0.0 {
                            rate_limit = Some(RateLimitConfig {
                                disabled: false,
                                per_second: rl.average,
                                burst: rl.burst,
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
                let qualified_name = format!("{}@{}", router_name, scope.tag());
                let synthetic_path = if split_dual {
                    match effective_proto {
                        Some(ListenerProtocol::Http) => {
                            format!("/__pangolin/{qualified_name}__http")
                        }
                        Some(ListenerProtocol::Https) => {
                            format!("/__pangolin/{qualified_name}__https")
                        }
                        None => format!("/__pangolin/{qualified_name}"),
                    }
                } else {
                    format!("/__pangolin/{qualified_name}")
                };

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
                    badger,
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

fn extract_default_tls_options(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
) -> crate::tls::TlsServerOptions {
    let mut out = crate::tls::TlsServerOptions::default();
    for cfg in [file_cfg, http_cfg] {
        let Some(opt) = cfg.tls.as_ref().and_then(|t| t.options.get("default")) else {
            continue;
        };
        if let Some(min_v) = opt.min_version.as_deref() {
            match crate::tls::parse_tls_min_version_is_13(min_v) {
                Ok(is_13) => out.min_tls13 = is_13,
                Err(e) => warn!(error = %e, "ignoring invalid tls.options.default.minVersion"),
            }
        }
        if !opt.curve_preferences.is_empty() {
            out.curve_preferences = opt.curve_preferences.clone();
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
    opt_name: &str,
    owner: ProviderScope,
    tls: &crate::pangolin::traefik_types::TraefikRouterTls,
    rule: &TraefikRule,
    reg: &ScopedRegistry<'_>,
    out: &mut BTreeMap<String, (Vec<String>, bool)>,
) -> Option<bool> {
    let trimmed_opt = opt_name.trim();
    if trimmed_opt.is_empty()
        || trimmed_opt.eq_ignore_ascii_case("default")
        || trimmed_opt
            .split_once('@')
            .is_some_and(|(n, _)| n.eq_ignore_ascii_case("default"))
    {
        return None;
    }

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

    let Some(opt) = reg.resolve_tls_option(trimmed_opt, owner) else {
        warn!(
            option = %trimmed_opt,
            provider = owner.tag(),
            "router references unknown tls.options; failing closed with RejectAllClientCertVerifier"
        );
        for domain in domains {
            merge_mtls_host_entry(out, domain, Vec::new(), true);
        }
        return Some(true);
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
            option = %trimmed_opt,
            client_auth_type = %auth_type,
            "unrecognized mTLS clientAuthType; failing closed"
        );
        for domain in domains {
            merge_mtls_host_entry(out, domain, Vec::new(), true);
        }
        return Some(true);
    };
    if ca.ca_files.is_empty() {
        if require {
            warn!(
                option = %trimmed_opt,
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
        merge_mtls_host_entry(out, domain, ca.ca_files.clone(), require);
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
        .filter(|s| !s.url.trim().is_empty())
        .map(|s| {
            let url = s.url.trim().trim_end_matches('/').to_string();
            plain_host_urls.push(url.clone());
            match s.weight {
                Some(w) if w > 0 => HostEntry::Weighted { url, weight: w },
                _ => HostEntry::Url(url),
            }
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
        (false, Some(explicit_host.to_string()))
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
        let server_name = transport.and_then(|t| t.server_name.clone());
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
        CompiledStickyCookie::compile(
            c.name
                .clone()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "p_sticky".to_string()),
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
            .badger
            .as_ref()
            .unwrap();
        let app_badger = out.pangolin_extras[app_idx]
            .as_ref()
            .unwrap()
            .badger
            .as_ref()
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
