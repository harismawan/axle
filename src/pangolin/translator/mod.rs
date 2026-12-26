//! Translates Traefik dynamic configurations from BOTH `@file` (`dynamic_config.yml` /
//! synthesized dashboard routes) and `@http` (polled Pangolin `/api/v1/traefik-config`) while
//! strictly preserving provider namespaces so `@file` and `@http` middlewares (most critically
//! `badger@file` with `disableForwardAuth: true` vs `badger@http` with forward auth enabled),
//! routers, services, transports, and TLS options NEVER collide.

mod http_middlewares;
mod l4;
mod registry;
mod routers;
mod services;
mod shared;
mod tls;

#[cfg(test)]
mod tests;

use http_middlewares::{
    compile_default_badger, is_forbidden_pangolin_header, precompile_badgers, precompile_crowdsecs,
    precompile_geoblocks, precompile_in_flights,
};
pub(crate) use l4::resolve_l4_entrypoint_port;
use l4::*;
use registry::*;
use routers::{translate_http_routers, HttpRouterTranslateAcc};
use shared::*;
use tls::*;

use crate::acme::manager::{DesiredCertOrder, FileTlsCertRef};
use crate::config::compiled::{
    CompiledPangolinEndpoint, CompiledPathOp, CompiledRedirectRegex, CompiledStickyCookie,
    CookieSameSite, PrecompiledParts, StaticHeaders,
};
use crate::config::{
    BackendConfig, BackendTlsConfig, CircuitBreakerConfig, CompressionConfig, CorsConfig,
    EndpointConfig, GatewayConfig, HealthCheckConfig, HostEntry, LbStrategy, ListenerProtocol,
    MirrorConfig, OutputEncoding, PathType, RateLimitConfig, RateLimitStrategy, RedirectConfig,
    ServerConfig,
};
use crate::middleware::badger::{BadgerConfig, CompiledBadger};
use crate::middleware::compression::CompiledCompression;
use crate::middleware::cors::CompiledCors;
use crate::middleware::crowdsec::CompiledCrowdSec;
use crate::middleware::geoblock::CompiledGeoBlock;
use crate::middleware::traefik_http::basic_auth::CompiledBasicAuth;
use crate::middleware::traefik_http::digest_auth::CompiledDigestAuth;
use crate::middleware::traefik_http::errors::CompiledErrors;
use crate::middleware::traefik_http::forward_auth::CompiledForwardAuth;
use crate::middleware::traefik_http::in_flight::{CompiledInFlightReq, InFlightCounts};
use crate::middleware::traefik_http::ip_allow_list::CompiledIpAllowList;
use crate::middleware::traefik_http::secure_headers::{CompiledSecureHeaders, SecureHeadersSpec};
use crate::middleware::traefik_http::{
    parse_safe_header_name, parse_traefik_duration, CompiledIpStrategy, CompiledPassTlsClientCert,
};
use crate::net::client_identity::{ClientIdentities, ClientIdentity, IdentityError};
use crate::pangolin::regex::{RegexReplacer, SimpleRegex};
use crate::pangolin::rule::{DomainSet, RuleSyntax, TraefikRule};
use crate::pangolin::tcp_rule::TraefikTcpRule;
use crate::pangolin::traefik_types::{
    strip_provider_suffix, TraefikCircuitBreaker, TraefikDynamicConfig, TraefikHealthCheck,
    TraefikHttpConfig, TraefikHttpLoadBalancer, TraefikHttpMiddleware, TraefikHttpServersTransport,
    TraefikHttpService, TraefikHttpSticky, TraefikTcpMiddleware, TraefikTcpServersTransport,
    TraefikTlsDomain, TraefikTlsOption,
};
use crate::proxy::l4::proxy_protocol::ProxyProtocolOutVersion;
use crate::proxy::l4::tcp::{
    CompiledTcpMiddleware, TcpInFlightCounts, TcpInFlightLimiter, TcpRoute, TcpTargetSet,
    TcpTlsMode,
};
use crate::proxy::l4::udp::UdpTargetSet;
use crate::proxy::l4::L4DesiredState;
use crate::tls::TcpRouteTlsAuth;
use crate::util::canonicalize_ip_net;
use crate::util::IpSet;
use ipnet::IpNet;
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Weak};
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

/// Shorten a configured value for a log line or error that is repeated for every router.
fn clip(s: &str, max: usize) -> &str {
    &s[..s.floor_char_boundary(max)]
}

/// Shared with the API snapshot, which drops errors the translator already reported.
pub(crate) fn missing_service_error(service: &str) -> String {
    format!("the service \"{}\" does not exist", clip(service, 128))
}

/// The first few keys, shortened: see [`clip`].
fn abbreviate_keys<S: AsRef<str>>(keys: impl IntoIterator<Item = S>) -> Vec<String> {
    let mut keys: Vec<S> = keys.into_iter().collect();
    keys.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
    keys.iter()
        .take(16)
        .map(|k| clip(k.as_ref(), 64).to_string())
        .collect()
}

/// Limits the log lines about one router's middlewares. A router can repeat a broken reference any
/// number of times, directly or through a shared chain, so repeats are not logged.
#[derive(Default)]
struct ProblemLog {
    /// Distinct `(reference, kind)` problems seen so far.
    seen: std::collections::HashSet<(String, &'static str)>,
}

impl ProblemLog {
    /// Distinct middleware problems logged for each router and protocol.
    const MAX_LOGGED: usize = 8;

    /// Record a problem and tell whether to log it.
    fn should_log(&mut self, mw_ref: &str, kind: &'static str) -> bool {
        self.seen.insert((clip(mw_ref, 128).to_string(), kind))
            && self.seen.len() <= Self::MAX_LOGGED
    }

    /// Log how many problems were left out.
    fn finish(&self, router_name: &str, scope: ProviderScope) {
        let not_shown = self.seen.len().saturating_sub(Self::MAX_LOGGED);
        if not_shown > 0 {
            warn!(
                router = %clip(router_name, 256),
                provider = scope.tag(),
                not_shown,
                "router has more middleware problems than are logged"
            );
        }
    }
}

#[derive(Clone)]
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
    /// Static `core.defaultRuleSyntax` applied to routers without an explicit `ruleSyntax`.
    pub default_rule_syntax: RuleSyntax,
}

impl std::fmt::Debug for TranslatorOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let api_base_url = crate::config::redact_configured_url(&self.api_base_url);
        f.debug_struct("TranslatorOptions")
            .field("api_base_url", &api_base_url)
            .field("http_entrypoint", &self.http_entrypoint)
            .field("https_entrypoint", &self.https_entrypoint)
            .finish_non_exhaustive()
    }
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
    pub mtls_hosts: Vec<(String, Arc<[String]>, bool)>,
    pub host_tls_entries: Vec<crate::tls::PerHostTlsEntry>,
    pub default_tls_options: crate::tls::TlsServerOptions,
    pub file_tls_certs: Vec<FileTlsCertRef>,
    /// Local client CA files of every `tls.options` entry in use, by HTTP or TCP routers.
    pub client_ca_files: BTreeSet<String>,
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
            rule_syntax: None,
            observability: None,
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
            rule_syntax: None,
            observability: None,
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
            rule_syntax: None,
            observability: None,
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
            ..Default::default()
        },
    );
    tcp_transports.insert(
        "pp-transport-v2".to_string(),
        TraefikTcpServersTransport {
            proxy_protocol: Some(TraefikProxyProtocol { version: 2 }),
            ..Default::default()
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
    let kept = KeptState::default();
    translate_pangolin_configs_with_state(
        file_cfg,
        http_cfg,
        opts,
        prev_crowdsecs,
        prev_geoblocks,
        &kept,
    )
}

/// What one translation leaves for the next.
#[derive(Default)]
pub struct KeptState {
    pub(crate) identities: ClientIdentities,
    http_in_flight: KeptCounts<InFlightCounts>,
    tcp_in_flight: KeptCounts<TcpInFlightCounts>,
}

impl KeptState {
    /// Forget what is not needed any more now that `file_cfg` is in use. Translations that were given
    /// up must not get here, because the running configuration still needs what they do not mention.
    pub fn retain_for(&self, file_cfg: &TraefikDynamicConfig) {
        let http_transports = file_cfg.http.iter().flat_map(|http| {
            let transports = http.servers_transports.values();
            transports.flat_map(|transport| &transport.certificates)
        });
        let tcp_transports = file_cfg.tcp.iter().flat_map(|tcp| {
            let transports = tcp.servers_transports.values();
            let tls = transports.filter_map(|transport| transport.tls.as_ref());
            tls.flat_map(|tls| &tls.certificates)
        });
        let named = http_transports
            .chain(tcp_transports)
            .map(|pair| (pair.cert_file.trim(), pair.key_file.trim()));
        self.identities.retain(&named.collect());
        self.http_in_flight.drop_unused();
        self.tcp_in_flight.drop_unused();
    }
}

/// Counts of open connections and requests by provider and middleware name, for as long as a
/// configuration or something that is counted uses them.
struct KeptCounts<T>(Mutex<HashMap<CountsKey, Vec<Weak<T>>>>);

type CountsKey = (&'static str, String);

impl<T> Default for KeptCounts<T> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<T> KeptCounts<T> {
    /// The counts of a middleware so far if they are `same` as the `new` ones, apart from the numbers.
    fn take_over(
        &self,
        scope: ProviderScope,
        name: &str,
        new: T,
        same: impl Fn(&T, &T) -> bool,
    ) -> Arc<T> {
        let mut kept = self.0.lock();
        let of_name = kept.entry((scope.tag(), name.to_string())).or_default();
        if let Some(counts) = of_name
            .iter()
            .filter_map(Weak::upgrade)
            .find(|counts| same(counts, &new))
        {
            return counts;
        }
        let new = Arc::new(new);
        of_name.push(Arc::downgrade(&new));
        new
    }

    fn drop_unused(&self) {
        self.0.lock().retain(|_, of_name| {
            of_name.retain(|counts| counts.strong_count() > 0);
            !of_name.is_empty()
        });
    }
}

/// Same as `translate_pangolin_configs_with_caches`, with the state of earlier translations. Reads
/// local files.
pub fn translate_pangolin_configs_with_state(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    opts: &TranslatorOptions,
    prev_crowdsecs: Option<&CrowdSecStateCache>,
    prev_geoblocks: Option<&GeoBlockStateCache>,
    kept: &KeptState,
) -> TranslatedPangolin {
    let reg = ScopedRegistry::new(
        file_cfg,
        http_cfg,
        opts,
        prev_crowdsecs,
        prev_geoblocks,
        kept,
    );
    let default_tls_options = extract_default_tls_options(file_cfg, http_cfg);
    let mut acc = HttpRouterTranslateAcc::default();
    let file_tls_certs =
        extract_file_tls_certs_and_store_orders(file_cfg, http_cfg, &mut acc.cert_orders);

    translate_http_routers(
        file_cfg,
        http_cfg,
        &reg,
        opts,
        &default_tls_options,
        &mut acc,
    );

    let mut tcp_router_errors: HashMap<String, Vec<String>> = HashMap::new();
    let mut udp_router_errors: HashMap<String, Vec<String>> = HashMap::new();
    let (l4_state, https_tcp_passthrough) = if opts.allow_raw_resources {
        translate_l4_state(
            &reg,
            opts,
            &Arc::new(default_tls_options.clone()),
            &mut acc.cert_orders,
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

    let mtls_hosts: Vec<(String, Arc<[String]>, bool)> = acc
        .mtls_host_map
        .into_iter()
        .map(|(h, (cas, req))| (h, cas, req))
        .collect();
    let host_tls_entries: Vec<crate::tls::PerHostTlsEntry> = acc
        .host_tls_map
        .into_iter()
        .map(|(host, options)| crate::tls::PerHostTlsEntry { host, options })
        .collect();

    // Only limiters that opted into `rateLimit.redis` may use the shared Redis backend.
    let cluster = acc.rate_limit_redis.take().map(|redis| {
        for rl in acc
            .endpoints
            .iter_mut()
            .filter_map(|e| e.rate_limit.as_mut())
        {
            rl.cluster_mode
                .get_or_insert(crate::config::ClusterRateLimitMode::Local);
        }
        let off = crate::config::ClusterToggle { enabled: false };
        crate::config::ClusterConfig {
            enabled: true,
            redis: redis.as_ref().clone(),
            rate_limit: Default::default(),
            cache: crate::config::ClusterCacheConfig {
                enabled: false,
                ..Default::default()
            },
            introspection: off.clone(),
            circuit_breaker: off,
            health: crate::config::ClusterHealthConfig {
                enabled: false,
                ..Default::default()
            },
        }
    });

    let gateway_config = GatewayConfig {
        version: 1,
        name: "axle-pangolin".to_string(),
        server: opts.server.clone(),
        logging: Default::default(),
        metrics: Default::default(),
        tracing: Default::default(),
        cluster,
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
        endpoints: acc.endpoints,
        l4: Default::default(),
        default_endpoint: None,
        host_scopes: None,
    };

    let client_ca_files = reg.shared.client_ca_files(&default_tls_options);
    let compiled_crowdsecs = reg.export_crowdsec_cache();
    let compiled_geoblocks = reg.export_geoblock_cache();
    let middleware_errors = reg.export_middleware_errors();
    let api_snapshot = crate::pangolin::traefik_api::TraefikApiSnapshot::build_with_errors(
        file_cfg,
        http_cfg,
        opts,
        &l4_state,
        crate::pangolin::traefik_api::TraefikTranslationErrors {
            routers: &acc.router_errors,
            middlewares: &middleware_errors,
            tcp_routers: &tcp_router_errors,
            udp_routers: &udp_router_errors,
        },
    );

    TranslatedPangolin {
        gateway_config,
        pangolin_extras: acc.pangolin_extras,
        route_specs: acc.route_specs,
        cert_orders: acc.cert_orders,
        mtls_hosts,
        host_tls_entries,
        default_tls_options,
        file_tls_certs,
        client_ca_files,
        l4_state,
        https_tcp_passthrough,
        compiled_crowdsecs,
        compiled_geoblocks,
        api_snapshot,
    }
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
