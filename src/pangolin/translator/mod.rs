//! Translates Traefik dynamic configurations from BOTH `@file` (`dynamic_config.yml` /
//! synthesized dashboard routes) and `@http` (polled Pangolin `/api/v1/traefik-config`) while
//! strictly preserving provider namespaces so `@file` and `@http` middlewares (most critically
//! `badger@file` with `disableForwardAuth: true` vs `badger@http` with forward auth enabled),
//! routers, services, transports, and TLS options NEVER collide.

mod l4;
mod registry;
mod services;
mod tls;

pub(crate) use l4::resolve_l4_entrypoint_port;
use l4::*;
use registry::*;
use services::*;
use tls::*;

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
use crate::middleware::badger::{BadgerConfig, CompiledBadger};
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
use crate::util::canonicalize_ip_net;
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
                        PluginResolution::Compiled(cs) => {
                            if !crowdsecs.iter().any(|existing| Arc::ptr_eq(existing, &cs)) {
                                crowdsecs.push(cs);
                            }
                            handled_plugin = true;
                        }
                        PluginResolution::Disabled => {
                            handled_plugin = true;
                        }
                        PluginResolution::Failed(err) => {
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
                        PluginResolution::NotPlugin => {}
                    }

                    match reg.resolve_geoblock(mw_ref, *mw_owner) {
                        PluginResolution::Compiled(gb) => {
                            if !geoblocks.iter().any(|existing| Arc::ptr_eq(existing, &gb)) {
                                geoblocks.push(gb);
                            }
                            handled_plugin = true;
                        }
                        PluginResolution::Disabled => {
                            handled_plugin = true;
                        }
                        PluginResolution::Failed(err) => {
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
                        PluginResolution::NotPlugin => {}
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

    #[test]
    fn default_tls_options_validates_curve_preferences_and_client_auth_fail_closed() {
        let opts = test_opts();

        // Unsupported curvePreferences on tls.options.default must fail closed
        let file_bad_curves: TraefikDynamicConfig = serde_saphyr::from_str(
            r#"
tls:
  options:
    default:
      curvePreferences:
        - CurveP999Unsupported
"#,
        )
        .unwrap();
        let out_curves =
            translate_pangolin_configs(&file_bad_curves, &TraefikDynamicConfig::default(), &opts);
        assert!(
            out_curves.default_tls_options.fail_closed,
            "tls.options.default with unsupported curvePreferences must fail closed"
        );

        // RequireAndVerifyClientCert without caFiles on tls.options.default must fail closed
        let file_empty_ca: TraefikDynamicConfig = serde_saphyr::from_str(
            r#"
tls:
  options:
    default:
      clientAuth:
        clientAuthType: RequireAndVerifyClientCert
        caFiles: []
"#,
        )
        .unwrap();
        let out_ca =
            translate_pangolin_configs(&file_empty_ca, &TraefikDynamicConfig::default(), &opts);
        assert!(
            out_ca.default_tls_options.fail_closed,
            "tls.options.default with RequireAndVerifyClientCert and empty caFiles must fail closed"
        );
    }

    #[test]
    fn remote_http_udp_router_cannot_overwrite_file_udp_port() {
        let mut opts = test_opts();
        opts.udp_entrypoints.insert("wg".to_string(), 51820);

        let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(
            r#"
udp:
  routers:
    local-wg:
      entryPoints: [wg]
      service: local-wg-svc
  services:
    local-wg-svc:
      loadBalancer:
        servers:
          - address: "10.0.0.10:51820"
"#,
        )
        .unwrap();
        let http_cfg: TraefikDynamicConfig = serde_saphyr::from_str(
            r#"
udp:
  routers:
    remote-wg:
      entryPoints: [wg]
      service: remote-wg-svc
  services:
    remote-wg-svc:
      loadBalancer:
        servers:
          - address: "198.51.100.99:51820"
"#,
        )
        .unwrap();

        let out = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);
        let udp_51820 = out
            .l4_state
            .udp_ports
            .get(&51820)
            .expect("port 51820 UDP listener present");
        assert_eq!(
            udp_51820.servers,
            vec!["10.0.0.10:51820".to_string()],
            "remote @http UDP router must not overwrite @file UDP port"
        );
        assert_eq!(udp_51820.router_name.as_deref(), Some("local-wg@file"));
        assert_eq!(
            out.api_snapshot.udp_routers["remote-wg@http"].error,
            vec!["UDP port 51820 is already owned by @file".to_string()],
            "rejected @http UDP router should only report the @file ownership error"
        );
    }
}
