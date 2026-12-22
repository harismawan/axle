//! Traefik v3 read-only REST API (`/api/*`) for Pangolin DMZ ecosystem compatibility
//! (Middleware Manager, Pangolin tooling, Grafana/dashboard integrations).
//!
//! All sensitive configuration values (CrowdSec LAPI keys & key file paths, Badger credentials,
//! `Authorization`/`X-Api-Key`/secret custom headers, URL userinfo credentials, htpasswd hashes,
//! and inline private keys) are redacted when building [`TraefikApiSnapshot`] so secrets can
//! never be exposed via `/api/rawdata` or `/api/http/middlewares`.

mod handlers;
pub(crate) mod sanitize;
mod types;

pub use handlers::handle_traefik_api;
use sanitize::*;
pub use types::*;

use crate::config::redact_url_userinfo;
use crate::middleware::badger::BadgerConfig;
use crate::middleware::crowdsec::CrowdSecConfig;
use crate::pangolin::access_log::format_rfc3339_utc_nanos;
use crate::pangolin::rule::TraefikRule;
use crate::pangolin::traefik_types::{
    strip_provider_suffix, TraefikDynamicConfig, TraefikHttpMiddleware, TraefikHttpRouter,
    TraefikHttpService, TraefikTcpRouter, TraefikTcpService, TraefikUdpRouter, TraefikUdpService,
};
use crate::pangolin::translator::TranslatorOptions;
use crate::proxy::l4::L4DesiredState;
use crate::proxy::l7::{full_body, GatewayState, ProxyBody};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, ALLOW, CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, Response, StatusCode, Uri};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::SystemTime;

const REDACTED: &str = "[REDACTED]";
const DEFAULT_PER_PAGE: usize = 100;
const MAX_PER_PAGE: usize = 1000;

/// Borrowed translation error maps passed to `TraefikApiSnapshot::build_with_errors`.
#[derive(Clone, Copy)]
pub struct TraefikTranslationErrors<'a> {
    pub routers: &'a HashMap<String, Vec<String>>,
    pub middlewares: &'a HashMap<String, Vec<String>>,
    pub tcp_routers: &'a HashMap<String, Vec<String>>,
    pub udp_routers: &'a HashMap<String, Vec<String>>,
}

impl TraefikApiSnapshot {
    /// Build a secret-sanitized Traefik v3 API snapshot from the reconciled `@file` + `@http`
    /// configurations, translator options, active L4 state, and any router translation errors.
    pub fn build(
        file_cfg: &TraefikDynamicConfig,
        http_cfg: &TraefikDynamicConfig,
        opts: &TranslatorOptions,
        l4_state: &L4DesiredState,
        router_errors: &HashMap<String, Vec<String>>,
    ) -> Self {
        let empty = HashMap::new();
        Self::build_with_errors(
            file_cfg,
            http_cfg,
            opts,
            l4_state,
            TraefikTranslationErrors {
                routers: router_errors,
                middlewares: &empty,
                tcp_routers: &empty,
                udp_routers: &empty,
            },
        )
    }

    pub fn build_with_errors(
        file_cfg: &TraefikDynamicConfig,
        http_cfg: &TraefikDynamicConfig,
        opts: &TranslatorOptions,
        l4_state: &L4DesiredState,
        errors: TraefikTranslationErrors<'_>,
    ) -> Self {
        let TraefikTranslationErrors {
            routers: router_errors,
            middlewares: middleware_errors,
            tcp_routers: tcp_router_errors,
            udp_routers: udp_router_errors,
        } = errors;
        let mut http_routers: BTreeMap<String, ApiHttpRouter> = BTreeMap::new();
        let mut http_services: BTreeMap<String, ApiHttpService> = BTreeMap::new();
        let mut http_middlewares: BTreeMap<String, ApiHttpMiddleware> = BTreeMap::new();
        let mut tcp_routers: BTreeMap<String, ApiTcpRouter> = BTreeMap::new();
        let mut tcp_services: BTreeMap<String, ApiTcpService> = BTreeMap::new();
        let mut udp_routers: BTreeMap<String, ApiUdpRouter> = BTreeMap::new();
        let mut udp_services: BTreeMap<String, ApiUdpService> = BTreeMap::new();

        // Track `usedBy` reverse references (`target_qualified_name -> BTreeSet<router_qualified_name>`).
        let mut http_svc_used_by: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut http_mw_used_by: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut tcp_svc_used_by: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut udp_svc_used_by: HashMap<String, BTreeSet<String>> = HashMap::new();

        // Collect all declared HTTP middleware names per scope for reference qualification + chain expansion.
        let file_mws = file_cfg.http.as_ref().map(|h| &h.middlewares);
        let http_mws = http_cfg.http.as_ref().map(|h| &h.middlewares);
        let file_svcs = file_cfg.http.as_ref().map(|h| &h.services);
        let http_svcs = http_cfg.http.as_ref().map(|h| &h.services);

        let qualify_http_service = |raw: &str, owner: &str| -> String {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("noop@internal")
                || strip_provider_suffix(trimmed) == "noop"
            {
                return "noop@internal".to_string();
            }
            qualify_scoped_ref(trimmed, owner, file_svcs, http_svcs, true)
        };

        let qualify_http_mw = |raw: &str, owner: &str| -> String {
            let trimmed = raw.trim();
            // Match translator.rs provider isolation: `badger` never falls back across providers.
            qualify_scoped_ref(trimmed, owner, file_mws, http_mws, trimmed != "badger")
        };

        // Helper to record a router's usage of a middleware and any nested `chain.middlewares`.
        let record_mw_usage =
            |mw_ref: &str,
             owner: &str,
             router_qname: &str,
             used_by: &mut HashMap<String, BTreeSet<String>>| {
                let mut stack = vec![(mw_ref.to_string(), owner.to_string())];
                let mut visited = BTreeSet::new();
                while let Some((cur_ref, cur_owner)) = stack.pop() {
                    let q = qualify_http_mw(&cur_ref, &cur_owner);
                    if q.is_empty() || !visited.insert(q.clone()) {
                        continue;
                    }
                    used_by
                        .entry(q.clone())
                        .or_default()
                        .insert(router_qname.to_string());
                    if let Some((base, prov)) = q.split_once('@') {
                        let mw_opt = match prov {
                            "file" => file_mws.and_then(|m| m.get(base)),
                            "http" => http_mws.and_then(|m| m.get(base)),
                            _ => None,
                        };
                        if let Some(chain) = mw_opt.and_then(|m| m.chain.as_ref()) {
                            for child in &chain.middlewares {
                                stack.push((child.clone(), prov.to_string()));
                            }
                        }
                    }
                }
            };

        // 1. Build HTTP routers, collecting service and middleware `usedBy`.
        for (provider, cfg) in [("file", file_cfg), ("http", http_cfg)] {
            if let Some(http) = &cfg.http {
                for (name, router) in &http.routers {
                    let qname = format!("{name}@{provider}");
                    let qsvc = qualify_http_service(&router.service, provider);
                    if !qsvc.is_empty() {
                        http_svc_used_by
                            .entry(qsvc.clone())
                            .or_default()
                            .insert(qname.clone());
                    }

                    // Effective middlewares (CLI entrypoint middlewares + router middlewares)
                    let mut effective_mws = Vec::new();
                    let uses_https = router.tls.is_some()
                        || router.entry_points.is_empty()
                        || router
                            .entry_points
                            .iter()
                            .any(|ep| ep.eq_ignore_ascii_case(&opts.https_entrypoint));
                    let uses_http = (router.tls.is_none() && router.entry_points.is_empty())
                        || router
                            .entry_points
                            .iter()
                            .any(|ep| ep.eq_ignore_ascii_case(&opts.http_entrypoint));

                    if uses_https {
                        for mw in &opts.websecure_middlewares {
                            let q = qualify_http_mw(mw, "file");
                            if !q.is_empty() && !effective_mws.contains(&q) {
                                effective_mws.push(q);
                            }
                            record_mw_usage(mw, "file", &qname, &mut http_mw_used_by);
                        }
                    }
                    if uses_http {
                        for mw in &opts.web_middlewares {
                            let q = qualify_http_mw(mw, "file");
                            if !q.is_empty() && !effective_mws.contains(&q) {
                                effective_mws.push(q);
                            }
                            record_mw_usage(mw, "file", &qname, &mut http_mw_used_by);
                        }
                    }
                    for mw in &router.middlewares {
                        let q = qualify_http_mw(mw, provider);
                        if !q.is_empty() && !effective_mws.contains(&q) {
                            effective_mws.push(q);
                        }
                        record_mw_usage(mw, provider, &qname, &mut http_mw_used_by);
                    }

                    let priority = router.priority.unwrap_or_else(|| {
                        crate::pangolin::rule::RuleSyntax::resolve(
                            router.rule_syntax.as_deref(),
                            opts.default_rule_syntax,
                        )
                        .and_then(|syntax| TraefikRule::parse_with_syntax(&router.rule, syntax))
                        .map(|r| r.default_priority())
                        .unwrap_or(0)
                    });

                    let using = if router.entry_points.is_empty() {
                        if router.tls.is_some() {
                            vec![opts.https_entrypoint.clone()]
                        } else {
                            vec![opts.http_entrypoint.clone(), opts.https_entrypoint.clone()]
                        }
                    } else {
                        router.entry_points.clone()
                    };

                    let errs = router_errors.get(&qname).cloned().unwrap_or_default();
                    let status = if !errs.is_empty() {
                        "disabled".to_string()
                    } else {
                        "enabled".to_string()
                    };

                    http_routers.insert(
                        qname.clone(),
                        build_api_http_router(ApiHttpRouterInput {
                            qname,
                            provider,
                            router,
                            service: qsvc,
                            middlewares: effective_mws,
                            priority,
                            using,
                            status,
                            error: errs,
                        }),
                    );
                }
            }
        }

        // 2. Build HTTP services (with URL userinfo redacted and default `serverStatus` = "UP").
        for (provider, cfg) in [("file", file_cfg), ("http", http_cfg)] {
            if let Some(http) = &cfg.http {
                for (name, svc) in &http.services {
                    let qname = format!("{name}@{provider}");
                    let used_by = http_svc_used_by
                        .remove(&qname)
                        .map(|s| s.into_iter().collect())
                        .unwrap_or_default();
                    http_services.insert(
                        qname.clone(),
                        build_api_http_service(qname, provider, svc, used_by),
                    );
                }
            }
        }

        // 3. Build HTTP middlewares (with ALL secrets redacted!).
        for (provider, cfg) in [("file", file_cfg), ("http", http_cfg)] {
            if let Some(http) = &cfg.http {
                for (name, mw) in &http.middlewares {
                    let qname = format!("{name}@{provider}");
                    let used_by = http_mw_used_by
                        .remove(&qname)
                        .map(|s| s.into_iter().collect())
                        .unwrap_or_default();
                    let mw_errs = middleware_errors.get(&qname).cloned().unwrap_or_default();
                    http_middlewares.insert(
                        qname.clone(),
                        build_api_http_middleware(qname, provider, mw, used_by, mw_errs),
                    );
                }
            }
        }

        // 4. Build TCP routers & services.
        let file_tcp_svcs = file_cfg.tcp.as_ref().map(|t| &t.services);
        let http_tcp_svcs = http_cfg.tcp.as_ref().map(|t| &t.services);

        let mut active_tcp_ep_names: BTreeMap<String, u16> = BTreeMap::new();
        for (provider, cfg) in [("file", file_cfg), ("http", http_cfg)] {
            if let Some(tcp) = &cfg.tcp {
                for (name, router) in &tcp.routers {
                    let qname = format!("{name}@{provider}");
                    let qsvc = qualify_scoped_ref(
                        &router.service,
                        provider,
                        file_tcp_svcs,
                        http_tcp_svcs,
                        true,
                    );
                    if !qsvc.is_empty() {
                        tcp_svc_used_by
                            .entry(qsvc.clone())
                            .or_default()
                            .insert(qname.clone());
                    }
                    let mut errs = Vec::new();
                    let svc_exists = match qsvc.split_once('@') {
                        Some((s, "file")) => file_tcp_svcs.is_some_and(|m| m.contains_key(s)),
                        Some((s, "http")) => http_tcp_svcs.is_some_and(|m| m.contains_key(s)),
                        _ => false,
                    };
                    if !svc_exists {
                        errs.push(crate::pangolin::translator::missing_service_error(
                            &router.service,
                        ));
                    }
                    for ep in &router.entry_points {
                        if let Some(port) = crate::pangolin::translator::resolve_l4_entrypoint_port(
                            ep,
                            "tcp-",
                            &opts.tcp_entrypoints,
                        ) {
                            if l4_state.tcp_ports.contains_key(&port) {
                                active_tcp_ep_names.insert(ep.clone(), port);
                            }
                        }
                    }
                    if let Some(extra_errs) = tcp_router_errors.get(&qname) {
                        for e in extra_errs {
                            if !errs.contains(e) {
                                errs.push(e.clone());
                            }
                        }
                    }
                    let status = if errs.is_empty() {
                        "enabled".to_string()
                    } else {
                        "disabled".to_string()
                    };
                    tcp_routers.insert(
                        qname.clone(),
                        build_api_tcp_router(qname, provider, router, qsvc, status, errs),
                    );
                }
            }
        }
        for (provider, cfg) in [("file", file_cfg), ("http", http_cfg)] {
            if let Some(tcp) = &cfg.tcp {
                for (name, svc) in &tcp.services {
                    let qname = format!("{name}@{provider}");
                    let used_by = tcp_svc_used_by
                        .remove(&qname)
                        .map(|s| s.into_iter().collect())
                        .unwrap_or_default();
                    tcp_services.insert(
                        qname.clone(),
                        build_api_tcp_service(qname, provider, svc, used_by),
                    );
                }
            }
        }

        // 5. Build UDP routers & services.
        let file_udp_svcs = file_cfg.udp.as_ref().map(|u| &u.services);
        let http_udp_svcs = http_cfg.udp.as_ref().map(|u| &u.services);

        let mut active_udp_ep_names: BTreeMap<String, u16> = BTreeMap::new();
        for (provider, cfg) in [("file", file_cfg), ("http", http_cfg)] {
            if let Some(udp) = &cfg.udp {
                for (name, router) in &udp.routers {
                    let qname = format!("{name}@{provider}");
                    let qsvc = qualify_scoped_ref(
                        &router.service,
                        provider,
                        file_udp_svcs,
                        http_udp_svcs,
                        true,
                    );
                    if !qsvc.is_empty() {
                        udp_svc_used_by
                            .entry(qsvc.clone())
                            .or_default()
                            .insert(qname.clone());
                    }
                    let mut errs = Vec::new();
                    let svc_exists = match qsvc.split_once('@') {
                        Some((s, "file")) => file_udp_svcs.is_some_and(|m| m.contains_key(s)),
                        Some((s, "http")) => http_udp_svcs.is_some_and(|m| m.contains_key(s)),
                        _ => false,
                    };
                    if !svc_exists {
                        errs.push(crate::pangolin::translator::missing_service_error(
                            &router.service,
                        ));
                    }
                    for ep in &router.entry_points {
                        if let Some(port) = crate::pangolin::translator::resolve_l4_entrypoint_port(
                            ep,
                            "udp-",
                            &opts.udp_entrypoints,
                        ) {
                            if l4_state.udp_ports.contains_key(&port) {
                                active_udp_ep_names.insert(ep.clone(), port);
                            }
                        }
                    }
                    if let Some(extra_errs) = udp_router_errors.get(&qname) {
                        for e in extra_errs {
                            if !errs.contains(e) {
                                errs.push(e.clone());
                            }
                        }
                    }
                    let status = if errs.is_empty() {
                        "enabled".to_string()
                    } else {
                        "disabled".to_string()
                    };
                    udp_routers.insert(
                        qname.clone(),
                        build_api_udp_router(qname, provider, router, qsvc, status, errs),
                    );
                }
            }
        }
        for (provider, cfg) in [("file", file_cfg), ("http", http_cfg)] {
            if let Some(udp) = &cfg.udp {
                for (name, svc) in &udp.services {
                    let qname = format!("{name}@{provider}");
                    let used_by = udp_svc_used_by
                        .remove(&qname)
                        .map(|s| s.into_iter().collect())
                        .unwrap_or_default();
                    udp_services.insert(
                        qname.clone(),
                        build_api_udp_service(qname, provider, svc, used_by),
                    );
                }
            }
        }

        // 6. Build entrypoints (web, websecure, and active L4 TCP/UDP entrypoints).
        let mut entrypoints = BTreeMap::new();
        let default_meta = TraefikApiRuntimeMeta {
            tls_enabled: opts.server.http_listen.is_some() || opts.server.tls.is_some(),
            metrics_enabled: opts.server.metrics_enabled,
            access_log_enabled: opts.server.access_log,
            ..Default::default()
        };
        populate_entrypoints(
            &mut entrypoints,
            opts,
            l4_state,
            &active_tcp_ep_names,
            &active_udp_ep_names,
            &default_meta,
        );

        let tcp_middleware_count: usize = [("file", file_cfg), ("http", http_cfg)]
            .into_iter()
            .filter_map(|(_, cfg)| cfg.tcp.as_ref())
            .map(|tcp| tcp.middlewares.len())
            .sum();

        let overview = build_overview(
            ApiOverviewInput {
                http_routers: &http_routers,
                http_services: &http_services,
                http_middlewares: &http_middlewares,
                tcp_routers: &tcp_routers,
                tcp_services: &tcp_services,
                tcp_middleware_count,
                udp_routers: &udp_routers,
                udp_services: &udp_services,
            },
            &default_meta,
        );

        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            codename: "axle",
            start_date: default_meta.start_date,
            overview,
            entrypoints,
            http_routers,
            http_services,
            http_middlewares,
            tcp_routers,
            tcp_services,
            udp_routers,
            udp_services,
        }
    }

    /// Apply controller runtime metadata (`start_date`, `tls_enabled`, `l4_bind_ip`,
    /// `access_log_enabled`, `metrics_enabled`) before publishing into `ArcSwap`.
    pub fn apply_runtime_meta(
        &mut self,
        opts: &TranslatorOptions,
        l4_state: &L4DesiredState,
        meta: &TraefikApiRuntimeMeta,
    ) {
        self.start_date = meta.start_date.clone();
        self.overview.features = ApiFeatures {
            tracing: meta.tracing_name.clone(),
            metrics: if meta.metrics_enabled {
                "Prometheus".to_string()
            } else {
                String::new()
            },
            access_log: meta.access_log_enabled,
        };
        let mut active_tcp_eps = BTreeMap::new();
        for r in self.tcp_routers.values() {
            for ep in &r.entry_points {
                if let Some(port) = crate::pangolin::translator::resolve_l4_entrypoint_port(
                    ep,
                    "tcp-",
                    &opts.tcp_entrypoints,
                ) {
                    if l4_state.tcp_ports.contains_key(&port) {
                        active_tcp_eps.insert(ep.clone(), port);
                    }
                }
            }
        }
        let mut active_udp_eps = BTreeMap::new();
        for r in self.udp_routers.values() {
            for ep in &r.entry_points {
                if let Some(port) = crate::pangolin::translator::resolve_l4_entrypoint_port(
                    ep,
                    "udp-",
                    &opts.udp_entrypoints,
                ) {
                    if l4_state.udp_ports.contains_key(&port) {
                        active_udp_eps.insert(ep.clone(), port);
                    }
                }
            }
        }
        self.entrypoints.clear();
        populate_entrypoints(
            &mut self.entrypoints,
            opts,
            l4_state,
            &active_tcp_eps,
            &active_udp_eps,
            meta,
        );
    }

    /// Return the sets of active HTTP router names and HTTP service names for metric pruning.
    pub fn active_http_names(
        &self,
    ) -> (
        std::collections::HashSet<String>,
        std::collections::HashSet<String>,
    ) {
        let routers: std::collections::HashSet<String> =
            self.http_routers.keys().cloned().collect();
        let mut services: std::collections::HashSet<String> =
            self.http_services.keys().cloned().collect();
        for r in self.http_routers.values() {
            if !r.service.is_empty() {
                services.insert(r.service.clone());
            }
        }
        (routers, services)
    }
}

fn qualify_scoped_ref<V>(
    raw: &str,
    owner: &str,
    file_map: Option<&HashMap<String, V>>,
    http_map: Option<&HashMap<String, V>>,
    allow_cross_fallback: bool,
) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('@') {
        return trimmed.to_string();
    }
    let contains = |prov: &str| match prov {
        "file" => file_map.is_some_and(|m| m.contains_key(trimmed)),
        _ => http_map.is_some_and(|m| m.contains_key(trimmed)),
    };
    if contains(owner) {
        return format!("{trimmed}@{owner}");
    }
    if allow_cross_fallback {
        let other = if owner == "file" { "http" } else { "file" };
        if contains(other) {
            return format!("{trimmed}@{other}");
        }
    }
    format!("{trimmed}@{owner}")
}

fn populate_entrypoints(
    entrypoints: &mut BTreeMap<String, ApiEntryPoint>,
    opts: &TranslatorOptions,
    l4_state: &L4DesiredState,
    active_tcp_ep_names: &BTreeMap<String, u16>,
    active_udp_ep_names: &BTreeMap<String, u16>,
    meta: &TraefikApiRuntimeMeta,
) {
    let http_addr = if meta.tls_enabled {
        opts.server.http_listen.clone()
    } else {
        Some(opts.server.listen.clone())
    };
    if let Some(addr) = http_addr {
        entrypoints.insert(
            opts.http_entrypoint.clone(),
            ApiEntryPoint {
                name: opts.http_entrypoint.clone(),
                address: addr,
                http: Some(ApiEntryPointHttp {
                    middlewares: opts.web_middlewares.clone(),
                    tls: None,
                }),
                http3: None,
                transport: Some(serde_json::json!({
                    "lifeCycle": {},
                    "respondingTimeouts": {
                        "idleTimeout": opts.server.idle_timeout.as_secs()
                    }
                })),
            },
        );
    }

    if meta.tls_enabled {
        let http3 = if opts.server.is_http3_enabled() {
            let port = opts
                .server
                .effective_http3_advertised_port()
                .or_else(|| {
                    opts.server
                        .listen
                        .parse::<std::net::SocketAddr>()
                        .ok()
                        .map(|sa| sa.port())
                })
                .unwrap_or(443);
            Some(ApiEntryPointHttp3 {
                advertised_port: port,
            })
        } else {
            None
        };
        entrypoints.insert(
            opts.https_entrypoint.clone(),
            ApiEntryPoint {
                name: opts.https_entrypoint.clone(),
                address: opts.server.listen.clone(),
                http: Some(ApiEntryPointHttp {
                    middlewares: opts.websecure_middlewares.clone(),
                    tls: Some(serde_json::json!({})),
                }),
                http3,
                transport: Some(serde_json::json!({
                    "lifeCycle": {},
                    "respondingTimeouts": {
                        "idleTimeout": opts.server.idle_timeout.as_secs()
                    }
                })),
            },
        );
    }

    let mut covered_tcp_ports = BTreeSet::new();
    for (ep_name, &port) in active_tcp_ep_names {
        covered_tcp_ports.insert(port);
        let bind_sa = std::net::SocketAddr::new(meta.l4_bind_ip, port);
        entrypoints.insert(
            ep_name.clone(),
            ApiEntryPoint {
                name: ep_name.clone(),
                address: format!("{bind_sa}/tcp"),
                http: None,
                http3: None,
                transport: None,
            },
        );
    }
    for &port in l4_state.tcp_ports.keys() {
        if !covered_tcp_ports.contains(&port) {
            let name = opts
                .tcp_entrypoints
                .iter()
                .find(|(_, &p)| p == port)
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| format!("tcp-{port}"));
            let bind_sa = std::net::SocketAddr::new(meta.l4_bind_ip, port);
            entrypoints.insert(
                name.clone(),
                ApiEntryPoint {
                    name,
                    address: format!("{bind_sa}/tcp"),
                    http: None,
                    http3: None,
                    transport: None,
                },
            );
        }
    }

    let mut covered_udp_ports = BTreeSet::new();
    for (ep_name, &port) in active_udp_ep_names {
        covered_udp_ports.insert(port);
        let bind_sa = std::net::SocketAddr::new(meta.l4_bind_ip, port);
        entrypoints.insert(
            ep_name.clone(),
            ApiEntryPoint {
                name: ep_name.clone(),
                address: format!("{bind_sa}/udp"),
                http: None,
                http3: None,
                transport: None,
            },
        );
    }
    for &port in l4_state.udp_ports.keys() {
        if !covered_udp_ports.contains(&port) {
            let name = opts
                .udp_entrypoints
                .iter()
                .find(|(_, &p)| p == port)
                .map(|(n, _)| n.clone())
                .unwrap_or_else(|| format!("udp-{port}"));
            let bind_sa = std::net::SocketAddr::new(meta.l4_bind_ip, port);
            entrypoints.insert(
                name.clone(),
                ApiEntryPoint {
                    name,
                    address: format!("{bind_sa}/udp"),
                    http: None,
                    http3: None,
                    transport: None,
                },
            );
        }
    }
}

fn count_statuses<'a>(statuses: impl Iterator<Item = &'a str>) -> ApiOverviewCounts {
    let mut counts = ApiOverviewCounts::default();
    for s in statuses {
        counts.total += 1;
        match s {
            "warning" => counts.warnings += 1,
            "disabled" => counts.errors += 1,
            _ => {}
        }
    }
    counts
}

struct ApiOverviewInput<'a> {
    http_routers: &'a BTreeMap<String, ApiHttpRouter>,
    http_services: &'a BTreeMap<String, ApiHttpService>,
    http_middlewares: &'a BTreeMap<String, ApiHttpMiddleware>,
    tcp_routers: &'a BTreeMap<String, ApiTcpRouter>,
    tcp_services: &'a BTreeMap<String, ApiTcpService>,
    tcp_middleware_count: usize,
    udp_routers: &'a BTreeMap<String, ApiUdpRouter>,
    udp_services: &'a BTreeMap<String, ApiUdpService>,
}

fn build_overview(input: ApiOverviewInput<'_>, meta: &TraefikApiRuntimeMeta) -> ApiOverview {
    let ApiOverviewInput {
        http_routers,
        http_services,
        http_middlewares,
        tcp_routers,
        tcp_services,
        tcp_middleware_count,
        udp_routers,
        udp_services,
    } = input;
    ApiOverview {
        http: ApiOverviewSection {
            routers: count_statuses(http_routers.values().map(|r| r.status.as_str())),
            services: count_statuses(http_services.values().map(|s| s.status.as_str())),
            middlewares: count_statuses(http_middlewares.values().map(|m| m.status.as_str())),
        },
        tcp: ApiOverviewSection {
            routers: count_statuses(tcp_routers.values().map(|r| r.status.as_str())),
            services: count_statuses(tcp_services.values().map(|s| s.status.as_str())),
            middlewares: ApiOverviewCounts {
                total: tcp_middleware_count,
                warnings: 0,
                errors: 0,
            },
        },
        udp: ApiOverviewUdpSection {
            routers: count_statuses(udp_routers.values().map(|r| r.status.as_str())),
            services: count_statuses(udp_services.values().map(|s| s.status.as_str())),
        },
        features: ApiFeatures {
            tracing: meta.tracing_name.clone(),
            metrics: if meta.metrics_enabled {
                "Prometheus".to_string()
            } else {
                String::new()
            },
            access_log: meta.access_log_enabled,
        },
        providers: vec!["File".to_string(), "HTTP".to_string()],
    }
}

struct ApiHttpRouterInput<'a> {
    qname: String,
    provider: &'a str,
    router: &'a TraefikHttpRouter,
    service: String,
    middlewares: Vec<String>,
    priority: i64,
    using: Vec<String>,
    status: String,
    error: Vec<String>,
}

fn build_api_http_router(input: ApiHttpRouterInput<'_>) -> ApiHttpRouter {
    let ApiHttpRouterInput {
        qname,
        provider,
        router,
        service,
        middlewares,
        priority,
        using,
        status,
        error,
    } = input;
    let tls = router.tls.as_ref().map(|t| ApiRouterTls {
        cert_resolver: t.cert_resolver.clone(),
        options: t.options.clone(),
        domains: t
            .domains
            .iter()
            .map(|d| ApiTlsDomain {
                main: d.main.clone(),
                sans: d.sans.clone(),
            })
            .collect(),
    });
    ApiHttpRouter {
        entry_points: router.entry_points.clone(),
        middlewares,
        service,
        rule: sanitize_router_rule(&router.rule),
        priority,
        tls,
        status,
        using,
        name: qname,
        provider: provider.to_string(),
        error,
    }
}

fn build_api_http_service(
    qname: String,
    provider: &str,
    svc: &TraefikHttpService,
    used_by: Vec<String>,
) -> ApiHttpService {
    let mut server_status = BTreeMap::new();
    let load_balancer = svc.load_balancer.as_ref().map(|lb| {
        let servers = lb
            .servers
            .iter()
            .map(|s| {
                let safe_url = crate::config::redact_configured_url(s.url.trim());
                if !safe_url.is_empty() {
                    server_status.insert(safe_url.clone(), "UP".to_string());
                }
                ApiHttpServer {
                    url: safe_url,
                    weight: s.weight,
                }
            })
            .collect();
        let sticky = lb.sticky.as_ref().map(|st| ApiHttpSticky {
            cookie: st.cookie.as_ref().map(|c| ApiStickyCookie {
                name: c.name.clone(),
                secure: c.secure,
                http_only: c.http_only,
            }),
        });
        ApiHttpLoadBalancer {
            servers,
            strategy: lb.strategy.clone(),
            pass_host_header: lb.pass_host_header,
            servers_transport: lb.servers_transport.clone(),
            sticky,
        }
    });
    let weighted = svc.weighted.as_ref().map(|w| {
        let val = serde_json::to_value(w).unwrap_or(serde_json::Value::Null);
        sanitize_json_value(Some("weighted"), &val)
    });
    let mirroring = svc.mirroring.as_ref().map(|m| {
        let val = serde_json::to_value(m).unwrap_or(serde_json::Value::Null);
        sanitize_json_value(Some("mirroring"), &val)
    });
    let failover = svc.failover.as_ref().map(|f| {
        let val = serde_json::to_value(f).unwrap_or(serde_json::Value::Null);
        sanitize_json_value(Some("failover"), &val)
    });
    let kind = if weighted.is_some() {
        "weighted"
    } else if mirroring.is_some() {
        "mirroring"
    } else if failover.is_some() {
        "failover"
    } else {
        "loadbalancer"
    };
    ApiHttpService {
        load_balancer,
        weighted,
        mirroring,
        failover,
        status: "enabled".to_string(),
        used_by,
        server_status,
        name: qname,
        provider: provider.to_string(),
        kind: kind.to_string(),
        error: Vec::new(),
    }
}

fn build_api_http_middleware(
    qname: String,
    provider: &str,
    mw: &TraefikHttpMiddleware,
    used_by: Vec<String>,
    error: Vec<String>,
) -> ApiHttpMiddleware {
    let mut cfg = serde_json::Map::new();
    let mut kind = String::new();

    if let Some(plugin) = &mw.plugin {
        let mut pmap = serde_json::Map::new();
        if let Some(badger) = &plugin.badger {
            pmap.insert("badger".to_string(), sanitize_badger(badger));
        }
        if let Some(cs) = &plugin.crowdsec {
            pmap.insert("crowdsec".to_string(), sanitize_crowdsec(cs));
        }
        if let Some(gb) = &plugin.geoblock {
            let gb_val = serde_json::to_value(gb).unwrap_or(serde_json::Value::Null);
            pmap.insert(
                "geoblock".to_string(),
                sanitize_json_value(Some("geoblock"), &gb_val),
            );
        }
        for (k, v) in &plugin.extra {
            pmap.insert(k.clone(), sanitize_json_value(Some(k), v));
        }
        cfg.insert("plugin".to_string(), serde_json::Value::Object(pmap));
        kind = "plugin".to_string();
    }
    if let Some(rs) = &mw.redirect_scheme {
        cfg.insert(
            "redirectScheme".to_string(),
            serde_json::json!({
                "scheme": rs.scheme,
                "port": rs.port,
                "permanent": rs.permanent,
            }),
        );
        if kind.is_empty() {
            kind = "redirectScheme".to_string();
        }
    }
    if let Some(rr) = &mw.redirect_regex {
        let safe_repl = if rr.replacement.contains("://") || rr.replacement.contains('?') {
            crate::pangolin::access_log::redact_url_secrets(&rr.replacement).into_owned()
        } else {
            rr.replacement.clone()
        };
        cfg.insert(
            "redirectRegex".to_string(),
            serde_json::json!({
                "regex": rr.regex,
                "replacement": safe_repl,
                "permanent": rr.permanent,
            }),
        );
        if kind.is_empty() {
            kind = "redirectRegex".to_string();
        }
    }
    if let Some(hdrs) = &mw.headers {
        let mut hmap = serde_json::Map::new();
        if !hdrs.custom_request_headers.is_empty() {
            hmap.insert(
                "customRequestHeaders".to_string(),
                sanitize_header_map(&hdrs.custom_request_headers),
            );
        }
        if !hdrs.custom_response_headers.is_empty() {
            hmap.insert(
                "customResponseHeaders".to_string(),
                sanitize_header_map(&hdrs.custom_response_headers),
            );
        }
        if let Some(v) = hdrs.content_type_nosniff {
            hmap.insert("contentTypeNosniff".to_string(), serde_json::Value::Bool(v));
        }
        if let Some(v) = hdrs.frame_deny {
            hmap.insert("frameDeny".to_string(), serde_json::Value::Bool(v));
        }
        if let Some(v) = &hdrs.custom_frame_options_value {
            hmap.insert(
                "customFrameOptionsValue".to_string(),
                serde_json::Value::String(v.clone()),
            );
        }
        if let Some(v) = &hdrs.referrer_policy {
            hmap.insert(
                "referrerPolicy".to_string(),
                serde_json::Value::String(v.clone()),
            );
        }
        if let Some(v) = hdrs.sts_seconds {
            hmap.insert(
                "stsSeconds".to_string(),
                serde_json::Value::Number(v.into()),
            );
        }
        if let Some(v) = hdrs.sts_include_subdomains {
            hmap.insert(
                "stsIncludeSubdomains".to_string(),
                serde_json::Value::Bool(v),
            );
        }
        if let Some(v) = hdrs.sts_preload {
            hmap.insert("stsPreload".to_string(), serde_json::Value::Bool(v));
        }
        if let Some(v) = hdrs.force_sts_header {
            hmap.insert("forceSTSHeader".to_string(), serde_json::Value::Bool(v));
        }
        if let Some(v) = hdrs.browser_xss_filter {
            hmap.insert("browserXssFilter".to_string(), serde_json::Value::Bool(v));
        }
        if let Some(v) = &hdrs.content_security_policy {
            hmap.insert(
                "contentSecurityPolicy".to_string(),
                serde_json::Value::String(v.clone()),
            );
        }
        if let Some(v) = &hdrs.permissions_policy {
            hmap.insert(
                "permissionsPolicy".to_string(),
                serde_json::Value::String(v.clone()),
            );
        }
        if !hdrs.access_control_allow_origin_list.is_empty() {
            hmap.insert(
                "accessControlAllowOriginList".to_string(),
                serde_json::json!(hdrs.access_control_allow_origin_list),
            );
        }
        if !hdrs.access_control_allow_origin_list_regex.is_empty() {
            hmap.insert(
                "accessControlAllowOriginListRegex".to_string(),
                serde_json::json!(hdrs.access_control_allow_origin_list_regex),
            );
        }
        if !hdrs.access_control_allow_methods.is_empty() {
            hmap.insert(
                "accessControlAllowMethods".to_string(),
                serde_json::json!(hdrs.access_control_allow_methods),
            );
        }
        if !hdrs.access_control_allow_headers.is_empty() {
            hmap.insert(
                "accessControlAllowHeaders".to_string(),
                serde_json::json!(hdrs.access_control_allow_headers),
            );
        }
        if let Some(v) = hdrs.access_control_allow_credentials {
            hmap.insert(
                "accessControlAllowCredentials".to_string(),
                serde_json::Value::Bool(v),
            );
        }
        if !hdrs.access_control_expose_headers.is_empty() {
            hmap.insert(
                "accessControlExposeHeaders".to_string(),
                serde_json::json!(hdrs.access_control_expose_headers),
            );
        }
        if let Some(v) = hdrs.access_control_max_age {
            hmap.insert(
                "accessControlMaxAge".to_string(),
                serde_json::Value::Number(v.into()),
            );
        }
        if let Some(v) = hdrs.add_vary_header {
            hmap.insert("addVaryHeader".to_string(), serde_json::Value::Bool(v));
        }
        if !hdrs.allowed_hosts.is_empty() {
            hmap.insert(
                "allowedHosts".to_string(),
                serde_json::json!(hdrs.allowed_hosts),
            );
        }
        if !hdrs.hosts_proxy_headers.is_empty() {
            hmap.insert(
                "hostsProxyHeaders".to_string(),
                serde_json::json!(hdrs.hosts_proxy_headers),
            );
        }
        if !hdrs.ssl_proxy_headers.is_empty() {
            hmap.insert(
                "sslProxyHeaders".to_string(),
                sanitize_header_map(&hdrs.ssl_proxy_headers),
            );
        }
        for (key, val) in [
            ("customBrowserXSSValue", &hdrs.custom_browser_xss_value),
            (
                "contentSecurityPolicyReportOnly",
                &hdrs.content_security_policy_report_only,
            ),
            ("publicKey", &hdrs.public_key),
        ] {
            if let Some(v) = val {
                hmap.insert(key.to_string(), serde_json::Value::String(v.clone()));
            }
        }
        if let Some(v) = hdrs.is_development {
            hmap.insert("isDevelopment".to_string(), serde_json::Value::Bool(v));
        }
        cfg.insert("headers".to_string(), serde_json::Value::Object(hmap));
        if kind.is_empty() {
            kind = "headers".to_string();
        }
    }
    let mut insert_typed = |key: &str, val: serde_json::Value| {
        cfg.insert(key.to_string(), sanitize_json_value(Some(key), &val));
        if kind.is_empty() {
            kind = key.to_string();
        }
    };
    if let Some(sp) = &mw.strip_prefix {
        insert_typed(
            "stripPrefix",
            serde_json::json!({ "prefixes": sp.prefixes }),
        );
    }
    if let Some(spr) = &mw.strip_prefix_regex {
        insert_typed(
            "stripPrefixRegex",
            serde_json::to_value(spr).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(ap) = &mw.add_prefix {
        insert_typed("addPrefix", serde_json::json!({ "prefix": ap.prefix }));
    }
    if let Some(rp) = &mw.replace_path {
        insert_typed(
            "replacePath",
            serde_json::to_value(rp).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(rpr) = &mw.replace_path_regex {
        insert_typed(
            "replacePathRegex",
            serde_json::json!({ "regex": rpr.regex, "replacement": rpr.replacement }),
        );
    }
    if let Some(ptcc) = &mw.pass_tls_client_cert {
        insert_typed(
            "passTLSClientCert",
            serde_json::to_value(ptcc).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(rl) = &mw.rate_limit {
        insert_typed(
            "rateLimit",
            serde_json::to_value(rl).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(comp) = &mw.compress {
        insert_typed(
            "compress",
            serde_json::to_value(comp).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(cb) = &mw.circuit_breaker {
        insert_typed(
            "circuitBreaker",
            serde_json::to_value(cb).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(retry) = &mw.retry {
        insert_typed(
            "retry",
            serde_json::to_value(retry).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(ip_al) = &mw.ip_allow_list {
        insert_typed(
            "ipAllowList",
            serde_json::to_value(ip_al).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(ip_wl) = &mw.ip_white_list {
        insert_typed(
            "ipWhiteList",
            serde_json::to_value(ip_wl).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(ba) = &mw.basic_auth {
        insert_typed(
            "basicAuth",
            serde_json::to_value(ba).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(da) = &mw.digest_auth {
        insert_typed(
            "digestAuth",
            serde_json::to_value(da).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(fa) = &mw.forward_auth {
        let mut value = serde_json::to_value(fa).unwrap_or(serde_json::Value::Null);
        value["address"] = crate::config::redact_configured_url(&fa.address).into();
        insert_typed("forwardAuth", value);
    }
    if let Some(buf) = &mw.buffering {
        insert_typed(
            "buffering",
            serde_json::to_value(buf).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(ifr) = &mw.in_flight_req {
        insert_typed(
            "inFlightReq",
            serde_json::to_value(ifr).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(errs) = &mw.errors {
        insert_typed(
            "errors",
            serde_json::to_value(errs).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(ct) = &mw.content_type {
        insert_typed(
            "contentType",
            serde_json::to_value(ct).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(gw) = &mw.grpc_web {
        insert_typed(
            "grpcWeb",
            serde_json::to_value(gw).unwrap_or(serde_json::Value::Null),
        );
    }
    if let Some(ch) = &mw.chain {
        insert_typed(
            "chain",
            serde_json::json!({ "middlewares": ch.middlewares }),
        );
    }
    let mut extra_keys: Vec<&String> = mw.extra.keys().collect();
    extra_keys.sort();
    for k in extra_keys {
        let v = &mw.extra[k];
        cfg.insert(k.clone(), sanitize_json_value(Some(k), v));
        if kind.is_empty() {
            kind = k.clone();
        }
    }
    if kind.is_empty() {
        kind = "unknown".to_string();
    }

    let status = if error.is_empty() {
        "enabled".to_string()
    } else {
        "disabled".to_string()
    };
    ApiHttpMiddleware {
        config: cfg,
        status,
        used_by,
        name: qname,
        provider: provider.to_string(),
        kind,
        error,
    }
}

fn build_api_tcp_router(
    qname: String,
    provider: &str,
    router: &TraefikTcpRouter,
    service: String,
    status: String,
    error: Vec<String>,
) -> ApiTcpRouter {
    ApiTcpRouter {
        entry_points: router.entry_points.clone(),
        service,
        rule: sanitize_router_rule(&router.rule),
        status,
        using: router.entry_points.clone(),
        name: qname,
        provider: provider.to_string(),
        error,
    }
}

fn build_api_tcp_service(
    qname: String,
    provider: &str,
    svc: &TraefikTcpService,
    used_by: Vec<String>,
) -> ApiTcpService {
    let load_balancer = svc.load_balancer.as_ref().map(|lb| ApiTcpLoadBalancer {
        servers: lb
            .servers
            .iter()
            .map(|s| ApiL4Server {
                address: s.address.trim().to_string(),
            })
            .collect(),
        servers_transport: lb.servers_transport.clone(),
        sticky: lb
            .sticky
            .as_ref()
            .map(|v| sanitize_json_value(Some("sticky"), v)),
    });
    let weighted = svc.weighted.as_ref().map(|w| {
        serde_json::json!({
            "services": w
                .services
                .iter()
                .map(|e| serde_json::json!({ "name": e.name, "weight": e.weight.unwrap_or(1) }))
                .collect::<Vec<_>>(),
        })
    });
    ApiTcpService {
        kind: if weighted.is_some() {
            "weighted"
        } else {
            "loadbalancer"
        }
        .to_string(),
        load_balancer,
        weighted,
        status: "enabled".to_string(),
        used_by,
        name: qname,
        provider: provider.to_string(),
        error: Vec::new(),
    }
}

fn build_api_udp_router(
    qname: String,
    provider: &str,
    router: &TraefikUdpRouter,
    service: String,
    status: String,
    error: Vec<String>,
) -> ApiUdpRouter {
    ApiUdpRouter {
        entry_points: router.entry_points.clone(),
        service,
        status,
        using: router.entry_points.clone(),
        name: qname,
        provider: provider.to_string(),
        error,
    }
}

fn build_api_udp_service(
    qname: String,
    provider: &str,
    svc: &TraefikUdpService,
    used_by: Vec<String>,
) -> ApiUdpService {
    let load_balancer = svc.load_balancer.as_ref().map(|lb| ApiUdpLoadBalancer {
        servers: lb
            .servers
            .iter()
            .map(|s| ApiL4Server {
                address: s.address.trim().to_string(),
            })
            .collect(),
        sticky: lb
            .sticky
            .as_ref()
            .map(|v| sanitize_json_value(Some("sticky"), v)),
    });
    let weighted = svc.weighted.as_ref().map(|w| {
        serde_json::json!({
            "services": w
                .services
                .iter()
                .map(|e| serde_json::json!({ "name": e.name, "weight": e.weight.unwrap_or(1) }))
                .collect::<Vec<_>>(),
        })
    });
    ApiUdpService {
        kind: if weighted.is_some() {
            "weighted"
        } else {
            "loadbalancer"
        }
        .to_string(),
        load_balancer,
        weighted,
        status: "enabled".to_string(),
        used_by,
        name: qname,
        provider: provider.to_string(),
        error: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::handlers::*;
    use super::*;
    use crate::config::ServerConfig;

    #[test]
    fn percent_decode_handles_provider_at_sign_and_rejects_malformed() {
        assert_eq!(
            percent_decode_path_segment("my-router%40http"),
            Ok("my-router@http".to_string())
        );
        assert_eq!(
            percent_decode_path_segment("a+b%40file"),
            Ok("a+b@file".to_string())
        );
        assert!(percent_decode_path_segment("broken%2").is_err());
        assert!(percent_decode_path_segment("broken%ZZ").is_err());
    }

    #[test]
    fn paginate_bounds_and_next_page_header() {
        let items = [1, 2, 3, 4, 5];
        assert_eq!(paginate(&items, 1, 2), (&[1, 2][..], Some(2)));
        assert_eq!(paginate(&items, 2, 2), (&[3, 4][..], Some(3)));
        assert_eq!(paginate(&items, 3, 2), (&[5][..], None));
        assert_eq!(paginate(&items, 99, 2), (&[][..], None));
        assert_eq!(paginate(&items, usize::MAX, 100), (&[][..], None));
    }

    #[test]
    fn snapshot_redacts_crowdsec_headers_urls_and_extra_secrets() {
        let file_cfg: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
            "http": {
                "middlewares": {
                    "crowdsec": {
                        "plugin": {
                            "crowdsec": {
                                "enabled": true,
                                "crowdsecMode": "live",
                                "crowdsecLapiHost": "http://user:lapipass@crowdsec:8080",
                                "crowdsecLapiKey": "super-secret-lapi-key-999",
                                "crowdsecLapiKeyFile": "/run/secrets/crowdsec_key",
                                "crowdsecLapiTlsCertificateAuthority": "-----BEGIN CERTIFICATE-----\nSECRET_CA_PEM",
                                "crowdsecLapiTlsCertificateAuthorityFile": "/run/secrets/lapi_ca.pem",
                                "banHtmlFilePath": "/etc/crowdsec/ban.html",
                                "captchaHtmlFilePath": "/etc/crowdsec/captcha.html",
                                "captchaSecretKey": "turnstile-secret-42",
                                "captchaVerifyUrl": "https://user:capverifypass@captcha.internal/verify",
                                "captchaProviderKey": "captcha-secret-xyz"
                            }
                        }
                    },
                    "geo-mw": {
                        "plugin": {
                            "geoblock": {
                                "enabled": true,
                                "countries": ["ID", "US"],
                                "databaseFilePath": "/var/lib/geoblock/GeoLite2-Country.mmdb"
                            }
                        }
                    },
                    "secret-hdrs": {
                        "headers": {
                            "customRequestHeaders": {
                                "Authorization": "Bearer ultra-secret-token",
                                "X-Api-Key": "secret-api-key-123",
                                "X-Safe-Header": "public-value",
                                "X-Removed": ""
                            },
                            "customResponseHeaders": {
                                "Set-Cookie": "sid=secret-session-id",
                                "X-Served-By": "axle"
                            },
                            "accessControlAllowOriginList": ["https://app.example.com"]
                        }
                    },
                    "basic-auth-mw": {
                        "basicAuth": {
                            "users": ["admin:$apr1$secret$hashvalue"],
                            "usersFile": "/etc/axle/htpasswd",
                            "realm": "Admin"
                        }
                    },
                    "digest-auth-mw": {
                        "digestAuth": {
                            "users": ["bob:realm:deadbeefdigest"],
                            "usersFile": "/etc/axle/htdigest"
                        }
                    },
                    "fwd-auth-mw": {
                        "forwardAuth": {
                            "address": "https://svc:fwdsecret@auth.internal/verify",
                            "trustForwardHeader": true
                        }
                    },
                    "ip-allow-mw": {
                        "ipAllowList": {
                            "sourceRange": ["10.0.0.0/8"]
                        }
                    }
                },
                "routers": {
                    "dash": {
                        "rule": "Host(`dash.example.com`)",
                        "service": "dash-svc",
                        "entryPoints": ["websecure"],
                        "middlewares": ["crowdsec", "secret-hdrs"]
                    }
                },
                "services": {
                    "dash-svc": {
                        "loadBalancer": {
                            "servers": [
                                { "url": "https://admin:topsecret@backend.internal:8443" }
                            ]
                        }
                    },
                    "canary-svc": {
                        "weighted": {
                            "services": [{ "name": "dash-svc", "weight": 3 }]
                        }
                    },
                    "mirror-svc": {
                        "mirroring": {
                            "service": "dash-svc",
                            "mirrors": [{ "name": "dash-svc", "percent": 10 }]
                        }
                    },
                    "failover-svc": {
                        "failover": {
                            "service": "dash-svc",
                            "fallback": "dash-svc"
                        }
                    }
                }
            },
            "tcp": {
                "middlewares": {
                    "tcp-ip-allow": {
                        "ipAllowList": { "sourceRange": ["10.0.0.0/8"] }
                    }
                },
                "routers": {
                    "pg-tcp": {
                        "entryPoints": ["postgres"],
                        "rule": "HostSNI(`*`)",
                        "service": "pg-svc"
                    }
                },
                "services": {
                    "pg-svc": {
                        "loadBalancer": {
                            "servers": [{ "address": "127.0.0.1:5432" }]
                        }
                    }
                }
            }
        }))
        .unwrap();

        let mut tcp_entrypoints = BTreeMap::new();
        tcp_entrypoints.insert("postgres".to_string(), 5432);
        let opts = TranslatorOptions {
            server: ServerConfig::default(),
            http_entrypoint: "web".to_string(),
            https_entrypoint: "websecure".to_string(),
            web_middlewares: Vec::new(),
            websecure_middlewares: Vec::new(),
            api_base_url: "http://pangolin:3001/api/v1".to_string(),
            insecure_skip_verify: true,
            trust_ips: Vec::new(),
            disable_default_cf_ips: false,
            allow_raw_resources: true,
            tcp_entrypoints,
            udp_entrypoints: Default::default(),
            default_rule_syntax: Default::default(),
        };

        let mut l4_state = L4DesiredState::default();
        l4_state.tcp_ports.insert(
            5432,
            crate::proxy::l4::tcp::TcpTargetSet {
                servers: ["127.0.0.1:5432".to_string()].into(),
                proxy_protocol: None,
                sticky_ip: false,
                entrypoint: Some("postgres".to_string()),
                router_name: Some("pg-tcp".to_string()),
                routes: Vec::new(),
                weights: None,
            },
        );

        let snap = TraefikApiSnapshot::build(
            &file_cfg,
            &TraefikDynamicConfig::default(),
            &opts,
            &l4_state,
            &HashMap::new(),
        );

        let mw_json = serde_json::to_string(&snap.http_middlewares).unwrap();
        let svc_json = serde_json::to_string(&snap.http_services).unwrap();
        let combined = format!("{mw_json}{svc_json}");

        for secret in [
            "super-secret-lapi-key-999",
            "/run/secrets/crowdsec_key",
            "SECRET_CA_PEM",
            "/run/secrets/lapi_ca.pem",
            "/etc/crowdsec/ban.html",
            "/etc/crowdsec/captcha.html",
            "turnstile-secret-42",
            "capverifypass",
            "/var/lib/geoblock/GeoLite2-Country.mmdb",
            "lapipass",
            "captcha-secret-xyz",
            "ultra-secret-token",
            "secret-api-key-123",
            "secret-session-id",
            "$apr1$secret$hashvalue",
            "/etc/axle/htpasswd",
            "deadbeefdigest",
            "/etc/axle/htdigest",
            "fwdsecret",
            "topsecret",
        ] {
            assert!(
                !combined.contains(secret),
                "secret '{secret}' leaked into Traefik API snapshot: {combined}"
            );
        }

        // Typed HTTP middlewares are present with accurate `kind` and redacted configs.
        assert_eq!(
            snap.http_middlewares["basic-auth-mw@file"].kind,
            "basicAuth"
        );
        assert!(snap.http_middlewares["basic-auth-mw@file"]
            .config
            .contains_key("basicAuth"));
        assert_eq!(
            snap.http_middlewares["digest-auth-mw@file"].kind,
            "digestAuth"
        );
        assert_eq!(
            snap.http_middlewares["fwd-auth-mw@file"].kind,
            "forwardAuth"
        );
        assert_eq!(
            snap.http_middlewares["ip-allow-mw@file"].kind,
            "ipAllowList"
        );
        assert_eq!(snap.http_middlewares["geo-mw@file"].kind, "plugin");
        assert!(snap.http_middlewares["geo-mw@file"].config["plugin"]
            .get("geoblock")
            .is_some());
        assert!(mw_json.contains("accessControlAllowOriginList"));

        // Non-LB services report accurate `kind` and config blocks.
        assert_eq!(snap.http_services["canary-svc@file"].kind, "weighted");
        assert!(snap.http_services["canary-svc@file"].weighted.is_some());
        assert_eq!(snap.http_services["mirror-svc@file"].kind, "mirroring");
        assert!(snap.http_services["mirror-svc@file"].mirroring.is_some());
        assert_eq!(snap.http_services["failover-svc@file"].kind, "failover");
        assert!(snap.http_services["failover-svc@file"].failover.is_some());

        // Custom TCP entrypoint name & tcp.middlewares overview count.
        assert!(snap.entrypoints.contains_key("postgres"));
        assert!(!snap.entrypoints.contains_key("tcp-5432"));
        assert_eq!(snap.overview.tcp.middlewares.total, 1);

        // Benign headers and values remain intact.
        assert!(mw_json.contains("public-value"));
        assert!(mw_json.contains("\"X-Served-By\":\"axle\""));
        assert!(mw_json.contains(REDACTED));
        // `usedBy` populated on middlewares and services.
        assert_eq!(
            snap.http_middlewares["crowdsec@file"].used_by,
            vec!["dash@file".to_string()]
        );
        assert_eq!(
            snap.http_services["dash-svc@file"].used_by,
            vec!["dash@file".to_string()]
        );
    }

    #[test]
    fn sanitize_json_propagates_recursively_through_nested_structures_and_snake_kebab_keys() {
        let raw = serde_json::json!({
            "credentials": {
                "value": "nested-cred-secret",
                "nested": { "inner": "deep-cred-secret" }
            },
            "tokens": [
                { "value": "arr-obj-token-secret" },
                { "id": "tok-id-secret" }
            ],
            "users": [["nested-array-htpasswd-1", "nested-array-htpasswd-2"]],
            "key_file": "/run/secrets/a.key",
            "key-file": "/run/secrets/b.key",
            "users_file": "/etc/htpasswd-1",
            "users-file": "/etc/htpasswd-2",
            "set-cookie": "sid=kebab-cookie-secret",
            "set_cookie": "sid=snake-cookie-secret",
            "customHeaders": {
                "X-Auth-Custom": ["hdr-arr-secret-1", "hdr-arr-secret-2"],
                "X-Safe": ["public-arr-val"]
            },
            "benign": "still-visible"
        });

        let sanitized = sanitize_json_value(None, &raw);
        let serialized = serde_json::to_string(&sanitized).unwrap();

        for secret in [
            "nested-cred-secret",
            "deep-cred-secret",
            "arr-obj-token-secret",
            "tok-id-secret",
            "nested-array-htpasswd-1",
            "nested-array-htpasswd-2",
            "/run/secrets/a.key",
            "/run/secrets/b.key",
            "/etc/htpasswd-1",
            "/etc/htpasswd-2",
            "kebab-cookie-secret",
            "snake-cookie-secret",
            "hdr-arr-secret-1",
            "hdr-arr-secret-2",
        ] {
            assert!(
                !serialized.contains(secret),
                "secret '{secret}' leaked into sanitized JSON: {serialized}"
            );
        }

        assert_eq!(sanitized["credentials"]["value"], REDACTED);
        assert_eq!(sanitized["credentials"]["nested"]["inner"], REDACTED);
        assert_eq!(sanitized["tokens"][0]["value"], REDACTED);
        assert_eq!(sanitized["users"][0][0], REDACTED);
        assert_eq!(sanitized["customHeaders"]["X-Auth-Custom"][0], REDACTED);
        assert_eq!(sanitized["customHeaders"]["X-Auth-Custom"][1], REDACTED);
        assert_eq!(sanitized["customHeaders"]["X-Safe"][0], "public-arr-val");
        assert_eq!(sanitized["benign"], "still-visible");
    }

    #[test]
    fn sanitize_headers_redacts_bearer_basic_digest_url_userinfo_and_case_variants() {
        let mut hdrs = HashMap::new();
        hdrs.insert(
            "X-Custom".to_string(),
            "Bearer my-bearer-secret".to_string(),
        );
        hdrs.insert(
            "X-Custom-Lower".to_string(),
            "bearer lower-secret".to_string(),
        );
        hdrs.insert(
            "X-Custom-Basic".to_string(),
            "Basic dXNlcjpwYXNz".to_string(),
        );
        hdrs.insert(
            "X-Custom-Digest".to_string(),
            "Digest username=\"admin\", response=\"deadbeef\"".to_string(),
        );
        hdrs.insert(
            "X-Target".to_string(),
            "https://user:pass@backend.internal/api".to_string(),
        );
        hdrs.insert(
            "PROXY-AUTHORIZATION".to_string(),
            "Basic cHJveHk6c2VjcmV0".to_string(),
        );
        hdrs.insert("x-auth-token".to_string(), "tok-case-variant".to_string());
        hdrs.insert("X-Served-By".to_string(), "axle".to_string());
        hdrs.insert("X-Delete".to_string(), String::new());
        hdrs.insert("X-Benign-Word".to_string(), "Bearer".to_string());

        let sanitized = sanitize_header_map(&hdrs);
        let serialized = serde_json::to_string(&sanitized).unwrap();

        for secret in [
            "my-bearer-secret",
            "lower-secret",
            "dXNlcjpwYXNz",
            "deadbeef",
            "user:pass",
            "cHJveHk6c2VjcmV0",
            "tok-case-variant",
        ] {
            assert!(
                !serialized.contains(secret),
                "secret '{secret}' leaked into sanitized headers: {serialized}"
            );
        }

        assert_eq!(sanitized["X-Custom"], REDACTED);
        assert_eq!(sanitized["X-Custom-Lower"], REDACTED);
        assert_eq!(sanitized["X-Custom-Basic"], REDACTED);
        assert_eq!(sanitized["X-Custom-Digest"], REDACTED);
        assert_eq!(sanitized["PROXY-AUTHORIZATION"], REDACTED);
        assert_eq!(sanitized["x-auth-token"], REDACTED);
        assert_eq!(
            sanitized["X-Target"],
            "https://[REDACTED]@backend.internal/api"
        );
        assert_eq!(sanitized["X-Served-By"], "axle");
        assert_eq!(sanitized["X-Delete"], "");
        assert_eq!(sanitized["X-Benign-Word"], "Bearer");
    }

    #[test]
    fn normalizes_server_health_keys_and_brackets_ipv6_l4_entrypoints() {
        assert_eq!(
            normalize_server_health_key("HTTP://127.0.0.1:8080/"),
            normalize_server_health_key("http://127.0.0.1:8080")
        );
        assert_eq!(
            normalize_server_health_key("HTTPS://u:p@backend.local:8443///"),
            "https://[REDACTED]@backend.local:8443"
        );

        let svc = ApiHttpService {
            load_balancer: Some(ApiHttpLoadBalancer {
                servers: vec![ApiHttpServer {
                    url: "HTTP://127.0.0.1:8080/".to_string(),
                    weight: None,
                }],
                strategy: None,
                pass_host_header: None,
                servers_transport: None,
                sticky: None,
            }),
            weighted: None,
            mirroring: None,
            failover: None,
            status: "enabled".to_string(),
            used_by: Vec::new(),
            server_status: BTreeMap::new(),
            name: "svc@http".to_string(),
            provider: "http".to_string(),
            kind: "loadbalancer".to_string(),
            error: Vec::new(),
        };
        let mut by_host = HashMap::new();
        by_host.insert("http://127.0.0.1:8080".to_string(), false);
        let health = LiveHostHealth {
            by_service_and_host: HashMap::new(),
            by_host,
        };
        let overlaid = apply_live_server_status(&svc, &health);
        assert_eq!(
            overlaid
                .server_status
                .get("HTTP://127.0.0.1:8080/")
                .map(String::as_str),
            Some("DOWN")
        );

        // IPv6 L4 bind IP must be bracketed as `[::]:5432/tcp` and `[::]:51820/udp`
        let mut l4_state = L4DesiredState::default();
        l4_state.tcp_ports.insert(
            5432,
            crate::proxy::l4::tcp::TcpTargetSet {
                servers: ["127.0.0.1:5432".to_string()].into(),
                proxy_protocol: None,
                sticky_ip: false,
                entrypoint: Some("tcp-5432".to_string()),
                router_name: Some("pg-router".to_string()),
                routes: Vec::new(),
                weights: None,
            },
        );
        l4_state.udp_ports.insert(
            51820,
            crate::proxy::l4::udp::UdpTargetSet {
                servers: ["127.0.0.1:51820".to_string()].into(),
                sticky_ip: false,
                entrypoint: Some("udp-51820".to_string()),
                router_name: Some("wg-router".to_string()),
                weights: None,
            },
        );
        let opts = TranslatorOptions {
            server: ServerConfig::default(),
            http_entrypoint: "web".to_string(),
            https_entrypoint: "websecure".to_string(),
            web_middlewares: Vec::new(),
            websecure_middlewares: Vec::new(),
            api_base_url: "http://pangolin:3001/api/v1".to_string(),
            insecure_skip_verify: true,
            trust_ips: Vec::new(),
            disable_default_cf_ips: false,
            allow_raw_resources: true,
            tcp_entrypoints: Default::default(),
            udp_entrypoints: Default::default(),
            default_rule_syntax: Default::default(),
        };
        let mut snap = TraefikApiSnapshot::build(
            &TraefikDynamicConfig::default(),
            &TraefikDynamicConfig::default(),
            &opts,
            &l4_state,
            &HashMap::new(),
        );
        let meta = TraefikApiRuntimeMeta {
            l4_bind_ip: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            ..Default::default()
        };
        snap.apply_runtime_meta(&opts, &l4_state, &meta);
        assert_eq!(snap.entrypoints["tcp-5432"].address, "[::]:5432/tcp");
        assert_eq!(snap.entrypoints["udp-51820"].address, "[::]:51820/udp");
    }

    #[test]
    fn sanitize_router_rule_handles_commas_whitespace_and_outer_literals() {
        // 1. Comma inside 1-arg Query value
        let r1 = sanitize_router_rule("Query(`token=foo,bar`)");
        assert!(!r1.contains("foo,bar"), "got {r1}");
        assert!(r1.contains(REDACTED), "got {r1}");

        // 2. Whitespace between matcher name and `(`
        let r2 = sanitize_router_rule(
            "Headers (`Authorization`, `Bearer s3cr3t`) && Query (`api_key=k123`)",
        );
        assert!(!r2.contains("s3cr3t"), "got {r2}");
        assert!(!r2.contains("k123"), "got {r2}");

        // 3. Matcher-like substring inside earlier literal must not break later redaction
        let r3 = sanitize_router_rule(
            "Path(`/docs/Headers(`) && Headers(`Authorization`, `Bearer topsecret`)",
        );
        assert!(r3.contains("Path(`/docs/Headers(`)"), "got {r3}");
        assert!(!r3.contains("topsecret"), "got {r3}");
        assert!(r3.contains(REDACTED), "got {r3}");

        // 4. Secret-shaped value under custom header name & malformed unclosed rule fail closed
        let r4 = sanitize_router_rule("Headers(`X-Custom`, `Bearer eyJhbGciOiJIUzI1NiJ9.a.b`)");
        assert!(!r4.contains("eyJhbGci"), "got {r4}");
        let r5 = sanitize_router_rule("Headers(`Authorization`, `Bearer leaked_unclosed");
        assert!(!r5.contains("leaked_unclosed"), "got {r5}");
        assert!(r5.contains(REDACTED), "got {r5}");
        let r6 = sanitize_router_rule("Host(\"broken) && Headers(`Authorization`, `Bearer leak2`)");
        assert!(!r6.contains("leak2"), "got {r6}");
        assert!(r6.contains(REDACTED), "got {r6}");
    }
}
