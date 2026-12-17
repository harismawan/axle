//! Serde models for Traefik v3 dynamic configuration JSON (from Pangolin `/api/v1/traefik-config`)
//! and YAML (from Pangolin `dynamic_config.yml`).

use crate::middleware::badger::BadgerConfig;
use crate::middleware::crowdsec::CrowdSecConfig;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikDynamicConfig {
    #[serde(default)]
    pub http: Option<TraefikHttpConfig>,
    #[serde(default)]
    pub tcp: Option<TraefikTcpConfig>,
    #[serde(default)]
    pub udp: Option<TraefikUdpConfig>,
    #[serde(default)]
    pub tls: Option<TraefikTlsConfig>,
}

impl TraefikDynamicConfig {
    /// Merge `other` (e.g. dynamic HTTP provider response) on top of `self` (e.g. static file config).
    pub fn merge(&mut self, other: TraefikDynamicConfig) {
        if let Some(o_http) = other.http {
            let dst = self.http.get_or_insert_with(Default::default);
            dst.routers.extend(o_http.routers);
            dst.services.extend(o_http.services);
            dst.middlewares.extend(o_http.middlewares);
            dst.servers_transports.extend(o_http.servers_transports);
        }
        if let Some(o_tcp) = other.tcp {
            let dst = self.tcp.get_or_insert_with(Default::default);
            dst.routers.extend(o_tcp.routers);
            dst.services.extend(o_tcp.services);
            dst.servers_transports.extend(o_tcp.servers_transports);
        }
        if let Some(o_udp) = other.udp {
            let dst = self.udp.get_or_insert_with(Default::default);
            dst.routers.extend(o_udp.routers);
            dst.services.extend(o_udp.services);
        }
        if let Some(o_tls) = other.tls {
            let dst = self.tls.get_or_insert_with(Default::default);
            dst.options.extend(o_tls.options);
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpConfig {
    #[serde(default)]
    pub routers: HashMap<String, TraefikHttpRouter>,
    #[serde(default)]
    pub services: HashMap<String, TraefikHttpService>,
    #[serde(default)]
    pub middlewares: HashMap<String, TraefikHttpMiddleware>,
    #[serde(default)]
    pub servers_transports: HashMap<String, TraefikHttpServersTransport>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpRouter {
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub entry_points: Vec<String>,
    #[serde(default)]
    pub middlewares: Vec<String>,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub tls: Option<TraefikRouterTls>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRouterTls {
    #[serde(default)]
    pub cert_resolver: Option<String>,
    #[serde(default)]
    pub options: Option<String>,
    #[serde(default)]
    pub domains: Vec<TraefikTlsDomain>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTlsDomain {
    #[serde(default)]
    pub main: String,
    #[serde(default)]
    pub sans: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpService {
    #[serde(default)]
    pub load_balancer: Option<TraefikHttpLoadBalancer>,
    #[serde(default)]
    pub weighted: Option<TraefikWeightedService>,
    #[serde(default)]
    pub mirroring: Option<TraefikMirroringService>,
    #[serde(default)]
    pub failover: Option<TraefikFailoverService>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikWeightedService {
    #[serde(default)]
    pub services: Vec<TraefikWeightedServiceEntry>,
    #[serde(default)]
    pub sticky: Option<TraefikHttpSticky>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikWeightedServiceEntry {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub weight: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikMirroringService {
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub mirrors: Vec<TraefikMirrorEntry>,
    #[serde(default)]
    pub max_body_size: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikMirrorEntry {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub percent: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikFailoverService {
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub fallback: String,
    #[serde(default)]
    pub health_check: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpLoadBalancer {
    #[serde(default)]
    pub servers: Vec<TraefikHttpServer>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub pass_host_header: Option<bool>,
    #[serde(default)]
    pub servers_transport: Option<String>,
    #[serde(default)]
    pub sticky: Option<TraefikHttpSticky>,
    #[serde(default)]
    pub health_check: Option<TraefikHealthCheck>,
    #[serde(default)]
    pub response_forwarding: Option<TraefikResponseForwarding>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHealthCheck {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub follow_redirects: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikResponseForwarding {
    #[serde(default)]
    pub flush_interval: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpServer {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub weight: Option<u32>,
    #[serde(default)]
    pub preserve_path: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpSticky {
    #[serde(default)]
    pub cookie: Option<TraefikStickyCookie>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikStickyCookie {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub secure: Option<bool>,
    #[serde(default)]
    pub http_only: Option<bool>,
    #[serde(default)]
    pub same_site: Option<String>,
    #[serde(default)]
    pub max_age: Option<i64>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTransportCert {
    #[serde(default)]
    pub cert_file: String,
    #[serde(default)]
    pub key_file: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikForwardingTimeouts {
    #[serde(default)]
    pub dial_timeout: Option<String>,
    #[serde(default)]
    pub response_header_timeout: Option<String>,
    #[serde(default)]
    pub idle_conn_timeout: Option<String>,
    #[serde(default)]
    pub ping_timeout: Option<String>,
    #[serde(default)]
    pub read_idle_timeout: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpServersTransport {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: Option<bool>,
    #[serde(default, rename = "rootCAs", alias = "rootCas")]
    pub root_cas: Vec<String>,
    #[serde(default)]
    pub certificates: Vec<TraefikTransportCert>,
    #[serde(default, rename = "disableHTTP2", alias = "disableHttp2")]
    pub disable_http2: Option<bool>,
    #[serde(default)]
    pub max_idle_conns_per_host: Option<usize>,
    #[serde(default)]
    pub forwarding_timeouts: Option<TraefikForwardingTimeouts>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpMiddleware {
    #[serde(default)]
    pub plugin: Option<TraefikPluginMiddleware>,
    #[serde(default)]
    pub redirect_scheme: Option<TraefikRedirectScheme>,
    #[serde(default)]
    pub redirect_regex: Option<TraefikRedirectRegex>,
    #[serde(default)]
    pub headers: Option<TraefikHeadersMiddleware>,
    #[serde(default)]
    pub strip_prefix: Option<TraefikStripPrefix>,
    #[serde(default)]
    pub add_prefix: Option<TraefikAddPrefix>,
    #[serde(default)]
    pub replace_path_regex: Option<TraefikReplacePathRegex>,
    #[serde(default, alias = "passTLSClientCert")]
    pub pass_tls_client_cert: Option<serde_json::Value>,
    #[serde(default)]
    pub rate_limit: Option<TraefikRateLimit>,
    #[serde(default)]
    pub chain: Option<TraefikChainMiddleware>,
    /// Capture unrecognized Traefik middleware types (e.g. `basicAuth`, `digestAuth`,
    /// `forwardAuth`, `ipAllowList`, `ipWhiteList`) so the translator fails closed instead
    /// of silently dropping security controls.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikPluginMiddleware {
    #[serde(default)]
    pub badger: Option<BadgerConfig>,
    #[serde(default)]
    pub crowdsec: Option<CrowdSecConfig>,
    /// Capture any unrecognized plugin keys (e.g. `plugin.bouncer:`) so the translator can
    /// warn operators and fail closed when referenced as an injected entrypoint middleware.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRedirectScheme {
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub port: Option<String>,
    #[serde(default)]
    pub permanent: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRedirectRegex {
    #[serde(default)]
    pub regex: String,
    #[serde(default)]
    pub replacement: String,
    #[serde(default)]
    pub permanent: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHeadersMiddleware {
    #[serde(default)]
    pub custom_request_headers: HashMap<String, String>,
    #[serde(default)]
    pub custom_response_headers: HashMap<String, String>,
    #[serde(default)]
    pub content_type_nosniff: Option<bool>,
    #[serde(default)]
    pub frame_deny: Option<bool>,
    #[serde(default)]
    pub custom_frame_options_value: Option<String>,
    #[serde(default)]
    pub referrer_policy: Option<String>,
    #[serde(default)]
    pub sts_seconds: Option<u64>,
    #[serde(default)]
    pub sts_include_subdomains: Option<bool>,
    #[serde(default)]
    pub sts_preload: Option<bool>,
    #[serde(default, alias = "forceSTSHeader")]
    pub force_sts_header: Option<bool>,
    #[serde(default)]
    pub browser_xss_filter: Option<bool>,
    #[serde(default)]
    pub content_security_policy: Option<String>,
    #[serde(default)]
    pub permissions_policy: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikStripPrefix {
    #[serde(default)]
    pub prefixes: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikAddPrefix {
    #[serde(default)]
    pub prefix: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikReplacePathRegex {
    #[serde(default)]
    pub regex: String,
    #[serde(default)]
    pub replacement: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRateLimit {
    #[serde(default)]
    pub average: f64,
    #[serde(default)]
    pub burst: Option<u32>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikChainMiddleware {
    #[serde(default)]
    pub middlewares: Vec<String>,
}

// ---------------------------------------------------------------------------
// TCP / UDP Raw Resources
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpConfig {
    #[serde(default)]
    pub routers: HashMap<String, TraefikTcpRouter>,
    #[serde(default)]
    pub services: HashMap<String, TraefikTcpService>,
    #[serde(default)]
    pub servers_transports: HashMap<String, TraefikTcpServersTransport>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpRouter {
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub entry_points: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpService {
    #[serde(default)]
    pub load_balancer: Option<TraefikTcpLoadBalancer>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpLoadBalancer {
    #[serde(default)]
    pub servers: Vec<TraefikL4Server>,
    #[serde(default)]
    pub servers_transport: Option<String>,
    #[serde(default)]
    pub sticky: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpServersTransport {
    #[serde(default)]
    pub proxy_protocol: Option<TraefikProxyProtocol>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikProxyProtocol {
    #[serde(default)]
    pub version: u8,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikUdpConfig {
    #[serde(default)]
    pub routers: HashMap<String, TraefikUdpRouter>,
    #[serde(default)]
    pub services: HashMap<String, TraefikUdpService>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikUdpRouter {
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub entry_points: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikUdpService {
    #[serde(default)]
    pub load_balancer: Option<TraefikUdpLoadBalancer>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikUdpLoadBalancer {
    #[serde(default)]
    pub servers: Vec<TraefikL4Server>,
    #[serde(default)]
    pub sticky: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikL4Server {
    #[serde(default)]
    pub address: String,
}

// ---------------------------------------------------------------------------
// TLS Options (Per-resource mTLS CA bundles from Pangolin)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTlsConfig {
    #[serde(default)]
    pub options: HashMap<String, TraefikTlsOption>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTlsOption {
    #[serde(default)]
    pub client_auth: Option<TraefikClientAuth>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub curve_preferences: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikClientAuth {
    #[serde(default)]
    pub ca_files: Vec<String>,
    #[serde(default)]
    pub client_auth_type: String,
}

/// Strip Traefik provider suffix (`name@http`, `name@file`, `name@internal`).
pub fn strip_provider_suffix(name: &str) -> &str {
    name.split_once('@').map(|(n, _)| n).unwrap_or(name)
}
