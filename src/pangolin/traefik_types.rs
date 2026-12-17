//! Serde models for Traefik v3 dynamic configuration JSON (from Pangolin `/api/v1/traefik-config`)
//! and YAML (from Pangolin `dynamic_config.yml`).

use crate::middleware::badger::BadgerConfig;
use crate::middleware::crowdsec::CrowdSecConfig;
use crate::middleware::geoblock::GeoBlockConfig;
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
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpServer {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub weight: Option<u32>,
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
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpServersTransport {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: Option<bool>,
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
    #[serde(default)]
    pub geoblock: Option<GeoBlockConfig>,
    /// Capture aliased or unrecognized plugin keys (e.g. `plugin.bouncer:`, `plugin.geoBlock:`)
    /// so the translator can recognize known aliases / structural CrowdSec blocks while still
    /// failing closed on genuinely unknown plugins.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl TraefikPluginMiddleware {
    #[inline]
    fn is_crowdsec_key_alias(key: &str) -> bool {
        let lower = key.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "crowdsec"
                | "bouncer"
                | "crowdsec-bouncer"
                | "crowdsec-bouncer-traefik-plugin"
                | "crowdsecbouncer"
                | "crowdsec_bouncer"
        )
    }

    #[inline]
    fn looks_like_crowdsec_object(val: &serde_json::Value) -> bool {
        let Some(obj) = val.as_object() else {
            return false;
        };
        const MARKERS: &[&str] = &[
            "crowdsecLapiHost",
            "crowdsecLapiKey",
            "crowdsecLapiKeyFile",
            "crowdsecMode",
            "crowdsecAppsecHost",
            "crowdsecAppsecEnabled",
        ];
        MARKERS.iter().any(|k| obj.contains_key(*k))
    }

    #[inline]
    fn is_geoblock_key_alias(key: &str) -> bool {
        let lower = key.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "geoblock" | "geo-block" | "traefik-geoblock" | "geoblock-traefik-plugin"
        )
    }

    /// Extract a `CrowdSecConfig` from `plugin.crowdsec`, a known CrowdSec alias (`bouncer`,
    /// `crowdsec-bouncer`, `crowdsec-bouncer-traefik-plugin`, `crowdsecBouncer`), or a plugin
    /// block structurally containing CrowdSec config keys.
    pub fn extract_crowdsec(&self) -> Option<Result<CrowdSecConfig, String>> {
        if let Some(ref cfg) = self.crowdsec {
            return Some(Ok(cfg.clone()));
        }
        let mut keys: Vec<&String> = self.extra.keys().collect();
        keys.sort();
        for key in keys {
            let val = &self.extra[key];
            if Self::is_crowdsec_key_alias(key) || Self::looks_like_crowdsec_object(val) {
                return Some(
                    serde_json::from_value::<CrowdSecConfig>(val.clone())
                        .map_err(|e| format!("invalid CrowdSec plugin config under '{key}': {e}")),
                );
            }
        }
        None
    }

    /// Extract a `GeoBlockConfig` from `plugin.geoblock` or a known GeoBlock alias (`geoBlock`,
    /// `traefik-geoblock`, `geo-block`, `geoblock-traefik-plugin`).
    pub fn extract_geoblock(&self) -> Option<Result<GeoBlockConfig, String>> {
        if let Some(ref cfg) = self.geoblock {
            return Some(Ok(cfg.clone()));
        }
        let mut keys: Vec<&String> = self.extra.keys().collect();
        keys.sort();
        for key in keys {
            if Self::is_geoblock_key_alias(key) {
                let val = &self.extra[key];
                return Some(
                    serde_json::from_value::<GeoBlockConfig>(val.clone())
                        .map_err(|e| format!("invalid GeoBlock plugin config under '{key}': {e}")),
                );
            }
        }
        None
    }

    /// Return any keys in `plugin.extra` that are NOT recognized as CrowdSec or GeoBlock plugins.
    pub fn unknown_plugin_keys(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .extra
            .iter()
            .filter(|(k, v)| {
                !Self::is_crowdsec_key_alias(k)
                    && !Self::looks_like_crowdsec_object(v)
                    && !Self::is_geoblock_key_alias(k)
            })
            .map(|(k, _)| k.as_str())
            .collect();
        out.sort_unstable();
        out
    }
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
