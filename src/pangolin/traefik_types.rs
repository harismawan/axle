//! Serde models for Traefik v3 dynamic configuration JSON (from Pangolin `/api/v1/traefik-config`)
//! and YAML (from Pangolin `dynamic_config.yml`).

use crate::middleware::badger::BadgerConfig;
use crate::middleware::crowdsec::CrowdSecConfig;
use crate::middleware::geoblock::GeoBlockConfig;
use serde::{Deserialize, Serialize};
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
            dst.middlewares.extend(o_tcp.middlewares);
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
            dst.certificates.extend(o_tls.certificates);
            dst.stores.extend(o_tls.stores);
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
    #[serde(default)]
    pub rule_syntax: Option<String>,
    #[serde(default)]
    pub observability: Option<TraefikRouterObservability>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRouterObservability {
    #[serde(default)]
    pub access_logs: Option<bool>,
    #[serde(default)]
    pub metrics: Option<bool>,
    #[serde(default)]
    pub tracing: Option<bool>,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikWeightedService {
    #[serde(default)]
    pub services: Vec<TraefikWeightedServiceEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticky: Option<TraefikHttpSticky>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikWeightedServiceEntry {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikMirroringService {
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub mirrors: Vec<TraefikMirrorEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_size: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikMirrorEntry {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub percent: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikFailoverService {
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub fallback: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    pub passive_health_check: Option<TraefikPassiveHealthCheck>,
    #[serde(default)]
    pub response_forwarding: Option<TraefikResponseForwarding>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikPassiveHealthCheck {
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub failure_window: Option<String>,
    #[serde(default)]
    pub max_failed_attempts: Option<u32>,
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
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub interval: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub timeout: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub follow_redirects: Option<bool>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub unhealthy_interval: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikResponseForwarding {
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub flush_interval: Option<String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpServer {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub weight: Option<u32>,
    #[serde(default)]
    pub preserve_path: Option<bool>,
}

impl std::fmt::Debug for TraefikHttpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TraefikHttpServer")
            .field("url", &crate::config::redact_configured_url(&self.url))
            .field("weight", &self.weight)
            .field("preserve_path", &self.preserve_path)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikHttpSticky {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<TraefikStickyCookie>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikStickyCookie {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub dial_timeout: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub response_header_timeout: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub idle_conn_timeout: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub ping_timeout: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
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

/// Deserialize a Traefik duration field that may be either a Go duration string (`"1s"`, `"100ms"`, `"1m"`)
/// or an integer number of seconds/nanoseconds (Traefik JSON/YAML occasionally encodes integers).
fn deserialize_opt_string_or_number<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s)),
        Some(serde_json::Value::Number(n)) => Ok(Some(n.to_string())),
        Some(_) => Err(serde::de::Error::custom(
            "expected duration string or number",
        )),
    }
}

/// Match `headers` option names case-insensitively, as Traefik does, so that a differently cased
/// security option is applied rather than reported as unknown.
fn deserialize_headers_middleware<'de, D>(
    deserializer: D,
) -> Result<Option<TraefikHeadersMiddleware>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    const KEYS: [&str; 28] = [
        "customRequestHeaders",
        "customResponseHeaders",
        "contentTypeNosniff",
        "frameDeny",
        "customFrameOptionsValue",
        "referrerPolicy",
        "stsSeconds",
        "stsIncludeSubdomains",
        "stsPreload",
        "forceSTSHeader",
        "browserXssFilter",
        "contentSecurityPolicy",
        "permissionsPolicy",
        "accessControlAllowOriginList",
        "accessControlAllowOriginListRegex",
        "accessControlAllowMethods",
        "accessControlAllowHeaders",
        "accessControlAllowCredentials",
        "accessControlExposeHeaders",
        "accessControlMaxAge",
        "addVaryHeader",
        "allowedHosts",
        "hostsProxyHeaders",
        "sslProxyHeaders",
        "customBrowserXSSValue",
        "contentSecurityPolicyReportOnly",
        "publicKey",
        "isDevelopment",
    ];

    struct CanonicalKeys<A> {
        inner: A,
        seen: Vec<&'static str>,
    }

    impl<'de, A: serde::de::MapAccess<'de>> serde::de::MapAccess<'de> for CanonicalKeys<A> {
        type Error = A::Error;

        fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, Self::Error> {
            use serde::de::IntoDeserializer as _;
            let Some(key) = self.inner.next_key::<String>()? else {
                return Ok(None);
            };
            let key = match KEYS.iter().find(|k| k.eq_ignore_ascii_case(&key)) {
                // Reported as an unsupported option, so only this middleware fails closed.
                Some(k) if self.seen.contains(k) => format!("{k} (duplicate)"),
                Some(k) => {
                    self.seen.push(k);
                    k.to_string()
                }
                None => key,
            };
            seed.deserialize(key.into_deserializer()).map(Some)
        }

        fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
            &mut self,
            seed: V,
        ) -> Result<V::Value, Self::Error> {
            self.inner.next_value_seed(seed)
        }
    }

    struct HeadersVisitor;

    impl<'de> serde::de::Visitor<'de> for HeadersVisitor {
        type Value = Option<TraefikHeadersMiddleware>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a headers middleware mapping")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_map(self)
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            use serde::Deserialize as _;
            TraefikHeadersMiddleware::deserialize(serde::de::value::MapAccessDeserializer::new(
                CanonicalKeys {
                    inner: map,
                    seen: Vec::new(),
                },
            ))
            .map(Some)
        }
    }

    deserializer.deserialize_option(HeadersVisitor)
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
    #[serde(default, deserialize_with = "deserialize_headers_middleware")]
    pub headers: Option<TraefikHeadersMiddleware>,
    #[serde(default)]
    pub strip_prefix: Option<TraefikStripPrefix>,
    #[serde(default)]
    pub strip_prefix_regex: Option<TraefikStripPrefixRegex>,
    #[serde(default)]
    pub add_prefix: Option<TraefikAddPrefix>,
    #[serde(default)]
    pub replace_path: Option<TraefikReplacePath>,
    #[serde(default)]
    pub replace_path_regex: Option<TraefikReplacePathRegex>,
    #[serde(default, alias = "passTLSClientCert")]
    pub pass_tls_client_cert: Option<TraefikPassTlsClientCert>,
    #[serde(default)]
    pub rate_limit: Option<TraefikRateLimit>,
    #[serde(default)]
    pub compress: Option<TraefikCompress>,
    #[serde(default)]
    pub circuit_breaker: Option<TraefikCircuitBreaker>,
    #[serde(default)]
    pub retry: Option<TraefikRetry>,
    #[serde(default)]
    pub ip_allow_list: Option<TraefikIpAllowList>,
    #[serde(default)]
    pub ip_white_list: Option<TraefikIpAllowList>,
    #[serde(default)]
    pub basic_auth: Option<TraefikBasicAuth>,
    #[serde(default)]
    pub digest_auth: Option<TraefikDigestAuth>,
    #[serde(default)]
    pub forward_auth: Option<TraefikForwardAuth>,
    #[serde(default)]
    pub buffering: Option<TraefikBuffering>,
    #[serde(default)]
    pub in_flight_req: Option<TraefikInFlightReq>,
    #[serde(default)]
    pub errors: Option<TraefikErrors>,
    #[serde(default)]
    pub content_type: Option<TraefikContentType>,
    #[serde(default)]
    pub grpc_web: Option<TraefikGrpcWeb>,
    #[serde(default)]
    pub chain: Option<TraefikChainMiddleware>,
    /// Capture unrecognized Traefik middleware types so the translator fails closed instead
    /// of silently dropping security controls.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl TraefikHttpMiddleware {
    /// Returns `true` if any recognized non-`chain` middleware field is configured.
    pub fn has_any_non_chain_field(&self) -> bool {
        self.plugin.is_some()
            || self.redirect_scheme.is_some()
            || self.redirect_regex.is_some()
            || self.headers.is_some()
            || self.strip_prefix.is_some()
            || self.strip_prefix_regex.is_some()
            || self.add_prefix.is_some()
            || self.replace_path.is_some()
            || self.replace_path_regex.is_some()
            || self.pass_tls_client_cert.is_some()
            || self.rate_limit.is_some()
            || self.compress.is_some()
            || self.circuit_breaker.is_some()
            || self.retry.is_some()
            || self.ip_allow_list.is_some()
            || self.ip_white_list.is_some()
            || self.basic_auth.is_some()
            || self.digest_auth.is_some()
            || self.forward_auth.is_some()
            || self.buffering.is_some()
            || self.in_flight_req.is_some()
            || self.errors.is_some()
            || self.content_type.is_some()
            || self.grpc_web.is_some()
    }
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
    // CORS fields
    #[serde(default)]
    pub access_control_allow_origin_list: Vec<String>,
    #[serde(default)]
    pub access_control_allow_origin_list_regex: Vec<String>,
    #[serde(default)]
    pub access_control_allow_methods: Vec<String>,
    #[serde(default)]
    pub access_control_allow_headers: Vec<String>,
    #[serde(default)]
    pub access_control_allow_credentials: Option<bool>,
    #[serde(default)]
    pub access_control_expose_headers: Vec<String>,
    #[serde(default)]
    pub access_control_max_age: Option<i64>,
    #[serde(default)]
    pub add_vary_header: Option<bool>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub hosts_proxy_headers: Vec<String>,
    #[serde(default)]
    pub ssl_proxy_headers: HashMap<String, String>,
    #[serde(
        default,
        rename = "customBrowserXSSValue",
        alias = "customBrowserXssValue"
    )]
    pub custom_browser_xss_value: Option<String>,
    #[serde(default)]
    pub content_security_policy_report_only: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub is_development: Option<bool>,
    /// Unrecognized keys (including Traefik v2-only `sslRedirect`/`sslHost`/`featurePolicy`)
    /// fail the middleware closed instead of silently dropping a security control.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl TraefikHeadersMiddleware {
    pub fn has_cors_fields(&self) -> bool {
        !self.access_control_allow_origin_list.is_empty()
            || !self.access_control_allow_origin_list_regex.is_empty()
            || !self.access_control_allow_methods.is_empty()
            || !self.access_control_allow_headers.is_empty()
            || self.access_control_allow_credentials.is_some()
            || !self.access_control_expose_headers.is_empty()
            || self.access_control_max_age.is_some()
            || self.add_vary_header.is_some()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikStripPrefix {
    #[serde(default)]
    pub prefixes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikStripPrefixRegex {
    #[serde(default)]
    pub regex: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikAddPrefix {
    #[serde(default)]
    pub prefix: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikReplacePath {
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikReplacePathRegex {
    #[serde(default)]
    pub regex: String,
    #[serde(default)]
    pub replacement: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikIpStrategy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<usize>,
    #[serde(default, alias = "excludedIPs", skip_serializing_if = "Vec::is_empty")]
    pub excluded_ips: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikSourceCriterion {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_strategy: Option<TraefikIpStrategy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_host: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRateLimit {
    #[serde(default)]
    pub average: f64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_number"
    )]
    pub period: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_criterion: Option<TraefikSourceCriterion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redis: Option<TraefikRateLimitRedis>,
}

/// `rateLimit.redis` distributed rate limiting backend.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRateLimitRedis {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TraefikRateLimitRedisTls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_size: Option<usize>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_number"
    )]
    pub read_timeout: Option<String>,
}

impl std::fmt::Debug for TraefikRateLimitRedis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let endpoints = self.endpoints.iter();
        let endpoints = endpoints.map(|e| crate::config::redact_configured_url(e));
        f.debug_struct("TraefikRateLimitRedis")
            .field("endpoints", &endpoints.collect::<Vec<_>>())
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("db", &self.db)
            .field("tls", &self.tls)
            .field("pool_size", &self.pool_size)
            .field("read_timeout", &self.read_timeout)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRateLimitRedisTls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure_skip_verify: Option<bool>,
    /// `ca`/`cert`/`key` are not supported by the Redis client and fail closed.
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, serde_json::Value>,
}

/// `grpcWeb` middleware (translates browser gRPC-Web calls to upstream gRPC).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikGrpcWeb {
    #[serde(default)]
    pub allow_origins: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikCompress {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encodings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_content_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub included_content_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_response_body_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_encoding: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikCircuitBreaker {
    #[serde(default)]
    pub expression: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_number"
    )]
    pub check_period: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_number"
    )]
    pub fallback_duration: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_number"
    )]
    pub recovery_duration: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_code: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikRetry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_string_or_number"
    )]
    pub initial_interval: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikIpAllowList {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_range: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_strategy: Option<TraefikIpStrategy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_status_code: Option<u16>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikBasicAuth {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_header: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_field: Option<String>,
}

impl std::fmt::Debug for TraefikBasicAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TraefikBasicAuth")
            .field("user_count", &self.users.len())
            .field("users_file", &self.users_file)
            .field("realm", &self.realm)
            .field("remove_header", &self.remove_header)
            .field("header_field", &self.header_field)
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikDigestAuth {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_header: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_field: Option<String>,
}

impl std::fmt::Debug for TraefikDigestAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TraefikDigestAuth")
            .field("user_count", &self.users.len())
            .field("users_file", &self.users_file)
            .field("realm", &self.realm)
            .field("remove_header", &self.remove_header)
            .field("header_field", &self.header_field)
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikForwardAuth {
    #[serde(default)]
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_forward_header: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_response_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_response_headers_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_request_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_auth_cookies_to_response: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_body: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_size: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserve_location_header: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserve_request_method: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TraefikForwardAuthTls>,
}

impl std::fmt::Debug for TraefikForwardAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let safe_addr = crate::config::redact_configured_url(&self.address);
        f.debug_struct("TraefikForwardAuth")
            .field("address", &safe_addr)
            .field("trust_forward_header", &self.trust_forward_header)
            .field("auth_response_headers", &self.auth_response_headers)
            .field(
                "auth_response_headers_regex",
                &self.auth_response_headers_regex,
            )
            .field("auth_request_headers", &self.auth_request_headers)
            .field(
                "add_auth_cookies_to_response",
                &self.add_auth_cookies_to_response,
            )
            .field("header_field", &self.header_field)
            .field("forward_body", &self.forward_body)
            .field("max_body_size", &self.max_body_size)
            .field("tls", &self.tls)
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikForwardAuthTls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure_skip_verify: Option<bool>,
    #[serde(flatten, skip_serializing)]
    pub extra: std::collections::BTreeMap<String, serde_json::Value>,
}

impl std::fmt::Debug for TraefikForwardAuthTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let extra_keys: Vec<&str> = self.extra.keys().map(String::as_str).collect();
        f.debug_struct("TraefikForwardAuthTls")
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("extra_keys", &extra_keys)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikBuffering {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_body_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_request_body_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_body_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_response_body_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_expression: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikInFlightReq {
    #[serde(default)]
    pub amount: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_criterion: Option<TraefikSourceCriterion>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikErrors {
    #[serde(default)]
    pub status: Vec<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub status_rewrites: HashMap<String, u16>,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub query: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikContentType {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_detect: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikPassTlsClientCert {
    #[serde(default)]
    pub pem: Option<bool>,
    #[serde(default)]
    pub info: Option<TraefikPassTlsClientCertInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikPassTlsClientCertInfo {
    #[serde(default)]
    pub not_after: Option<bool>,
    #[serde(default)]
    pub not_before: Option<bool>,
    #[serde(default)]
    pub sans: Option<bool>,
    #[serde(default)]
    pub serial_number: Option<bool>,
    #[serde(default)]
    pub subject: Option<TraefikDistinguishedName>,
    #[serde(default)]
    pub issuer: Option<TraefikDistinguishedName>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikDistinguishedName {
    #[serde(default)]
    pub country: Option<bool>,
    #[serde(default)]
    pub province: Option<bool>,
    #[serde(default)]
    pub locality: Option<bool>,
    #[serde(default)]
    pub organization: Option<bool>,
    #[serde(default)]
    pub organizational_unit: Option<bool>,
    #[serde(default)]
    pub common_name: Option<bool>,
    #[serde(default)]
    pub serial_number: Option<bool>,
    #[serde(default)]
    pub domain_component: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikChainMiddleware {
    #[serde(default)]
    pub middlewares: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpConfig {
    #[serde(default)]
    pub routers: HashMap<String, TraefikTcpRouter>,
    #[serde(default)]
    pub services: HashMap<String, TraefikTcpService>,
    #[serde(default)]
    pub middlewares: HashMap<String, TraefikTcpMiddleware>,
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
    #[serde(default)]
    pub middlewares: Vec<String>,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub tls: Option<TraefikTcpRouterTls>,
    #[serde(default)]
    pub rule_syntax: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpRouterTls {
    #[serde(default)]
    pub passthrough: bool,
    #[serde(default)]
    pub cert_resolver: Option<String>,
    #[serde(default)]
    pub options: Option<String>,
    #[serde(default)]
    pub domains: Vec<TraefikTlsDomain>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpMiddleware {
    #[serde(default)]
    pub ip_allow_list: Option<TraefikTcpIpAllowList>,
    #[serde(default)]
    pub ip_white_list: Option<TraefikTcpIpAllowList>,
    #[serde(default)]
    pub in_flight_conn: Option<TraefikTcpInFlightConn>,
    /// Capture unrecognized TCP middleware types so we fail closed (drop/reject) instead of
    /// silently bypassing security controls.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpIpAllowList {
    #[serde(default)]
    pub source_range: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpInFlightConn {
    #[serde(default)]
    pub amount: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpService {
    #[serde(default)]
    pub load_balancer: Option<TraefikTcpLoadBalancer>,
    #[serde(default)]
    pub weighted: Option<TraefikL4WeightedService>,
}

/// TCP/UDP `weighted` service (`services: [{name, weight}]`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikL4WeightedService {
    #[serde(default)]
    pub services: Vec<TraefikWeightedServiceEntry>,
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
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub dial_timeout: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub dial_keep_alive: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_or_number")]
    pub termination_delay: Option<String>,
    #[serde(default)]
    pub tls: Option<TraefikTcpTransportTls>,
    /// Unrecognized keys (e.g. `spiffe`) fail routers using this transport closed.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTcpTransportTls {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: Option<bool>,
    #[serde(default, rename = "rootCAs", alias = "rootCas")]
    pub root_cas: Vec<String>,
    #[serde(default)]
    pub certificates: Vec<TraefikTransportCert>,
    #[serde(default, rename = "peerCertURI", alias = "peerCertUri")]
    pub peer_cert_uri: Option<String>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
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
    #[serde(default)]
    pub weighted: Option<TraefikL4WeightedService>,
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
    /// TCP only: dial this server over TLS (settings from `serversTransport.tls`).
    #[serde(default)]
    pub tls: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTlsConfig {
    #[serde(default)]
    pub options: HashMap<String, TraefikTlsOption>,
    #[serde(default)]
    pub certificates: Vec<TraefikTlsCertificate>,
    #[serde(default)]
    pub stores: HashMap<String, TraefikTlsStore>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTlsCertificate {
    #[serde(default)]
    pub cert_file: String,
    #[serde(default)]
    pub key_file: String,
    #[serde(default)]
    pub stores: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTlsStore {
    #[serde(default)]
    pub default_certificate: Option<TraefikTlsCertificate>,
    #[serde(default)]
    pub default_generated_cert: Option<TraefikDefaultGeneratedCert>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikDefaultGeneratedCert {
    #[serde(default)]
    pub resolver: Option<String>,
    #[serde(default)]
    pub domain: Option<TraefikTlsDomain>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraefikTlsOption {
    #[serde(default)]
    pub client_auth: Option<TraefikClientAuth>,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub max_version: Option<String>,
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    #[serde(default)]
    pub curve_preferences: Vec<String>,
    #[serde(default)]
    pub sni_strict: Option<bool>,
    #[serde(default)]
    pub alpn_protocols: Vec<String>,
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
