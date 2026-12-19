pub mod compiled;
pub mod duration;
pub mod size;
pub mod validate;

use duration as duration_serde;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::time::Duration;

#[derive(Debug)]
pub enum ConfigError {
    Io {
        path: String,
        source: std::io::Error,
    },
    Yaml(serde_saphyr::Error),
    Validation(Vec<String>),
    Compile(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "failed to read config file '{path}': {source}"),
            Self::Yaml(err) => write!(f, "failed to parse YAML config: {err}"),
            Self::Validation(errs) => write!(f, "config validation failed:\n{}", errs.join("\n")),
            Self::Compile(msg) => write!(f, "config compilation failed: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Yaml(err) => Some(err),
            Self::Validation(_) | Self::Compile(_) => None,
        }
    }
}

impl From<serde_saphyr::Error> for ConfigError {
    fn from(err: serde_saphyr::Error) -> Self {
        Self::Yaml(err)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    /// Prometheus metrics configuration (e.g. custom latency histogram buckets)
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// OpenTelemetry distributed tracing configuration (disabled by default)
    #[serde(default)]
    pub tracing: TracingConfig,
    /// Optional Redis-backed cluster mode configuration (disabled by default)
    #[serde(default)]
    pub cluster: Option<ClusterConfig>,
    /// Global default CORS policy (overridable or disableable per endpoint)
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    /// Global default rate limit (overridable or disableable per endpoint)
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    /// Global default authentication (overridable or disableable per endpoint)
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    /// Global default whitelisted incoming headers forwarded to backends
    #[serde(default)]
    pub input_headers: Vec<String>,
    /// Global default whitelisted incoming query strings forwarded to backends
    #[serde(default)]
    pub input_query_strings: Vec<String>,
    /// Global default static headers set on outbound upstream requests (merged with endpoint `request_headers` and backend `extra_headers`)
    #[serde(default)]
    pub request_headers: HashMap<String, String>,
    /// Global default incoming client headers stripped before forwarding upstream (merged with endpoint and backend `remove_request_headers`)
    #[serde(default)]
    pub remove_request_headers: Vec<String>,
    /// Global default static headers appended to responses (merged with endpoint `response_headers`)
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
    /// Global default static headers set/overwritten on responses (merged with endpoint `set_response_headers`)
    #[serde(default)]
    pub set_response_headers: HashMap<String, String>,
    /// Global default upstream response headers stripped before returning to clients (merged with endpoint `remove_response_headers`)
    #[serde(default)]
    pub remove_response_headers: Vec<String>,
    /// Optional catch-all fallback backend (Kubernetes `defaultBackend` equivalent) invoked when no endpoint matches
    #[serde(default)]
    pub default_backend: Option<BackendConfig>,
    #[serde(default)]
    pub endpoints: Vec<EndpointConfig>,
    /// Optional Layer 4 raw TCP and UDP proxy listeners
    #[serde(default)]
    pub l4: L4Config,
}

pub const DEFAULT_L4_MAX_TCP_CONNECTIONS: usize = 4096;
pub const DEFAULT_L4_MAX_UDP_SESSIONS: usize = 1024;
pub const DEFAULT_L4_MAX_UDP_SESSIONS_PER_PORT: usize = 512;
pub const DEFAULT_L4_TCP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

fn default_l4_max_tcp_connections() -> usize {
    DEFAULT_L4_MAX_TCP_CONNECTIONS
}

fn default_l4_max_udp_sessions() -> usize {
    DEFAULT_L4_MAX_UDP_SESSIONS
}

fn default_l4_max_udp_sessions_per_port() -> usize {
    DEFAULT_L4_MAX_UDP_SESSIONS_PER_PORT
}

fn default_l4_tcp_drain_timeout() -> Duration {
    DEFAULT_L4_TCP_DRAIN_TIMEOUT
}

/// Layer 4 raw TCP and UDP proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct L4Config {
    /// Raw TCP proxy listeners
    #[serde(default)]
    pub tcp: Vec<L4TcpProxyConfig>,
    /// Raw UDP proxy listeners
    #[serde(default)]
    pub udp: Vec<L4UdpProxyConfig>,
    /// Global maximum concurrent L4 TCP connections across all listeners (default: 4096)
    #[serde(default = "default_l4_max_tcp_connections")]
    pub max_tcp_connections: usize,
    /// Global maximum concurrent L4 UDP NAT sessions across all listeners (default: 1024)
    #[serde(default = "default_l4_max_udp_sessions")]
    pub max_udp_sessions: usize,
    /// Maximum concurrent L4 UDP sessions per listening port (default: 512)
    #[serde(default = "default_l4_max_udp_sessions_per_port")]
    pub max_udp_sessions_per_port: usize,
    /// Grace period allowing active L4 TCP tunnels to finish on shutdown/listener removal (default: 5s)
    #[serde(default = "default_l4_tcp_drain_timeout", with = "duration_serde")]
    pub tcp_drain_timeout: Duration,
}

impl Default for L4Config {
    fn default() -> Self {
        Self {
            tcp: Vec::new(),
            udp: Vec::new(),
            max_tcp_connections: DEFAULT_L4_MAX_TCP_CONNECTIONS,
            max_udp_sessions: DEFAULT_L4_MAX_UDP_SESSIONS,
            max_udp_sessions_per_port: DEFAULT_L4_MAX_UDP_SESSIONS_PER_PORT,
            tcp_drain_timeout: DEFAULT_L4_TCP_DRAIN_TIMEOUT,
        }
    }
}

impl L4Config {
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }
}

/// Outbound PROXY protocol header version for L4 TCP proxies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum L4ProxyProtocolVersion {
    V1,
    V2,
}

/// Raw TCP proxy listener definition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct L4TcpProxyConfig {
    /// Local socket address to listen on (e.g. `"0.0.0.0:5432"`)
    pub listen: String,
    /// Upstream `host:port` backend addresses
    pub backends: Vec<String>,
    /// Optional outbound PROXY protocol header (`"v1"` or `"v2"`)
    #[serde(default)]
    pub proxy_protocol: Option<L4ProxyProtocolVersion>,
    /// Pin client IP to the same upstream backend via consistent hashing
    #[serde(default)]
    pub sticky_ip: bool,
}

/// Raw UDP proxy listener definition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct L4UdpProxyConfig {
    /// Local socket address to listen on (e.g. `"0.0.0.0:51820"`)
    pub listen: String,
    /// Upstream `host:port` backend addresses
    pub backends: Vec<String>,
    /// Pin client IP to the same upstream backend via consistent hashing
    #[serde(default)]
    pub sticky_ip: bool,
}

fn default_version() -> u32 {
    1
}

fn default_name() -> String {
    "axle".to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuthMode {
    #[default]
    None,
    Optional,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientAuthConfig {
    /// Client certificate verification mode: "none", "optional", or "required"
    #[serde(default)]
    pub mode: ClientAuthMode,
    /// Path to PEM file containing trusted client CA certificate(s)
    #[serde(default)]
    pub ca_file: String,
    /// Optional path to PEM file containing Certificate Revocation List(s) (CRLs)
    #[serde(default)]
    pub crl_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsCertConfig {
    /// Optional SNI hostname patterns (e.g. `["api.example.com", "*.tenant.example.com"]`).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Path to PEM certificate chain file.
    pub cert_path: String,
    /// Path to PEM private key file.
    pub key_path: String,
    /// Use this certificate as the default fallback when SNI does not match any configured host.
    #[serde(default)]
    pub default: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Default certificate chain PEM path (optional when `certificates` is populated).
    #[serde(default)]
    pub cert_path: String,
    /// Default private key PEM path (optional when `certificates` is populated).
    #[serde(default)]
    pub key_path: String,
    /// Optional multi-certificate SNI entries (exact host & wildcard `*.domain`).
    #[serde(default)]
    pub certificates: Vec<TlsCertConfig>,
    /// Optional client certificate verification (mTLS) on the public TLS listener
    #[serde(default)]
    pub client_auth: Option<ClientAuthConfig>,
    /// Enable HTTP/3 (QUIC) on the same UDP port as `server.listen` and advertise `Alt-Svc`.
    #[serde(default)]
    pub http3: bool,
    /// Optional advertised UDP port in `Alt-Svc: h3=":<port>"` (defaults to `server.listen` port).
    #[serde(default)]
    pub http3_advertised_port: Option<u16>,
    /// Minimum TLS protocol version (`"VersionTLS12"` / `"1.2"` or `"VersionTLS13"` / `"1.3"`).
    #[serde(default)]
    pub min_version: Option<String>,
    /// Optional ordered TLS key-exchange curve/PQ preferences (e.g. `["X25519MLKEM768", "X25519"]`).
    #[serde(default)]
    pub curve_preferences: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpsRedirectConfig {
    /// Enable automatic HTTP -> HTTPS redirects on plain-HTTP connections (default: true when block is present).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Redirect HTTP status code: 301, 302, 307, or 308 (default: 308 Permanent Redirect).
    #[serde(default = "default_https_redirect_status")]
    pub status_code: u16,
    /// Optional explicit HTTPS port included in `Location` (omitted when 443 or unset).
    #[serde(default)]
    pub port: Option<u16>,
    /// Path prefixes exempted from HTTP -> HTTPS redirect (default: `["/.well-known/acme-challenge/"]`).
    #[serde(default = "default_https_redirect_excludes")]
    pub exclude_paths: Vec<String>,
}

fn default_https_redirect_status() -> u16 {
    308
}

fn default_https_redirect_excludes() -> Vec<String> {
    vec!["/.well-known/acme-challenge/".to_string()]
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompressionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_compression_min_bytes")]
    pub min_bytes: usize,
    #[serde(default = "default_true")]
    pub gzip: bool,
    #[serde(default = "default_true")]
    pub brotli: bool,
    #[serde(default)]
    pub excluded_content_types: Vec<String>,
    #[serde(default)]
    pub included_content_types: Vec<String>,
    #[serde(default)]
    pub default_encoding: Option<String>,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_bytes: default_compression_min_bytes(),
            gzip: true,
            brotli: true,
            excluded_content_types: Vec::new(),
            included_content_types: Vec::new(),
            default_encoding: None,
        }
    }
}

fn default_compression_min_bytes() -> usize {
    1024
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Optional plain-HTTP listener address run alongside `server.listen` (e.g. `:80` when `listen` serves TLS on `:443`)
    #[serde(default)]
    pub http_listen: Option<String>,
    /// Optional separate listener address exclusively for operational endpoints (/__health, /__metrics)
    #[serde(default)]
    pub admin_listen: Option<String>,
    #[serde(default = "default_timeout", with = "duration_serde")]
    pub timeout: Duration,
    /// Optional separate TCP connect timeout for upstream connections (defaults to `server.timeout`)
    #[serde(default, with = "duration_serde")]
    pub connect_timeout: Option<Duration>,
    /// Optional TCP keepalive probe interval for upstream sockets (default: 60s; "0s" disables)
    #[serde(default = "default_upstream_tcp_keepalive", with = "duration_serde")]
    pub upstream_tcp_keepalive: Option<Duration>,
    /// Optional HTTP/2 PING keep-alive interval for upstream connections (default: 30s; "0s" disables)
    #[serde(
        default = "default_upstream_h2_keep_alive_interval",
        with = "duration_serde"
    )]
    pub upstream_http2_keep_alive_interval: Option<Duration>,
    /// Timeout waiting for upstream HTTP/2 PING keep-alive acknowledgement (default: 10s)
    #[serde(
        default = "default_upstream_h2_keep_alive_timeout",
        with = "duration_serde"
    )]
    pub upstream_http2_keep_alive_timeout: Duration,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_pool_max_idle_per_host")]
    pub pool_max_idle_per_host: usize,
    #[serde(default = "default_pool_idle_timeout", with = "duration_serde")]
    pub pool_idle_timeout: Duration,
    #[serde(default = "default_true")]
    pub tcp_nodelay: bool,
    #[serde(default = "default_true")]
    pub metrics_enabled: bool,
    #[serde(default = "default_true")]
    pub health_enabled: bool,
    #[serde(default = "default_shutdown_timeout", with = "duration_serde")]
    pub shutdown_timeout: Duration,
    /// CIDR subnets or IPs trusted to supply X-Forwarded-For / X-Real-IP headers
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Optional TLS termination (HTTPS + HTTP/2 ALPN, single-cert or multi-cert SNI)
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Optional automatic HTTP -> HTTPS redirect policy for plain-HTTP requests
    #[serde(default)]
    pub https_redirect: Option<HttpsRedirectConfig>,
    /// Require and parse HAProxy PROXY protocol v1/v2 headers on public listener(s)
    /// (requires `proxy_protocol_trusted_proxies` or `trusted_proxies`)
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Optional separate CIDR subnets/IPs authorized to send PROXY protocol headers (L4 LB peers).
    /// When empty, falls back to `server.trusted_proxies`. Setting this separately prevents L4
    /// PROXY-protocol clients inside the LB subnet from being trusted for L7 `X-Forwarded-*` headers.
    #[serde(default)]
    pub proxy_protocol_trusted_proxies: Vec<String>,
    /// Optional response compression (gzip / brotli)
    #[serde(default)]
    pub compression: Option<CompressionConfig>,
    /// Emit structured per-request access logs via tracing
    #[serde(default)]
    pub access_log: bool,
    /// Header used to propagate or auto-generate request correlation IDs
    #[serde(default = "default_request_id_header")]
    pub request_id_header: String,
    /// Timeout for reading incoming HTTP/1.1 request headers (Slowloris protection)
    #[serde(default = "default_header_read_timeout", with = "duration_serde")]
    pub header_read_timeout: Duration,
    /// Timeout for completing incoming TLS handshakes
    #[serde(default = "default_tls_handshake_timeout", with = "duration_serde")]
    pub tls_handshake_timeout: Duration,
    /// Interval for HTTP/2 PING keep-alive frames
    #[serde(default = "default_http2_keep_alive_interval", with = "duration_serde")]
    pub http2_keep_alive_interval: Duration,
    /// Timeout waiting for an HTTP/2 PING keep-alive acknowledgement
    #[serde(default = "default_http2_keep_alive_timeout", with = "duration_serde")]
    pub http2_keep_alive_timeout: Duration,
    /// Idle timeout before closing keep-alive HTTP/1.1 or HTTP/2 connections with no active streams
    #[serde(default = "default_idle_timeout", with = "duration_serde")]
    pub idle_timeout: Duration,
    /// Timeout before hard-closing a connection whose client stops reading response frames
    #[serde(default = "default_write_timeout", with = "duration_serde")]
    pub write_timeout: Duration,
    /// Maximum concurrent client TCP connections accepted by the server
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Default per-endpoint response cache byte budget (default: 64 MiB)
    #[serde(default = "default_cache_max_bytes")]
    pub cache_max_bytes: usize,
    /// Gateway-wide total response cache byte budget shared across all endpoints (default: 256 MiB)
    #[serde(default = "default_cache_total_max_bytes")]
    pub cache_total_max_bytes: usize,
    /// Optional default stale-while-revalidate window inherited by cached endpoints (off by default)
    #[serde(default, with = "duration_serde")]
    pub cache_stale_while_revalidate: Option<Duration>,
    /// Enable HTTP/3 (QUIC) on the TLS listener UDP port (also enabled via `server.tls.http3: true`)
    #[serde(default)]
    pub http3: bool,
    /// Optional advertised UDP port for `Alt-Svc: h3=":<port>"` (defaults to bound listener port)
    #[serde(default)]
    pub http3_advertised_port: Option<u16>,
    /// `Alt-Svc` `ma=` max-age in seconds (default: 86400 = 1 day)
    #[serde(default = "default_http3_alt_svc_max_age")]
    pub http3_alt_svc_max_age: u64,
    /// Maximum concurrent bidirectional streams per QUIC/HTTP/3 connection (default: 100)
    #[serde(default = "default_http3_max_concurrent_bidi_streams")]
    pub http3_max_concurrent_bidi_streams: u32,
    /// Maximum concurrent unidirectional streams per QUIC/HTTP/3 connection (default: 16)
    #[serde(default = "default_http3_max_concurrent_uni_streams")]
    pub http3_max_concurrent_uni_streams: u32,
    /// Maximum HTTP/3 `HEADERS` field section size in bytes (default: 65536 = 64 KiB)
    #[serde(default = "default_http3_max_field_section_size")]
    pub http3_max_field_section_size: usize,
    /// Connection-level QUIC flow-control receive window in bytes (default: 8 MiB)
    #[serde(default = "default_http3_receive_window")]
    pub http3_receive_window: u32,
    /// Per-stream QUIC flow-control receive window in bytes (default: 1 MiB)
    #[serde(default = "default_http3_stream_receive_window")]
    pub http3_stream_receive_window: u32,
    /// Optional server-side QUIC keep-alive ping interval (default: None so idle connections expire)
    #[serde(default, with = "duration_serde")]
    pub http3_keep_alive_interval: Option<Duration>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            http_listen: None,
            admin_listen: None,
            timeout: default_timeout(),
            connect_timeout: None,
            upstream_tcp_keepalive: default_upstream_tcp_keepalive(),
            upstream_http2_keep_alive_interval: default_upstream_h2_keep_alive_interval(),
            upstream_http2_keep_alive_timeout: default_upstream_h2_keep_alive_timeout(),
            max_body_bytes: default_max_body_bytes(),
            pool_max_idle_per_host: default_pool_max_idle_per_host(),
            pool_idle_timeout: default_pool_idle_timeout(),
            tcp_nodelay: true,
            metrics_enabled: true,
            health_enabled: true,
            shutdown_timeout: default_shutdown_timeout(),
            trusted_proxies: Vec::new(),
            tls: None,
            https_redirect: None,
            proxy_protocol: false,
            proxy_protocol_trusted_proxies: Vec::new(),
            compression: None,
            access_log: false,
            request_id_header: default_request_id_header(),
            header_read_timeout: default_header_read_timeout(),
            tls_handshake_timeout: default_tls_handshake_timeout(),
            http2_keep_alive_interval: default_http2_keep_alive_interval(),
            http2_keep_alive_timeout: default_http2_keep_alive_timeout(),
            idle_timeout: default_idle_timeout(),
            write_timeout: default_write_timeout(),
            max_connections: default_max_connections(),
            cache_max_bytes: default_cache_max_bytes(),
            cache_total_max_bytes: default_cache_total_max_bytes(),
            cache_stale_while_revalidate: None,
            http3: false,
            http3_advertised_port: None,
            http3_alt_svc_max_age: default_http3_alt_svc_max_age(),
            http3_max_concurrent_bidi_streams: default_http3_max_concurrent_bidi_streams(),
            http3_max_concurrent_uni_streams: default_http3_max_concurrent_uni_streams(),
            http3_max_field_section_size: default_http3_max_field_section_size(),
            http3_receive_window: default_http3_receive_window(),
            http3_stream_receive_window: default_http3_stream_receive_window(),
            http3_keep_alive_interval: None,
        }
    }
}

macro_rules! for_each_restart_required_server_field {
    ($cb:ident) => {
        $cb!(
            listen => "server.listen",
            http_listen => "server.http_listen",
            admin_listen => "server.admin_listen",
            proxy_protocol => "server.proxy_protocol",
            max_connections => "server.max_connections",
            header_read_timeout => "server.header_read_timeout",
            tls_handshake_timeout => "server.tls_handshake_timeout",
            http2_keep_alive_interval => "server.http2_keep_alive_interval",
            http2_keep_alive_timeout => "server.http2_keep_alive_timeout",
            idle_timeout => "server.idle_timeout",
            write_timeout => "server.write_timeout",
            tcp_nodelay => "server.tcp_nodelay",
            shutdown_timeout => "server.shutdown_timeout",
            http3 => "server.http3",
            http3_advertised_port => "server.http3_advertised_port",
            http3_alt_svc_max_age => "server.http3_alt_svc_max_age",
            http3_max_concurrent_bidi_streams => "server.http3_max_concurrent_bidi_streams",
            http3_max_concurrent_uni_streams => "server.http3_max_concurrent_uni_streams",
            http3_max_field_section_size => "server.http3_max_field_section_size",
            http3_receive_window => "server.http3_receive_window",
            http3_stream_receive_window => "server.http3_stream_receive_window",
            http3_keep_alive_interval => "server.http3_keep_alive_interval",
        );
    };
}

impl ServerConfig {
    /// Returns `true` when HTTP/3 (QUIC) is enabled either on `server.http3` or `server.tls.http3`.
    pub fn is_http3_enabled(&self) -> bool {
        self.http3 || self.tls.as_ref().is_some_and(|t| t.http3)
    }

    /// Returns the explicit `Alt-Svc` advertised port if configured on `server` or `server.tls`.
    pub fn effective_http3_advertised_port(&self) -> Option<u16> {
        self.http3_advertised_port
            .or_else(|| self.tls.as_ref().and_then(|t| t.http3_advertised_port))
    }
    /// Preserve startup-immutable listener/connection fields from `prev` across live reloads.
    pub(crate) fn preserve_restart_required(&mut self, prev: &ServerConfig) {
        macro_rules! copy_fields {
            ($($field:ident => $_name:literal),* $(,)?) => {
                $(self.$field = prev.$field.clone();)*
            };
        }
        for_each_restart_required_server_field!(copy_fields);
        match (self.tls.as_mut(), prev.tls.as_ref()) {
            (Some(cur_tls), Some(prev_tls)) => {
                cur_tls.http3 = prev_tls.http3;
                cur_tls.http3_advertised_port = prev_tls.http3_advertised_port;
            }
            (Some(cur_tls), None) => {
                cur_tls.http3 = false;
                cur_tls.http3_advertised_port = None;
            }
            (None, Some(_)) => {
                self.http3 = prev.is_http3_enabled();
                self.http3_advertised_port = prev.effective_http3_advertised_port();
            }
            (None, None) => {}
        }
    }

    /// Return config keys of listener/connection fields that differ between `self` and `other`
    /// and require a full process restart to take effect.
    pub fn diff_restart_required(&self, other: &ServerConfig) -> Vec<&'static str> {
        let mut changed = Vec::new();
        macro_rules! diff_fields {
            ($($field:ident => $name:literal),* $(,)?) => {
                $(
                    if self.$field != other.$field {
                        changed.push($name);
                    }
                )*
            };
        }
        for_each_restart_required_server_field!(diff_fields);
        if self.tls.is_some() != other.tls.is_some() {
            changed.push("server.tls (enabled/disabled)");
        }
        if self.is_http3_enabled() != other.is_http3_enabled() && !changed.contains(&"server.http3")
        {
            changed.push("server.http3");
        }
        if self.effective_http3_advertised_port() != other.effective_http3_advertised_port()
            && !changed.contains(&"server.http3_advertised_port")
        {
            changed.push("server.http3_advertised_port");
        }
        changed
    }
}

fn default_request_id_header() -> String {
    "X-Request-Id".to_string()
}
fn default_http3_alt_svc_max_age() -> u64 {
    86_400
}
fn default_http3_max_concurrent_bidi_streams() -> u32 {
    100
}
fn default_http3_max_concurrent_uni_streams() -> u32 {
    16
}
fn default_http3_max_field_section_size() -> usize {
    64 * 1024
}
fn default_http3_receive_window() -> u32 {
    8 * 1024 * 1024
}
fn default_http3_stream_receive_window() -> u32 {
    1024 * 1024
}
fn default_header_read_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_tls_handshake_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_http2_keep_alive_interval() -> Duration {
    Duration::from_secs(30)
}
fn default_http2_keep_alive_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_idle_timeout() -> Duration {
    Duration::from_secs(60)
}
fn default_write_timeout() -> Duration {
    Duration::from_secs(60)
}
fn default_max_connections() -> usize {
    10_000
}
fn default_cache_max_bytes() -> usize {
    64 * 1024 * 1024 // 64 MiB
}
fn default_cache_total_max_bytes() -> usize {
    256 * 1024 * 1024 // 256 MiB
}

fn default_listen() -> String {
    "0.0.0.0:8080".to_string()
}
fn default_timeout() -> Duration {
    Duration::from_secs(3)
}
fn default_upstream_tcp_keepalive() -> Option<Duration> {
    Some(Duration::from_secs(60))
}
fn default_upstream_h2_keep_alive_interval() -> Option<Duration> {
    Some(Duration::from_secs(30))
}
fn default_upstream_h2_keep_alive_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_max_body_bytes() -> usize {
    4 * 1024 * 1024 // 4 MiB
}
fn default_pool_max_idle_per_host() -> usize {
    128
}
fn default_pool_idle_timeout() -> Duration {
    Duration::from_secs(90)
}
fn default_shutdown_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Custom latency histogram upper bounds in seconds (strictly increasing, finite, > 0).
    /// Empty uses the default buckets [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0].
    #[serde(default)]
    pub latency_buckets: Vec<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OtlpProtocol {
    Grpc,
    Http,
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TracingConfig {
    /// Enable OpenTelemetry span creation, W3C trace propagation, and OTLP export.
    #[serde(default)]
    pub enabled: bool,
    /// OTLP collector endpoint URL (falls back to OTEL_EXPORTER_OTLP_TRACES_ENDPOINT /
    /// OTEL_EXPORTER_OTLP_ENDPOINT env vars).
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// OTLP transport protocol: "grpc" or "http" (falls back to OTEL_EXPORTER_OTLP_TRACES_PROTOCOL /
    /// OTEL_EXPORTER_OTLP_PROTOCOL env vars, then "grpc").
    #[serde(default)]
    pub protocol: Option<OtlpProtocol>,
    /// Service name resource attribute (falls back to OTEL_SERVICE_NAME env var, then top-level `name`).
    #[serde(default)]
    pub service_name: Option<String>,
    /// Head-based sampling ratio in [0.0, 1.0] inside a ParentBased sampler (default: 1.0).
    #[serde(default = "default_sample_ratio")]
    pub sample_ratio: f64,
    /// Extra HTTP headers / gRPC metadata sent with OTLP exports (supports ${ENV} interpolation; values redacted in Debug).
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Trust and extract incoming W3C `traceparent`/`tracestate` headers as parent context.
    /// Defaults to false so untrusted external clients cannot force trace sampling.
    #[serde(default)]
    pub trust_incoming_trace: bool,
}

impl std::fmt::Debug for TracingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted_headers: Vec<&str> = self.headers.keys().map(String::as_str).collect();
        let redacted_endpoint = self.otlp_endpoint.as_deref().map(redact_url_userinfo);
        f.debug_struct("TracingConfig")
            .field("enabled", &self.enabled)
            .field("otlp_endpoint", &redacted_endpoint)
            .field("protocol", &self.protocol)
            .field("service_name", &self.service_name)
            .field("sample_ratio", &self.sample_ratio)
            .field("header_keys", &redacted_headers)
            .field("trust_incoming_trace", &self.trust_incoming_trace)
            .finish()
    }
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            otlp_endpoint: None,
            protocol: None,
            service_name: None,
            sample_ratio: default_sample_ratio(),
            headers: HashMap::new(),
            trust_incoming_trace: false,
        }
    }
}

fn default_sample_ratio() -> f64 {
    1.0
}

/// Opt-in Redis-backed cluster mode configuration shared across gateway replicas
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    /// Enable cluster mode (disabled by default; when false, no Redis connection is made)
    #[serde(default)]
    pub enabled: bool,
    /// Redis connection and pooling settings
    #[serde(default)]
    pub redis: ClusterRedisConfig,
    /// Distributed rate-limiting settings
    #[serde(default)]
    pub rate_limit: ClusterRateLimitConfig,
    /// Shared L2 response cache settings
    #[serde(default)]
    pub cache: ClusterCacheConfig,
    /// Shared L2 OAuth2 token introspection cache toggle
    #[serde(default)]
    pub introspection: ClusterToggle,
    /// Shared circuit breaker state propagation toggle
    #[serde(default)]
    pub circuit_breaker: ClusterToggle,
    /// Shared host health / outlier ejection settings
    #[serde(default)]
    pub health: ClusterHealthConfig,
}

impl ClusterConfig {
    /// Returns true when cluster mode is enabled.
    pub fn active(&self) -> bool {
        self.enabled
    }
}

/// Redis connection settings for cluster mode
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterRedisConfig {
    /// Redis connection URI (`redis://` or `rediss://`; userinfo redacted from Debug output)
    #[serde(default)]
    pub url: String,
    /// Optional Redis ACL username (empty strings deserialize to `None`)
    #[serde(default, deserialize_with = "deserialize_non_empty_string")]
    pub username: Option<String>,
    /// Optional Redis password (empty strings deserialize to `None`; redacted from Debug output)
    #[serde(default, deserialize_with = "deserialize_non_empty_string")]
    pub password: Option<String>,
    /// Key namespace prefix allowing multiple gateways to share one Redis (default: "axle:")
    #[serde(default = "default_cluster_key_prefix")]
    pub key_prefix: String,
    /// Per-command Redis timeout (default: 50ms)
    #[serde(default = "default_cluster_redis_timeout", with = "duration_serde")]
    pub timeout: Duration,
    /// Number of multiplexed Redis connections / pool size (default: 8)
    #[serde(default = "default_cluster_redis_pool_size")]
    pub pool_size: usize,
}

impl std::fmt::Debug for ClusterRedisConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterRedisConfig")
            .field("url", &redact_url_userinfo(&self.url))
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("key_prefix", &self.key_prefix)
            .field("timeout", &self.timeout)
            .field("pool_size", &self.pool_size)
            .finish()
    }
}

/// Redact any `userinfo@` segment in a URI so embedded credentials are never
/// exposed in logs, validation errors, or `Debug` output — even when an
/// unencoded `/`, `?`, `#`, or `@` appears inside the password.
pub fn redact_url_userinfo(url: &str) -> std::borrow::Cow<'_, str> {
    let (prefix, rest) = match url.find("://") {
        Some(idx) => (&url[..idx + 3], &url[idx + 3..]),
        None => ("", url),
    };
    if let Some(at_idx) = rest.rfind('@') {
        std::borrow::Cow::Owned(format!("{prefix}[REDACTED]{}", &rest[at_idx..]))
    } else {
        std::borrow::Cow::Borrowed(url)
    }
}

impl Default for ClusterRedisConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            username: None,
            password: None,
            key_prefix: default_cluster_key_prefix(),
            timeout: default_cluster_redis_timeout(),
            pool_size: default_cluster_redis_pool_size(),
        }
    }
}

fn deserialize_non_empty_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.filter(|s| !s.is_empty()))
}

fn default_cluster_key_prefix() -> String {
    "axle:".to_string()
}

fn default_cluster_redis_timeout() -> Duration {
    Duration::from_millis(50)
}

fn default_cluster_redis_pool_size() -> usize {
    8
}

/// Cluster rate-limiting synchronization mode
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterRateLimitMode {
    /// Atomic Redis Lua GCRA check on every request
    #[default]
    Exact,
    /// Admit locally and settle accumulated counts asynchronously
    Batched,
}

/// Cluster-wide rate-limiting configuration
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterRateLimitConfig {
    /// Enable cluster-wide rate limiting (default: true when cluster is enabled)
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Synchronization mode: "exact" (default) or "batched"
    #[serde(default)]
    pub mode: ClusterRateLimitMode,
    /// Maximum unreported local admissions per key before triggering an immediate settle (default: 16)
    #[serde(default = "default_cluster_max_batch")]
    pub max_batch: u32,
    /// Background flush interval for batched mode (default: 50ms)
    #[serde(default = "default_cluster_settle_interval", with = "duration_serde")]
    pub settle_interval: Duration,
}

impl Default for ClusterRateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: ClusterRateLimitMode::default(),
            max_batch: default_cluster_max_batch(),
            settle_interval: default_cluster_settle_interval(),
        }
    }
}

fn default_cluster_max_batch() -> u32 {
    16
}

fn default_cluster_settle_interval() -> Duration {
    Duration::from_millis(50)
}

/// Shared L2 response cache configuration
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterCacheConfig {
    /// Enable shared L2 response cache (default: true when cluster is enabled)
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum entry size eligible for L2 storage in bytes (default: 1 MiB)
    #[serde(default = "default_cluster_cache_max_entry_bytes")]
    pub max_entry_bytes: usize,
}

impl Default for ClusterCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entry_bytes: default_cluster_cache_max_entry_bytes(),
        }
    }
}

fn default_cluster_cache_max_entry_bytes() -> usize {
    1024 * 1024
}

/// Boolean enable toggle for a cluster sub-component
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterToggle {
    /// Enable sharing for this component (default: true when cluster is enabled)
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for ClusterToggle {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Shared host health and outlier ejection configuration
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterHealthConfig {
    /// Enable shared host health signals (default: true when cluster is enabled)
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum percentage of a backend's hosts that may remain ejected via remote signals (default: 50)
    #[serde(default = "default_cluster_max_remote_ejection_percent")]
    pub max_remote_ejection_percent: u8,
}

impl Default for ClusterHealthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_remote_ejection_percent: default_cluster_max_remote_ejection_percent(),
        }
    }
}

fn default_cluster_max_remote_ejection_percent() -> u8 {
    50
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_format")]
    pub format: LogFormat,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}
fn default_log_format() -> LogFormat {
    LogFormat::Pretty
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Pretty,
    Json,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    /// Set true on an endpoint to explicitly disable global CORS
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_allow_all")]
    pub allow_origins: Vec<String>,
    #[serde(default)]
    pub allow_origin_regexes: Vec<String>,
    #[serde(default = "default_cors_methods")]
    pub allow_methods: Vec<String>,
    #[serde(default = "default_cors_headers")]
    pub allow_headers: Vec<String>,
    #[serde(default)]
    pub expose_headers: Vec<String>,
    #[serde(default)]
    pub allow_credentials: bool,
    #[serde(default = "default_cors_max_age", with = "duration_serde")]
    pub max_age: Duration,
    #[serde(default)]
    pub add_vary_header: bool,
}

fn default_allow_all() -> Vec<String> {
    vec!["*".to_string()]
}
fn default_cors_methods() -> Vec<String> {
    vec![
        "GET".into(),
        "POST".into(),
        "PUT".into(),
        "PATCH".into(),
        "DELETE".into(),
        "OPTIONS".into(),
    ]
}
fn default_cors_headers() -> Vec<String> {
    vec![
        "Authorization".into(),
        "Content-Type".into(),
        "X-API-Key".into(),
    ]
}
fn default_cors_max_age() -> Duration {
    Duration::from_secs(12 * 3600)
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            disabled: false,
            allow_origins: default_allow_all(),
            allow_origin_regexes: Vec::new(),
            allow_methods: default_cors_methods(),
            allow_headers: default_cors_headers(),
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age: default_cors_max_age(),
            add_vary_header: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Set true on an endpoint to explicitly disable global rate limiting
    #[serde(default)]
    pub disabled: bool,
    /// Allowed requests per second (sustained rate)
    #[serde(default)]
    pub per_second: f64,
    /// Burst capacity (defaults to max(1, ceil(per_second)))
    #[serde(default)]
    pub burst: Option<u32>,
    /// Partitioning strategy: "global", "ip", "header", "api_key", or "jwt_claim"
    #[serde(default)]
    pub strategy: RateLimitStrategy,
    /// Header name used when `strategy: "header"` (e.g. "X-Tenant-Id")
    #[serde(default)]
    pub header: Option<String>,
    /// Dot-separated JWT/introspection claim path used when `strategy: "jwt_claim"` (e.g. "sub" or "tenant.id")
    #[serde(default)]
    pub claim: Option<String>,
    /// Multiplier applied to per_second and burst for the shared per-key overflow bucket
    /// when the bucket table is saturated (default: 10, must be >= 1)
    #[serde(default = "default_overflow_multiplier")]
    pub overflow_multiplier: u32,
    /// Optional cluster rate-limit mode override ("exact" or "batched") on global `rate_limit` or `endpoints[].rate_limit`
    #[serde(default)]
    pub cluster_mode: Option<ClusterRateLimitMode>,
}

fn default_overflow_multiplier() -> u32 {
    10
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            disabled: false,
            per_second: 0.0,
            burst: None,
            strategy: RateLimitStrategy::default(),
            header: None,
            claim: None,
            overflow_multiplier: default_overflow_multiplier(),
            cluster_mode: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitStrategy {
    #[default]
    Global,
    Ip,
    Header,
    ApiKey,
    JwtClaim,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MtlsAuthConfig {
    /// Require a verified client certificate on this route (useful with listener client_auth.mode: optional)
    #[serde(default)]
    pub required: bool,
    /// Optional allowlist of exact RFC 2253 / X.500 client certificate Subject DNs (e.g. "CN=service-a")
    #[serde(default)]
    pub allowed_subjects: Vec<String>,
    /// Optional allowlist of client certificate Subject Alternative Names (DNS, URI, email, or IP)
    #[serde(default)]
    pub allowed_sans: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Set true on an endpoint to explicitly disable global authentication
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub api_key: Option<ApiKeyAuthConfig>,
    #[serde(default)]
    pub jwt: Option<JwtAuthConfig>,
    /// OAuth2 RFC 7662 token introspection (mutually exclusive with `jwt` on the same `auth` block)
    #[serde(default)]
    pub introspection: Option<IntrospectionAuthConfig>,
    /// Optional client certificate (mTLS) policy for this route/global auth block
    #[serde(default)]
    pub mtls: Option<MtlsAuthConfig>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IntrospectionClientAuth {
    /// RFC 6749 §2.3.1 HTTP Basic authentication header
    #[default]
    Basic,
    /// Client credentials sent as `client_id` / `client_secret` form parameters
    Post,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntrospectionAuthConfig {
    /// RFC 7662 token introspection endpoint URL (`http://` or `https://`)
    pub url: String,
    /// OAuth2 client identifier
    pub client_id: String,
    /// OAuth2 client secret (supports `${ENV}` interpolation; redacted from Debug output)
    pub client_secret: String,
    /// How client credentials are presented to the introspection endpoint: "basic" or "post"
    #[serde(default)]
    pub client_auth: IntrospectionClientAuth,
    /// Optional RFC 7662 `token_type_hint` (e.g. "access_token", "refresh_token")
    #[serde(default)]
    pub token_type_hint: Option<String>,
    /// Per-call HTTP timeout to the introspection endpoint (default: 3s)
    #[serde(default = "default_introspection_timeout", with = "duration_serde")]
    pub timeout: Duration,
    /// Maximum TTL for caching active token responses (never exceeds the token's `exp`; default: 60s)
    #[serde(default = "default_introspection_cache_ttl", with = "duration_serde")]
    pub cache_ttl: Duration,
    /// Maximum number of entries in the bounded SHA-256 keyed introspection cache (default: 10000)
    #[serde(default = "default_introspection_cache_max_entries")]
    pub cache_max_entries: usize,
    /// TTL for caching inactive (`active: false`) token responses (default: 5s; 0s disables)
    #[serde(
        default = "default_introspection_negative_cache_ttl",
        with = "duration_serde"
    )]
    pub negative_cache_ttl: Duration,
    /// Incoming request header carrying the token (default: "Authorization")
    #[serde(default = "default_jwt_header")]
    pub header: String,
    /// Map of introspected claim name -> upstream HTTP header name
    #[serde(default)]
    pub propagate_claims: HashMap<String, String>,
    /// Optional circuit breaker guarding the introspection IdP (defaults to max_errors: 5, timeout: 30s)
    #[serde(default)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
}

impl std::fmt::Debug for IntrospectionAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let safe_url = redact_url_userinfo(&self.url);
        f.debug_struct("IntrospectionAuthConfig")
            .field("url", &safe_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("client_auth", &self.client_auth)
            .field("token_type_hint", &self.token_type_hint)
            .field("timeout", &self.timeout)
            .field("cache_ttl", &self.cache_ttl)
            .field("cache_max_entries", &self.cache_max_entries)
            .field("negative_cache_ttl", &self.negative_cache_ttl)
            .field("header", &self.header)
            .field("propagate_claims", &self.propagate_claims)
            .field("circuit_breaker", &self.circuit_breaker)
            .finish()
    }
}

fn default_introspection_timeout() -> Duration {
    Duration::from_secs(3)
}
fn default_introspection_cache_ttl() -> Duration {
    Duration::from_secs(60)
}
fn default_introspection_cache_max_entries() -> usize {
    10_000
}
fn default_introspection_negative_cache_ttl() -> Duration {
    Duration::from_secs(5)
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyAuthConfig {
    #[serde(default = "default_api_key_header")]
    pub header: String,
    pub keys: Vec<String>,
}

impl std::fmt::Debug for ApiKeyAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyAuthConfig")
            .field("header", &self.header)
            .field("keys", &format!("<redacted: {} keys>", self.keys.len()))
            .finish()
    }
}

fn default_api_key_header() -> String {
    "X-API-Key".to_string()
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JwtAuthConfig {
    /// Static HMAC secret (HS256..512) or PEM public key (RS256..512 / ES256..384)
    #[serde(default)]
    pub secret: Option<String>,
    /// Optional JWKS endpoint URL for automatic public key discovery & rotation
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// Refresh interval for JWKS keys (default: 5m)
    #[serde(default = "default_jwks_refresh", with = "duration_serde")]
    pub jwks_refresh_interval: Duration,
    #[serde(default = "default_jwt_alg")]
    pub algorithm: String,
    #[serde(default = "default_jwt_header")]
    pub header: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<Vec<String>>,
    /// Map of JWT claim name -> upstream HTTP header name
    #[serde(default)]
    pub propagate_claims: HashMap<String, String>,
}

impl std::fmt::Debug for JwtAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let safe_jwks = self.jwks_url.as_deref().map(redact_url_userinfo);
        f.debug_struct("JwtAuthConfig")
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("jwks_url", &safe_jwks)
            .field("jwks_refresh_interval", &self.jwks_refresh_interval)
            .field("algorithm", &self.algorithm)
            .field("header", &self.header)
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("propagate_claims", &self.propagate_claims)
            .finish()
    }
}

fn default_jwks_refresh() -> Duration {
    Duration::from_secs(300)
}

fn default_jwt_alg() -> String {
    "HS256".to_string()
}
fn default_jwt_header() -> String {
    "Authorization".to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutputEncoding {
    #[default]
    Json,
    NoOp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ErrorStrategy {
    #[default]
    Fail,
    Ignore,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures before tripping open
    #[serde(default = "default_cb_max_errors")]
    pub max_errors: u32,
    /// Duration the breaker remains open before trying a half-open probe
    #[serde(default = "default_cb_timeout", with = "duration_serde")]
    pub timeout: Duration,
    /// Optional HTTP status code returned when the circuit breaker is open (default: 503)
    #[serde(default)]
    pub response_code: Option<u16>,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_errors: default_cb_max_errors(),
            timeout: default_cb_timeout(),
            response_code: None,
        }
    }
}

fn default_cb_max_errors() -> u32 {
    5
}
fn default_cb_timeout() -> Duration {
    Duration::from_secs(30)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationConfig {
    /// All listed scopes must be present in the token's scope claim
    #[serde(default)]
    pub scopes_all: Vec<String>,
    /// At least one listed scope must be present in the token's scope claim
    #[serde(default)]
    pub scopes_any: Vec<String>,
    /// All listed roles must be present in the token's roles claim
    #[serde(default)]
    pub roles_all: Vec<String>,
    /// At least one listed role must be present in the token's roles claim
    #[serde(default)]
    pub roles_any: Vec<String>,
    /// Dot-separated claim path containing roles (e.g. "realm_access.roles"; default: "roles")
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    /// Dot-separated claim path containing scopes (default: "scope"; also checks "scp" when using default)
    #[serde(default = "default_scope_claim")]
    pub scope_claim: String,
}

fn default_roles_claim() -> String {
    "roles".to_string()
}

fn default_scope_claim() -> String {
    "scope".to_string()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PathType {
    /// Default Axle `matchit` radix-tree template syntax (`/v1/users/{id}`, `/files/{*rest}`)
    #[default]
    Template,
    /// Kubernetes `Exact` path matching (literal exact string only; takes precedence over `prefix`)
    Exact,
    /// Kubernetes `Prefix` segment-boundary matching (`/api` matches `/api`, `/api/`, `/api/v1`, not `/apiv2`; longest prefix wins)
    Prefix,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectConfig {
    /// Redirect HTTP status code: 301, 302, 307, or 308 (default: 301).
    #[serde(default = "default_endpoint_redirect_status")]
    pub status_code: u16,
    /// Optional target scheme: `"http"` or `"https"` (default: preserve incoming request scheme).
    #[serde(default)]
    pub scheme: Option<String>,
    /// Optional target hostname (bare DNS hostname or bracketed IPv6 literal; default: preserve incoming Host).
    #[serde(default)]
    pub hostname: Option<String>,
    /// Optional target port (omitted from `Location` when matching default port for the scheme).
    #[serde(default)]
    pub port: Option<u16>,
    /// Optional full path replacement (mutually exclusive with `replace_prefix`).
    #[serde(default)]
    pub path: Option<String>,
    /// Optional prefix replacement (Gateway API `ReplacePrefixMatch`; requires `path_type: prefix`, mutually exclusive with `path`).
    #[serde(default)]
    pub replace_prefix: Option<String>,
}

fn default_endpoint_redirect_status() -> u16 {
    301
}

/// Optional listener protocol scoping for an endpoint (used by Gateway API HTTP vs HTTPS listeners).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerProtocol {
    Http,
    Https,
}

/// Exact HTTP header matcher on an endpoint (Gateway API `HTTPHeaderMatch` / `GRPCHeaderMatch`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderMatch {
    pub name: String,
    pub value: String,
}

/// Exact URL query parameter matcher on an endpoint (Gateway API `HTTPQueryParamMatch`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QueryParamMatch {
    pub name: String,
    pub value: String,
}

/// Async fire-and-forget traffic mirroring target (Gateway API `RequestMirror` filter).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorConfig {
    /// Upstream backend receiving mirrored shadow requests
    pub backend: BackendConfig,
    /// Percentage of requests to mirror in `0.0..=100.0` (default: 100.0)
    #[serde(default = "default_mirror_percentage")]
    pub percentage: f64,
    /// Optional per-mirror maximum buffered request body size in bytes (always capped at 1 MiB)
    #[serde(default)]
    pub max_body_size: Option<usize>,
}

fn default_mirror_percentage() -> f64 {
    100.0
}

/// Static file / SPA serving configuration on an endpoint (mutually exclusive with `backends`,
/// `redirect`, and `static_status`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticFilesConfig {
    /// Directory root on disk to serve files from (canonicalized at compile time).
    pub root: String,
    /// Directory index file served when a request maps to a directory (default: `"index.html"`;
    /// set to `""` to disable directory index serving).
    #[serde(default = "default_static_index")]
    pub index: String,
    /// Optional SPA fallback file relative to `root` (e.g. `"index.html"`), served when a request
    /// path does not exist on disk (similar to nginx `try_files $uri $uri/ /index.html`).
    /// Never triggered for hidden paths or missing files under `immutable_prefixes`.
    #[serde(default)]
    pub spa_fallback: Option<String>,
    /// Optional `Cache-Control` header applied to standard/HTML/fallback responses (e.g. `"no-cache"`).
    #[serde(default)]
    pub cache_control: Option<String>,
    /// Optional `Cache-Control` header applied to immutable assets matching `immutable_prefixes`
    /// or `immutable_extensions` (e.g. `"public, max-age=31536000, immutable"`).
    #[serde(default)]
    pub immutable_cache_control: Option<String>,
    /// URL path prefixes relative to the endpoint's mount prefix (e.g. `["/assets/"]`) whose
    /// files receive `immutable_cache_control` and return `404` instead of `spa_fallback` on miss.
    #[serde(default)]
    pub immutable_prefixes: Vec<String>,
    /// Case-insensitive file extensions without leading dot (e.g. `["js", "css", "woff2"]`) whose
    /// files receive `immutable_cache_control` (never applied to `spa_fallback`).
    #[serde(default)]
    pub immutable_extensions: Vec<String>,
    /// Serve pre-compressed `.br` / `.gz` sidecar files when present next to the target file and
    /// accepted by the client's `Accept-Encoding` header (default: `false`).
    #[serde(default)]
    pub precompressed: bool,
    /// Allow serving hidden dot-files/directories such as `/.well-known/` (default: `false`,
    /// returning `404` for any path segment starting with `.`).
    #[serde(default)]
    pub allow_hidden: bool,
    /// Bounded in-memory cache budget (bytes) for small static files and their memoized compressed
    /// variants (default: 16 MiB; `0` disables in-memory caching).
    #[serde(default = "default_static_memory_cache_bytes")]
    pub max_memory_cache_bytes: usize,
}

fn default_static_index() -> String {
    "index.html".to_string()
}

fn default_static_memory_cache_bytes() -> usize {
    16 * 1024 * 1024
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    /// Optional host/subdomain matchers for virtual-host routing (e.g. `["api.example.com", "*.tenant.example.com"]`).
    /// When empty or omitted, the route matches any incoming `Host` / `:authority` as a fallback after host-scoped routes.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Route path, e.g. "/v1/users/{id}", "/v1/files/{*rest}", or "/api" (with `path_type: prefix`)
    pub path: String,
    /// Path matching semantics: `template` (default), `exact`, or `prefix` (Kubernetes Ingress / Gateway API)
    #[serde(default)]
    pub path_type: PathType,
    /// Optional listener protocol restriction (`http` or `https`; `None` matches both listeners).
    #[serde(default)]
    pub listener_protocol: Option<ListenerProtocol>,
    /// HTTP method: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS, or ANY
    #[serde(default = "default_method")]
    pub method: String,
    /// Optional exact HTTP header matchers required for this route to match (Gateway API `matches[].headers`)
    #[serde(default)]
    pub match_headers: Vec<HeaderMatch>,
    /// Optional exact URL query parameter matchers required for this route to match (Gateway API `matches[].queryParams`)
    #[serde(default)]
    pub match_query_params: Vec<QueryParamMatch>,
    /// Per-endpoint timeout override
    #[serde(default, with = "duration_serde")]
    pub timeout: Option<Duration>,
    /// Per-endpoint max_body_bytes override
    #[serde(default)]
    pub max_body_bytes: Option<usize>,
    /// Per-endpoint access_log override
    #[serde(default)]
    pub access_log: Option<bool>,
    /// Per-endpoint compression override (set `enabled: false` to disable global compression)
    #[serde(default)]
    pub compression: Option<CompressionConfig>,
    /// Per-endpoint CORS override (set `disabled: true` to disable global CORS)
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    /// Output encoding: "json" (aggregate/transform) or "no-op" (zero-copy passthrough)
    #[serde(default)]
    pub output_encoding: OutputEncoding,
    /// Override global whitelisted incoming headers forwarded to backends ("*" forwards all non-hop-by-hop)
    #[serde(default)]
    pub input_headers: Option<Vec<String>>,
    /// Override global whitelisted incoming query params forwarded to backends ("*" forwards all)
    #[serde(default)]
    pub input_query_strings: Option<Vec<String>>,
    /// Static headers set on outbound upstream requests for this endpoint (merged over global `request_headers`)
    #[serde(default)]
    pub request_headers: HashMap<String, String>,
    /// Static headers appended to outbound upstream requests for this endpoint (Gateway API `RequestHeaderModifier.add`)
    #[serde(default)]
    pub add_request_headers: HashMap<String, String>,
    /// Multi-valued headers appended to outbound upstream requests (preserves duplicate names such as `Cookie`/`X-*` from Gateway API `RequestHeaderModifier.add`)
    #[serde(skip)]
    pub extra_add_request_headers: Vec<(String, String)>,
    /// Incoming client headers stripped before forwarding upstream for this endpoint (merged with global `remove_request_headers`)
    #[serde(default)]
    pub remove_request_headers: Vec<String>,
    /// Static headers appended to every response from this endpoint (merged over global `response_headers`)
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
    /// Multi-valued headers appended to every response (preserves duplicate names such as multiple `Set-Cookie` headers from Gateway API `ResponseHeaderModifier.add`)
    #[serde(skip)]
    pub extra_response_headers: Vec<(String, String)>,
    /// Static headers set/overwritten on every response from this endpoint (merged over global `set_response_headers`)
    #[serde(default)]
    pub set_response_headers: HashMap<String, String>,
    /// Upstream response headers stripped before returning to clients (merged with global `remove_response_headers`)
    #[serde(default)]
    pub remove_response_headers: Vec<String>,
    /// Optional stateless in-memory TTL cache (GET/HEAD only)
    #[serde(default, with = "duration_serde")]
    pub cache_ttl: Option<Duration>,
    /// Optional per-endpoint response cache byte budget override (defaults to server.cache_max_bytes)
    #[serde(default)]
    pub cache_max_bytes: Option<usize>,
    /// Optional stale-while-revalidate window after `cache_ttl` expiry (inherits `server.cache_stale_while_revalidate`; `"0s"` disables)
    #[serde(default, with = "duration_serde")]
    pub cache_stale_while_revalidate: Option<Duration>,
    /// Per-endpoint rate limit override (set `disabled: true` to disable global rate limit)
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    /// Per-endpoint auth override (set `disabled: true` to disable global auth)
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    /// Per-endpoint claim-based authorization requirements (scopes/roles; works with inherited global auth)
    #[serde(default)]
    pub authorization: Option<AuthorizationConfig>,
    /// Optional built-in HTTP redirect action (mutually exclusive with `backends`; Gateway API `RequestRedirect` compatible)
    #[serde(default)]
    pub redirect: Option<RedirectConfig>,
    /// Optional synthetic HTTP error status returned directly without forwarding upstream
    /// (used by Gateway API when a matched route has unresolved/unpermitted backends to prevent route shadowing)
    #[serde(default)]
    pub static_status: Option<u16>,
    /// Optional built-in static file / SPA server (mutually exclusive with `backends`, `redirect`, and `static_status`)
    #[serde(default)]
    pub static_files: Option<StaticFilesConfig>,
    /// Optional async fire-and-forget traffic mirror target (Gateway API `RequestMirror` filter)
    #[serde(default)]
    pub mirror: Option<MirrorConfig>,
    /// Optional additional traffic mirror targets (used by Traefik `mirroring` services with multiple mirrors)
    #[serde(skip)]
    pub extra_mirrors: Vec<MirrorConfig>,
    /// Upstream backend definitions (executed concurrently on fan-out; omitted when `redirect` or `static_status` is configured)
    #[serde(default)]
    pub backends: Vec<BackendConfig>,
    /// Optional ordered failover fallback backends (used by Traefik `failover` services when primary has no healthy targets or fails)
    #[serde(skip)]
    pub fallback_backends: Vec<BackendConfig>,
}

fn default_method() -> String {
    "GET".to_string()
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            path: String::new(),
            path_type: PathType::default(),
            listener_protocol: None,
            method: default_method(),
            match_headers: Vec::new(),
            match_query_params: Vec::new(),
            timeout: None,
            max_body_bytes: None,
            access_log: None,
            compression: None,
            cors: None,
            output_encoding: OutputEncoding::default(),
            input_headers: None,
            input_query_strings: None,
            request_headers: HashMap::new(),
            add_request_headers: HashMap::new(),
            extra_add_request_headers: Vec::new(),
            remove_request_headers: Vec::new(),
            response_headers: HashMap::new(),
            extra_response_headers: Vec::new(),
            set_response_headers: HashMap::new(),
            remove_response_headers: Vec::new(),
            cache_ttl: None,
            cache_max_bytes: None,
            cache_stale_while_revalidate: None,
            rate_limit: None,
            auth: None,
            authorization: None,
            redirect: None,
            static_status: None,
            static_files: None,
            mirror: None,
            extra_mirrors: Vec::new(),
            backends: Vec::new(),
            fallback_backends: Vec::new(),
        }
    }
}

/// Validate and normalize a configured endpoint host/subdomain pattern.
///
/// Accepts:
/// - Exact DNS hostnames (e.g. `"api.example.com"`, `"localhost"`)
/// - Wildcard subdomains (e.g. `"*.example.com"`, `"*.tenant.example.com"`)
/// - IPv4 addresses (e.g. `"127.0.0.1"`) and bracketed IPv6 literals (e.g. `"[::1]"`)
///
/// Rejects schemes, paths, ports, whitespace, trailing/leading dots, bare `"*"`,
/// mid-label wildcards, and wildcards over IP literals.
pub fn normalize_route_host(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Err("host pattern must not be empty");
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("host pattern must not contain whitespace or control characters");
    }
    if raw.contains("://") {
        return Err("host pattern must not include a URL scheme (e.g. http://)");
    }
    if raw.contains('/') || raw.contains('?') || raw.contains('#') || raw.contains('@') {
        return Err("host pattern must be a bare hostname without path, query, or userinfo");
    }

    // Bracketed IPv6 literal (e.g. "[::1]")
    if raw.starts_with('[') {
        if raw.contains("]:") {
            return Err(
                "host pattern must not include a port (incoming Host ports are stripped automatically)",
            );
        }
        if !raw.ends_with(']') {
            return Err("invalid IPv6 host literal (missing closing ']')");
        }
        let inner = &raw[1..raw.len() - 1];
        let addr = inner
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid IPv6 host literal")?;
        return Ok(format!("[{addr}]"));
    }

    if raw.starts_with("*.[") {
        return Err("wildcard host pattern cannot be used with an IP address");
    }

    if raw.parse::<std::net::Ipv6Addr>().is_ok() {
        return Err("IPv6 host literals must be enclosed in brackets (e.g. '[::1]')");
    }

    if raw.contains(':') {
        return Err(
            "host pattern must not include a port (incoming Host ports are stripped automatically)",
        );
    }

    let lower = raw.to_ascii_lowercase();
    if lower.contains('*') {
        let Some(suffix) = lower.strip_prefix("*.") else {
            return Err("wildcard host pattern must use '*.domain' format (e.g. '*.example.com')");
        };
        if suffix.contains('*') {
            return Err("wildcard host pattern may only contain a single leading '*.'");
        }
        if suffix.is_empty() || suffix.starts_with('.') || suffix.ends_with('.') {
            return Err("wildcard host suffix must be a non-empty hostname without leading or trailing dots");
        }
        if suffix.parse::<std::net::Ipv4Addr>().is_ok() {
            return Err("wildcard host pattern cannot be used with an IP address");
        }
        validate_dns_hostname(suffix)?;
        return Ok(lower);
    }

    if lower.starts_with('.') || lower.ends_with('.') {
        return Err("host pattern must not start or end with '.'");
    }

    if lower.parse::<std::net::Ipv4Addr>().is_ok() {
        return Ok(lower);
    }

    validate_dns_hostname(&lower)?;
    Ok(lower)
}

fn validate_dns_hostname(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || host.len() > 253 {
        return Err("hostname length must be between 1 and 253 characters");
    }
    let mut last_label = "";
    for label in host.split('.') {
        last_label = label;
        if label.is_empty() || label.len() > 63 {
            return Err("hostname labels must be between 1 and 63 characters");
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err("hostname labels must not start or end with '-'");
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err("hostname contains invalid characters (allowed: a-z, 0-9, '-', '.')");
        }
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(
            "hostname top-level label must not be all-numeric (use valid IPv4 or DNS name)",
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackendTlsConfig {
    /// Path to a PEM CA certificate bundle trusted when verifying upstream TLS certificates
    #[serde(default)]
    pub ca_file: Option<String>,
    /// Additional paths to PEM CA certificate bundles trusted when verifying upstream TLS certificates
    #[serde(default)]
    pub ca_files: Vec<String>,
    /// Inline PEM-encoded CA certificate bundles trusted when verifying upstream TLS certificates
    #[serde(default)]
    pub ca_pems: Vec<String>,
    /// Path to a PEM client certificate chain for upstream mTLS
    #[serde(default)]
    pub client_cert_file: Option<String>,
    /// Path to a PEM client private key for upstream mTLS
    #[serde(default)]
    pub client_key_file: Option<String>,
    /// Override TLS SNI and server certificate verification hostname
    #[serde(default)]
    pub server_name: Option<String>,
    /// Skip upstream server certificate verification (INSECURE; logs a startup warning)
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Upstream HTTP path probed via GET (must start with '/')
    pub path: String,
    /// Interval between probes (default: 10s)
    #[serde(default = "default_hc_interval", with = "duration_serde")]
    pub interval: Duration,
    /// Timeout per probe request (default: 2s)
    #[serde(default = "default_hc_timeout", with = "duration_serde")]
    pub timeout: Duration,
    /// Consecutive successes required to mark an unhealthy host healthy (default: 2)
    #[serde(default = "default_hc_healthy_threshold")]
    pub healthy_threshold: u32,
    /// Consecutive failures required to mark a healthy host unhealthy (default: 3)
    #[serde(default = "default_hc_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    /// Expected HTTP status code for a healthy probe (default: 200)
    #[serde(default = "default_hc_expected_status")]
    pub expected_status: u16,
    /// Optional scheme override for probe requests ("http" or "https")
    #[serde(default)]
    pub scheme: Option<String>,
    /// Optional TCP port override for probe requests
    #[serde(default)]
    pub port: Option<u16>,
    /// Optional Host header override for probe requests
    #[serde(default)]
    pub hostname: Option<String>,
    /// Optional extra HTTP headers sent on probe requests
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// When `true`, accept any 2xx or 3xx (`200..400`) response as healthy instead of exact `expected_status`
    #[serde(default)]
    pub accept_2xx_3xx: bool,
    /// Follow same-origin HTTP 3xx redirects during active health checks (up to 5 hops)
    #[serde(default)]
    pub follow_redirects: bool,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            path: String::new(),
            interval: default_hc_interval(),
            timeout: default_hc_timeout(),
            healthy_threshold: default_hc_healthy_threshold(),
            unhealthy_threshold: default_hc_unhealthy_threshold(),
            expected_status: default_hc_expected_status(),
            scheme: None,
            port: None,
            hostname: None,
            headers: HashMap::new(),
            accept_2xx_3xx: false,
            follow_redirects: false,
        }
    }
}

fn default_hc_interval() -> Duration {
    Duration::from_secs(10)
}
fn default_hc_timeout() -> Duration {
    Duration::from_secs(2)
}
fn default_hc_healthy_threshold() -> u32 {
    2
}
fn default_hc_unhealthy_threshold() -> u32 {
    3
}
fn default_hc_expected_status() -> u16 {
    200
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutlierDetectionConfig {
    /// Consecutive connect/timeout/5xx failures before ejecting a host (default: 5)
    #[serde(default = "default_od_consecutive_failures")]
    pub consecutive_failures: u32,
    /// Initial ejection duration (default: 30s)
    #[serde(default = "default_od_base_ejection_time", with = "duration_serde")]
    pub base_ejection_time: Duration,
    /// Maximum ejection duration under exponential backoff (default: 300s)
    #[serde(default = "default_od_max_ejection_time", with = "duration_serde")]
    pub max_ejection_time: Duration,
    /// Sustained healthy duration after ejection expires required to decay ejection backoff by one step (default: base_ejection_time)
    #[serde(default, with = "duration_serde")]
    pub ejection_decay: Option<Duration>,
}

fn default_od_consecutive_failures() -> u32 {
    5
}
fn default_od_base_ejection_time() -> Duration {
    Duration::from_secs(30)
}
fn default_od_max_ejection_time() -> Duration {
    Duration::from_secs(300)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryConfig {
    /// DNS hostname to resolve via A/AAAA records
    pub dns: String,
    /// Upstream TCP port (must be >= 1)
    pub port: u16,
    /// Upstream URL scheme ("http" or "https", default: "http")
    #[serde(default = "default_discovery_scheme")]
    pub scheme: String,
    /// Interval between background DNS refreshes (default: 30s)
    #[serde(
        default = "default_discovery_refresh_interval",
        with = "duration_serde"
    )]
    pub refresh_interval: Duration,
}

fn default_discovery_scheme() -> String {
    "http".to_string()
}
fn default_discovery_refresh_interval() -> Duration {
    Duration::from_secs(30)
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetryBudgetConfig {
    /// Maximum fraction of primary requests that may trigger retries, in (0.0, 1.0] (default: 0.2)
    #[serde(default = "default_retry_budget_ratio")]
    pub ratio: f64,
    /// Minimum retries per second always allowed even at low traffic (default: 10)
    #[serde(default = "default_retry_budget_min_per_sec")]
    pub min_retries_per_sec: u32,
}

fn default_retry_budget_ratio() -> f64 {
    0.2
}

fn default_retry_budget_min_per_sec() -> u32 {
    10
}

/// Upstream host entry supporting both plain URL strings (`"http://host:8080"`, weight = 1)
/// and weighted objects (`{ url: "http://canary:8080", weight: 10 }`) for canary traffic splitting.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum HostEntry {
    Url(String),
    Weighted {
        url: String,
        #[serde(default = "default_host_weight")]
        weight: u32,
    },
}

fn default_host_weight() -> u32 {
    1
}

impl HostEntry {
    #[inline]
    pub fn url(&self) -> &str {
        match self {
            Self::Url(u) => u.as_str(),
            Self::Weighted { url, .. } => url.as_str(),
        }
    }

    #[inline]
    pub fn weight(&self) -> u32 {
        match self {
            Self::Url(_) => 1,
            Self::Weighted { weight, .. } => *weight,
        }
    }
}

/// Load balancing algorithm across backend upstream hosts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LbStrategy {
    /// Lock-free smooth weighted round-robin (O(1) pre-expanded schedule)
    #[default]
    RoundRobin,
    /// Lock-free weighted least-connections (exact scan for <= 8 hosts, P2C for > 8 hosts)
    LeastConnections,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConfig {
    /// List of upstream base URLs (plain strings or `{ url, weight }` objects; mutually exclusive with `discovery`)
    #[serde(default)]
    pub hosts: Vec<HostEntry>,
    /// Load balancing algorithm across hosts: "round_robin" (default) or "least_connections"
    #[serde(default)]
    pub lb_strategy: LbStrategy,
    /// DNS-based dynamic host discovery (mutually exclusive with `hosts`)
    #[serde(default)]
    pub discovery: Option<DiscoveryConfig>,
    /// Upstream URL path/query template supporting `{param}` substitution.
    /// When omitted, forwards the incoming request path verbatim (with optional `strip_prefix` / `add_prefix`).
    #[serde(default)]
    pub url_pattern: Option<String>,
    /// Optional leading path prefix stripped at a segment boundary from the upstream path (must start with '/')
    #[serde(default)]
    pub strip_prefix: Option<String>,
    /// Optional path prefix prepended to the upstream path after `strip_prefix` (must start with '/')
    #[serde(default)]
    pub add_prefix: Option<String>,
    /// Optional Gateway API `URLRewrite.ReplacePrefixMatch` pair `(matched_prefix, replacement)`
    /// preserving exact `/` and trailing-slash semantics.
    #[serde(skip)]
    pub replace_prefix: Option<(String, String)>,
    /// Optional HTTP method override (defaults to incoming request method)
    #[serde(default)]
    pub method: Option<String>,
    /// Optional per-backend timeout override
    #[serde(default, with = "duration_serde")]
    pub timeout: Option<Duration>,
    /// Nest this backend's JSON response under a key in the merged response
    #[serde(default)]
    pub group: Option<String>,
    /// Extract a nested key (dot-separated, e.g. "data.user") from backend JSON response
    #[serde(default)]
    pub target: Option<String>,
    /// Wrap a JSON array response into `{"collection": [...]}`
    #[serde(default)]
    pub is_collection: bool,
    /// Allowlist of top-level keys to keep from this backend's JSON object
    #[serde(default)]
    pub allow: Vec<String>,
    /// Denylist of top-level keys to remove from this backend's JSON object
    #[serde(default)]
    pub deny: Vec<String>,
    /// Rename keys in this backend's JSON object (`old_name: new_name`)
    #[serde(default)]
    pub mapping: HashMap<String, String>,
    /// Static headers injected on requests to this backend (overrides global/endpoint `request_headers`)
    #[serde(default)]
    pub extra_headers: HashMap<String, String>,
    /// Incoming client headers stripped before forwarding to this backend (merged with global/endpoint `remove_request_headers`)
    #[serde(default)]
    pub remove_request_headers: Vec<String>,
    /// Behavior when this backend fails: "fail" (default) or "ignore" (partial response)
    #[serde(default)]
    pub on_error: ErrorStrategy,
    /// Optional static JSON fallback returned when this backend fails (in json encoding mode)
    #[serde(default)]
    pub fallback: Option<serde_json::Value>,
    /// Number of retry attempts across hosts on network/5xx failure (default: 0)
    #[serde(default)]
    pub retries: u32,
    /// Base backoff duration between retries (exponential: backoff * 2^(attempt-1))
    #[serde(default = "default_retry_backoff", with = "duration_serde")]
    pub retry_backoff: Duration,
    /// Allow retrying non-idempotent methods (POST/PATCH). Default false (only GET/HEAD/PUT/DELETE/OPTIONS).
    #[serde(default)]
    pub retry_non_idempotent: bool,
    /// Optional explicit HTTP status codes eligible for retry (empty defaults to 5xx excluding 501/505)
    #[serde(default)]
    pub retry_on_status: Vec<u16>,
    /// Optional retry budget capping retry amplification during partial upstream outages
    #[serde(default)]
    pub retry_budget: Option<RetryBudgetConfig>,
    /// Optional per-backend circuit breaker
    #[serde(default)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,
    /// Use prior-knowledge HTTP/2 (h2c for http:// upstreams, HTTP/2-only for https://)
    #[serde(default)]
    pub http2_only: bool,
    /// Force HTTP/1.1 ALPN only (disables HTTP/2 negotiation; mutually exclusive with `http2_only`)
    #[serde(default)]
    pub http1_only: bool,
    /// Optional per-backend TCP connect timeout override
    #[serde(default, with = "duration_serde")]
    pub connect_timeout: Option<Duration>,
    /// Optional per-backend max idle connections per host override
    #[serde(default)]
    pub pool_max_idle_per_host: Option<usize>,
    /// Optional per-backend idle connection pool timeout override
    #[serde(default, with = "duration_serde")]
    pub pool_idle_timeout: Option<Duration>,
    /// Optional per-backend HTTP/2 keep-alive ping interval override
    #[serde(default, with = "duration_serde")]
    pub http2_keep_alive_interval: Option<Duration>,
    /// Optional per-backend HTTP/2 keep-alive ping timeout override
    #[serde(default, with = "duration_serde")]
    pub http2_keep_alive_timeout: Option<Duration>,
    /// Optional per-backend upstream TLS / mTLS configuration
    #[serde(default)]
    pub tls: Option<BackendTlsConfig>,
    /// Fixed `Host` header value sent to upstream (mutually exclusive with `preserve_host`)
    #[serde(default)]
    pub host_header: Option<String>,
    /// Forward incoming client's `Host` header to upstream (mutually exclusive with `host_header`)
    #[serde(default)]
    pub preserve_host: bool,
    /// Optional active background HTTP health check per host
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    /// Optional passive outlier detection (ejection on consecutive connect/5xx errors)
    #[serde(default)]
    pub outlier_detection: Option<OutlierDetectionConfig>,
}

fn default_retry_backoff() -> Duration {
    Duration::from_millis(50)
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            lb_strategy: LbStrategy::default(),
            discovery: None,
            url_pattern: None,
            strip_prefix: None,
            add_prefix: None,
            replace_prefix: None,
            method: None,
            timeout: None,
            group: None,
            target: None,
            is_collection: false,
            allow: Vec::new(),
            deny: Vec::new(),
            mapping: HashMap::new(),
            extra_headers: HashMap::new(),
            remove_request_headers: Vec::new(),
            on_error: ErrorStrategy::default(),
            fallback: None,
            retries: 0,
            retry_backoff: default_retry_backoff(),
            retry_non_idempotent: false,
            retry_on_status: Vec::new(),
            retry_budget: None,
            circuit_breaker: None,
            http2_only: false,
            http1_only: false,
            connect_timeout: None,
            pool_max_idle_per_host: None,
            pool_idle_timeout: None,
            http2_keep_alive_interval: None,
            http2_keep_alive_timeout: None,
            tls: None,
            host_header: None,
            preserve_host: false,
            health_check: None,
            outlier_detection: None,
        }
    }
}

/// Interpolate `${VAR}` and `${VAR:-default}` placeholders using process environment variables.
/// Supports `$$` escaping so literal `${...}` sequences can be written as `$${...}`.
pub fn interpolate_env(input: &str) -> String {
    interpolate_env_with(input, |name| std::env::var(name).ok())
}

/// Interpolate `${VAR}` and `${VAR:-default}` placeholders using a caller-supplied lookup function.
/// Supports `$$` escaping so literal `${...}` sequences can be written as `$${...}`.
pub fn interpolate_env_with<F>(input: &str, mut lookup: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            out.push('$');
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(end_rel) = input[i + 2..].find('}') {
                let expr = &input[i + 2..i + 2 + end_rel];
                let (var_name, default_val) = match expr.split_once(":-") {
                    Some((k, d)) => (k.trim(), Some(d)),
                    None => (expr.trim(), None),
                };
                if !var_name.is_empty() {
                    match lookup(var_name) {
                        Some(val) if !val.is_empty() => out.push_str(&val),
                        _ => {
                            if let Some(def) = default_val {
                                out.push_str(def);
                            }
                        }
                    }
                    i += 2 + end_rel + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// YAML-aware environment variable interpolation for `GatewayConfig::from_yaml_str`:
/// - Never expands `${VAR}` inside YAML `#` comments (preventing newline breakout injection).
/// - Escapes `\`, `"`, `\n`, `\r`, `\t`, and control characters inside double-quoted scalars so
///   secrets containing special characters are never silently mutated or able to break out of quotes.
/// - Escapes `'` -> `''` and rejects control/newline chars inside single-quoted scalars.
/// - Rejects newlines / NUL in unquoted plain scalars (preventing multi-line YAML injection).
/// - Supports `${VAR}`, `${VAR:-default}`, `${VAR:?error_message}`, and `$$` literal escaping.
fn interpolate_yaml_env_with<F>(input: &str, mut lookup: F) -> Result<String, ConfigError>
where
    F: FnMut(&str) -> Option<String>,
{
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LexState {
        Plain,
        DoubleQuote,
        SingleQuote,
        Comment,
        BlockScalar {
            parent_indent: usize,
            content_indent: Option<usize>,
        },
    }

    enum ResolvedPlaceholder<'a> {
        FromEnv(String),
        DefaultLiteral(&'a str),
    }

    #[inline]
    fn is_valid_env_ident(name: &str) -> bool {
        let mut bytes = name.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }

    struct ScannedPlaceholder<'a> {
        next_i: usize,
        var_name: &'a str,
        op_and_arg: Option<(&'a str, &'a str)>,
    }

    /// Scan a `${VAR}`, `${VAR:-default}`, or `${VAR:?msg}` placeholder starting at `i` (`"${"`).
    /// Returns `Some(ScannedPlaceholder)` only when `var_name` is a valid identifier and a matching
    /// `}` closes before an unescaped newline or enclosing quote.
    fn scan_placeholder(
        input: &str,
        start: usize,
        state: LexState,
    ) -> Option<ScannedPlaceholder<'_>> {
        let bytes = input.as_bytes();
        let mut p = start + 2;
        let name_start = p;
        while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
            p += 1;
        }
        let var_name = &input[name_start..p];
        if !is_valid_env_ident(var_name) || p >= bytes.len() {
            return None;
        }
        if bytes[p] == b'}' {
            return Some(ScannedPlaceholder {
                next_i: p + 1,
                var_name,
                op_and_arg: None,
            });
        }
        let op = if p + 1 < bytes.len() && bytes[p] == b':' && matches!(bytes[p + 1], b'-' | b'?') {
            let op_str = &input[p..p + 2];
            p += 2;
            op_str
        } else {
            return None;
        };

        let arg_start = p;
        let mut brace_depth = 0usize;
        while p < bytes.len() {
            let b = bytes[p];
            if b == b'\n' || b == b'\r' {
                return None;
            }
            match state {
                LexState::DoubleQuote => {
                    if b == b'\\' && p + 1 < bytes.len() {
                        let next_ch = input[p + 1..].chars().next()?;
                        p += 1 + next_ch.len_utf8();
                        continue;
                    }
                    if b == b'"' {
                        return None;
                    }
                }
                LexState::SingleQuote if b == b'\'' => {
                    if p + 1 < bytes.len() && bytes[p + 1] == b'\'' {
                        p += 2;
                        continue;
                    }
                    return None;
                }
                _ => {}
            }
            if b == b'{' {
                brace_depth += 1;
                p += 1;
            } else if b == b'}' {
                if brace_depth == 0 {
                    return Some(ScannedPlaceholder {
                        next_i: p + 1,
                        var_name,
                        op_and_arg: Some((op, &input[arg_start..p])),
                    });
                }
                brace_depth -= 1;
                p += 1;
            } else {
                let ch = input[p..].chars().next()?;
                p += ch.len_utf8();
            }
        }
        None
    }

    fn resolve_scanned<'a, F>(
        var_name: &str,
        op_and_arg: Option<(&str, &'a str)>,
        lookup: &mut F,
    ) -> Result<ResolvedPlaceholder<'a>, ConfigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        match op_and_arg {
            Some((":?", msg)) => match lookup(var_name) {
                Some(val) if !val.is_empty() => Ok(ResolvedPlaceholder::FromEnv(val)),
                _ => {
                    let detail = if msg.trim().is_empty() {
                        format!("required environment variable '{var_name}' is not set or empty")
                    } else {
                        format!("environment variable '{var_name}': {}", msg.trim())
                    };
                    Err(ConfigError::Validation(vec![detail]))
                }
            },
            Some((":-", default_lit)) => match lookup(var_name) {
                Some(val) if !val.is_empty() => Ok(ResolvedPlaceholder::FromEnv(val)),
                _ => Ok(ResolvedPlaceholder::DefaultLiteral(default_lit)),
            },
            _ => match lookup(var_name) {
                Some(val) if !val.is_empty() => Ok(ResolvedPlaceholder::FromEnv(val)),
                _ => Ok(ResolvedPlaceholder::DefaultLiteral("")),
            },
        }
    }

    /// Return `true` only when `bytes[idx]` sits at a valid YAML scalar-start boundary (start of
    /// line after indentation, after flow delimiters `[` / `{` / `,` when inside a flow collection
    /// `flow_depth > 0`, after `:` value separator, or after leading sequence/key indicators
    /// `- ` / `? `). Plain-scalar text in block context (e.g. `X-Note: Hello, 'world` or
    /// `X-Note: rock 'n roll`) returns `false` so mid-scalar quotes or `|`/`>` never desynchronize
    /// lexer state.
    fn is_scalar_start(bytes: &[u8], line_start: usize, idx: usize, flow_depth: usize) -> bool {
        let mut p = idx;
        while p > line_start && matches!(bytes[p - 1], b' ' | b'\t') {
            p -= 1;
        }
        if p == line_start {
            return true;
        }
        match bytes[p - 1] {
            b'[' | b'{' | b',' => flow_depth > 0,
            b':' => p < idx || (p >= 2 && matches!(bytes[p - 2], b'"' | b'\'' | b']' | b'}')),
            b'-' => {
                p < idx
                    && bytes[line_start..p - 1]
                        .iter()
                        .all(|&c| matches!(c, b' ' | b'\t' | b'-' | b'?'))
            }
            b'?' => {
                if p >= idx {
                    return false;
                }
                if bytes[line_start..p - 1]
                    .iter()
                    .all(|&c| matches!(c, b' ' | b'\t' | b'-' | b'?'))
                {
                    return true;
                }
                if flow_depth > 0 {
                    let mut q = p - 1;
                    while q > line_start && matches!(bytes[q - 1], b' ' | b'\t') {
                        q -= 1;
                    }
                    return q > line_start && matches!(bytes[q - 1], b'{' | b',');
                }
                false
            }
            _ => false,
        }
    }

    /// Compute the enclosing parent indentation for a YAML block scalar header at `idx`.
    /// For sequence-item mappings (`  - path: |-`), the mapping key begins at column 4 (after `- `),
    /// whereas for direct sequence items (`  - |-`) or plain mappings (`  path: |-`), the parent
    /// indent is the line's leading spaces (`2`).
    fn block_scalar_parent_indent(bytes: &[u8], line_start: usize, idx: usize) -> usize {
        let mut q = line_start;
        while q < idx && bytes[q] == b' ' {
            q += 1;
        }
        let base_indent = q - line_start;
        let mut after_indicators = q;
        while after_indicators + 1 < idx
            && matches!(bytes[after_indicators], b'-' | b'?')
            && matches!(bytes[after_indicators + 1], b' ' | b'\t')
        {
            after_indicators += 1;
            while after_indicators < idx && matches!(bytes[after_indicators], b' ' | b'\t') {
                after_indicators += 1;
            }
        }
        if after_indicators > q && after_indicators < idx {
            // Non-empty mapping key between `- ` and `|`/`>` (e.g. `  - path: |-`).
            after_indicators - line_start
        } else {
            base_indent
        }
    }

    /// Check if `bytes[idx]` (`|` or `>`) starts a YAML block scalar header on this line.
    /// Returns `Some(explicit_indent_offset)` if the rest of the line is a valid block header
    /// (optional chomping `+/-` and indent digit `1..=9`, optional spaces/tabs, optional `# comment`).
    fn parse_block_scalar_header(
        bytes: &[u8],
        line_start: usize,
        idx: usize,
        flow_depth: usize,
    ) -> Option<Option<usize>> {
        if flow_depth > 0 || !is_scalar_start(bytes, line_start, idx, flow_depth) {
            return None;
        }
        let mut p = idx + 1;
        let mut explicit_indent: Option<usize> = None;
        let mut saw_chomp = false;
        while p < bytes.len() {
            match bytes[p] {
                b'+' | b'-' if !saw_chomp => {
                    saw_chomp = true;
                    p += 1;
                }
                b'1'..=b'9' if explicit_indent.is_none() => {
                    explicit_indent = Some((bytes[p] - b'0') as usize);
                    p += 1;
                }
                _ => break,
            }
        }
        let mut saw_space = false;
        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
            saw_space = true;
            p += 1;
        }
        if p < bytes.len() && bytes[p] == b'#' {
            if !saw_space && p == idx + 1 {
                return None;
            }
            while p < bytes.len() && bytes[p] != b'\n' && bytes[p] != b'\r' {
                p += 1;
            }
        }
        if p >= bytes.len() || bytes[p] == b'\n' || bytes[p] == b'\r' {
            Some(explicit_indent)
        } else {
            None
        }
    }

    fn validate_plain_env_value(var_name: &str, val: &str) -> Result<(), ConfigError> {
        if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ConfigError::Validation(vec![format!(
                "environment variable '{var_name}' in unquoted YAML scalar contains control/newline characters; wrap it in double quotes"
            )]));
        }
        if val
            .bytes()
            .any(|b| matches!(b, b',' | b'[' | b']' | b'{' | b'}'))
            || val.contains(" #")
            || val.contains("\t#")
            || val.contains(": ")
            || val.contains(":\t")
            || val.ends_with(':')
            || val.starts_with("- ")
            || matches!(
                val.as_bytes().first(),
                Some(
                    b'#' | b'*'
                        | b'&'
                        | b'!'
                        | b'\''
                        | b'"'
                        | b'|'
                        | b'>'
                        | b'%'
                        | b'?'
                        | b'@'
                        | b'`'
                )
            )
        {
            return Err(ConfigError::Validation(vec![format!(
                "environment variable '{var_name}' in unquoted YAML scalar contains YAML structural/comment characters; wrap '${{{var_name}}}' in double quotes"
            )]));
        }
        Ok(())
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut line_start = 0usize;
    let mut flow_depth = 0usize;
    let mut state = LexState::Plain;

    while i < bytes.len() {
        // When entering a new line inside a block scalar, check indentation to decide whether
        // the block scalar continues or terminates back to `LexState::Plain`.
        if i == line_start {
            if let LexState::BlockScalar {
                parent_indent,
                ref mut content_indent,
            } = state
            {
                let mut p = i;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                let indent = p - i;
                let is_blank_line = p >= bytes.len() || bytes[p] == b'\n' || bytes[p] == b'\r';
                if !is_blank_line {
                    if indent <= parent_indent || content_indent.is_some_and(|ci| indent < ci) {
                        state = LexState::Plain;
                    } else if content_indent.is_none() {
                        *content_indent = Some(indent);
                    }
                }
            }
        }

        let b = bytes[i];
        match state {
            LexState::Comment => {
                let ch = input[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\n' {
                    line_start = i;
                    state = LexState::Plain;
                }
                continue;
            }
            LexState::DoubleQuote => {
                if b == b'\\' && i + 1 < bytes.len() {
                    // Preserve existing YAML escape sequence verbatim.
                    out.push('\\');
                    i += 1;
                    let ch = input[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                    if ch == '\n' {
                        line_start = i;
                    }
                    continue;
                }
                if b == b'"' {
                    out.push('"');
                    i += 1;
                    state = LexState::Plain;
                    continue;
                }
            }
            LexState::SingleQuote => {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        out.push_str("''");
                        i += 2;
                        continue;
                    }
                    out.push('\'');
                    i += 1;
                    state = LexState::Plain;
                    continue;
                }
            }
            LexState::BlockScalar { .. } => {
                // Inside a block scalar, `#`, `'`, and `"` are literal characters; only `${VAR}` / `$$` expand.
            }
            LexState::Plain => {
                // YAML comment starts at `#` when at start-of-line or preceded by whitespace.
                if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r')) {
                    out.push('#');
                    i += 1;
                    state = LexState::Comment;
                    continue;
                }
                if matches!(b, b'[' | b'{')
                    && (flow_depth > 0 || is_scalar_start(bytes, line_start, i, flow_depth))
                {
                    flow_depth += 1;
                    out.push(b as char);
                    i += 1;
                    continue;
                }
                if matches!(b, b']' | b'}') && flow_depth > 0 {
                    flow_depth -= 1;
                    out.push(b as char);
                    i += 1;
                    continue;
                }
                if b == b'"' && is_scalar_start(bytes, line_start, i, flow_depth) {
                    out.push('"');
                    i += 1;
                    state = LexState::DoubleQuote;
                    continue;
                }
                if b == b'\'' && is_scalar_start(bytes, line_start, i, flow_depth) {
                    out.push('\'');
                    i += 1;
                    state = LexState::SingleQuote;
                    continue;
                }
                if matches!(b, b'|' | b'>') {
                    if let Some(explicit_indent) =
                        parse_block_scalar_header(bytes, line_start, i, flow_depth)
                    {
                        let parent_indent = block_scalar_parent_indent(bytes, line_start, i);
                        // Copy the rest of the block scalar header line verbatim up to '\n'.
                        while i < bytes.len() {
                            let ch = input[i..].chars().next().unwrap();
                            out.push(ch);
                            i += ch.len_utf8();
                            if ch == '\n' {
                                line_start = i;
                                break;
                            }
                        }
                        state = LexState::BlockScalar {
                            parent_indent,
                            content_indent: explicit_indent.map(|off| parent_indent + off),
                        };
                        continue;
                    }
                }
            }
        }

        // `$$` literal escape outside comments
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            out.push('$');
            i += 2;
            continue;
        }
        // `${VAR}` / `${VAR:-default}` / `${VAR:?msg}` expansion outside comments
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(ScannedPlaceholder {
                next_i,
                var_name,
                op_and_arg,
            }) = scan_placeholder(input, i, state)
            {
                match resolve_scanned(var_name, op_and_arg, &mut lookup)? {
                    ResolvedPlaceholder::DefaultLiteral(raw_default) => {
                        // Raw default literals were written directly in the enclosing YAML quote
                        // context; emit verbatim without double-escaping.
                        out.push_str(raw_default);
                    }
                    ResolvedPlaceholder::FromEnv(val) => match state {
                        LexState::DoubleQuote => {
                            for ch in val.chars() {
                                match ch {
                                    '\\' => out.push_str("\\\\"),
                                    '"' => out.push_str("\\\""),
                                    '\n' => out.push_str("\\n"),
                                    '\r' => out.push_str("\\r"),
                                    '\t' => out.push_str("\\t"),
                                    c if (c as u32) < 0x20 || c == '\x7f' => {
                                        out.push_str(&format!("\\u{:04x}", c as u32));
                                    }
                                    c => out.push(c),
                                }
                            }
                        }
                        LexState::SingleQuote => {
                            if val.chars().any(|c| (c as u32) < 0x20 || c == '\x7f') {
                                return Err(ConfigError::Validation(vec![format!(
                                    "environment variable '{var_name}' in single-quoted YAML scalar contains control/newline characters; use double quotes instead"
                                )]));
                            }
                            for ch in val.chars() {
                                if ch == '\'' {
                                    out.push_str("''");
                                } else {
                                    out.push(ch);
                                }
                            }
                        }
                        LexState::BlockScalar {
                            parent_indent,
                            content_indent,
                        } => {
                            if val.bytes().any(|vb| vb == 0 || vb == b'\r') {
                                return Err(ConfigError::Validation(vec![format!(
                                    "environment variable '{var_name}' in YAML block scalar contains NUL/CR characters"
                                )]));
                            }
                            let pad = content_indent.unwrap_or(parent_indent + 2);
                            for (line_idx, seg) in val.split('\n').enumerate() {
                                if line_idx > 0 {
                                    out.push('\n');
                                    if !seg.is_empty() {
                                        for _ in 0..pad {
                                            out.push(' ');
                                        }
                                    }
                                }
                                out.push_str(seg);
                            }
                        }
                        LexState::Plain => {
                            validate_plain_env_value(var_name, &val)?;
                            out.push_str(&val);
                        }
                        LexState::Comment => unreachable!(),
                    },
                }
                i = next_i;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
        if ch == '\n' {
            line_start = i;
        }
    }

    Ok(out)
}

impl GatewayConfig {
    /// Maximum configuration file size read from disk (32 MiB; prevents OOM or FIFO hangs).
    pub const MAX_CONFIG_FILE_BYTES: u64 = 32 * 1024 * 1024;

    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let p = path.as_ref();
        let path_str = p.display().to_string();
        let bytes = crate::util::read_bounded_regular_file(
            p,
            "config file",
            Self::MAX_CONFIG_FILE_BYTES,
            true,
        )
        .map_err(|source| ConfigError::Io {
            path: path_str.clone(),
            source,
        })?;
        let raw = String::from_utf8(bytes).map_err(|e| ConfigError::Io {
            path: path_str,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("config file is not valid UTF-8: {e}"),
            ),
        })?;
        Self::from_yaml_str(&raw)
    }

    pub fn from_yaml_str(raw: &str) -> Result<Self, ConfigError> {
        Self::from_yaml_str_with_env(raw, |name| std::env::var(name).ok())
    }

    /// Parse and validate a YAML configuration string, resolving `${VAR}` placeholders via `lookup`.
    pub fn from_yaml_str_with_env<F>(raw: &str, lookup: F) -> Result<Self, ConfigError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let interpolated = interpolate_yaml_env_with(raw, lookup)?;
        let mut opts = serde_saphyr::Options::default();
        // Never embed source snippets from the interpolated YAML into parse errors,
        // as nearby lines may contain expanded secrets (${JWT_SECRET}, ${REDIS_PASSWORD}, etc.).
        opts.with_snippet = false;
        // Match YAML 1.2 (serde_yaml 0.9) so unquoted yes/no/on/off stay strings in Value fields.
        opts.strict_booleans = true;
        let cfg: GatewayConfig = serde_saphyr::from_str_with_options(&interpolated, opts)?;
        validate::validate_config(&cfg)?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_parse_error_does_not_leak_adjacent_secret() {
        let secret = "super-secret-jwt-token-do-not-leak-9876543210";
        let yaml = format!(
            r#"
version: 1
endpoints:
  - path: "/secure"
    method: "GET"
    auth:
      jwt:
        secret: "{secret}"
        algorithm: "HS256"
    timeout: "not-a-duration"
    backends:
      - hosts: ["http://127.0.0.1:8080"]
        url_pattern: "/ok"
"#
        );
        let err = GatewayConfig::from_yaml_str(&yaml).unwrap_err().to_string();
        assert!(
            !err.contains(secret),
            "YAML parse error leaked adjacent secret: {err}"
        );
    }

    #[test]
    fn yaml_1_2_strict_booleans_preserve_yes_no_on_off_strings() {
        let yaml = r#"
version: 1
endpoints:
  - path: "/fallback"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:8080"]
        url_pattern: "/ok"
        fallback:
          country: NO
          status: on
          confirm: yes
          enabled: true
"#;
        let cfg = GatewayConfig::from_yaml_str(yaml).unwrap();
        let fb = cfg.endpoints[0].backends[0].fallback.as_ref().unwrap();
        assert_eq!(fb["country"], serde_json::json!("NO"));
        assert_eq!(fb["status"], serde_json::json!("on"));
        assert_eq!(fb["confirm"], serde_json::json!("yes"));
        assert_eq!(fb["enabled"], serde_json::json!(true));
    }

    #[test]
    fn preserve_restart_required_keeps_http3_and_alt_svc_across_reload() {
        let base_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:0"
  http3: false
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:1"]
"#;
        let reload_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:0"
  http3: true
  http3_advertised_port: 8443
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:1"]
"#;
        let mut s1 = GatewayConfig::from_yaml_str(base_yaml).unwrap();
        let mut s2 = GatewayConfig::from_yaml_str(reload_yaml).unwrap();
        s1.server.tls = Some(TlsConfig {
            cert_path: "/tmp/a.pem".into(),
            key_path: "/tmp/a.key".into(),
            certificates: Vec::new(),
            client_auth: None,
            http3: false,
            http3_advertised_port: None,
            min_version: None,
            curve_preferences: Vec::new(),
        });
        s2.server.tls = Some(TlsConfig {
            cert_path: "/tmp/a.pem".into(),
            key_path: "/tmp/a.key".into(),
            certificates: Vec::new(),
            client_auth: None,
            http3: true,
            http3_advertised_port: Some(8443),
            min_version: None,
            curve_preferences: Vec::new(),
        });

        let st1 = crate::proxy::l7::GatewayState::from_config(&s1).unwrap();
        assert!(st1.config.alt_svc_header.is_none());
        let st2 = crate::proxy::l7::GatewayState::from_config_reloading(&s2, &st1).unwrap();
        assert!(
            st2.config.alt_svc_header.is_none(),
            "SIGHUP must not advertise Alt-Svc for a dead HTTP/3 listener"
        );
        assert!(!st2.config.server.is_http3_enabled());

        // Two-step SIGHUP: drop tls then re-add tls with http3: true must still stay false.
        let mut s3 = s2.clone();
        s3.server.tls = None;
        let st3 = crate::proxy::l7::GatewayState::from_config_reloading(&s3, &st2).unwrap();
        let st4 = crate::proxy::l7::GatewayState::from_config_reloading(&s2, &st3).unwrap();
        assert!(!st4.config.server.is_http3_enabled());
        assert!(st4.config.alt_svc_header.is_none());
    }

    #[test]
    fn tls_curve_preferences_validation_rejects_unknown_typos() {
        let bad_yaml = r#"
version: 1
server:
  listen: "127.0.0.1:0"
  tls:
    cert_path: "/tmp/a.pem"
    key_path: "/tmp/a.key"
    min_version: "VersionTLS13"
    curve_preferences: ["X25519MLKEM"]
endpoints:
  - path: "/ok"
    method: "GET"
    backends:
      - hosts: ["http://127.0.0.1:1"]
"#;
        let err = GatewayConfig::from_yaml_str(bad_yaml)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("curve_preferences[0]"),
            "expected curve_preferences validation error, got: {err}"
        );

        let good_yaml = bad_yaml.replace("X25519MLKEM", "X25519MLKEM768");
        assert!(GatewayConfig::from_yaml_str(&good_yaml).is_ok());
    }
}
