use super::*;

/// Metadata supplied at Pangolin startup / reconciliation to enrich `/api/version`,
/// `/api/overview`, and `/api/entrypoints`.
#[derive(Debug, Clone)]
pub struct TraefikApiRuntimeMeta {
    pub start_date: String,
    pub tls_enabled: bool,
    pub l4_bind_ip: IpAddr,
    pub metrics_enabled: bool,
    pub access_log_enabled: bool,
    pub tracing_name: String,
}

impl Default for TraefikApiRuntimeMeta {
    fn default() -> Self {
        Self {
            start_date: format_rfc3339_utc_nanos(SystemTime::now()),
            tls_enabled: false,
            l4_bind_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            metrics_enabled: true,
            access_log_enabled: false,
            tracing_name: String::new(),
        }
    }
}

/// Atomic, secret-redacted snapshot of the live reconciled `@file` + `@http` Traefik dynamic config.
#[derive(Debug, Clone)]
pub struct TraefikApiSnapshot {
    pub version: String,
    pub codename: &'static str,
    pub start_date: String,
    pub overview: ApiOverview,
    pub entrypoints: BTreeMap<String, ApiEntryPoint>,
    pub http_routers: BTreeMap<String, ApiHttpRouter>,
    pub http_services: BTreeMap<String, ApiHttpService>,
    pub http_middlewares: BTreeMap<String, ApiHttpMiddleware>,
    pub tcp_routers: BTreeMap<String, ApiTcpRouter>,
    pub tcp_services: BTreeMap<String, ApiTcpService>,
    pub udp_routers: BTreeMap<String, ApiUdpRouter>,
    pub udp_services: BTreeMap<String, ApiUdpService>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiVersion<'a> {
    #[serde(rename = "Version")]
    pub version: &'a str,
    #[serde(rename = "Codename")]
    pub codename: &'a str,
    #[serde(rename = "startDate")]
    pub start_date: &'a str,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiOverview {
    pub http: ApiOverviewSection,
    pub tcp: ApiOverviewSection,
    pub udp: ApiOverviewUdpSection,
    pub features: ApiFeatures,
    pub providers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiOverviewSection {
    pub routers: ApiOverviewCounts,
    pub services: ApiOverviewCounts,
    pub middlewares: ApiOverviewCounts,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiOverviewUdpSection {
    pub routers: ApiOverviewCounts,
    pub services: ApiOverviewCounts,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiOverviewCounts {
    pub total: usize,
    pub warnings: usize,
    pub errors: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiFeatures {
    pub tracing: String,
    pub metrics: String,
    pub access_log: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiEntryPoint {
    pub name: String,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<ApiEntryPointHttp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http3: Option<ApiEntryPointHttp3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiEntryPointHttp {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub middlewares: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiEntryPointHttp3 {
    pub advertised_port: u16,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiHttpRouter {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entry_points: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub middlewares: Vec<String>,
    pub service: String,
    pub rule: String,
    pub priority: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<ApiRouterTls>,
    pub status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub using: Vec<String>,
    pub name: String,
    pub provider: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiRouterTls {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_resolver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<ApiTlsDomain>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiTlsDomain {
    pub main: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sans: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiHttpService {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_balancer: Option<ApiHttpLoadBalancer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weighted: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mirroring: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failover: Option<serde_json::Value>,
    pub status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub used_by: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub server_status: BTreeMap<String, String>,
    pub name: String,
    pub provider: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiHttpLoadBalancer {
    pub servers: Vec<ApiHttpServer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass_host_header: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub servers_transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sticky: Option<ApiHttpSticky>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiHttpServer {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiHttpSticky {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cookie: Option<ApiStickyCookie>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiStickyCookie {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiHttpMiddleware {
    #[serde(flatten)]
    pub config: serde_json::Map<String, serde_json::Value>,
    pub status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub used_by: Vec<String>,
    pub name: String,
    pub provider: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiTcpRouter {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entry_points: Vec<String>,
    pub service: String,
    pub rule: String,
    pub status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub using: Vec<String>,
    pub name: String,
    pub provider: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiTcpService {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_balancer: Option<ApiTcpLoadBalancer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weighted: Option<serde_json::Value>,
    pub status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub used_by: Vec<String>,
    pub name: String,
    pub provider: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiTcpLoadBalancer {
    pub servers: Vec<ApiL4Server>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub servers_transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sticky: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiUdpRouter {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entry_points: Vec<String>,
    pub service: String,
    pub status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub using: Vec<String>,
    pub name: String,
    pub provider: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiUdpService {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_balancer: Option<ApiUdpLoadBalancer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weighted: Option<serde_json::Value>,
    pub status: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub used_by: Vec<String>,
    pub name: String,
    pub provider: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiL4Server {
    pub address: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiUdpLoadBalancer {
    pub servers: Vec<ApiL4Server>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sticky: Option<serde_json::Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ApiRawData<'a> {
    pub(super) routers: &'a BTreeMap<String, ApiHttpRouter>,
    pub(super) services: BTreeMap<String, ApiHttpService>,
    pub(super) middlewares: &'a BTreeMap<String, ApiHttpMiddleware>,
    pub(super) tcp_routers: &'a BTreeMap<String, ApiTcpRouter>,
    pub(super) tcp_services: &'a BTreeMap<String, ApiTcpService>,
    pub(super) udp_routers: &'a BTreeMap<String, ApiUdpRouter>,
    pub(super) udp_services: &'a BTreeMap<String, ApiUdpService>,
}
