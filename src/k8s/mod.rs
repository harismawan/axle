pub mod client;
pub mod controller;
mod decode;
pub mod leader;
pub mod limits;
pub mod retained;
mod status;
pub mod tls_secret;
pub mod translator;
pub mod types;

use crate::config::{HttpsRedirectConfig, ListenerProtocol, ServerConfig, TracingConfig};
use std::path::PathBuf;
use std::time::Duration;

/// Operating mode for the Kubernetes control plane (`axle kube`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KubeMode {
    /// Watch both Kubernetes `Ingress` (`networking.k8s.io/v1`) and Gateway API (`gateway.networking.k8s.io/v1`).
    /// Missing Gateway API CRDs (HTTP 404) are handled gracefully.
    Auto,
    /// Watch only `networking.k8s.io/v1` `Ingress` and `IngressClass`.
    Ingress,
    /// Watch only `gateway.networking.k8s.io/v1` `GatewayClass`, `Gateway`, `HTTPRoute`, and `ReferenceGrant`.
    Gateway,
}

/// Configuration for the embedded Kubernetes Ingress / Gateway API controller.
#[derive(Debug, Clone)]
pub struct KubeControllerConfig {
    pub mode: KubeMode,
    /// Gateway API `GatewayClass.spec.controllerName` (default: `"axle.io/gateway-controller"`).
    pub controller_name: String,
    /// Kubernetes `IngressClass.metadata.name` (default: `"axle"`).
    pub ingress_class: String,
    /// Kubernetes `IngressClass.spec.controller` (default: `"axle.io/ingress-controller"`).
    pub ingress_controller_name: String,
    /// Optional single-namespace scope (`None` watches all namespaces).
    pub namespace: Option<String>,
    /// Namespaces whose Secrets are read (`None` for all watched ones).
    pub tls_secret_namespaces: Option<Vec<String>>,
    /// Optional explicit kubeconfig path (otherwise `$KUBECONFIG`, `~/.kube/config`, or in-cluster SA).
    pub kubeconfig: Option<PathBuf>,
    /// External IP or hostname published to `Ingress.status.loadBalancer` and `Gateway.status.addresses`.
    pub publish_address: Option<String>,
    /// Base data-plane server settings (listen addresses, timeouts, proxy protocol, etc.).
    pub server: ServerConfig,
    /// Optional OpenTelemetry distributed tracing configuration (`--tracing-*` flags).
    pub tracing: TracingConfig,
    /// Explicitly enable TLS termination on `server.listen` (also implied when `server.http_listen` is set).
    pub tls_enabled: bool,
    /// Enable `coordination.k8s.io/v1` `Lease` leader election for status writes.
    pub leader_election: bool,
    pub lease_namespace: String,
    pub lease_name: String,
    pub holder_identity: String,
    /// Debounce interval for batching rapid K8s watch events into a single atomic data-plane swap.
    pub reconcile_debounce: Duration,
    /// Allow `EndpointSlice` / `ClusterIP` targets in loopback ranges (`127.0.0.0/8`, `::1`).
    /// Defaults to `false` (fail-closed against SSRF to controller localhost/admin ports);
    /// set `true` only for local integration tests.
    pub allow_loopback_endpoints: bool,
    /// Most bytes of Kubernetes objects held for one namespace. Objects that do not fit are ignored.
    pub max_namespace_bytes: usize,
    /// Most routes (hostname and path pairs) compiled for one namespace.
    pub max_namespace_routes: usize,
    /// Ports that reach the plain-HTTP listener from outside, for `Gateway` listeners to use
    /// (empty: 80 and the port of the listener itself).
    pub gateway_http_ports: Vec<u16>,
    /// Ports that reach the HTTPS listener from outside (empty: 443 and the port of the listener
    /// itself).
    pub gateway_https_ports: Vec<u16>,
    /// Namespaces whose Gateways are used (`None` for all). Whoever can create or edit a Gateway there
    /// is trusted with all hostnames.
    pub gateway_namespaces: Option<Vec<String>>,
    /// Let an `Ingress` of any namespace add paths and certificates to hostnames of a Gateway.
    pub allow_ingress_on_gateway_hosts: bool,
    /// The `Ingress` (`namespace/name`) whose `spec.defaultBackend` answers for all hosts.
    pub default_backend_ingress: Option<types::ResourceKey>,
}

impl Default for KubeControllerConfig {
    fn default() -> Self {
        let lease_namespace = std::env::var("POD_NAMESPACE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        let holder_identity = std::env::var("POD_NAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("axle-{}", std::process::id()));
        let server = ServerConfig {
            listen: "0.0.0.0:8080".to_string(),
            // Requests that wait can fill them. One upload can use 1 MiB anyway, and HTTP/2 connections
            // have as much for all of theirs.
            http3_receive_window: 2 * 1024 * 1024,
            upstream_http2_windows: Some([512 * 1024, 2 * 1024 * 1024]),
            ..Default::default()
        };
        Self {
            mode: KubeMode::Auto,
            controller_name: "axle.io/gateway-controller".to_string(),
            ingress_class: "axle".to_string(),
            ingress_controller_name: "axle.io/ingress-controller".to_string(),
            namespace: None,
            tls_secret_namespaces: None,
            kubeconfig: None,
            publish_address: None,
            server,
            tracing: TracingConfig::default(),
            tls_enabled: false,
            leader_election: true,
            lease_namespace,
            lease_name: "axle-controller-leader".to_string(),
            holder_identity,
            reconcile_debounce: Duration::from_millis(50),
            allow_loopback_endpoints: false,
            max_namespace_bytes: limits::DEFAULT_NAMESPACE_BYTES,
            max_namespace_routes: limits::DEFAULT_NAMESPACE_ROUTES,
            gateway_http_ports: Vec::new(),
            gateway_https_ports: Vec::new(),
            gateway_namespaces: None,
            allow_ingress_on_gateway_hosts: false,
            default_backend_ingress: None,
        }
    }
}

impl KubeControllerConfig {
    /// Whether `server.listen` is an HTTPS listener.
    pub fn serves_tls(&self) -> bool {
        self.tls_enabled || self.server.http_listen.is_some() || self.server.tls.is_some()
    }

    fn allows_gateways_in(&self, namespace: &str) -> bool {
        self.gateway_namespaces
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|ns| ns == namespace))
    }

    /// Whether requests to `port` can reach the listener of `protocol`. `gateway_ports` are those of
    /// all listeners of the Gateway with this protocol.
    fn check_listener_port(
        &self,
        protocol: ListenerProtocol,
        port: u16,
        mut gateway_ports: impl Iterator<Item = u16>,
    ) -> Result<(), String> {
        let (name, address, standard, configured, flag) = match protocol {
            ListenerProtocol::Http => (
                "HTTP",
                match self.serves_tls() {
                    true => self.server.http_listen.as_deref(),
                    false => Some(self.server.listen.as_str()),
                },
                80,
                &self.gateway_http_ports,
                "--gateway-http-ports",
            ),
            ListenerProtocol::Https => (
                "HTTPS",
                self.serves_tls().then_some(self.server.listen.as_str()),
                443,
                &self.gateway_https_ports,
                "--gateway-https-ports",
            ),
        };
        let Some(address) = address else {
            return Err(format!("this controller does not serve {name}"));
        };
        if !configured.is_empty() {
            return match configured.contains(&port) {
                true => Ok(()),
                false => Err(format!("port {port} is not one of {flag}")),
            };
        }
        if port == standard {
            return Ok(());
        }
        let own_port = address
            .parse::<std::net::SocketAddr>()
            .map_or(0, |a| a.port());
        if port != own_port {
            return Err(format!(
                "port {port} does not reach the {name} listener of Axle; set {flag} if it does"
            ));
        }
        // Both would be the same listener, although the Gateway tells them apart.
        if gateway_ports.any(|p| p == standard) {
            return Err(format!(
                "port {port} cannot be told apart from port {standard}; set {flag} if that is intended"
            ));
        }
        Ok(())
    }

    /// Enable default HTTP -> HTTPS 308 redirect (preserving ACME HTTP-01 challenge path).
    pub fn enable_https_redirect(&mut self, https_port: Option<u16>) {
        self.server.https_redirect = Some(HttpsRedirectConfig {
            enabled: true,
            status_code: 308,
            port: https_port,
            exclude_paths: vec!["/.well-known/acme-challenge/".to_string()],
        });
    }
}
