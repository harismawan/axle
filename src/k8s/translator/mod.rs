mod endpoints;
mod filters;
mod gateway;
mod ingress;
mod routes;
#[cfg(test)]
mod tests;

use crate::config::compiled::normalize_k8s_prefix;
use crate::config::validate::{canonical_route_protocols, is_valid_path_prefix, RouteConflictKey};
use crate::config::{
    normalize_route_host, BackendConfig, CorsConfig, EndpointConfig, GatewayConfig, HeaderMatch,
    HostEntry, ListenerProtocol, MirrorConfig, OutputEncoding, PathType, QueryParamMatch,
    RateLimitConfig, RateLimitStrategy, RedirectConfig,
};
use crate::k8s::client::percent_encode_component;
use crate::k8s::types::{
    EndpointSlice, Gateway, GatewayClass, GrpcRoute, GrpcRouteFilter, HttpHeaderFilter,
    HttpHeaderMatch, HttpPathModifier, HttpQueryParamMatch, HttpRequestMirrorFilter, HttpRoute,
    HttpRouteFilter, Ingress, IngressBackend, IngressClass, IntOrString, ParentReference,
    ReferenceGrant, ResourceKey, Secret, Service,
};
use crate::k8s::{KubeControllerConfig, KubeMode};
use crate::tls::PemCertEntry;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use http::header::{HeaderName, HeaderValue};
use http::Method;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;
use tracing::warn;

/// Complete in-memory snapshot of watched Kubernetes resources.
#[derive(Debug, Clone, Default)]
pub struct KubeSnapshot {
    pub services: BTreeMap<ResourceKey, Service>,
    pub endpoint_slices: BTreeMap<ResourceKey, EndpointSlice>,
    pub secrets: BTreeMap<ResourceKey, Secret>,
    pub ingress_classes: BTreeMap<ResourceKey, IngressClass>,
    pub ingresses: BTreeMap<ResourceKey, Ingress>,
    pub gateway_classes: BTreeMap<ResourceKey, GatewayClass>,
    pub gateways: BTreeMap<ResourceKey, Gateway>,
    pub http_routes: BTreeMap<ResourceKey, HttpRoute>,
    pub grpc_routes: BTreeMap<ResourceKey, GrpcRoute>,
    pub reference_grants: BTreeMap<ResourceKey, ReferenceGrant>,
}

/// Status merge-patch queued for the leader replica to push back to the Kubernetes API server.
#[derive(Debug, Clone, PartialEq)]
pub struct StatusPatch {
    pub status_path: String,
    pub body: serde_json::Value,
}

/// Result of compiling a [`KubeSnapshot`] into Axle's live data-plane configuration + TLS certs.
pub struct TranslatedState {
    pub config: GatewayConfig,
    pub pem_certs: Vec<PemCertEntry>,
    pub status_patches: Vec<StatusPatch>,
}

/// Sentinel timestamp stamped by the translator and replaced by the controller's monotonic
/// condition transition tracker before patching the Kubernetes API server.
pub(crate) const TRANSITION_TIME_PLACEHOLDER: &str = "__AXLE_TRANSITION_TIME__";

const MAX_INGRESS_RETRIES: u32 = 10;

pub(super) struct TranslatorCtx<'a> {
    pub(super) snapshot: &'a KubeSnapshot,
    pub(super) ctrl: &'a KubeControllerConfig,
    pub(super) slices_by_svc: HashMap<(String, String), Vec<&'a EndpointSlice>>,
}

#[derive(Default)]
pub(super) struct TranslatorAcc {
    pub(super) endpoints: Vec<EndpointConfig>,
    pub(super) default_backend: Option<BackendConfig>,
    pub(super) seen_routes: HashSet<RouteConflictKey>,
    pub(super) pem_certs: Vec<PemCertEntry>,
    pub(super) deferred_hostless_certs: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) seen_tls_hosts: HashSet<String>,
    pub(super) status_patches: Vec<StatusPatch>,
}

/// Source object coordinates for [`is_ref_permitted`] (`ReferenceGrant` `from` clause).
#[derive(Debug, Clone, Copy)]
pub struct RefFrom<'a> {
    pub group: &'a str,
    pub kind: &'a str,
    pub namespace: &'a str,
}

/// Target object coordinates for [`is_ref_permitted`] (`ReferenceGrant` `to` clause).
#[derive(Debug, Clone, Copy)]
pub struct RefTo<'a> {
    pub group: &'a str,
    pub kind: &'a str,
    pub namespace: &'a str,
    pub name: &'a str,
}

/// Compile a full [`KubeSnapshot`] deterministically into an Axle [`GatewayConfig`],
/// in-memory SNI [`PemCertEntry`] list, and Kubernetes `.status` updates.
pub fn translate_snapshot(snapshot: &KubeSnapshot, ctrl: &KubeControllerConfig) -> TranslatedState {
    // Index EndpointSlices by `(namespace, service_name)` for O(1) lookup
    let mut slices_by_svc: HashMap<(String, String), Vec<&EndpointSlice>> = HashMap::new();
    for slice in snapshot.endpoint_slices.values() {
        let ns = slice.metadata.namespace.clone().unwrap_or_default();
        if let Some(svc_name) = slice.metadata.labels.get("kubernetes.io/service-name") {
            slices_by_svc
                .entry((ns, svc_name.clone()))
                .or_default()
                .push(slice);
        }
    }

    let ctx = TranslatorCtx {
        snapshot,
        ctrl,
        slices_by_svc,
    };
    let mut acc = TranslatorAcc::default();

    // 1. Kubernetes Gateway API (`gateway.networking.k8s.io/v1`)
    if matches!(ctrl.mode, KubeMode::Auto | KubeMode::Gateway) {
        gateway::translate_gateway_api(&ctx, &mut acc);
    }

    // 2. Kubernetes Ingress (`networking.k8s.io/v1`) — evaluated after Gateway API so unprivileged
    //    Ingresses cannot hijack Gateway certs/routes
    if matches!(ctrl.mode, KubeMode::Auto | KubeMode::Ingress) {
        ingress::translate_ingresses(&ctx, &mut acc);
    }

    // Second pass for hostnameless Gateway listeners / empty-`hosts` Ingress TLS entries:
    // extract DNS SANs from each leaf X.509 cert only for hostnames not already claimed by
    // an explicit-hostname cert, and elect the first as the fallback default certificate.
    let mut has_default_cert = false;
    for (cert_pem, key_pem) in acc.deferred_hostless_certs {
        let mut san_hosts = Vec::new();
        for san in endpoints::extract_dns_sans_from_cert_pem(&cert_pem) {
            if acc.seen_tls_hosts.insert(san.clone()) {
                san_hosts.push(san);
            }
        }
        let is_def = !has_default_cert;
        if is_def || !san_hosts.is_empty() {
            if is_def {
                has_default_cert = true;
            }
            acc.pem_certs.push(PemCertEntry {
                hosts: san_hosts,
                cert_pem,
                key_pem,
                default: is_def,
            });
        }
    }

    let config = GatewayConfig {
        version: 1,
        name: format!("axle-kube-{}", ctrl.ingress_class),
        server: ctrl.server.clone(),
        logging: Default::default(),
        metrics: Default::default(),
        tracing: ctrl.tracing.clone(),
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
        default_backend: acc.default_backend,
        endpoints: acc.endpoints,
        l4: Default::default(),
        default_status: None,
        host_scopes: None,
    };

    TranslatedState {
        config,
        pem_certs: acc.pem_certs,
        status_patches: acc.status_patches,
    }
}

/// Enforce Kubernetes Gateway API `ReferenceGrant` (strict fail-closed across namespaces).
pub fn is_ref_permitted(snapshot: &KubeSnapshot, from: RefFrom<'_>, to: RefTo<'_>) -> bool {
    if from.namespace == to.namespace {
        return true;
    }
    let to_is_core = is_core_group(to.group);
    for grant in snapshot.reference_grants.values() {
        if grant.metadata.namespace.as_deref() != Some(to.namespace) {
            continue;
        }
        let from_ok =
            grant.spec.from.iter().any(|f| {
                f.group == from.group && f.kind == from.kind && f.namespace == from.namespace
            });
        if !from_ok {
            continue;
        }
        let to_ok = grant.spec.to.iter().any(|t| {
            let group_ok = if to_is_core {
                is_core_group(&t.group)
            } else {
                t.group == to.group
            };
            group_ok
                && t.kind == to.kind
                && match t.name.as_deref() {
                    None | Some("") => true,
                    Some(n) => n == to.name,
                }
        });
        if to_ok {
            return true;
        }
    }
    false
}

fn is_core_group(g: &str) -> bool {
    g.is_empty() || g.eq_ignore_ascii_case("core")
}

/// Strictly validate any Kubernetes path value (route path, rewrite path, redirect path, prefix).
/// Prevents SSRF via authority injection (`@host`), query/fragment smuggling, template brace
/// interpretation, and CRLF / control-byte injection.
fn is_valid_kube_path_value(p: &str) -> bool {
    is_valid_path_prefix(p) && !p.contains('{') && !p.contains('}')
}

fn sort_meta_key(meta: &crate::k8s::types::ObjectMeta) -> (&str, &str, &str) {
    (
        meta.creation_timestamp.as_deref().unwrap_or(""),
        meta.namespace.as_deref().unwrap_or(""),
        meta.name.as_deref().unwrap_or(""),
    )
}

fn lcm_capped(a: u64, b: u64, cap: u64) -> u64 {
    let g = crate::util::gcd_u128(u128::from(a), u128::from(b)) as u64;
    (a / g).saturating_mul(b).clamp(1, cap)
}

fn parse_kube_timeout_value(
    raw: Option<&str>,
    kind: &str,
    ns: &str,
    name: &str,
    field: &str,
) -> Option<Duration> {
    let raw = raw?;
    match crate::config::duration::parse_duration(raw.trim()) {
        Ok(d) if !d.is_zero() && d <= crate::config::duration::MAX_SAFE_DURATION => Some(d),
        Ok(d) if d.is_zero() => {
            warn!(
                resource = %format!("{kind}/{ns}/{name}"),
                field,
                value = %raw,
                "ignoring zero timeout (must be > 0); using controller default"
            );
            None
        }
        Ok(_) => {
            warn!(
                resource = %format!("{kind}/{ns}/{name}"),
                field,
                value = %raw,
                "ignoring timeout exceeding maximum safe duration (365d); using controller default"
            );
            None
        }
        Err(reason) => {
            warn!(
                resource = %format!("{kind}/{ns}/{name}"),
                field,
                value = %raw,
                reason = %reason,
                "ignoring invalid timeout; using controller default"
            );
            None
        }
    }
}
