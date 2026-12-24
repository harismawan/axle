mod endpoints;
mod filters;
mod gateway;
mod hosts;
mod ingress;
#[cfg(test)]
mod isolation_tests;
mod routes;
#[cfg(test)]
mod tests;

use crate::config::compiled::normalize_k8s_prefix;
use crate::config::validate::{canonical_route_protocols, is_valid_path_prefix, RouteConflictKey};
use crate::config::{
    normalize_route_host, BackendConfig, CorsConfig, EndpointConfig, GatewayConfig, HeaderMatch,
    HostEntry, HostList, ListenerProtocol, MirrorConfig, OutputEncoding, PathType, QueryParamMatch,
    RateLimitConfig, RateLimitStrategy, RedirectConfig,
};
use crate::k8s::client::percent_encode_component;
use crate::k8s::tls_secret::{normalize_sni_host, TlsCert};
use crate::k8s::types::{
    EndpointSlice, Gateway, GatewayClass, GrpcRoute, GrpcRouteFilter, HttpHeaderFilter,
    HttpHeaderMatch, HttpIngressPath, HttpPathModifier, HttpQueryParamMatch,
    HttpRequestMirrorFilter, HttpRoute, HttpRouteFilter, Ingress, IngressBackend, IngressClass,
    IntOrString, ParentReference, ReferenceGrant, ResourceKey, Secret, Service,
};
use crate::k8s::{KubeControllerConfig, KubeMode};
use hosts::HostOwners;
use http::header::{HeaderName, HeaderValue};
use http::Method;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

/// Complete in-memory snapshot of watched Kubernetes resources.
#[derive(Debug, Clone, Default)]
pub struct KubeSnapshot {
    pub services: BTreeMap<ResourceKey, Arc<Service>>,
    pub endpoint_slices: BTreeMap<ResourceKey, Arc<EndpointSlice>>,
    pub secrets: BTreeMap<ResourceKey, Arc<Secret>>,
    pub ingress_classes: BTreeMap<ResourceKey, Arc<IngressClass>>,
    pub ingresses: BTreeMap<ResourceKey, Arc<Ingress>>,
    pub gateway_classes: BTreeMap<ResourceKey, Arc<GatewayClass>>,
    pub gateways: BTreeMap<ResourceKey, Arc<Gateway>>,
    pub http_routes: BTreeMap<ResourceKey, Arc<HttpRoute>>,
    pub grpc_routes: BTreeMap<ResourceKey, Arc<GrpcRoute>>,
    pub reference_grants: BTreeMap<ResourceKey, Arc<ReferenceGrant>>,
}

/// Status merge-patch queued for the leader replica to push back to the Kubernetes API server.
#[derive(Debug, Clone, PartialEq)]
pub struct StatusPatch {
    pub status_path: String,
    pub body: serde_json::Value,
}

/// Certificate to present for `hosts`, shared with the other entries that use the same Secret.
#[derive(Debug, Clone)]
pub struct SniCert {
    pub hosts: Vec<String>,
    pub cert: Arc<TlsCert>,
    pub default: bool,
}

/// An object, or a part of it, that is not used.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Issue {
    pub object: String,
    pub reason: String,
}

/// Result of compiling a [`KubeSnapshot`] into Axle's live data-plane configuration + TLS certs.
pub struct TranslatedState {
    pub config: GatewayConfig,
    pub tls_certs: Vec<SniCert>,
    pub status_patches: Vec<StatusPatch>,
    pub issues: BTreeSet<Issue>,
}

/// Sentinel timestamp stamped by the translator and replaced by the controller's monotonic
/// condition transition tracker before patching the Kubernetes API server.
pub(crate) const TRANSITION_TIME_PLACEHOLDER: &str = "__AXLE_TRANSITION_TIME__";

const MAX_INGRESS_RETRIES: u32 = 10;

/// Issues kept for one object. The rest would only repeat them.
const MAX_ISSUES_PER_OBJECT: usize = 20;
/// Characters kept of an issue, which can quote values of any length.
const MAX_ISSUE_CHARS: usize = 256;
/// Bytes of settings that one route may bring along before it counts as more than one.
const ROUTE_SETTINGS_BYTES: usize = 4096;
/// Addresses in a new upstream list that count as one route.
const ROUTE_ADDRESSES: usize = 64;

pub(super) struct TranslatorCtx<'a> {
    pub(super) snapshot: &'a KubeSnapshot,
    pub(super) ctrl: &'a KubeControllerConfig,
    pub(super) slices_by_svc: HashMap<(String, String), Vec<&'a EndpointSlice>>,
    /// Resolved Service ports, so that all routes to one share its address list.
    services: RefCell<HashMap<endpoints::ServiceKey, endpoints::ServiceResult>>,
    /// Routes compiled so far, by namespace.
    routes_used: RefCell<HashMap<String, usize>>,
}

impl TranslatorCtx<'_> {
    /// Count `routes` against the limit of the namespace, unless they exceed it.
    pub(super) fn charge(&self, namespace: &str, routes: usize) -> bool {
        let mut used = self.routes_used.borrow_mut();
        let used = used.entry(namespace.to_string()).or_default();
        let total = used.saturating_add(routes);
        if total > self.ctrl.max_namespace_routes {
            return false;
        }
        *used = total;
        true
    }

    pub(super) fn refund(&self, namespace: &str, routes: usize) {
        if let Some(used) = self.routes_used.borrow_mut().get_mut(namespace) {
            *used = used.saturating_sub(routes);
        }
    }

    /// Count a list of upstream addresses that is not shared with a route counted before.
    pub(super) fn charge_addresses(&self, namespace: &str, addresses: usize) -> bool {
        self.charge(namespace, addresses / ROUTE_ADDRESSES)
    }
}

/// What an endpoint counts as in [`TranslatorCtx::charge`]: one route per host, and more if its
/// settings are unusually large.
pub(super) fn endpoint_routes(ep: &EndpointConfig) -> usize {
    let map = |m: &HashMap<String, String>| m.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
    let pairs = |p: &[(String, String)]| p.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>();
    let list = |l: &[String]| l.iter().map(String::len).sum::<usize>();
    let backend = |b: &BackendConfig| {
        [
            &b.url_pattern,
            &b.strip_prefix,
            &b.add_prefix,
            &b.host_header,
        ]
        .into_iter()
        .flatten()
        .map(String::len)
        .sum::<usize>()
            + b.replace_prefix
                .as_ref()
                .map_or(0, |(from, to)| from.len() + to.len())
    };
    let settings = map(&ep.request_headers)
        + map(&ep.set_response_headers)
        + pairs(&ep.extra_add_request_headers)
        + pairs(&ep.extra_response_headers)
        + list(&ep.remove_request_headers)
        + list(&ep.remove_response_headers)
        + ep.match_headers
            .iter()
            .map(|m| m.name.len() + m.value.len())
            .sum::<usize>()
        + ep.match_query_params
            .iter()
            .map(|m| m.name.len() + m.value.len())
            .sum::<usize>()
        + ep.cors.as_ref().map_or(0, |c| list(&c.allow_origins))
        + ep.backends.iter().map(backend).sum::<usize>()
        + ep.mirror.as_ref().map_or(0, |m| backend(&m.backend))
        + ep.path.len();
    // A fixed upstream path is rendered for every address.
    let fixed_paths = ep
        .backends
        .iter()
        .filter(|b| b.url_pattern.is_some())
        .map(|b| b.hosts.len() / ROUTE_ADDRESSES)
        .sum::<usize>();
    ep.hosts.len().max(1) + settings / ROUTE_SETTINGS_BYTES + fixed_paths
}

/// A certificate for whatever hostnames it contains, as nothing else names them.
pub(super) struct UnnamedCert {
    pub(super) cert: Arc<TlsCert>,
    pub(super) source: CertSource,
}

#[derive(PartialEq, Eq, Hash, Clone)]
pub(super) enum CertSource {
    Gateway(ResourceKey),
    Ingress { namespace: String },
}

#[derive(Default)]
pub(super) struct TranslatorAcc {
    pub(super) endpoints: Vec<EndpointConfig>,
    pub(super) default_backend: Option<BackendConfig>,
    pub(super) default_status: Option<u16>,
    pub(super) seen_routes: HashSet<RouteConflictKey>,
    pub(super) tls_certs: Vec<SniCert>,
    unnamed_certs: Vec<UnnamedCert>,
    seen_unnamed_certs: HashSet<([u8; 32], CertSource)>,
    pub(super) seen_tls_hosts: HashSet<String>,
    pub(super) status_patches: Vec<StatusPatch>,
    owners: HostOwners,
    /// Hostnames of Ingress rules, with the namespaces that use them.
    pub(super) ingress_hosts: BTreeMap<Option<String>, HashSet<String>>,
    issues: BTreeMap<String, BTreeSet<String>>,
}

impl TranslatorAcc {
    pub(super) fn issue(&mut self, object: &str, reason: impl Into<String>) {
        if !self.issues.contains_key(object) {
            self.issues.insert(object.to_string(), BTreeSet::new());
        }
        if let Some(reasons) = self.issues.get_mut(object) {
            if reasons.len() < MAX_ISSUES_PER_OBJECT {
                let mut reason: String = reason.into();
                if let Some((end, _)) = reason.char_indices().nth(MAX_ISSUE_CHARS) {
                    reason.truncate(end);
                }
                reasons.insert(reason);
            }
        }
    }

    /// Present `cert` for those of `hosts` that have no certificate yet.
    pub(super) fn add_cert(&mut self, cert: &Arc<TlsCert>, hosts: Vec<String>) {
        let hosts: Vec<String> = hosts
            .into_iter()
            .filter(|host| self.seen_tls_hosts.insert(host.clone()))
            .collect();
        if !hosts.is_empty() {
            self.tls_certs.push(SniCert {
                hosts,
                cert: Arc::clone(cert),
                default: false,
            });
        }
    }

    pub(super) fn add_unnamed_cert(&mut self, cert: &Arc<TlsCert>, source: CertSource) {
        if self
            .seen_unnamed_certs
            .insert((cert.fingerprint, source.clone()))
        {
            self.unnamed_certs.push(UnnamedCert {
                cert: Arc::clone(cert),
                source,
            });
        }
    }

    /// Use the certificates of listeners and Ingress entries without hostnames for the names they
    /// contain. This comes last, so that they never replace one with an explicit hostname. The first
    /// is the default certificate.
    fn place_unnamed_certs(&mut self) {
        for (index, unnamed) in std::mem::take(&mut self.unnamed_certs)
            .into_iter()
            .enumerate()
        {
            let hosts: Vec<String> = unnamed
                .cert
                .dns_names
                .iter()
                .filter(|host| {
                    match &unnamed.source {
                        CertSource::Gateway(gateway) => {
                            self.owners.check_gateway_cert(gateway, host)
                        }
                        CertSource::Ingress { namespace } => {
                            self.owners.check_ingress_cert(namespace, host)
                        }
                    }
                    .is_ok()
                })
                .filter(|host| !self.seen_tls_hosts.contains(*host))
                .cloned()
                .collect();
            self.seen_tls_hosts.extend(hosts.iter().cloned());
            let default = index == 0;
            if default || !hosts.is_empty() {
                self.tls_certs.push(SniCert {
                    hosts,
                    cert: unnamed.cert,
                    default,
                });
            }
        }
    }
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
    for slice in snapshot.endpoint_slices.values().map(Arc::as_ref) {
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
        services: RefCell::default(),
        routes_used: RefCell::default(),
    };
    let mut acc = TranslatorAcc::default();

    // 1. Kubernetes Gateway API (`gateway.networking.k8s.io/v1`)
    if matches!(ctrl.mode, KubeMode::Auto | KubeMode::Gateway) {
        gateway::translate_gateway_api(&ctx, &mut acc);
    }

    // 2. Kubernetes Ingress (`networking.k8s.io/v1`), after the Gateways have claimed their hostnames
    if matches!(ctrl.mode, KubeMode::Auto | KubeMode::Ingress) {
        ingress::translate_ingresses(&ctx, &mut acc);
    }

    acc.place_unnamed_certs();
    let host_scopes = acc.owners.scopes(&acc.ingress_hosts);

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
        default_status: acc.default_status,
        host_scopes: Some(host_scopes),
    };

    TranslatedState {
        config,
        tls_certs: acc.tls_certs,
        status_patches: acc.status_patches,
        issues: acc
            .issues
            .into_iter()
            .flat_map(|(object, reasons)| {
                reasons.into_iter().map(move |reason| Issue {
                    object: object.clone(),
                    reason,
                })
            })
            .collect(),
    }
}

/// Enforce Kubernetes Gateway API `ReferenceGrant` (strict fail-closed across namespaces).
pub fn is_ref_permitted(snapshot: &KubeSnapshot, from: RefFrom<'_>, to: RefTo<'_>) -> bool {
    if from.namespace == to.namespace {
        return true;
    }
    let to_is_core = is_core_group(to.group);
    let grants = snapshot
        .reference_grants
        .range(ResourceKey::new(to.namespace, "")..)
        .take_while(|(key, _)| key.namespace == to.namespace);
    for (_, grant) in grants {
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

fn in_watched_namespace(ctx: &TranslatorCtx<'_>, meta: &crate::k8s::types::ObjectMeta) -> bool {
    ctx.ctrl.namespace.is_none() || meta.namespace == ctx.ctrl.namespace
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
