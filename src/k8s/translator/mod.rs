mod backend_tls;
mod certs;
mod clients;
mod endpoints;
mod filters;
mod gateway;
mod hosts;
mod ingress;
#[cfg(test)]
mod isolation_tests;
#[cfg(test)]
mod property_tests;
mod routes;
#[cfg(test)]
mod tests;

use crate::config::compiled::normalize_k8s_prefix;
use crate::config::validate::{canonical_route_protocols, is_valid_path_prefix, RouteConflictKey};
use crate::config::{
    normalize_route_host, BackendConfig, CorsConfig, EndpointConfig, GatewayConfig, HeaderMatch,
    HostEntry, HostList, ListenerProtocol, MirrorConfig, OutputEncoding, PathType, QueryParamMatch,
    RateLimitConfig, RateLimitStrategy, RedirectConfig, RouteMatching, SharedSettings,
};
use crate::k8s::client::percent_encode_component;
use crate::k8s::tls_secret::{normalize_sni_host, TlsCert};
use crate::k8s::types::{
    BackendTlsPolicy, ConfigMap, EndpointSlice, Gateway, GatewayClass, GatewayListener, GrpcRoute,
    GrpcRouteFilter, HttpHeaderFilter, HttpHeaderMatch, HttpIngressPath, HttpPathModifier,
    HttpQueryParamMatch, HttpRequestMirrorFilter, HttpRoute, HttpRouteFilter, Ingress,
    IngressBackend, IngressClass, IntOrString, KubeObject, Namespace, ParentReference,
    ReferenceGrant, ResourceKey, Secret, Service,
};
use crate::k8s::{KubeControllerConfig, KubeMode};
use crate::net::tls::ClientPolicies;
use crate::net::trusted_roots::TrustedRoots;
use certs::CertTable;
use hosts::{HostOwners, IngressHosts, Protocols};
use http::header::{HeaderName, HeaderValue};
use http::Method;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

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
    pub namespaces: BTreeMap<ResourceKey, Arc<Namespace>>,
    pub config_maps: BTreeMap<ResourceKey, Arc<ConfigMap>>,
    pub backend_tls_policies: BTreeMap<ResourceKey, Arc<BackendTlsPolicy>>,
    /// Resources that the cluster does not have, or that may not be read.
    pub unreadable: BTreeSet<&'static str>,
    /// Namespaces of `--tls-secret-namespaces` whose Secrets may not be read.
    pub unreadable_secrets: BTreeSet<String>,
    /// Namespaces with objects that did not fit, for resources that protect something.
    pub incomplete: HashMap<&'static str, BTreeSet<String>>,
}

/// Status merge-patch queued for the leader replica to push back to the Kubernetes API server.
#[derive(Debug, Clone, PartialEq)]
pub struct StatusPatch {
    pub status_path: String,
    /// Of the object that this is about, as another one can have the same name later.
    pub uid: Option<String>,
    /// JSON as text, which takes a fraction of the memory of a [`serde_json::Value`].
    pub body: Box<str>,
}

const GATEWAY_API_V1: &str = "gateway.networking.k8s.io/v1";

impl StatusPatch {
    /// `api` is the group and version. There is no `namespace` for a cluster-scoped object.
    fn new(
        api: &str,
        plural: &str,
        namespace: Option<&str>,
        name: &str,
        uid: &Option<String>,
        status: serde_json::Value,
    ) -> Self {
        let namespace = namespace.map(percent_encode_component);
        let namespace = namespace.map_or(String::new(), |ns| format!("namespaces/{ns}/"));
        let name = percent_encode_component(name);
        Self {
            status_path: format!("/apis/{api}/{namespace}{plural}/{name}/status"),
            uid: uid.clone(),
            body: serde_json::json!({ "status": status }).to_string().into(),
        }
    }

    /// Empty for a cluster-scoped object.
    pub(super) fn namespace(&self) -> &str {
        let path = self.status_path.split_once("/namespaces/");
        path.and_then(|(_, rest)| rest.split('/').next())
            .unwrap_or("")
    }
}

/// Certificate to present for `hosts`, shared with the other entries that use the same Secret.
#[derive(Debug, Clone)]
pub struct SniCert {
    pub hosts: Vec<String>,
    pub cert: Arc<TlsCert>,
    pub default: bool,
}

/// An object, or a part of it, that is not used.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Issue {
    pub object: String,
    pub reason: String,
}

/// Result of compiling a [`KubeSnapshot`] into Axle's live data-plane configuration + TLS certs.
pub struct TranslatedState {
    pub config: GatewayConfig,
    pub tls_certs: Vec<SniCert>,
    pub client_policies: ClientPolicies,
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
/// Hosts of a backend that a waiting request may keep of a replaced configuration, for all of its backends
/// together.
const MAX_KEPT_HOSTS: usize = 1000;
/// Names of certificates that count as one route.
const ROUTE_NAMES: usize = 16;

pub(super) struct TranslatorCtx<'a> {
    pub(super) snapshot: &'a KubeSnapshot,
    pub(super) ctrl: &'a KubeControllerConfig,
    pub(super) slices_by_svc: HashMap<(String, String), Vec<&'a EndpointSlice>>,
    /// Resolved Service ports, so that all routes to one share its address list.
    services: RefCell<HashMap<endpoints::ServiceKey, endpoints::ServiceResult>>,
    /// What the addresses of a Service take for one of its ports, so that it costs little to refuse them
    /// to many routes.
    address_bytes: RefCell<HashMap<(String, String), usize>>,
    /// Counted so far, by namespace.
    used: RefCell<HashMap<String, Cost>>,
    /// Hosts kept of Ingresses beyond the limit, by namespace.
    refused_hosts: RefCell<HashMap<String, usize>>,
    /// What listeners select by labels, by the address of the listener.
    selected: RefCell<HashMap<*const GatewayListener, Rc<gateway::SelectedNamespaces>>>,
    /// Lists of several CA bundles, by the digests of these.
    merged_roots: RefCell<HashMap<Vec<[u8; 32]>, TrustedRoots>>,
    backend_policies: backend_tls::BackendTlsPolicies<'a>,
    issues: RefCell<BTreeMap<String, BTreeSet<String>>>,
}

impl TranslatorCtx<'_> {
    /// Tell the operator that an object, or a part of it, is not used. Unlike a log line this can be
    /// repeated by every reconcile.
    pub(super) fn issue(&self, object: &str, reason: impl Into<String>) {
        let mut issues = self.issues.borrow_mut();
        if !issues.contains_key(object) {
            issues.insert(object.to_string(), BTreeSet::new());
        }
        if let Some(reasons) = issues.get_mut(object) {
            if reasons.len() < MAX_ISSUES_PER_OBJECT {
                let mut reason: String = reason.into();
                if let Some((end, _)) = reason.char_indices().nth(MAX_ISSUE_CHARS) {
                    reason.truncate(end);
                }
                reasons.insert(reason);
            }
        }
    }

    /// Count something against the limits of the namespace, or tell which one it exceeds.
    pub(super) fn charge(&self, namespace: &str, cost: Cost) -> Result<(), &'static str> {
        let mut used = self.used.borrow_mut();
        let used = used.entry(namespace.to_string()).or_default();
        let total = *used + cost;
        if total.routes > self.ctrl.max_namespace_routes {
            return Err("does not fit into --max-namespace-routes of its namespace");
        }
        if total.bytes > self.ctrl.max_namespace_bytes / SETTINGS_SHARE {
            return Err("has settings that do not fit into --max-namespace-bytes of its namespace");
        }
        if total.pairs > self.ctrl.max_namespace_routes.saturating_mul(ROUTE_PAIRS) {
            return Err("has too many hostnames and listeners to compare for its namespace");
        }
        *used = total;
        Ok(())
    }

    /// Count hosts of Ingresses that do not fit, for which there is as much room again.
    pub(super) fn charge_refused_hosts(&self, namespace: &str, hosts: usize) -> bool {
        let mut used = self.refused_hosts.borrow_mut();
        let used = used.entry(namespace.to_string()).or_default();
        let fits = *used + hosts <= self.ctrl.max_namespace_routes;
        if fits {
            *used += hosts;
        }
        fits
    }

    pub(super) fn refund(&self, namespace: &str, cost: Cost) {
        if let Some(used) = self.used.borrow_mut().get_mut(namespace) {
            used.routes -= cost.routes;
            used.bytes -= cost.bytes;
        }
    }
}

/// The part of `--max-namespace-bytes` that routes may take for their settings, which are kept in other
/// forms than in the objects, and for a while twice while the configuration is replaced.
const SETTINGS_SHARE: usize = 2;

/// What the settings of one Ingress, rule or match may take. Each request that waits can keep those of
/// another version.
const MAX_SETTINGS_BYTES: usize = 64 * 1024;

fn settings_cost(bytes: usize) -> Result<Cost, &'static str> {
    match bytes <= MAX_SETTINGS_BYTES {
        true => Ok(Cost::bytes(bytes)),
        false => Err("has settings of more than 64 KiB for one Ingress, rule or match"),
    }
}

/// Pairs of hostnames and listeners for each route of `--max-namespace-routes`, which only cost time. A
/// route for a Gateway with 64 listeners has a few hundred.
const ROUTE_PAIRS: usize = 1000;

/// What counts against the limits of a namespace. Nothing is free because it is short, as everything
/// can be there for each of thousands of routes.
#[derive(Clone, Copy, Default)]
pub(super) struct Cost {
    pub(super) routes: usize,
    pub(super) bytes: usize,
    /// Hostnames of routes that are compared with those of listeners.
    pub(super) pairs: usize,
}

impl std::ops::Add for Cost {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self {
            routes: self.routes.saturating_add(other.routes),
            bytes: self.bytes.saturating_add(other.bytes),
            pairs: self.pairs.saturating_add(other.pairs),
        }
    }
}

impl Cost {
    pub(super) fn bytes(bytes: usize) -> Self {
        Self {
            bytes,
            ..Self::default()
        }
    }

    pub(super) fn route(bytes: usize) -> Self {
        Self {
            routes: 1,
            bytes,
            pairs: 0,
        }
    }
}

/// A text with the memory around it.
fn text_bytes(text: &str) -> usize {
    text.len() + 40
}

fn optional_bytes<'a>(texts: impl IntoIterator<Item = &'a Option<String>>) -> usize {
    texts.into_iter().flatten().map(|t| text_bytes(t)).sum()
}

fn pair_bytes((name, value): (&String, &String)) -> usize {
    text_bytes(name) + text_bytes(value)
}

/// Addresses of a new upstream list, which are kept as configured and as compiled.
pub(super) fn address_bytes(hosts: &HostList) -> usize {
    hosts.iter().map(|host| 2 * text_bytes(host.url())).sum()
}

/// The table that spreads requests over weighted addresses has a place for each unit of weight, up to a
/// limit.
pub(super) fn schedule_bytes(addresses: usize, total_weight: usize) -> usize {
    const MAX_PLACES: usize = 4096;
    2 * total_weight.min(MAX_PLACES) + 8 * addresses
}

/// What the settings of an endpoint take, without those that it shares. A new field does not compile
/// until it is listed here.
pub(super) fn endpoint_bytes(ep: &EndpointConfig) -> usize {
    let EndpointConfig {
        path,
        match_headers,
        match_query_params,
        backends,
        mirror,
        redirect,
        // Without memory of their own, or the same few bytes for each endpoint.
        path_type: _,
        listener_protocol: _,
        method: _,
        matching: _,
        timeout: _,
        max_body_bytes: _,
        access_log: _,
        output_encoding: _,
        input_headers: _,
        input_query_strings: _,
        rate_limit: _,
        rate_limit_group: _,
        static_status: _,
        // Counted for all endpoints that share them, and with the hostnames of the route.
        shared: _,
        hosts: _,
        split: _,
        extra_mirrors: _,
        // Not used for routes of Kubernetes.
        compression: _,
        cors: _,
        request_headers: _,
        add_request_headers: _,
        remove_request_headers: _,
        response_headers: _,
        set_response_headers: _,
        remove_response_headers: _,
        cache_ttl: _,
        cache_max_bytes: _,
        cache_stale_while_revalidate: _,
        auth: _,
        authorization: _,
        static_files: _,
        fallback_backends: _,
        precompiled: _,
    } = ep;
    let headers = match_headers.iter().map(|m| (&m.name, &m.value));
    let params = match_query_params.iter().map(|m| (&m.name, &m.value));
    let mirror = mirror.iter().map(|m| {
        let MirrorConfig {
            backend,
            percentage: _,
            max_body_size: _,
        } = m;
        backend
    });
    let redirect = redirect.iter().map(redirect_bytes);
    text_bytes(path)
        + headers.chain(params).map(pair_bytes).sum::<usize>()
        + backends
            .iter()
            .chain(mirror)
            .map(backend_bytes)
            .sum::<usize>()
        + redirect.sum::<usize>()
}

fn redirect_bytes(redirect: &RedirectConfig) -> usize {
    let RedirectConfig {
        status_code: _,
        scheme,
        hostname,
        port: _,
        path,
        replace_prefix,
    } = redirect;
    optional_bytes([scheme, hostname, path, replace_prefix])
}

/// Without its hosts, which routes share.
fn backend_bytes(backend: &BackendConfig) -> usize {
    let BackendConfig {
        url_pattern,
        strip_prefix,
        add_prefix,
        replace_prefix,
        host_header,
        // Its CA is counted with the object that has it.
        tls,
        hosts: _,
        // Without memory of their own.
        lb_strategy: _,
        max_kept_hosts: _,
        timeout: _,
        is_collection: _,
        on_error: _,
        retries: _,
        retry_backoff: _,
        retry_non_idempotent: _,
        http2_only: _,
        http1_only: _,
        connect_timeout: _,
        pool_max_idle_per_host: _,
        pool_idle_timeout: _,
        http2_keep_alive_interval: _,
        http2_keep_alive_timeout: _,
        preserve_host: _,
        // Not used for routes of Kubernetes.
        discovery: _,
        method: _,
        group: _,
        target: _,
        allow: _,
        deny: _,
        mapping: _,
        extra_headers: _,
        remove_request_headers: _,
        fallback: _,
        retry_on_status: _,
        retry_budget: _,
        circuit_breaker: _,
        health_check: _,
        outlier_detection: _,
    } = backend;
    let replaced = replace_prefix
        .iter()
        .map(|(from, to)| pair_bytes((from, to)));
    let server_name = tls.iter().map(|tls| &tls.server_name);
    optional_bytes([url_pattern, strip_prefix, add_prefix, host_header])
        + optional_bytes(server_name)
        + replaced.sum::<usize>()
}

/// What settings take that several endpoints share.
pub(super) fn shared_bytes(shared: &SharedSettings) -> usize {
    let SharedSettings {
        request_headers,
        add_request_headers,
        remove_request_headers,
        set_response_headers,
        add_response_headers,
        remove_response_headers,
        cors,
    } = shared;
    let maps = request_headers.iter().chain(set_response_headers);
    let lists = add_request_headers.iter().chain(add_response_headers);
    let names = remove_request_headers.iter().chain(remove_response_headers);
    let origins = cors.iter().flat_map(|cors| &cors.allow_origins);
    maps.map(pair_bytes).sum::<usize>()
        + lists.map(|(k, v)| pair_bytes((k, v))).sum::<usize>()
        + names
            .chain(origins)
            .map(|n| 2 * text_bytes(n))
            .sum::<usize>()
}

#[derive(Default)]
pub(super) struct TranslatorAcc<'a> {
    matches: Vec<routes::StagedMatch<'a>>,
    pub(super) default_endpoint: Option<Box<EndpointConfig>>,
    certs: CertTable<'a>,
    clients: clients::ClientsByListener,
    pub(super) status_patches: Vec<StatusPatch>,
    owners: HostOwners,
    ingress_hosts: IngressHosts,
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
/// in-memory SNI [`SniCert`] list, and Kubernetes `.status` updates.
pub fn translate_snapshot(snapshot: &KubeSnapshot, ctrl: &KubeControllerConfig) -> TranslatedState {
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

    let mut ctx = TranslatorCtx {
        snapshot,
        ctrl,
        slices_by_svc,
        services: RefCell::default(),
        address_bytes: RefCell::default(),
        used: RefCell::default(),
        refused_hosts: RefCell::default(),
        selected: RefCell::default(),
        merged_roots: RefCell::default(),
        backend_policies: Default::default(),
        issues: RefCell::default(),
    };
    let mut backend_policies = backend_tls::BackendTlsPolicies::default();
    backend_policies.load(&ctx);
    ctx.backend_policies = backend_policies;
    let mut acc = TranslatorAcc::default();

    let select_ingresses = |ctx: &TranslatorCtx<'_>| match ctrl.mode {
        KubeMode::Auto | KubeMode::Ingress => ingress::select_ingresses(ctx, snapshot),
        KubeMode::Gateway => Default::default(),
    };
    let ingresses = match ctrl.mode {
        KubeMode::Auto | KubeMode::Gateway => {
            gateway::translate_gateway_api(&ctx, &mut acc, select_ingresses)
        }
        KubeMode::Ingress => select_ingresses(&ctx),
    };
    ctx.backend_policies
        .emit_status(&ctx, &mut acc.status_patches);
    ingress::translate_ingresses(&ctx, &mut acc, ingresses);
    let host_scopes = acc.owners.scopes(&acc.ingress_hosts);
    let client_policies = acc.clients.policies(&acc.owners, &host_scopes);
    let hosts = acc.ingress_hosts.https_hosts();
    let hosts = hosts.chain(acc.owners.gateway_hosts());
    let servers = acc.owners.https_servers(&acc.ingress_hosts);
    let tls_certs = acc.certs.finish(hosts, |name| servers.get(name));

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
        default_backend: None,
        endpoints: routes::select_matches(&ctx, acc.matches),
        l4: Default::default(),
        default_endpoint: acc.default_endpoint,
        host_scopes: Some(host_scopes),
    };

    TranslatedState {
        config,
        tls_certs,
        client_policies,
        status_patches: acc.status_patches,
        issues: ctx
            .issues
            .into_inner()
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

/// The limit of the Gateway API, which Kubernetes does not have for Ingresses.
const MAX_PATH_BYTES: usize = 1024;

/// Why a path cannot be used, whether of a route, a rewrite, a redirect or a prefix. Prevents SSRF via
/// authority injection (`@host`), query/fragment smuggling, template brace interpretation, and CRLF /
/// control-byte injection.
fn kube_path_error(path: &str) -> Option<String> {
    if path.len() > MAX_PATH_BYTES {
        let start = &path[..path.floor_char_boundary(64)];
        return Some(format!(
            "path {start:?}... is longer than {MAX_PATH_BYTES} bytes"
        ));
    }
    let is_valid = is_valid_path_prefix(path) && !path.contains(['{', '}']);
    (!is_valid).then(|| format!("invalid path {path:?}"))
}

fn in_watched_namespace(ctx: &TranslatorCtx<'_>, meta: &crate::k8s::types::ObjectMeta) -> bool {
    ctx.ctrl.namespace.is_none() || meta.namespace == ctx.ctrl.namespace
}

/// Creation, namespace and name, by which the older of two objects takes precedence.
type MetaKey<'a> = (&'a str, &'a str, &'a str);

fn sort_meta_key(meta: &crate::k8s::types::ObjectMeta) -> MetaKey<'_> {
    (
        meta.creation_timestamp.as_deref().unwrap_or(""),
        meta.namespace.as_deref().unwrap_or(""),
        meta.name.as_deref().unwrap_or(""),
    )
}

/// Sends requests and answers on as they are, with all headers and query parameters.
fn passthrough_endpoint() -> EndpointConfig {
    EndpointConfig {
        output_encoding: OutputEncoding::NoOp,
        input_headers: Some(vec!["*".to_string()]),
        input_query_strings: Some(vec!["*".to_string()]),
        ..Default::default()
    }
}

/// The objects in the namespaces that are read, in the order of their precedence.
fn sorted_by_age<'a, T: KubeObject>(
    ctx: &TranslatorCtx<'_>,
    objects: &'a BTreeMap<ResourceKey, Arc<T>>,
) -> Vec<&'a T> {
    let objects = objects.values().map(Arc::as_ref);
    let mut sorted: Vec<&T> = objects
        .filter(|object| in_watched_namespace(ctx, object.meta()))
        .collect();
    sorted.sort_by_key(|object| sort_meta_key(object.meta()));
    sorted
}

/// A timeout, or `None` for the default of the controller. `zero` is what zero stands for, if it is allowed.
fn parse_kube_timeout_value(
    ctx: &TranslatorCtx<'_>,
    object: &str,
    raw: Option<&str>,
    field: &str,
    zero: Option<Duration>,
) -> Option<Duration> {
    let raw = raw?;
    let reason = match crate::config::duration::parse_duration(raw.trim()) {
        Ok(d) if d.is_zero() && zero.is_some() => return zero,
        Ok(d) if d.is_zero() => "must be greater than 0".to_string(),
        Ok(d) if d <= crate::config::duration::MAX_SAFE_DURATION => return Some(d),
        Ok(_) => "is longer than 365 days".to_string(),
        Err(reason) => reason.to_string(),
    };
    ctx.issue(object, format!("{field} is not used: {reason}"));
    None
}
