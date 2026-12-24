use super::endpoints::tls_secret;
use super::hosts::covering_patterns;
use super::ingress::{SelectedIngresses, UsableIngress};
use super::routes::{
    claim_route_keys, stage_grpc_routes, stage_http_routes, RouteKeySpec, RouteKindMeta,
    RouteRuleAccumulator, StagedRoute,
};
use super::*;
use crate::k8s::types::{GatewayListener, HttpRouteStatus, ObjectMeta};

type ListenerKey = (ResourceKey, String);

/// A `parentRef` to one of our Gateways, and the listeners that would take the route.
pub(super) struct ParentCandidate<'a> {
    gateway: ResourceKey,
    parent_ref: &'a ParentReference,
    pub(super) listeners: Vec<ListenerCandidate>,
    /// Status reason if no listener takes it.
    reason: &'static str,
}

pub(super) struct ListenerCandidate {
    name: String,
    pub(super) protocol: ListenerProtocol,
    /// Hostname of the listener.
    own_host: Option<String>,
    /// Hostnames in common with the route, of which only those that belong to the listener are used.
    pub(super) hosts: Vec<Option<String>>,
}

/// What became of a listener, as its status tells it.
pub(super) struct ListenerState {
    accepted: bool,
    reason: &'static str,
    message: String,
    conflicted: bool,
    refs_ok: bool,
    /// For an HTTPS listener with `refs_ok`.
    certs: Vec<Arc<TlsCert>>,
    attached: usize,
}

impl ListenerState {
    fn reject(&mut self, reason: &'static str, message: impl Into<String>) {
        self.accepted = false;
        self.reason = reason;
        self.message = message.into();
    }
}

pub(super) struct GatewayTranslateState<'a> {
    /// The oldest first, so that it wins conflicts.
    gateways: Vec<(ResourceKey, &'a Gateway)>,
    by_key: HashMap<ResourceKey, &'a Gateway>,
    listeners: HashMap<ListenerKey, ListenerState>,
}

pub(super) struct RouteIdentity<'a> {
    pub(super) meta: &'a RouteKindMeta,
    pub(super) ns: &'a str,
    pub(super) name: &'a str,
    pub(super) generation: i64,
    pub(super) existing_parents: Option<&'a [serde_json::Value]>,
    pub(super) over_limit: Option<&'static str>,
    pub(super) age: MetaKey<'a>,
}

impl<'a> RouteIdentity<'a> {
    pub(super) fn new(
        kind: &'a RouteKindMeta,
        meta: &'a ObjectMeta,
        status: Option<&'a HttpRouteStatus>,
    ) -> Self {
        Self {
            meta: kind,
            ns: meta.namespace.as_deref().unwrap_or("default"),
            name: meta.name.as_deref().unwrap_or(""),
            generation: meta.generation.unwrap_or(1),
            existing_parents: status.map(|s| s.parents.as_slice()),
            over_limit: meta.over_limit,
            age: sort_meta_key(meta),
        }
    }

    pub(super) fn object(&self) -> String {
        format!("{} {}/{}", self.meta.kind, self.ns, self.name)
    }
}

fn listener_protocol(listener: &GatewayListener) -> Option<ListenerProtocol> {
    if listener.protocol.eq_ignore_ascii_case("HTTP") {
        Some(ListenerProtocol::Http)
    } else if listener.protocol.eq_ignore_ascii_case("HTTPS") {
        Some(ListenerProtocol::Https)
    } else {
        None
    }
}

/// `None` for a listener without hostname, and an error for one Axle cannot match.
fn listener_host(listener: &GatewayListener) -> Result<Option<String>, &'static str> {
    match listener.hostname.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(host) => normalize_route_host(host).map(Some),
    }
}

/// Translate Gateways and routes. `select_ingresses` is called once the routes are counted against the
/// limits, and before it is decided who owns which hostname.
pub(super) fn translate_gateway_api<'a>(
    ctx: &TranslatorCtx<'a>,
    acc: &mut TranslatorAcc,
    select_ingresses: impl FnOnce(&TranslatorCtx<'a>) -> SelectedIngresses<'a>,
) -> SelectedIngresses<'a> {
    let mut owned_classes: HashSet<String> = HashSet::new();
    for gc in ctx.snapshot.gateway_classes.values() {
        if gc.spec.controller_name == ctx.ctrl.controller_name {
            if let Some(name) = &gc.metadata.name {
                owned_classes.insert(name.clone());
                let gen = gc.metadata.generation.unwrap_or(1);
                let enc_name = percent_encode_component(name);
                acc.status_patches.push(StatusPatch {
                    status_path: format!(
                        "/apis/gateway.networking.k8s.io/v1/gatewayclasses/{enc_name}/status"
                    ),
                    body: serde_json::json!({
                        "status": {
                            "conditions": [{
                                "type": "Accepted",
                                "status": "True",
                                "observedGeneration": gen,
                                "reason": "Accepted",
                                "message": "GatewayClass is accepted by Axle",
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            }]
                        }
                    }),
                });
            }
        }
    }

    // Collect owned Gateways in deterministic oldest-first order for TLS cert precedence
    let mut gateways: Vec<(ResourceKey, &Gateway)> = ctx
        .snapshot
        .gateways
        .values()
        .map(Arc::as_ref)
        .filter(|gw| {
            owned_classes.contains(&gw.spec.gateway_class_name)
                && in_watched_namespace(ctx, &gw.metadata)
        })
        .map(|gw| (ResourceKey::from_meta(&gw.metadata), gw))
        .collect();
    gateways.sort_by(|(_, a), (_, b)| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));

    let mut listeners = HashMap::new();
    for (key, gw) in &gateways {
        for listener in &gw.spec.listeners {
            let state = check_listener(ctx, key, gw, listener);
            listeners.insert((key.clone(), listener.name.clone()), state);
        }
    }

    let mut gw_state = GatewayTranslateState {
        by_key: gateways.iter().cloned().collect(),
        gateways,
        listeners,
    };
    let mut routes = Vec::new();
    stage_http_routes(ctx, &gw_state, acc, &mut routes);
    stage_grpc_routes(ctx, &gw_state, acc, &mut routes);
    let ingresses = select_ingresses(ctx);
    claim_hosts(
        ctx,
        &mut gw_state,
        &mut acc.owners,
        &mut routes,
        &IngressAges::new(&ingresses.usable),
    );

    for (key, gw) in &gw_state.gateways {
        for listener in &gw.spec.listeners {
            let state = &gw_state.listeners[&(key.clone(), listener.name.clone())];
            if !state.accepted || !state.refs_ok {
                continue;
            }
            let host = listener_host(listener).ok().flatten();
            for cert in &state.certs {
                match host.as_deref().and_then(normalize_sni_host) {
                    Some(host) => acc.certs.add(CertSource::Gateway, cert, host),
                    None => acc.certs.offer_default(CertSource::Gateway, cert),
                }
            }
        }
    }
    for route in routes {
        attach_route(ctx, &mut gw_state, acc, route);
    }
    acc.unnamed_listener_certs = add_certs_of_unnamed_listeners(&gw_state, acc);
    for (key, gw) in &gw_state.gateways {
        emit_gateway_status(ctx, &gw_state, acc, key, gw);
    }
    ingresses
}

/// Name the certificates of listeners without hostname for every hostname that the Gateway owns, so
/// that nobody else's wildcard covers it. Returns all of them, by namespace.
fn add_certs_of_unnamed_listeners(
    gw_state: &GatewayTranslateState<'_>,
    acc: &mut TranslatorAcc,
) -> UnnamedListenerCerts {
    let mut by_namespace = UnnamedListenerCerts::new();
    for (key, gw) in &gw_state.gateways {
        for listener in &gw.spec.listeners {
            let state = &gw_state.listeners[&(key.clone(), listener.name.clone())];
            if state.accepted && state.refs_ok && listener_host(listener) == Ok(None) {
                let certs = by_namespace.entry(key.namespace.clone()).or_default();
                for cert in &state.certs {
                    if !certs.iter().any(|known| Arc::ptr_eq(known, cert)) {
                        certs.push(Arc::clone(cert));
                    }
                }
            }
        }
    }
    for (namespace, certs) in &by_namespace {
        for host in acc.owners.hosts_without_https_listener(namespace) {
            acc.certs.add_best(certs, &host);
        }
    }
    by_namespace
}

/// Certificates of HTTPS listeners without hostname, by the namespace of the Gateway.
pub(super) type UnnamedListenerCerts = BTreeMap<String, Vec<Arc<TlsCert>>>;

/// Use these certificates for the names they contain, as far as nobody else owns them.
pub(super) fn offer_names_of_unnamed_listeners(
    certs: &UnnamedListenerCerts,
    acc: &mut TranslatorAcc,
) {
    for (namespace, certs) in certs {
        for cert in certs {
            for host in &cert.dns_names {
                let owner = acc.owners.lasting_owner(host);
                if owner.is_none_or(|owner| owner.namespace == *namespace) {
                    acc.certs.offer(CertSource::Gateway, cert, host.clone());
                }
            }
        }
    }
}

/// Validate a listener and load its certificates.
fn check_listener(
    ctx: &TranslatorCtx<'_>,
    gw_key: &ResourceKey,
    gw: &Gateway,
    listener: &GatewayListener,
) -> ListenerState {
    let mut state = ListenerState {
        accepted: true,
        reason: "Accepted",
        message: "Listener accepted".into(),
        conflicted: false,
        refs_ok: true,
        certs: Vec::new(),
        attached: 0,
    };
    let object = format!(
        "Gateway {}/{} listener {}",
        gw_key.namespace, gw_key.name, listener.name
    );

    if !ctx.ctrl.allows_gateways_in(&gw_key.namespace) {
        state.reject(NAMESPACE_NOT_ALLOWED, NAMESPACE_NOT_ALLOWED_MESSAGE);
        return state;
    }
    let Some(protocol) = listener_protocol(listener) else {
        state.reject("UnsupportedProtocol", "Only HTTP and HTTPS are supported");
        return state;
    };
    let is_https = protocol == ListenerProtocol::Https;
    let tls = listener.tls.as_ref();
    let terminates = tls
        .and_then(|t| t.mode.as_deref())
        .is_none_or(|mode| mode.eq_ignore_ascii_case("Terminate"));
    if is_https && !terminates {
        state.reject("UnsupportedValue", "Only tls.mode Terminate is supported");
        return state;
    }
    let host = match listener_host(listener) {
        Ok(host) => host,
        Err(reason) => {
            state.reject("UnsupportedValue", format!("Invalid hostname: {reason}"));
            return state;
        }
    };
    let same_protocol_ports = gw
        .spec
        .listeners
        .iter()
        .filter(|l| listener_protocol(l) == Some(protocol))
        .map(|l| l.port);
    if let Err(message) = ctx
        .ctrl
        .check_listener_port(protocol, listener.port, same_protocol_ports)
    {
        ctx.issue(&object, message.clone());
        state.reject("PortUnavailable", message);
        return state;
    }
    if is_https {
        match resolve_listener_certs(ctx, gw_key, listener, &object) {
            Some(certs)
                if host
                    .as_deref()
                    .is_none_or(|h| normalize_sni_host(h).is_some()) =>
            {
                state.certs = certs;
            }
            _ => state.refs_ok = false,
        }
    }
    let cert_names: usize = match host {
        Some(_) => 0,
        None => state.certs.iter().map(|c| c.dns_names.len()).sum(),
    };
    if !ctx.charge(&gw_key.namespace, 1 + cert_names / ROUTE_NAMES) {
        let message = "does not fit into --max-namespace-routes of its namespace";
        ctx.issue(&object, message);
        state.reject("RouteLimitExceeded", message);
    }
    state
}

/// Status reason of a Gateway outside of `--gateway-namespaces`.
const NAMESPACE_NOT_ALLOWED: &str = "NamespaceNotAllowed";
const NAMESPACE_NOT_ALLOWED_MESSAGE: &str =
    "Gateways in this namespace are not used, as it is not \
                                             one of --gateway-namespaces";

/// The certificates of a listener, or `None` if any of them cannot be used, so that the listener
/// never presents some of them only.
fn resolve_listener_certs(
    ctx: &TranslatorCtx<'_>,
    gw_key: &ResourceKey,
    listener: &GatewayListener,
    object: &str,
) -> Option<Vec<Arc<TlsCert>>> {
    let refs = listener
        .tls
        .as_ref()
        .map_or(&[][..], |tls| &tls.certificate_refs);
    let mut certs = Vec::new();
    let mut all_ok = !refs.is_empty();
    for cert_ref in refs {
        let ref_group = cert_ref.group.as_deref().unwrap_or("");
        let ref_kind = cert_ref
            .kind
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Secret");
        if !is_core_group(ref_group) || ref_kind != "Secret" {
            all_ok = false;
            continue;
        }
        let target_ns = cert_ref
            .namespace
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(gw_key.namespace.as_str());
        let permitted = is_ref_permitted(
            ctx.snapshot,
            RefFrom {
                group: "gateway.networking.k8s.io",
                kind: "Gateway",
                namespace: &gw_key.namespace,
            },
            RefTo {
                group: "",
                kind: "Secret",
                namespace: target_ns,
                name: &cert_ref.name,
            },
        );
        let cert = match permitted {
            true => tls_secret(ctx.snapshot, target_ns, &cert_ref.name),
            false => Err("is in another namespace without a ReferenceGrant"),
        };
        match cert {
            Ok(cert) => certs.push(Arc::clone(cert)),
            Err(reason) => {
                ctx.issue(
                    object,
                    format!("Secret {target_ns}/{} {reason}", cert_ref.name),
                );
                all_ok = false;
            }
        }
    }
    all_ok.then_some(certs)
}

/// The oldest Ingress of each namespace for a hostname.
#[derive(Default)]
struct IngressAges<'a>(HashMap<Option<&'a str>, Vec<(MetaKey<'a>, &'a str)>>);

impl<'a> IngressAges<'a> {
    /// `ingresses` must be sorted by age.
    fn new(ingresses: &'a [UsableIngress<'a>]) -> Self {
        let mut ages = Self::default();
        for ing in ingresses {
            for (host, _) in &ing.rules {
                let users = ages.0.entry(host.as_deref()).or_default();
                if !users.iter().any(|(_, ns)| *ns == ing.ns) {
                    users.push((ing.age, ing.ns));
                }
            }
        }
        ages
    }

    /// Whether an Ingress of a namespace other than `own` serves the hostname since before `age`. For
    /// a wildcard, one with a wider hostname counts too, as it serves all names under it.
    /// `route_namespaces` are those that may do so for a Gateway of another namespace.
    fn has_older(
        &self,
        owners: &HostOwners,
        host: Option<&str>,
        age: MetaKey<'_>,
        own: &str,
        route_namespaces: &HashMap<Option<String>, HashSet<&str>>,
    ) -> bool {
        let is_served = |pattern: Option<&str>| {
            let allowed = route_namespaces.get(&pattern.map(str::to_string));
            let is_usable = |ns: &str| {
                owners
                    .owner(pattern)
                    .is_none_or(|owner| owner.namespace == ns)
                    || allowed.is_some_and(|allowed| allowed.contains(ns))
            };
            self.0.get(&pattern).is_some_and(|users| {
                users
                    .iter()
                    .any(|(other, ns)| *ns != own && *other < age && is_usable(ns))
            })
        };
        match host.filter(|h| h.starts_with("*.")) {
            None => is_served(host),
            Some(host) => covering_patterns(host).any(|pattern| is_served(Some(&pattern))),
        }
    }
}

/// Decide which Gateway owns which hostname, in the order that [`HostOwners`] wants.
fn claim_hosts(
    ctx: &TranslatorCtx<'_>,
    gw_state: &mut GatewayTranslateState<'_>,
    owners: &mut HostOwners,
    routes: &mut [StagedRoute<'_>],
    ingresses: &IngressAges<'_>,
) {
    let mut own_routes: HashMap<&ResourceKey, Vec<&ParentCandidate<'_>>> = HashMap::new();
    for route in routes.iter().filter(|route| route.is_valid()) {
        for parent in &route.parents {
            if parent.gateway.namespace == route.identity.ns {
                own_routes.entry(&parent.gateway).or_default().push(parent);
            }
        }
    }

    for (key, gw) in &gw_state.gateways {
        for listener in &gw.spec.listeners {
            let Some(state) = gw_state
                .listeners
                .get_mut(&(key.clone(), listener.name.clone()))
            else {
                continue;
            };
            let (Some(protocol), Ok(Some(host))) =
                (listener_protocol(listener), listener_host(listener))
            else {
                continue;
            };
            if !state.accepted {
                continue;
            }
            if let Err(owner) = owners.claim_listener(key, &host, protocol) {
                let message = format!(
                    "hostname {host} belongs to the older Gateway {}/{}",
                    owner.namespace, owner.name
                );
                let object = format!(
                    "Gateway {}/{} listener {}",
                    key.namespace, key.name, listener.name
                );
                ctx.issue(&object, message.clone());
                state.reject("HostnameConflict", message);
                state.conflicted = true;
            }
        }
        for parent in own_routes.get(key).into_iter().flatten() {
            for (protocol, host) in parent.unnamed_listener_hosts() {
                owners.claim_route_host(key, host, protocol, None);
            }
        }
    }

    let mut others: Vec<&mut StagedRoute<'_>> =
        routes.iter_mut().filter(|route| route.is_valid()).collect();
    others.sort_by_key(|route| route.identity.age);
    let mut namespaces: HashMap<Option<String>, HashSet<&str>> = HashMap::new();
    for route in others {
        let ns = route.identity.ns;
        for parent in route.parents.iter().filter(|p| p.gateway.namespace != ns) {
            for (protocol, host) in parent.unnamed_listener_hosts() {
                let host_key = host.map(str::to_string);
                let is_taken = !ctx.ctrl.allow_ingress_on_gateway_hosts
                    && ingresses.has_older(owners, host, route.identity.age, ns, &namespaces);
                if !is_taken
                    && owners.claim_route_host(
                        &parent.gateway,
                        host,
                        protocol,
                        Some(route.identity.age),
                    )
                {
                    namespaces.entry(host_key).or_default().insert(ns);
                } else {
                    route.lost_hosts.insert(host_key);
                }
            }
        }
    }
}

impl ParentCandidate<'_> {
    fn unnamed_listener_hosts(&self) -> impl Iterator<Item = (ListenerProtocol, Option<&str>)> {
        self.listeners
            .iter()
            .filter(|l| l.own_host.is_none())
            .flat_map(|l| l.hosts.iter().map(|h| (l.protocol, h.as_deref())))
    }
}

fn condition(
    kind: &str,
    status: bool,
    generation: i64,
    reason: &str,
    message: &str,
) -> serde_json::Value {
    serde_json::json!({
        "type": kind,
        "status": if status { "True" } else { "False" },
        "observedGeneration": generation,
        "reason": reason,
        "message": message,
        "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
    })
}

fn emit_gateway_status(
    ctx: &TranslatorCtx<'_>,
    gw_state: &GatewayTranslateState<'_>,
    acc: &mut TranslatorAcc,
    gw_key: &ResourceKey,
    gw: &Gateway,
) {
    let gen = gw.metadata.generation.unwrap_or(1);
    let addresses = match &ctx.ctrl.publish_address {
        Some(addr) => {
            let addr_type = if addr.parse::<IpAddr>().is_ok() {
                "IPAddress"
            } else {
                "Hostname"
            };
            vec![serde_json::json!({ "type": addr_type, "value": addr })]
        }
        None => Vec::new(),
    };

    let (mut accepted_count, mut programmed_count) = (0, 0);
    let mut listeners = Vec::with_capacity(gw.spec.listeners.len());
    for listener in &gw.spec.listeners {
        let Some(state) = gw_state
            .listeners
            .get(&(gw_key.clone(), listener.name.clone()))
        else {
            continue;
        };
        let (supported_kinds, invalid_kinds) = if state.accepted {
            listener_supported_kinds(listener)
        } else {
            (Vec::new(), false)
        };
        let refs_ok = state.refs_ok && !invalid_kinds;
        let (refs_reason, refs_message) = if invalid_kinds {
            (
                "InvalidRouteKinds",
                "One or more allowedRoutes.kinds are unsupported",
            )
        } else if refs_ok {
            ("ResolvedRefs", "All listener refs resolved")
        } else {
            (
                "InvalidCertificateRef",
                "Certificate reference invalid or not permitted",
            )
        };
        // Valid kinds are served even if others next to them are not supported.
        let programmed = state.accepted && state.refs_ok && !supported_kinds.is_empty();
        accepted_count += usize::from(state.accepted);
        programmed_count += usize::from(programmed);
        let supported_kinds: Vec<serde_json::Value> = supported_kinds
            .into_iter()
            .map(|k| serde_json::json!({ "group": "gateway.networking.k8s.io", "kind": k }))
            .collect();
        listeners.push(serde_json::json!({
            "name": listener.name,
            "supportedKinds": supported_kinds,
            "attachedRoutes": state.attached,
            "conditions": [
                condition("Accepted", state.accepted, gen, state.reason, &state.message),
                condition("ResolvedRefs", refs_ok, gen, refs_reason, refs_message),
                condition(
                    "Conflicted",
                    state.conflicted,
                    gen,
                    if state.conflicted { "HostnameConflict" } else { "NoConflicts" },
                    if state.conflicted { &state.message } else { "No conflicts" },
                ),
                condition(
                    "Programmed",
                    programmed,
                    gen,
                    if programmed { "Programmed" } else { "Invalid" },
                    if programmed { "Listener programmed in Axle" } else { "Listener not programmed" },
                )
            ]
        }));
    }

    let total = listeners.len();
    let (accepted, accepted_reason, accepted_message) = if let Some(reason) = gw.metadata.over_limit
    {
        ctx.issue(
            &format!("Gateway {}/{}", gw_key.namespace, gw_key.name),
            reason,
        );
        (false, "Invalid", format!("Gateway {reason}"))
    } else if !ctx.ctrl.allows_gateways_in(&gw_key.namespace) {
        (
            false,
            NAMESPACE_NOT_ALLOWED,
            NAMESPACE_NOT_ALLOWED_MESSAGE.to_string(),
        )
    } else if accepted_count == total {
        (true, "Accepted", "Gateway accepted by Axle".to_string())
    } else {
        (
            accepted_count > 0,
            "ListenersNotValid",
            format!("{accepted_count} of {total} listeners accepted by Axle"),
        )
    };
    let gw_programmed = accepted && (total == 0 || programmed_count > 0);

    let enc_ns = percent_encode_component(&gw_key.namespace);
    let enc_name = percent_encode_component(&gw_key.name);
    acc.status_patches.push(StatusPatch {
        status_path: format!(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/gateways/{enc_name}/status"
        ),
        body: serde_json::json!({
            "status": {
                "addresses": addresses,
                "conditions": [
                    condition("Accepted", accepted, gen, accepted_reason, &accepted_message),
                    condition(
                        "Programmed",
                        gw_programmed,
                        gen,
                        if gw_programmed { "Programmed" } else { "Invalid" },
                        if gw_programmed {
                            "Gateway programmed in Axle"
                        } else {
                            "No listeners could be programmed in Axle"
                        },
                    )
                ],
                "listeners": listeners
            }
        }),
    });
}

impl<'a> GatewayTranslateState<'a> {
    /// The Gateway of ours that a `parentRef` names.
    fn parent(
        &self,
        parent_ref: &ParentReference,
        route_ns: &str,
    ) -> Option<(&ResourceKey, &'a Gateway)> {
        let group = parent_ref.group.as_deref().filter(|s| !s.is_empty());
        let kind = parent_ref.kind.as_deref().filter(|s| !s.is_empty());
        if group.is_some_and(|g| g != "gateway.networking.k8s.io")
            || kind.is_some_and(|k| k != "Gateway")
        {
            return None;
        }
        let ns = parent_ref
            .namespace
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(route_ns);
        self.by_key
            .get_key_value(&ResourceKey::new(ns, &parent_ref.name))
            .map(|(key, gw)| (key, *gw))
    }

    /// The Gateways of ours that a route refers to, with the listeners that would take it.
    pub(super) fn candidates(
        &self,
        route: &RouteIdentity<'_>,
        parent_refs: &'a [ParentReference],
        hostnames: &[String],
    ) -> Vec<ParentCandidate<'a>> {
        parent_refs
            .iter()
            .filter_map(|parent_ref| {
                let (key, gw) = self.parent(parent_ref, route.ns)?;
                Some(self.candidate(route, parent_ref, key, gw, hostnames))
            })
            .collect()
    }

    fn candidate(
        &self,
        route: &RouteIdentity<'_>,
        parent_ref: &'a ParentReference,
        gw_key: &ResourceKey,
        gw: &Gateway,
        hostnames: &[String],
    ) -> ParentCandidate<'a> {
        let section = parent_ref.section_name.as_deref().filter(|s| !s.is_empty());
        let mut candidate = ParentCandidate {
            gateway: gw_key.clone(),
            parent_ref,
            listeners: Vec::new(),
            reason: "NoMatchingParent",
        };
        for listener in &gw.spec.listeners {
            // Fail closed on listeners without a usable certificate, so that routes are never served
            // under an unrelated one.
            let is_usable = self
                .listeners
                .get(&(gw_key.clone(), listener.name.clone()))
                .is_some_and(|state| state.accepted && state.refs_ok);
            if !is_usable
                || section.is_some_and(|name| listener.name != name)
                || parent_ref.port.is_some_and(|port| listener.port != port)
            {
                continue;
            }
            let (Some(protocol), Ok(own_host)) =
                (listener_protocol(listener), listener_host(listener))
            else {
                continue;
            };
            if !listener_allows_route_ns(listener, &gw_key.namespace, route.ns)
                || !listener_allows_route_kind(listener, route.meta.kind)
            {
                candidate.reason = "NotAllowedByListeners";
                continue;
            }
            let hosts = intersect_hostnames(own_host.as_deref(), hostnames).into_hosts();
            if candidate.reason == "NoMatchingParent" {
                candidate.reason = "NoMatchingListenerHostname";
            }
            if !hosts.is_empty() {
                candidate.listeners.push(ListenerCandidate {
                    name: listener.name.clone(),
                    protocol,
                    own_host,
                    hosts,
                });
            }
        }
        candidate
    }
}

/// Serve a route for those of its hostnames that belong to its listeners.
fn attach_route(
    ctx: &TranslatorCtx<'_>,
    gw_state: &mut GatewayTranslateState<'_>,
    acc: &mut TranslatorAcc,
    route: StagedRoute<'_>,
) {
    let StagedRoute {
        identity,
        parents,
        rules,
        lost_hosts,
        ..
    } = route;
    let is_valid = rules.rule_validation_error.is_none();
    let mut parent_statuses: Vec<serde_json::Value> = Vec::new();
    let mut attached: BTreeSet<ListenerKey> = BTreeSet::new();
    let mut hosts: [BTreeSet<Option<String>>; 2] = Default::default();

    for parent in parents {
        let mut accepted = false;
        for listener in parent.listeners {
            let key = (parent.gateway.clone(), listener.name);
            if !gw_state.listeners[&key].accepted {
                continue;
            }
            if !is_valid {
                accepted = true;
                continue;
            }
            // Requests for the other hostnames belong to a more specific listener, another Gateway or
            // an older Ingress.
            let usable: Vec<Option<String>> = listener
                .hosts
                .into_iter()
                .filter(|host| listener.own_host.is_some() || !lost_hosts.contains(host))
                .filter(|host| {
                    acc.owners.belongs_to_listener(
                        &parent.gateway,
                        listener.own_host.as_deref(),
                        host.as_deref(),
                        listener.protocol,
                    )
                })
                .collect();
            if usable.is_empty() {
                continue;
            }
            accepted = true;
            let is_https = listener.protocol == ListenerProtocol::Https;
            if is_https && listener.own_host.is_none() {
                let certs = &gw_state.listeners[&key].certs;
                for host in usable.iter().flatten() {
                    acc.certs.add_best(certs, host);
                }
            }
            for host in &usable {
                acc.owners
                    .add_user(listener.protocol, host.as_deref(), identity.ns);
            }
            hosts[usize::from(is_https)].extend(usable);
            attached.insert(key);
        }

        let reason = match accepted {
            true => "Accepted",
            false => parent.reason,
        };
        let parent_ref = parent.parent_ref;
        let mut parent_ref_json = serde_json::json!({
            "group": "gateway.networking.k8s.io",
            "kind": "Gateway",
            "namespace": parent.gateway.namespace,
            "name": parent_ref.name,
        });
        if let Some(sec) = parent_ref.section_name.as_deref().filter(|s| !s.is_empty()) {
            parent_ref_json["sectionName"] = serde_json::json!(sec);
        }
        if let Some(port) = parent_ref.port {
            parent_ref_json["port"] = serde_json::json!(port);
        }
        let message = if accepted {
            identity.meta.accepted_msg
        } else {
            identity.meta.rejected_msg
        };
        parent_statuses.push(serde_json::json!({
            "parentRef": parent_ref_json,
            "controllerName": ctx.ctrl.controller_name,
            "conditions": [condition("Accepted", accepted, identity.generation, reason, message)]
        }));
    }

    for key in &attached {
        if let Some(state) = gw_state.listeners.get_mut(key) {
            state.attached += 1;
        }
    }
    let [http, https] = hosts;
    for endpoint in &rules.staged_endpoints {
        for (protocol, hosts) in [
            (ListenerProtocol::Http, &http),
            (ListenerProtocol::Https, &https),
        ] {
            // A route without hostnames on a listener without one is served apart from the others.
            let named: Vec<String> = hosts.iter().flatten().cloned().collect();
            let unnamed = hosts.contains(&None).then(Vec::new);
            for hosts in unnamed
                .into_iter()
                .chain((!named.is_empty()).then_some(named))
            {
                let mut endpoint = endpoint.clone();
                endpoint.hosts = hosts;
                endpoint.listener_protocol = Some(protocol);
                add_route_endpoint(ctx, acc, &identity, endpoint);
            }
        }
    }
    emit_route_status(ctx, acc, &identity, &rules, parent_statuses);
}

fn add_route_endpoint(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc,
    route: &RouteIdentity<'_>,
    mut ep: EndpointConfig,
) {
    let is_new = claim_route_keys(
        &mut acc.seen_routes,
        &mut ep.hosts,
        &RouteKeySpec {
            proto: ep.listener_protocol,
            method: &ep.method,
            path_type: ep.path_type,
            raw_path: &ep.path,
            match_headers: &ep.match_headers,
            match_query_params: &ep.match_query_params,
        },
    );
    if is_new {
        acc.endpoints.push(ep);
    } else {
        ctx.issue(
            &route.object(),
            format!(
                "{} {} is already served by another match or an older route",
                ep.method, ep.path
            ),
        );
    }
}

pub(super) fn emit_detached_route_status_cleanup(
    meta: &RouteKindMeta,
    route_ns: &str,
    route_name: &str,
    existing_parents: Option<&[serde_json::Value]>,
    controller_name: &str,
    status_patches: &mut Vec<StatusPatch>,
) {
    if route_name.is_empty() {
        return;
    }
    let Some(parents) = existing_parents else {
        return;
    };
    let has_stale_owned = parents
        .iter()
        .any(|p| p.get("controllerName").and_then(|v| v.as_str()) == Some(controller_name));
    if !has_stale_owned {
        return;
    }
    let remaining: Vec<serde_json::Value> = parents
        .iter()
        .filter(|p| p.get("controllerName").and_then(|v| v.as_str()) != Some(controller_name))
        .cloned()
        .collect();
    let enc_ns = percent_encode_component(route_ns);
    let enc_name = percent_encode_component(route_name);
    status_patches.push(StatusPatch {
        status_path: format!(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/{}/{enc_name}/status",
            meta.plural
        ),
        body: serde_json::json!({
            "status": {
                "parents": remaining
            }
        }),
    });
}

fn emit_route_status(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc,
    route: &RouteIdentity<'_>,
    rules: &RouteRuleAccumulator,
    mut parent_statuses: Vec<serde_json::Value>,
) {
    let RouteIdentity {
        meta,
        ns: route_ns,
        name: route_name,
        generation: route_gen,
        existing_parents,
        over_limit,
        ..
    } = *route;
    let RouteRuleAccumulator {
        rule_validation_error,
        all_refs_resolved,
        ref_error_reason,
        ..
    } = *rules;
    if let Some(reason) = over_limit {
        ctx.issue(&route.object(), reason);
    }
    let invalid_message = match over_limit {
        Some(reason) => format!("Route {reason}"),
        None => meta.invalid_rules_msg.to_string(),
    };

    // Attach ResolvedRefs (and update Accepted only if it was previously True,
    // preserving earlier parent rejection reasons like NotAllowedByListeners).
    for ps in &mut parent_statuses {
        if let Some(conds) = ps.get_mut("conditions").and_then(|c| c.as_array_mut()) {
            if let Some(err_reason) = rule_validation_error {
                if let Some(accepted) = conds.iter_mut().find(|c| c["type"] == "Accepted") {
                    if accepted["status"] == "True" {
                        accepted["status"] = serde_json::json!("False");
                        accepted["reason"] = serde_json::json!(err_reason);
                        accepted["message"] = serde_json::json!(invalid_message);
                    }
                }
            }
            conds.push(serde_json::json!({
                "type": "ResolvedRefs",
                "status": if all_refs_resolved { "True" } else { "False" },
                "observedGeneration": route_gen,
                "reason": ref_error_reason,
                "message": if all_refs_resolved { "All backend references resolved" } else { "One or more backend references failed to resolve" },
                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
            }));
        }
    }

    if !route_name.is_empty() && !parent_statuses.is_empty() {
        // Preserve existing parent statuses owned by OTHER Gateway controllers.
        let mut merged_parents: Vec<serde_json::Value> = existing_parents
            .map(|parents| {
                parents
                    .iter()
                    .filter(|p| {
                        p.get("controllerName").and_then(|v| v.as_str())
                            != Some(ctx.ctrl.controller_name.as_str())
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        merged_parents.extend(parent_statuses);

        let enc_ns = percent_encode_component(route_ns);
        let enc_name = percent_encode_component(route_name);
        acc.status_patches.push(StatusPatch {
            status_path: format!(
                "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/{}/{enc_name}/status",
                meta.plural
            ),
            body: serde_json::json!({
                "status": {
                    "parents": merged_parents
                }
            }),
        });
    }
}

fn listener_allows_route_ns(listener: &GatewayListener, gw_ns: &str, route_ns: &str) -> bool {
    let from = listener
        .allowed_routes
        .as_ref()
        .and_then(|ar| ar.namespaces.as_ref())
        .and_then(|ns| ns.from.as_deref())
        .filter(|s| !s.is_empty())
        .unwrap_or("Same");
    match from {
        "All" => true,
        "Same" => gw_ns == route_ns,
        _ => false, // Fail-closed on unsupported Selector mode
    }
}

/// Evaluate `listener.allowedRoutes.kinds` against supported Gateway API route kinds
/// (`HTTPRoute`, `GRPCRoute`). Returns `(supported_kinds, has_invalid_kind)`.
fn listener_supported_kinds(listener: &GatewayListener) -> (Vec<&'static str>, bool) {
    let kinds = listener
        .allowed_routes
        .as_ref()
        .map(|ar| ar.kinds.as_slice())
        .unwrap_or(&[]);
    if kinds.is_empty() {
        return (vec!["HTTPRoute", "GRPCRoute"], false);
    }
    let mut supported = Vec::new();
    let mut invalid = false;
    for rk in kinds {
        let group = rk
            .group
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("gateway.networking.k8s.io");
        if group == "gateway.networking.k8s.io" {
            match rk.kind.as_str() {
                "HTTPRoute" => {
                    if !supported.contains(&"HTTPRoute") {
                        supported.push("HTTPRoute");
                    }
                }
                "GRPCRoute" => {
                    if !supported.contains(&"GRPCRoute") {
                        supported.push("GRPCRoute");
                    }
                }
                _ => invalid = true,
            }
        } else {
            invalid = true;
        }
    }
    (supported, invalid)
}

fn listener_allows_route_kind(listener: &GatewayListener, route_kind: &str) -> bool {
    let (supported, _) = listener_supported_kinds(listener);
    supported.contains(&route_kind)
}

pub(super) fn record_ref_error(
    all_ok: &mut bool,
    reason: &mut &'static str,
    new_reason: &'static str,
) {
    // Preserve RefNotPermitted as the highest-priority security reason; otherwise keep the first error
    if *all_ok || new_reason == "RefNotPermitted" {
        *reason = new_reason;
    }
    *all_ok = false;
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) enum HostIntersection {
    Unscoped,
    Matched(Vec<String>),
    None,
}

impl HostIntersection {
    /// The hosts to serve, where `None` stands for any.
    fn into_hosts(self) -> Vec<Option<String>> {
        match self {
            Self::Unscoped => vec![None],
            Self::Matched(hosts) => hosts.into_iter().map(Some).collect(),
            Self::None => Vec::new(),
        }
    }
}

pub(super) fn intersect_hostnames(
    listener_host: Option<&str>,
    route_hosts: &[String],
) -> HostIntersection {
    let norm_listener = match listener_host.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => match normalize_route_host(h) {
            Ok(n) => Some(n),
            Err(_) => return HostIntersection::None,
        },
        None => None,
    };

    let norm_routes: Vec<String> = route_hosts
        .iter()
        .filter_map(|h| normalize_route_host(h).ok())
        .collect();

    // Fail closed: if route explicitly declared hostnames and ALL of them were invalid,
    // never fall through to Unscoped catch-all.
    if !route_hosts.is_empty() && norm_routes.is_empty() {
        return HostIntersection::None;
    }

    match (norm_listener, norm_routes.is_empty()) {
        (None, true) => HostIntersection::Unscoped,
        (None, false) => HostIntersection::Matched(norm_routes),
        (Some(lh), true) => HostIntersection::Matched(vec![lh]),
        (Some(lh), false) => {
            let mut out = Vec::new();
            for rh in &norm_routes {
                if let Some(m) = intersect_single_host(&lh, rh) {
                    if !out.contains(&m) {
                        out.push(m);
                    }
                }
            }
            if out.is_empty() {
                HostIntersection::None
            } else {
                HostIntersection::Matched(out)
            }
        }
    }
}

pub(super) fn intersect_single_host(a: &str, b: &str) -> Option<String> {
    if a == b {
        return Some(a.to_string());
    }
    if let Some(a_suf) = a.strip_prefix("*.") {
        if let Some(b_suf) = b.strip_prefix("*.") {
            if b_suf.ends_with(&format!(".{a_suf}")) {
                return Some(b.to_string());
            }
            if a_suf.ends_with(&format!(".{b_suf}")) {
                return Some(a.to_string());
            }
            return None;
        }
        if b.ends_with(&format!(".{a_suf}")) && b.len() > a_suf.len() + 1 {
            return Some(b.to_string());
        }
        return None;
    }
    if let Some(b_suf) = b.strip_prefix("*.") {
        if a.ends_with(&format!(".{b_suf}")) && a.len() > b_suf.len() + 1 {
            return Some(a.to_string());
        }
    }
    None
}
