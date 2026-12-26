use super::clients::{listener_clients, ClientsByListener, ListenerClients};
use super::endpoints::tls_secret;
use super::hosts::{find_covering, ByPattern, RouteHost};
use super::ingress::SelectedIngresses;
use super::routes::{
    stage_grpc_routes, stage_http_routes, RouteKindMeta, RouteRuleAccumulator, StagedMatch,
    StagedRoute, ROUTE_LIMIT_EXCEEDED,
};
use super::*;
use crate::k8s::types::{HttpRouteStatus, LabelSelector, ObjectMeta};
use crate::net::tls::HostClients;

type ListenerKey = (ResourceKey, String);

/// A `parentRef` to one of our Gateways, and the listeners that would take the route.
pub(super) struct ParentCandidate<'a> {
    gateway: ResourceKey,
    /// Age of the Gateway.
    age: MetaKey<'a>,
    parent_ref: &'a ParentReference,
    pub(super) listeners: Vec<ListenerCandidate>,
    /// Status reason if no listener takes it.
    reason: &'static str,
    /// What others have of the hostnames on listeners without one.
    lost_hosts: HashSet<(ListenerProtocol, Option<String>)>,
}

pub(super) struct ListenerCandidate {
    name: String,
    pub(super) protocol: ListenerProtocol,
    /// Hostname of the listener.
    own_host: Option<String>,
    /// Hostnames in common with the route, of which [`ListenerNames::hosts_for`] tells the used ones.
    pub(super) hosts: Vec<Option<String>>,
    /// Without a usable certificate, or a way to verify clients, a listener serves nothing, but keeps its
    /// hostnames from others.
    is_usable: bool,
}

/// Listeners with the same hostname, and the names of their Gateways.
type NamedListeners<'a> = Vec<(ListenerProtocol, &'a GatewayListener, &'a str)>;

/// Hostnames of accepted listeners.
///
/// The most specific hostname that covers a name decides on both protocols which namespaces may serve
/// it, as whoever answers for it on one of them can get a certificate. On a protocol without a listener
/// for this hostname, the next wider listener answers for it.
#[derive(Default)]
pub(super) struct ListenerNames<'a> {
    by_namespace: HashMap<&'a str, ByPattern<NamedListeners<'a>>>,
    /// Hostnames that a listener answers for in place of one with this hostname.
    stand_ins: HashMap<(&'a str, ListenerProtocol, Option<String>), Vec<String>>,
    /// More specific hostnames, by namespace and hostname.
    narrower: HashMap<(&'a str, Option<String>), Vec<String>>,
}

impl<'a> ListenerNames<'a> {
    fn new(
        gateways: &'a [(ResourceKey, &'a Gateway)],
        states: &HashMap<ListenerKey, ListenerState>,
    ) -> Self {
        let mut names = Self::default();
        let mut hostless = HashSet::new();
        for (key, gw) in gateways {
            for listener in &gw.spec.listeners {
                let is_accepted = states[&(key.clone(), listener.name.clone())].accepted;
                match (listener_protocol(listener), listener_host(listener)) {
                    (Some(protocol), Ok(Some(host))) if is_accepted => {
                        let hosts = names.by_namespace.entry(&key.namespace).or_default();
                        let listeners = hosts.entry(host).or_default();
                        listeners.push((protocol, listener, key.name.as_str()));
                    }
                    (Some(protocol), Ok(None)) if is_accepted => {
                        hostless.insert((key.namespace.as_str(), protocol));
                    }
                    _ => {}
                }
            }
        }
        for (namespace, hosts) in &names.by_namespace {
            for (host, listeners) in hosts.iter() {
                let mut add_to = |wider: Option<String>| {
                    let narrower = names.narrower.entry((*namespace, wider));
                    narrower.or_default().push(host.clone());
                };
                add_to(None);
                find_covering(host, |pattern| -> Option<()> {
                    if pattern != host && hosts.get(pattern).is_some() {
                        add_to(Some(pattern.to_string()));
                    }
                    None
                });
                for protocol in [ListenerProtocol::Http, ListenerProtocol::Https] {
                    let has = |l: &NamedListeners<'_>| l.iter().any(|(p, ..)| *p == protocol);
                    if has(listeners) {
                        continue;
                    }
                    let wider = hosts.covering(host, has).map(|(wider, _)| wider.clone());
                    if wider.is_some() || hostless.contains(&(*namespace, protocol)) {
                        let stand_ins = names.stand_ins.entry((*namespace, protocol, wider));
                        stand_ins.or_default().push(host.clone());
                    }
                }
            }
        }
        names
    }

    fn remove(&mut self, namespace: &str, host: &str, listener: &GatewayListener) {
        let hosts = self.by_namespace.get_mut(namespace);
        if let Some(listeners) = hosts.and_then(|hosts| hosts.get_mut(host)) {
            listeners.retain(|(_, other, _)| !std::ptr::eq(*other, listener));
        }
    }

    /// The hostname of the listeners that decide about `host`, or `None` for those without one.
    fn deciding(&self, namespace: &str, host: Option<&str>) -> Option<String> {
        let hosts = self.by_namespace.get(namespace)?;
        let (name, _) = hosts.covering(host?, |listeners| !listeners.is_empty())?;
        Some(name.clone())
    }

    /// How many other hostnames have to be looked at for a route on this listener.
    fn related(&self, namespace: &'a str, listener: &GatewayListener) -> usize {
        let (Some(protocol), Ok(host)) = (listener_protocol(listener), listener_host(listener))
        else {
            return 0;
        };
        let narrower = self.narrower.get(&(namespace, host.clone()));
        self.stand_ins(namespace, protocol, host).len() + narrower.map_or(0, Vec::len)
    }

    fn stand_ins(
        &self,
        namespace: &'a str,
        protocol: ListenerProtocol,
        own_host: Option<String>,
    ) -> &[String] {
        self.stand_ins
            .get(&(namespace, protocol, own_host))
            .map_or(&[], |hosts| hosts)
    }

    /// What a route gets through a listener that allows it.
    pub(super) fn hosts_for(
        &self,
        ctx: &TranslatorCtx<'_>,
        gateway_ns: &'a str,
        listener: &ListenerCandidate,
        route: &RouteIdentity<'_>,
    ) -> Vec<Option<String>> {
        let decided_here =
            |host: &Option<String>| self.deciding(gateway_ns, host.as_deref()) == listener.own_host;
        let own = listener.hosts.iter().filter(|h| decided_here(h)).cloned();
        let mut hosts: Vec<Option<String>> = own.collect();
        for name in self.stand_ins(gateway_ns, listener.protocol, listener.own_host.clone()) {
            if self.exclusion(ctx, gateway_ns, name, route).is_none() {
                let common = intersect_hostnames(Some(name), route.hostnames).into_hosts();
                let is_decisive = |host: &Option<String>| {
                    self.deciding(gateway_ns, host.as_deref()).as_ref() == Some(name)
                };
                hosts.extend(common.into_iter().filter(is_decisive));
            }
        }
        hosts
    }

    /// Why none of the listeners with this hostname takes a route, if that is so.
    fn exclusion(
        &self,
        ctx: &TranslatorCtx<'_>,
        gateway_ns: &str,
        name: &str,
        route: &RouteIdentity<'_>,
    ) -> Option<String> {
        let mut first = None;
        for (_, listener, gateway) in self.by_namespace[gateway_ns].get(name)? {
            let cause = exclusion_cause(ctx, gateway_ns, gateway, listener, route)?;
            first.get_or_insert(cause);
        }
        first
    }

    /// Hostnames below that of a listener which a route gets nothing for, although it names them or
    /// has no hostnames, because their own listeners exclude it. Stops after `max` of them, as a route
    /// for all hostnames is excluded from each listener of others.
    fn excluded_hosts(
        &self,
        ctx: &TranslatorCtx<'_>,
        gateway_ns: &'a str,
        listener: &ListenerCandidate,
        route: &RouteIdentity<'_>,
        max: usize,
    ) -> Vec<(Option<String>, String)> {
        let narrower = self.narrower.get(&(gateway_ns, listener.own_host.clone()));
        let mut excluded = Vec::new();
        for name in narrower.into_iter().flatten() {
            if excluded.len() >= max {
                break;
            }
            let hosts = intersect_hostnames(Some(name), route.hostnames).into_hosts();
            if hosts.is_empty() {
                continue;
            }
            if let Some(cause) = self.exclusion(ctx, gateway_ns, name, route) {
                let decided = |host: &Option<String>| {
                    self.deciding(gateway_ns, host.as_deref()).as_ref() == Some(name)
                };
                let hosts = hosts.into_iter().filter(decided);
                excluded.extend(hosts.map(|host| (host, cause.clone())));
            }
        }
        excluded
    }
}

/// Why a listener does not take a route, if that is so.
fn exclusion_cause(
    ctx: &TranslatorCtx<'_>,
    gateway_ns: &str,
    gateway: &str,
    listener: &GatewayListener,
    route: &RouteIdentity<'_>,
) -> Option<String> {
    let (kind, ns) = (route.meta.kind, route.ns);
    let reason = if let Some(reason) = namespaces_error(ctx, listener) {
        format!("takes no routes: {reason}")
    } else if !listener_allows_route_ns(ctx, listener, gateway_ns, ns) {
        format!("does not allow namespace {ns}")
    } else if !listener_allows_route_kind(listener, kind) {
        format!("does not allow {kind}")
    } else {
        return None;
    };
    let name = &listener.name;
    Some(format!("listener {name} of Gateway {gateway} {reason}"))
}

/// What became of a listener, as its status tells it.
pub(super) struct ListenerState {
    accepted: bool,
    reason: &'static str,
    message: String,
    conflicted: bool,
    /// Why an HTTPS listener has no certificate.
    cert_error: Option<String>,
    certs: Vec<Arc<TlsCert>>,
    /// Who may connect to an HTTPS listener.
    clients: ListenerClients,
    attached: usize,
}

impl ListenerState {
    /// Whether it can serve anything.
    fn is_usable(&self) -> bool {
        self.accepted && self.cert_error.is_none() && self.clients.refused.is_none()
    }

    fn reject(&mut self, reason: &'static str, message: impl Into<String>) {
        self.accepted = false;
        self.reason = reason;
        self.message = message.into();
    }
}

pub(super) struct GatewayTranslateState<'a> {
    /// The oldest first, so that it wins conflicts.
    gateways: Rc<[(ResourceKey, &'a Gateway)]>,
    by_key: HashMap<ResourceKey, &'a Gateway>,
    listeners: HashMap<ListenerKey, ListenerState>,
}

pub(super) struct RouteIdentity<'a> {
    pub(super) meta: &'a RouteKindMeta,
    pub(super) ns: &'a str,
    pub(super) name: &'a str,
    pub(super) uid: &'a Option<String>,
    pub(super) generation: i64,
    pub(super) existing_parents: Option<&'a [serde_json::Value]>,
    pub(super) over_limit: Option<&'static str>,
    pub(super) age: MetaKey<'a>,
    pub(super) hostnames: &'a [String],
    pub(super) rule_count: usize,
}

impl<'a> RouteIdentity<'a> {
    pub(super) fn new(
        kind: &'a RouteKindMeta,
        meta: &'a ObjectMeta,
        status: Option<&'a HttpRouteStatus>,
        hostnames: &'a [String],
        rule_count: usize,
    ) -> Self {
        Self {
            meta: kind,
            ns: meta.namespace.as_deref().unwrap_or("default"),
            name: meta.name.as_deref().unwrap_or(""),
            uid: &meta.uid,
            generation: meta.generation.unwrap_or(1),
            existing_parents: status.map(|s| s.parents.as_slice()),
            over_limit: meta.over_limit,
            age: sort_meta_key(meta),
            hostnames,
            rule_count,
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
    acc: &mut TranslatorAcc<'a>,
    select_ingresses: impl FnOnce(&TranslatorCtx<'a>) -> SelectedIngresses<'a>,
) -> SelectedIngresses<'a> {
    let mut owned_classes: HashSet<String> = HashSet::new();
    for gc in ctx.snapshot.gateway_classes.values() {
        if gc.spec.controller_name == ctx.ctrl.controller_name {
            if let Some(name) = &gc.metadata.name {
                owned_classes.insert(name.clone());
                let gen = gc.metadata.generation.unwrap_or(1);
                let enc_name = percent_encode_component(name);
                acc.status_patches.push(StatusPatch::new(
                    format!("/apis/gateway.networking.k8s.io/v1/gatewayclasses/{enc_name}/status"),
                    &gc.metadata.uid,
                    &serde_json::json!({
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
                ));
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

    let gateways: Rc<[(ResourceKey, &Gateway)]> = gateways.into();
    let unknown = namespaces_with_unknown_gateways(ctx);
    let mut listeners = HashMap::new();
    for (key, gw) in gateways.iter() {
        for listener in &gw.spec.listeners {
            let mut state = check_listener(ctx, key, gw, listener);
            let listener_key = (key.clone(), listener.name.clone());
            if state.accepted && listener.is_https() && unknown.contains(key.namespace.as_str()) {
                let reason =
                    "Another Gateway of this namespace is beyond a limit or cannot be read, \
                              and could verify the clients of this hostname";
                ctx.issue(&listener_object(key, listener), reason);
                state.clients.refuse("Invalid", reason.into());
            }
            listeners.insert(listener_key, state);
        }
    }

    reject_other_clients(ctx, &gateways, &mut listeners);

    let mut gw_state = GatewayTranslateState {
        by_key: gateways.iter().cloned().collect(),
        gateways: Rc::clone(&gateways),
        listeners,
    };
    let mut names = ListenerNames::new(&gateways, &gw_state.listeners);
    let mut routes = Vec::new();
    stage_http_routes(ctx, &gw_state, &names, acc, &mut routes);
    stage_grpc_routes(ctx, &gw_state, &names, acc, &mut routes);
    // The older one wins if two routes have the same match, whatever their kinds.
    routes.sort_by_key(|route| route.identity.age);
    let ingresses = select_ingresses(ctx);
    if claim_hosts(ctx, &mut gw_state, &mut names, acc, &mut routes, &ingresses) {
        names = ListenerNames::new(&gateways, &gw_state.listeners);
    }

    for (key, gw) in gateways.iter() {
        for listener in &gw.spec.listeners {
            let state = &gw_state.listeners[&(key.clone(), listener.name.clone())];
            let host = listener_host(listener).ok().flatten();
            let is_https = listener_protocol(listener) == Some(ListenerProtocol::Https);
            if state.accepted && is_https {
                let clients = &state.clients.clients;
                acc.clients.add(&key.namespace, host.clone(), clients);
            }
            if !state.is_usable() {
                continue;
            }
            for cert in &state.certs {
                acc.certs
                    .add_listener(&key.namespace, host.as_deref(), cert);
            }
        }
    }
    for route in routes {
        attach_route(ctx, &mut gw_state, &names, acc, route);
    }
    for (key, gw) in gateways.iter() {
        emit_gateway_status(ctx, &gw_state, acc, key, gw);
    }
    ingresses
}

/// Refuse listeners that demand something else of their clients than an earlier one with the same hostname.
/// On another port they would be told apart, but Axle serves all of them together.
///
/// Those that verify clients but cannot be used keep their hostname and serve nobody, as another listener
/// could serve it to everybody. One that a limit leaves no room for also keeps its place before later ones
/// with the same hostname. One that is refused for what it says itself, such as its port, never had it.
fn reject_other_clients(
    ctx: &TranslatorCtx<'_>,
    gateways: &[(ResourceKey, &Gateway)],
    listeners: &mut HashMap<ListenerKey, ListenerState>,
) {
    let mut known = ClientsByListener::default();
    // Listeners that are only considered after all others.
    let mut last = Vec::new();
    for (key, gw) in gateways {
        for listener in &gw.spec.listeners {
            let state = listeners.get_mut(&(key.clone(), listener.name.clone()));
            let is_https = listener_protocol(listener) == Some(ListenerProtocol::Https);
            let (Some(state), Ok(host)) = (state, listener_host(listener)) else {
                continue;
            };
            if !state.accepted && keeps_hostname(ctx, key, gw, listener) {
                // The port of a listener beyond a limit was not checked before.
                let mut ports = gw.spec.listeners.iter().filter(|l| l.is_https());
                let ports = std::iter::from_fn(|| ports.next().map(|l| l.port));
                let has_port =
                    ctx.ctrl
                        .check_listener_port(ListenerProtocol::Https, listener.port, ports);
                let is_lost_to_limit = has_port.is_ok()
                    && (gw.metadata.over_limit.is_some() || state.reason == ROUTE_LIMIT_EXCEEDED);
                match is_lost_to_limit {
                    true => hold_hostname(&mut known, &key.namespace, host, state),
                    false => last.push(((key.clone(), listener.name.clone()), host)),
                }
                continue;
            }
            if !state.accepted || !is_https {
                continue;
            }
            if !known.add(&key.namespace, host, &state.clients.clients) {
                let message =
                    "An earlier listener with the same hostname verifies clients in another \
                               way or cannot be used, and Axle cannot tell their ports apart";
                ctx.issue(&listener_object(key, listener), message);
                state.reject("HostnameConflict", message);
                state.conflicted = true;
            }
        }
    }
    for (key, host) in last {
        if let Some(state) = listeners.get_mut(&key) {
            hold_hostname(&mut known, &key.0.namespace, host, state);
        }
    }
}

/// Let a listener that cannot be used keep its hostname, unless another one has it already.
fn hold_hostname(
    known: &mut ClientsByListener,
    namespace: &str,
    host: Option<String>,
    state: &mut ListenerState,
) {
    if known.has(namespace, &host) {
        return;
    }
    known.add(namespace, host, &HostClients::Refused);
    let message = format!(
        "{}. Nobody is served its hostname, as the clients could not be verified",
        state.message
    );
    state.clients.refuse(state.reason, message);
    state.accepted = true;
}

/// Whether nobody else may serve the hostname of a listener that cannot be used.
fn keeps_hostname(
    ctx: &TranslatorCtx<'_>,
    gw_key: &ResourceKey,
    gw: &Gateway,
    listener: &GatewayListener,
) -> bool {
    listener.is_https()
        && gw.client_validation(listener).is_some()
        && ctx.ctrl.allows_gateways_in(&gw_key.namespace)
}

/// Namespaces with Gateways of which it is not known what they protect.
fn namespaces_with_unknown_gateways<'a>(ctx: &TranslatorCtx<'a>) -> HashSet<&'a str> {
    let unkept = ctx.snapshot.incomplete.get(Gateway::PLURAL);
    let unkept = unkept.into_iter().flatten().map(String::as_str);
    let gateways = ctx.snapshot.gateways.iter();
    let unknown = gateways.filter(|(_, gw)| gw.is_unknown());
    unkept
        .chain(unknown.map(|(key, _)| key.namespace.as_str()))
        .collect()
}

fn listener_object(gateway: &ResourceKey, listener: &GatewayListener) -> String {
    let ResourceKey { namespace, name } = gateway;
    format!("Gateway {namespace}/{name} listener {}", listener.name)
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
        cert_error: None,
        certs: Vec::new(),
        clients: ListenerClients::default(),
        attached: 0,
    };
    let object = listener_object(gw_key, listener);

    if let Some(reason) = gw.metadata.over_limit {
        state.reject("Invalid", format!("Gateway {reason}"));
        return state;
    }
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
        let is_name = |host: &str| normalize_sni_host(host).is_some();
        match resolve_listener_certs(ctx, gw_key, listener, &object) {
            Ok(certs) if host.as_deref().is_none_or(is_name) => state.certs = certs,
            Ok(_) => state.cert_error = Some("There are no certificates for an IP address".into()),
            Err(reason) => state.cert_error = Some(reason),
        }
        state.clients = listener_clients(ctx, gw_key, gw, listener);
        let ListenerClients {
            ref_error, refused, ..
        } = &state.clients;
        for (_, message) in ref_error.iter().chain(refused) {
            ctx.issue(&object, message.clone());
        }
        if gw
            .spec
            .tls
            .as_ref()
            .is_some_and(|tls| tls.backend.is_some())
        {
            ctx.issue(&object, "spec.tls.backend is not supported");
        }
    }
    if let Some(reason) = namespaces_error(ctx, listener) {
        state.message = format!("The listener takes no routes: {reason}");
        ctx.issue(&object, state.message.clone());
    }
    let cert_names: usize = state.certs.iter().map(|c| c.dns_names.len()).sum();
    /// Of the TLS configuration for a hostname whose clients are verified.
    const VERIFYING_BYTES: usize = 8 * 1024;
    let is_verifying = matches!(state.clients.clients, HostClients::Verified(_));
    let cost = Cost {
        routes: 1 + cert_names / ROUTE_NAMES,
        bytes: if is_verifying { VERIFYING_BYTES } else { 0 },
        pairs: 0,
    };
    if let Err(message) = ctx.charge(&gw_key.namespace, cost) {
        ctx.issue(&object, message);
        state.reject(ROUTE_LIMIT_EXCEEDED, message);
    }
    state
}

/// Status reason of a Gateway outside of `--gateway-namespaces`.
const NAMESPACE_NOT_ALLOWED: &str = "NamespaceNotAllowed";
const NAMESPACE_NOT_ALLOWED_MESSAGE: &str =
    "Gateways in this namespace are not used, as it is not \
                                             one of --gateway-namespaces";

/// The certificates of a listener, or why the first one that cannot be used is not, as the listener never
/// presents some of them only.
fn resolve_listener_certs(
    ctx: &TranslatorCtx<'_>,
    gw_key: &ResourceKey,
    listener: &GatewayListener,
    object: &str,
) -> Result<Vec<Arc<TlsCert>>, String> {
    let refs = listener
        .tls
        .as_ref()
        .map_or(&[][..], |tls| &tls.certificate_refs);
    let mut certs = Vec::new();
    let mut error = refs
        .is_empty()
        .then(|| "The listener has no certificateRefs".to_string());
    for cert_ref in refs {
        let ref_group = cert_ref.group.as_deref().unwrap_or("");
        let ref_kind = cert_ref
            .kind
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Secret");
        if !is_core_group(ref_group) || ref_kind != "Secret" {
            error.get_or_insert_with(|| "Only a Secret can hold a certificate".into());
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
            true => tls_secret(ctx, target_ns, &cert_ref.name),
            false => Err("is in another namespace without a ReferenceGrant"),
        };
        match cert {
            Ok(cert) => certs.push(Arc::clone(cert)),
            Err(reason) => {
                let reason = format!("Secret {target_ns}/{} {reason}", cert_ref.name);
                ctx.issue(object, reason.clone());
                error.get_or_insert(reason);
            }
        }
    }
    error.map_or(Ok(certs), Err)
}

/// Decide which Gateway owns which hostname, in the order that [`HostOwners`] wants. Returns whether a
/// listener lost its hostname.
fn claim_hosts<'a>(
    ctx: &TranslatorCtx<'_>,
    gw_state: &mut GatewayTranslateState<'a>,
    names: &mut ListenerNames<'_>,
    acc: &mut TranslatorAcc<'a>,
    routes: &mut [StagedRoute<'a>],
    ingresses: &SelectedIngresses<'a>,
) -> bool {
    enum Claimant {
        Gateway(usize),
        Route(usize, usize),
        Ingress(usize),
    }
    let gateways = Rc::clone(&gw_state.gateways);
    let mut claimants = Vec::new();
    for (index, (_, gw)) in gateways.iter().enumerate() {
        let age = sort_meta_key(&gw.metadata);
        claimants.push((age, 0, age, Claimant::Gateway(index)));
    }
    for (index, route) in routes.iter().enumerate().filter(|(_, r)| r.is_valid()) {
        for (parent_index, parent) in route.parents.iter().enumerate() {
            let claimant = Claimant::Route(index, parent_index);
            claimants.push((
                route.identity.age.max(parent.age),
                1,
                route.identity.age,
                claimant,
            ));
        }
    }
    for (index, ing) in ingresses.usable.iter().enumerate() {
        claimants.push((ing.age, 2, ing.age, Claimant::Ingress(index)));
    }
    claimants.sort_by_key(|(since, kind, age, _)| (*since, *kind, *age));

    let mut has_conflict = false;
    for (.., claimant) in claimants {
        match claimant {
            Claimant::Gateway(index) => {
                let (key, gw) = &gateways[index];
                for listener in &gw.spec.listeners {
                    let state = gw_state
                        .listeners
                        .get_mut(&(key.clone(), listener.name.clone()));
                    let Some(state) = state.filter(|state| state.accepted) else {
                        continue;
                    };
                    let Ok(Some(host)) = listener_host(listener) else {
                        continue;
                    };
                    if let Err(owner) = acc.owners.claim_listener(key, &host) {
                        let message = format!(
                            "hostname {host} belongs to the older Gateway {}/{}",
                            owner.namespace, owner.name
                        );
                        ctx.issue(&listener_object(key, listener), message.clone());
                        state.reject("HostnameConflict", message);
                        state.conflicted = true;
                        names.remove(&key.namespace, &host, listener);
                        has_conflict = true;
                    }
                }
            }
            Claimant::Route(index, parent_index) => {
                let StagedRoute {
                    identity, parents, ..
                } = &mut routes[index];
                let parent = &mut parents[parent_index];
                let unnamed = parent.listeners.iter().filter(|l| l.own_host.is_none());
                for (protocol, host) in
                    unnamed.flat_map(|l| l.hosts.iter().map(|host| (l.protocol, host)))
                {
                    let host = host.as_deref();
                    let namespace = &parent.gateway.namespace;
                    if names.deciding(namespace, host).is_none()
                        && !acc.owners.claim_route_host(&RouteHost {
                            gateway: &parent.gateway,
                            namespace: identity.ns,
                            protocol,
                            host,
                        })
                    {
                        let lost = (protocol, host.map(str::to_string));
                        parent.lost_hosts.insert(lost);
                    }
                }
            }
            Claimant::Ingress(index) => {
                let ing = &ingresses.usable[index];
                for (host, _) in &ing.rules {
                    acc.owners.claim_ingress_host(ing.ns, host.as_deref());
                }
            }
        }
    }
    acc.owners.finish_claims();
    has_conflict
}

impl ParentCandidate<'_> {
    pub(super) fn namespace(&self) -> &str {
        &self.gateway.namespace
    }
}

pub(super) fn condition(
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
    let mut accepts_unverified = false;
    let mut listeners = Vec::new();
    // Those of a Gateway beyond a limit are not complete.
    let known = match gw.metadata.over_limit {
        Some(_) => &[][..],
        None => &gw.spec.listeners[..],
    };
    for listener in known {
        let Some(state) = gw_state
            .listeners
            .get(&(gw_key.clone(), listener.name.clone()))
        else {
            continue;
        };
        let ListenerClients {
            ref_error, refused, ..
        } = &state.clients;
        let refused = refused.as_ref().filter(|_| state.accepted);
        let is_accepted = state.accepted && refused.is_none();
        let (reason, message) = match refused {
            Some((reason, message)) => (*reason, message),
            None => (state.reason, &state.message),
        };
        let (supported_kinds, invalid_kinds) = if is_accepted {
            listener_supported_kinds(listener)
        } else {
            (Vec::new(), false)
        };
        let refs_ok = state.cert_error.is_none() && !invalid_kinds && ref_error.is_none();
        let (refs_reason, refs_message) = if let Some((reason, message)) = ref_error {
            (*reason, message.as_str())
        } else if invalid_kinds {
            (
                "InvalidRouteKinds",
                "One or more allowedRoutes.kinds are unsupported",
            )
        } else if let Some(reason) = &state.cert_error {
            ("InvalidCertificateRef", reason.as_str())
        } else {
            ("ResolvedRefs", "All listener refs resolved")
        };
        // Valid kinds are served even if others next to them are not supported.
        let programmed = state.is_usable()
            && !supported_kinds.is_empty()
            && namespaces_error(ctx, listener).is_none();
        accepted_count += usize::from(is_accepted);
        programmed_count += usize::from(programmed);
        accepts_unverified |= is_accepted
            && matches!(&state.clients.clients, HostClients::Verified(v) if !v.is_required);
        let supported_kinds: Vec<serde_json::Value> = supported_kinds
            .into_iter()
            .map(|k| serde_json::json!({ "group": "gateway.networking.k8s.io", "kind": k }))
            .collect();
        listeners.push(serde_json::json!({
            "name": listener.name,
            "supportedKinds": supported_kinds,
            "attachedRoutes": state.attached,
            "conditions": [
                condition("Accepted", is_accepted, gen, reason, message),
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

    let mut conditions = vec![
        condition(
            "Accepted",
            accepted,
            gen,
            accepted_reason,
            &accepted_message,
        ),
        condition(
            "Programmed",
            gw_programmed,
            gen,
            if gw_programmed {
                "Programmed"
            } else {
                "Invalid"
            },
            if gw_programmed {
                "Gateway programmed in Axle"
            } else {
                "No listeners could be programmed in Axle"
            },
        ),
    ];
    if accepts_unverified {
        let message = "Clients without a valid certificate are served as well";
        let kind = "InsecureFrontendValidationMode";
        conditions.push(condition(kind, true, gen, "ConfigurationChanged", message));
    }
    let enc_ns = percent_encode_component(&gw_key.namespace);
    let enc_name = percent_encode_component(&gw_key.name);
    acc.status_patches.push(StatusPatch::new(
        format!(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/gateways/{enc_name}/status"
        ),
        &gw.metadata.uid,
        &serde_json::json!({
            "status": {
                "addresses": addresses,
                "conditions": conditions,
                "listeners": listeners
            }
        }),
    ));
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

    /// The Gateways of ours that a route refers to, with the listeners that would take it, and what it
    /// takes to compare their hostnames. If the namespace has no room for this, there are no listeners.
    pub(super) fn candidates(
        &self,
        ctx: &TranslatorCtx<'_>,
        names: &ListenerNames<'_>,
        route: &RouteIdentity<'_>,
        parent_refs: &'a [ParentReference],
    ) -> (Vec<ParentCandidate<'a>>, Result<(), &'static str>) {
        let parents = parent_refs.iter().filter_map(|parent_ref| {
            let (gateway, gw) = self.parent(parent_ref, route.ns)?;
            let candidate = ParentCandidate {
                gateway: gateway.clone(),
                age: sort_meta_key(&gw.metadata),
                parent_ref,
                listeners: Vec::new(),
                reason: ROUTE_LIMIT_EXCEEDED,
                lost_hosts: HashSet::new(),
            };
            Some((candidate, gw))
        });
        let parents: Vec<_> = parents.collect();
        let mut listeners = 0;
        for (parent, gw) in &parents {
            let selected = self.selected_listeners(parent.parent_ref, &parent.gateway, gw);
            for (listener, _) in selected {
                listeners += 1 + names.related(&parent.gateway.namespace, listener);
            }
        }
        let mut charged = ctx.charge(
            route.ns,
            Cost {
                pairs: listeners * route.hostnames.len().max(1),
                ..Cost::default()
            },
        );
        let add_listeners = |(mut parent, gw): (ParentCandidate<'a>, &'a Gateway)| {
            if charged.is_ok() {
                self.add_listeners(ctx, route, &mut parent, gw);
                // Kept until all routes were read.
                let hosts = parent.listeners.iter().flat_map(|l| &l.hosts);
                let bytes = hosts.flatten().map(|host| text_bytes(host)).sum();
                charged = ctx.charge(route.ns, Cost::bytes(bytes));
                if charged.is_err() {
                    parent.listeners = Vec::new();
                    parent.reason = ROUTE_LIMIT_EXCEEDED;
                }
            }
            parent
        };
        let parents = parents.into_iter().map(add_listeners).collect();
        (parents, charged)
    }

    /// The accepted listeners that a `parentRef` is for.
    fn selected_listeners<'b>(
        &'b self,
        parent_ref: &'b ParentReference,
        gw_key: &'b ResourceKey,
        gw: &'a Gateway,
    ) -> impl Iterator<Item = (&'a GatewayListener, &'b ListenerState)> {
        let section = parent_ref.section_name.as_deref().filter(|s| !s.is_empty());
        let selected = gw.spec.listeners.iter().filter(move |listener| {
            section.is_none_or(|name| listener.name == name)
                && parent_ref.port.is_none_or(|port| listener.port == port)
        });
        selected.filter_map(|listener| {
            let state = &self.listeners[&(gw_key.clone(), listener.name.clone())];
            state.accepted.then_some((listener, state))
        })
    }

    fn add_listeners(
        &self,
        ctx: &TranslatorCtx<'_>,
        route: &RouteIdentity<'_>,
        candidate: &mut ParentCandidate<'a>,
        gw: &'a Gateway,
    ) {
        let gw_key = candidate.gateway.clone();
        candidate.reason = "NoMatchingParent";
        for (listener, state) in self.selected_listeners(candidate.parent_ref, &gw_key, gw) {
            // Fail closed on listeners without a usable certificate, so that routes are never served
            // under an unrelated one, and on those that cannot verify clients.
            let is_usable = state.is_usable();
            let (Some(protocol), Ok(own_host)) =
                (listener_protocol(listener), listener_host(listener))
            else {
                continue;
            };
            if !listener_allows_route_ns(ctx, listener, &gw_key.namespace, route.ns)
                || !listener_allows_route_kind(listener, route.meta.kind)
            {
                candidate.reason = "NotAllowedByListeners";
                continue;
            }
            let hosts = intersect_hostnames(own_host.as_deref(), route.hostnames).into_hosts();
            if is_usable && candidate.reason == "NoMatchingParent" {
                candidate.reason = "NoMatchingListenerHostname";
            }
            if !hosts.is_empty() {
                candidate.listeners.push(ListenerCandidate {
                    name: listener.name.clone(),
                    protocol,
                    own_host,
                    hosts,
                    is_usable,
                });
            }
        }
    }
}

/// Serve a route for those of its hostnames that belong to its listeners.
fn attach_route<'a>(
    ctx: &TranslatorCtx<'_>,
    gw_state: &mut GatewayTranslateState<'_>,
    names: &ListenerNames<'_>,
    acc: &mut TranslatorAcc<'a>,
    route: StagedRoute<'a>,
) {
    let StagedRoute {
        identity,
        parents,
        rules,
    } = route;
    let is_valid = rules.rule_validation_error.is_none();
    // One beyond its own cap can be in a namespace without room as well.
    let limit = identity.over_limit.or(rules.exceeded);
    let mut parent_statuses: Vec<serde_json::Value> = Vec::new();
    let mut attached: BTreeSet<ListenerKey> = BTreeSet::new();
    let mut hosts: [BTreeSet<Option<String>>; 2] = Default::default();

    let mut unreported = MAX_ISSUES_PER_OBJECT;
    for parent in &parents {
        let namespace = &parent.gateway.namespace;
        let (mut accepted, mut is_excluded) = (false, false);
        let mut served: BTreeSet<(bool, Option<String>)> = BTreeSet::new();
        // With the cause.
        let mut lost: BTreeMap<(bool, Option<String>), String> = BTreeMap::new();
        let gw = gw_state.by_key[&parent.gateway];
        for (listener, _) in gw_state.selected_listeners(parent.parent_ref, &parent.gateway, gw) {
            // One more than can be told, as nothing limits what a route asks for in vain.
            if lost.len() > unreported || rules.exceeded.is_some() {
                break;
            }
            let cause = exclusion_cause(ctx, namespace, &parent.gateway.name, listener, &identity);
            let (Some(cause), Some(protocol), Ok(own_host)) =
                (cause, listener_protocol(listener), listener_host(listener))
            else {
                continue;
            };
            let is_https = protocol == ListenerProtocol::Https;
            for host in intersect_hostnames(own_host.as_deref(), identity.hostnames).into_hosts() {
                is_excluded = true;
                lost.insert((is_https, host), cause.clone());
            }
        }
        for listener in parent.listeners.iter().filter(|l| l.is_usable) {
            let is_https = listener.protocol == ListenerProtocol::Https;
            if !is_valid {
                accepted = true;
                continue;
            }
            let max = (unreported + 1).saturating_sub(lost.len()).max(1);
            let excluded = names.excluded_hosts(ctx, namespace, listener, &identity, max);
            is_excluded |= !excluded.is_empty();
            lost.extend(
                excluded
                    .into_iter()
                    .map(|(host, cause)| ((is_https, host), cause)),
            );
            let key = (parent.gateway.clone(), listener.name.clone());
            // Clients of a hostname that belongs to an Ingress are not verified.
            let verifies_clients =
                is_https && gw_state.listeners[&key].clients.clients != HostClients::Any;
            for host in &listener.hosts {
                let cause = || match (
                    names.deciding(namespace, host.as_deref()),
                    acc.owners.owner(host.as_deref()),
                ) {
                    (Some(name), _) if listener.own_host.as_ref() != Some(&name) => {
                        format!("the listener with the hostname {name} answers for it")
                    }
                    (_, Some(owner)) if owner.namespace != *namespace => {
                        format!("it belongs to Gateway {}/{}", owner.namespace, owner.name)
                    }
                    (_, None) if verifies_clients => {
                        "it belongs to an older Ingress, whose clients are not verified".to_string()
                    }
                    _ => "it belongs to an older Ingress in another namespace".to_string(),
                };
                lost.entry((is_https, host.clone())).or_insert_with(cause);
            }
            if !gw_state.listeners[&key].accepted {
                continue;
            }
            let mut usable = names.hosts_for(ctx, namespace, listener, &identity);
            usable.retain(|host| {
                acc.owners
                    .allows_route(namespace, identity.ns, host.as_deref())
                    && (!verifies_clients || acc.owners.owner(host.as_deref()).is_some())
                    && !parent
                        .lost_hosts
                        .contains(&(listener.protocol, host.clone()))
            });
            if usable.is_empty() {
                continue;
            }
            accepted = true;
            for service in &rules.services {
                ctx.backend_policies.add_use(service, &parent.gateway);
            }
            for host in &usable {
                acc.owners
                    .add_user(listener.protocol, host.as_deref(), identity.ns);
            }
            served.extend(usable.iter().map(|host| (is_https, host.clone())));
            hosts[usize::from(is_https)].extend(usable);
            attached.insert(key);
        }
        lost.retain(|host, _| !served.contains(host));
        let lost = report_lost_hosts(ctx, &identity, &lost, &mut unreported);

        let reason = match accepted {
            true => "Accepted",
            false if is_excluded => "NotAllowedByListeners",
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
        let message = match (accepted, lost.is_empty()) {
            (false, _) if reason == ROUTE_LIMIT_EXCEEDED => {
                format!("Route {}", limit.unwrap_or("does not fit into a limit"))
            }
            (true, true) => identity.meta.accepted_msg.to_string(),
            (true, false) => format!("{}, but {lost}", identity.meta.accepted_msg),
            (false, true) => identity.meta.rejected_msg.to_string(),
            (false, false) => format!("{}: {lost}", identity.meta.rejected_msg),
        };
        parent_statuses.push(serde_json::json!({
            "parentRef": parent_ref_json,
            "controllerName": ctx.ctrl.controller_name,
            "conditions": [condition("Accepted", accepted, identity.generation, reason, &message)]
        }));
    }

    // Routes that are not accepted do not count.
    for key in attached.iter().filter(|_| rules.all_failed.is_none()) {
        if let Some(state) = gw_state.listeners.get_mut(key) {
            state.attached += 1;
        }
    }
    let [http, https] = hosts;
    let object: Rc<str> = identity.object().into();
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
                acc.matches.push(StagedMatch {
                    age: identity.age,
                    object: Rc::clone(&object),
                    is_default: false,
                    endpoint,
                });
            }
        }
    }
    emit_route_status(ctx, acc, &identity, &rules, parent_statuses);
}

/// Tell which hostnames a route does not get, and return it for the status as well. `left` is how many
/// can still be told, as a route can have many of them for each of its Gateways.
fn report_lost_hosts(
    ctx: &TranslatorCtx<'_>,
    route: &RouteIdentity<'_>,
    lost: &BTreeMap<(bool, Option<String>), String>,
    left: &mut usize,
) -> String {
    /// There can be thousands of routes, and names of 253 bytes each.
    const MAX_BYTES: usize = 1024;
    let object = route.object();
    let mut told = String::new();
    for ((is_https, host), cause) in lost {
        if *left == 0 || told.len() > MAX_BYTES {
            *left = 0;
            told.push_str("not used for other hostnames; ");
            break;
        }
        *left -= 1;
        let protocol = if *is_https { "HTTPS" } else { "HTTP" };
        let host = host.as_deref().unwrap_or("(any)");
        let lost = format!("not used for {host} over {protocol}: {cause}");
        told.push_str(&lost);
        told.push_str("; ");
        ctx.issue(&object, lost);
    }
    told.truncate(told.trim_end_matches("; ").len());
    told
}

pub(super) fn emit_detached_route_status_cleanup(
    route: &RouteIdentity<'_>,
    controller_name: &str,
    status_patches: &mut Vec<StatusPatch>,
) {
    let RouteIdentity {
        meta,
        ns: route_ns,
        name: route_name,
        uid,
        existing_parents,
        ..
    } = *route;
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
    status_patches.push(StatusPatch::new(
        format!(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/{}/{enc_name}/status",
            meta.plural
        ),
        uid,
        &serde_json::json!({
            "status": {
                "parents": remaining
            }
        }),
    ));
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
        exceeded,
        ref failed_rules,
        all_failed,
        ..
    } = *rules;
    if let Some(reason) = over_limit {
        ctx.issue(&route.object(), reason);
    }
    let invalid_message = match over_limit.or(exceeded) {
        Some(reason) => format!("Route {reason}"),
        None => meta.invalid_rules_msg.to_string(),
    };

    // Attach ResolvedRefs (and update Accepted only if it was previously True,
    // preserving earlier parent rejection reasons like NotAllowedByListeners).
    for ps in &mut parent_statuses {
        if let Some(conds) = ps.get_mut("conditions").and_then(|c| c.as_array_mut()) {
            if let Some(err_reason) = rule_validation_error.or(all_failed) {
                if let Some(accepted) = conds.iter_mut().find(|c| c["type"] == "Accepted") {
                    if accepted["status"] == "True" {
                        accepted["status"] = serde_json::json!("False");
                        accepted["reason"] = serde_json::json!(err_reason);
                        accepted["message"] = serde_json::json!(invalid_message);
                    }
                }
            }
            let is_accepted = conds
                .iter()
                .any(|c| c["type"] == "Accepted" && c["status"] == "True");
            if is_accepted && !failed_rules.is_empty() {
                conds.push(condition(
                    "PartiallyInvalid",
                    true,
                    route_gen,
                    "UnsupportedValue",
                    &dropped_rules(failed_rules.keys()),
                ));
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
        acc.status_patches.push(StatusPatch::new(
            format!(
                "/apis/gateway.networking.k8s.io/v1/namespaces/{enc_ns}/{}/{enc_name}/status",
                meta.plural
            ),
            route.uid,
            &serde_json::json!({
                "status": {
                    "parents": merged_parents
                }
            }),
        ));
    }
}

/// Starts as the Gateway API defines it.
fn dropped_rules<'a>(numbers: impl Iterator<Item = &'a usize>) -> String {
    const MAX_NAMED: usize = 20;
    let numbers: Vec<String> = numbers.take(MAX_NAMED).map(usize::to_string).collect();
    format!(
        "Dropped Rule(s) {} (counted from 1) with filters that cannot be used. Their requests get a 500",
        numbers.join(", ")
    )
}

fn allowed_namespaces(listener: &GatewayListener) -> (&str, Option<&LabelSelector>) {
    let allowed = listener.allowed_routes.as_ref();
    let namespaces = allowed.and_then(|allowed| allowed.namespaces.as_ref());
    let from = namespaces.and_then(|ns| ns.from.as_deref());
    let selector = namespaces.and_then(|ns| ns.selector.as_ref());
    (from.filter(|s| !s.is_empty()).unwrap_or("Same"), selector)
}

/// Which namespaces a listener selects, worked out once for each of them, as many routes can ask.
pub(super) struct SelectedNamespaces {
    /// Why it cannot be told, in which case the listener takes no routes.
    error: Option<String>,
    known: RefCell<HashMap<String, bool>>,
}

impl SelectedNamespaces {
    fn of(ctx: &TranslatorCtx<'_>, listener: &GatewayListener) -> Rc<Self> {
        let mut selected = ctx.selected.borrow_mut();
        let selected = selected.entry(std::ptr::from_ref(listener));
        let selected = selected.or_insert_with(|| {
            Rc::new(Self {
                error: Self::error(ctx, listener),
                known: RefCell::default(),
            })
        });
        Rc::clone(selected)
    }

    fn error(ctx: &TranslatorCtx<'_>, listener: &GatewayListener) -> Option<String> {
        let Some(selector) = allowed_namespaces(listener).1 else {
            return Some("allowedRoutes.namespaces has no selector, or one beyond a limit".into());
        };
        if ctx.snapshot.unreadable.contains(Namespace::PLURAL) {
            let reason = "allowedRoutes.namespaces.selector needs the labels of namespaces, which \
                          Axle has no permission to list and watch";
            return Some(reason.into());
        }
        let reason = selector.error()?;
        Some(format!("allowedRoutes.namespaces.selector has an {reason}"))
    }

    fn contains(
        &self,
        ctx: &TranslatorCtx<'_>,
        listener: &GatewayListener,
        namespace: &str,
    ) -> bool {
        if let Some(is_selected) = self.known.borrow().get(namespace) {
            return *is_selected;
        }
        let object = ctx
            .snapshot
            .namespaces
            .get(&ResourceKey::new("", namespace));
        let labels = object.map(|object| &object.metadata);
        // Nothing can be told about one with too many labels.
        let labels = labels.filter(|meta| meta.over_limit.is_none() && self.error.is_none());
        let selector = allowed_namespaces(listener).1;
        let is_selected = labels.zip(selector);
        let is_selected =
            is_selected.is_some_and(|(meta, selector)| selector.matches(&meta.labels));
        let mut known = self.known.borrow_mut();
        known.insert(namespace.to_string(), is_selected);
        is_selected
    }
}

/// Why it cannot be told which namespaces a listener allows, in which case it takes no routes at all.
fn namespaces_error(ctx: &TranslatorCtx<'_>, listener: &GatewayListener) -> Option<String> {
    match allowed_namespaces(listener).0 {
        "All" | "Same" | "None" => None,
        "Selector" => SelectedNamespaces::of(ctx, listener).error.clone(),
        from => Some(format!(
            "allowedRoutes.namespaces.from {from:?} is not supported"
        )),
    }
}

fn listener_allows_route_ns(
    ctx: &TranslatorCtx<'_>,
    listener: &GatewayListener,
    gw_ns: &str,
    route_ns: &str,
) -> bool {
    match allowed_namespaces(listener).0 {
        "All" => true,
        "Same" => gw_ns == route_ns,
        "Selector" => SelectedNamespaces::of(ctx, listener).contains(ctx, listener, route_ns),
        _ => false,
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
