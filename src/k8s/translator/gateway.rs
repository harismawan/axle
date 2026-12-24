use super::endpoints::tls_secret;
use super::routes::{
    claim_route_keys, sorted_grpc_routes, sorted_http_routes, translate_grpc_routes,
    translate_http_routes, RouteKeySpec, RouteKindMeta, GRPC_ROUTE_META, HTTP_ROUTE_META,
};
use super::*;
use crate::k8s::types::{GatewayListener, HttpRouteStatus, ObjectMeta};

type ListenerKey = (ResourceKey, String);

pub(super) struct GatewayRouteAttachment {
    pub(super) matched_any_owned_parent: bool,
    pub(super) parent_statuses: Vec<serde_json::Value>,
    pub(super) attached_listeners: Vec<ListenerKey>,
    /// Hosts to serve per protocol. A route without hostnames on a listener without one adds an entry
    /// with no hosts.
    pub(super) protocol_scopes: Vec<(ListenerProtocol, Vec<String>)>,
}

/// What became of a listener, as its status tells it.
pub(super) struct ListenerState {
    accepted: bool,
    reason: &'static str,
    message: String,
    conflicted: bool,
    refs_ok: bool,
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
        }
    }

    pub(super) fn object(&self) -> String {
        format!("{} {}/{}", self.meta.kind, self.ns, self.name)
    }
}

pub(super) struct RouteCommitOutcome {
    pub(super) attachment: GatewayRouteAttachment,
    pub(super) rule_validation_error: Option<&'static str>,
    pub(super) all_refs_resolved: bool,
    pub(super) ref_error_reason: &'static str,
    pub(super) staged_endpoints: Vec<EndpointConfig>,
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

pub(super) fn translate_gateway_api(ctx: &TranslatorCtx<'_>, acc: &mut TranslatorAcc) {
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
            let state = check_listener(ctx, acc, key, gw, listener);
            listeners.insert((key.clone(), listener.name.clone()), state);
        }
    }

    let mut gw_state = GatewayTranslateState {
        by_key: gateways.iter().cloned().collect(),
        gateways,
        listeners,
    };
    claim_route_hosts(ctx, &gw_state, acc);

    translate_http_routes(ctx, &mut gw_state, acc);
    translate_grpc_routes(ctx, &mut gw_state, acc);

    for (key, gw) in &gw_state.gateways {
        emit_gateway_status(ctx, &gw_state, acc, key, gw);
    }
}

/// Validate a listener, let it claim its hostname, and load its certificates.
fn check_listener(
    ctx: &TranslatorCtx<'_>,
    acc: &mut TranslatorAcc,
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
        attached: 0,
    };
    let object = format!(
        "Gateway {}/{} listener {}",
        gw_key.namespace, gw_key.name, listener.name
    );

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
        acc.issue(&object, message.clone());
        state.reject("PortUnavailable", message);
        return state;
    }
    if !ctx.charge(&gw_key.namespace, 1) {
        let message = "does not fit into --max-namespace-routes of its namespace";
        acc.issue(&object, message);
        state.reject("RouteLimitExceeded", message);
        return state;
    }
    if let Some(host) = &host {
        if let Err(owner) = acc.owners.claim_listener(gw_key, host, protocol) {
            let message = format!(
                "hostname {host} belongs to the older Gateway {}/{}",
                owner.namespace, owner.name
            );
            acc.issue(&object, message.clone());
            state.reject("HostnameConflict", message);
            state.conflicted = true;
            return state;
        }
    }

    if is_https {
        let certs = resolve_listener_certs(ctx, acc, gw_key, listener, &object);
        let sni_host = host.as_deref().map(normalize_sni_host);
        match (certs, sni_host) {
            (Some(certs), None) => {
                for cert in certs {
                    acc.add_unnamed_cert(cert, CertSource::Gateway(gw_key.clone()));
                }
            }
            (Some(certs), Some(Some(host))) => {
                for cert in certs {
                    acc.add_cert(cert, vec![host.clone()]);
                }
            }
            _ => state.refs_ok = false,
        }
    }
    state
}

/// The certificates of a listener, or `None` if any of them cannot be used, so that the listener
/// never presents some of them only.
fn resolve_listener_certs<'a>(
    ctx: &TranslatorCtx<'a>,
    acc: &mut TranslatorAcc,
    gw_key: &ResourceKey,
    listener: &GatewayListener,
    object: &str,
) -> Option<Vec<&'a Arc<TlsCert>>> {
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
            Ok(cert) => certs.push(cert),
            Err(reason) => {
                acc.issue(
                    object,
                    format!("Secret {target_ns}/{} {reason}", cert_ref.name),
                );
                all_ok = false;
            }
        }
    }
    all_ok.then_some(certs)
}

/// Let the routes on listeners without hostname claim theirs, those of the oldest Gateway first.
fn claim_route_hosts(
    ctx: &TranslatorCtx<'_>,
    gw_state: &GatewayTranslateState<'_>,
    acc: &mut TranslatorAcc,
) {
    let http = sorted_http_routes(ctx);
    let grpc = sorted_grpc_routes(ctx);
    let routes = http
        .iter()
        .map(|r| {
            let spec = &r.spec;
            (
                &HTTP_ROUTE_META,
                &r.metadata,
                &spec.parent_refs,
                &spec.hostnames,
            )
        })
        .chain(grpc.iter().map(|r| {
            let spec = &r.spec;
            (
                &GRPC_ROUTE_META,
                &r.metadata,
                &spec.parent_refs,
                &spec.hostnames,
            )
        }));

    let mut hosts_by_gateway: HashMap<&ResourceKey, BTreeSet<(bool, Option<String>)>> =
        HashMap::new();
    for (kind, meta, parent_refs, hostnames) in routes {
        if meta.over_limit.is_some() {
            continue;
        }
        let route_ns = meta.namespace.as_deref().unwrap_or("default");
        for parent_ref in parent_refs {
            let Some((gw_key, gw)) = gw_state.parent(parent_ref, route_ns) else {
                continue;
            };
            for listener in gw_state.matching_listeners(gw_key, gw, parent_ref) {
                let Some(protocol) = listener_protocol(listener) else {
                    continue;
                };
                if !matches!(listener_host(listener), Ok(None))
                    || !listener_allows_route_ns(listener, &gw_key.namespace, route_ns)
                    || !listener_allows_route_kind(listener, kind.kind)
                {
                    continue;
                }
                let is_https = protocol == ListenerProtocol::Https;
                let hosts = hosts_by_gateway.entry(gw_key).or_default();
                for host in intersect_hostnames(None, hostnames).into_hosts() {
                    if acc
                        .owners
                        .belongs_to_listener(gw_key, None, host.as_deref(), protocol)
                    {
                        hosts.insert((is_https, host));
                    }
                }
            }
        }
    }
    for (gw_key, _) in &gw_state.gateways {
        for (is_https, host) in hosts_by_gateway.remove(gw_key).into_iter().flatten() {
            let protocol = match is_https {
                true => ListenerProtocol::Https,
                false => ListenerProtocol::Http,
            };
            acc.owners
                .claim_route_host(gw_key, host.as_deref(), protocol);
        }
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
        let programmed = state.accepted && refs_ok;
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
        acc.issue(
            &format!("Gateway {}/{}", gw_key.namespace, gw_key.name),
            reason,
        );
        (false, "Invalid", format!("Gateway {reason}"))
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

    /// Accepted listeners that a `parentRef` selects.
    fn matching_listeners<'s>(
        &'s self,
        gw_key: &'s ResourceKey,
        gw: &'s Gateway,
        parent_ref: &'s ParentReference,
    ) -> impl Iterator<Item = &'s GatewayListener> {
        let section = parent_ref.section_name.as_deref().filter(|s| !s.is_empty());
        gw.spec.listeners.iter().filter(move |listener| {
            section.is_none_or(|name| listener.name == name)
                && parent_ref.port.is_none_or(|port| listener.port == port)
                && self
                    .listeners
                    .get(&(gw_key.clone(), listener.name.clone()))
                    .is_some_and(|state| state.accepted)
        })
    }
}

pub(super) fn attach_route_to_gateways(
    route: &RouteIdentity<'_>,
    parent_refs: &[ParentReference],
    route_hostnames: &[String],
    gw_state: &GatewayTranslateState<'_>,
    owners: &HostOwners,
    controller_name: &str,
) -> GatewayRouteAttachment {
    let mut matched_any_owned_parent = false;
    let mut parent_statuses: Vec<serde_json::Value> = Vec::new();
    let mut attached_listeners: Vec<ListenerKey> = Vec::new();
    let mut hosts: [BTreeSet<Option<String>>; 2] = Default::default();

    for parent_ref in parent_refs {
        let Some((gw_key, gw)) = gw_state.parent(parent_ref, route.ns) else {
            continue;
        };
        matched_any_owned_parent = true;

        let mut accepted = false;
        let mut reason = "NoMatchingParent";
        for listener in gw_state.matching_listeners(gw_key, gw, parent_ref) {
            let key = (gw_key.clone(), listener.name.clone());
            // Fail closed on listeners without a usable certificate, so that routes are never served
            // under an unrelated one.
            if !gw_state.listeners[&key].refs_ok {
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
                reason = "NotAllowedByListeners";
                continue;
            }

            // Requests for the other hostnames belong to a more specific listener or another Gateway.
            let usable: Vec<Option<String>> =
                intersect_hostnames(listener.hostname.as_deref(), route_hostnames)
                    .into_hosts()
                    .into_iter()
                    .filter(|host| {
                        let host = host.as_deref();
                        owners.belongs_to_listener(gw_key, own_host.as_deref(), host, protocol)
                            && (own_host.is_some() || owners.owns_route_host(gw_key, host))
                    })
                    .collect();
            if usable.is_empty() {
                if reason == "NoMatchingParent" {
                    reason = "NoMatchingListenerHostname";
                }
                continue;
            }
            accepted = true;
            hosts[usize::from(protocol == ListenerProtocol::Https)].extend(usable);
            attached_listeners.push(key);
        }
        if accepted {
            reason = "Accepted";
        }

        let mut parent_ref_json = serde_json::json!({
            "group": "gateway.networking.k8s.io",
            "kind": "Gateway",
            "namespace": gw_key.namespace,
            "name": parent_ref.name,
        });
        if let Some(sec) = parent_ref.section_name.as_deref().filter(|s| !s.is_empty()) {
            parent_ref_json["sectionName"] = serde_json::json!(sec);
        }
        if let Some(port) = parent_ref.port {
            parent_ref_json["port"] = serde_json::json!(port);
        }
        let message = if accepted {
            route.meta.accepted_msg
        } else {
            route.meta.rejected_msg
        };
        parent_statuses.push(serde_json::json!({
            "parentRef": parent_ref_json,
            "controllerName": controller_name,
            "conditions": [condition("Accepted", accepted, route.generation, reason, message)]
        }));
    }

    let mut protocol_scopes: Vec<(ListenerProtocol, Vec<String>)> = Vec::new();
    let [http, https] = hosts;
    for (protocol, hosts) in [
        (ListenerProtocol::Http, http),
        (ListenerProtocol::Https, https),
    ] {
        if hosts.contains(&None) {
            protocol_scopes.push((protocol, Vec::new()));
        }
        let named: Vec<String> = hosts.into_iter().flatten().collect();
        if !named.is_empty() {
            protocol_scopes.push((protocol, named));
        }
    }

    GatewayRouteAttachment {
        matched_any_owned_parent,
        parent_statuses,
        attached_listeners,
        protocol_scopes,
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

pub(super) fn commit_route_and_emit_status(
    ctx: &TranslatorCtx<'_>,
    gw_state: &mut GatewayTranslateState<'_>,
    acc: &mut TranslatorAcc,
    route: &RouteIdentity<'_>,
    outcome: RouteCommitOutcome,
) {
    let RouteIdentity {
        meta,
        ns: route_ns,
        name: route_name,
        generation: route_gen,
        existing_parents,
        over_limit,
    } = *route;
    let RouteCommitOutcome {
        mut attachment,
        rule_validation_error,
        all_refs_resolved,
        ref_error_reason,
        staged_endpoints,
    } = outcome;
    // Atomic commit: only install endpoints and count attachedRoutes when ALL rules passed validation.
    if rule_validation_error.is_none() {
        let unique_listeners: std::collections::BTreeSet<_> =
            attachment.attached_listeners.into_iter().collect();
        for key in unique_listeners {
            if let Some(state) = gw_state.listeners.get_mut(&key) {
                state.attached += 1;
            }
        }
        for (_, hosts) in &attachment.protocol_scopes {
            if hosts.is_empty() {
                acc.owners.add_route_namespace(None, route_ns);
            }
            for host in hosts {
                acc.owners.add_route_namespace(Some(host), route_ns);
            }
        }
        for mut ep in staged_endpoints {
            if !claim_route_keys(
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
            ) {
                warn!(
                    route_kind = meta.kind,
                    route = %format!("{route_ns}/{route_name}"),
                    protocol = ?ep.listener_protocol,
                    method = %ep.method,
                    path = %ep.path,
                    "duplicate route conflicted with higher-precedence route; skipping"
                );
                continue;
            }
            acc.endpoints.push(ep);
        }
    }

    if let Some(reason) = over_limit {
        acc.issue(&route.object(), reason);
    }
    let invalid_message = match over_limit {
        Some(reason) => format!("Route {reason}"),
        None => meta.invalid_rules_msg.to_string(),
    };

    // Attach ResolvedRefs (and update Accepted only if it was previously True,
    // preserving earlier parent rejection reasons like NotAllowedByListeners).
    for ps in &mut attachment.parent_statuses {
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

    if !route_name.is_empty() && !attachment.parent_statuses.is_empty() {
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
        merged_parents.extend(attachment.parent_statuses);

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
