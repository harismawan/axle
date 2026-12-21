use super::endpoints::extract_tls_secret;
use super::routes::{
    claim_route_keys, translate_grpc_routes, translate_http_routes, RouteKeySpec, RouteKindMeta,
};
use super::*;

pub(super) struct GatewayRouteAttachment {
    pub(super) matched_any_owned_parent: bool,
    pub(super) parent_statuses: Vec<serde_json::Value>,
    pub(super) attached_listeners: Vec<(ResourceKey, String)>,
    pub(super) protocol_scopes: Vec<(ListenerProtocol, Vec<String>)>,
}

pub(super) struct GatewayTranslateState<'a> {
    pub(super) owned_gateways_list: Vec<(ResourceKey, &'a Gateway)>,
    pub(super) owned_gateways_map: HashMap<ResourceKey, &'a Gateway>,
    pub(super) listener_accepted: HashMap<(ResourceKey, String), (bool, &'static str)>,
    pub(super) listener_refs_ok: HashMap<(ResourceKey, String), bool>,
    pub(super) listener_attached: HashMap<(ResourceKey, String), usize>,
}

pub(super) struct RouteIdentity<'a> {
    pub(super) meta: &'a RouteKindMeta,
    pub(super) ns: &'a str,
    pub(super) name: &'a str,
    pub(super) generation: i64,
    pub(super) existing_parents: Option<&'a [serde_json::Value]>,
}

pub(super) struct RouteCommitOutcome {
    pub(super) attachment: GatewayRouteAttachment,
    pub(super) rule_validation_error: Option<&'static str>,
    pub(super) all_refs_resolved: bool,
    pub(super) ref_error_reason: &'static str,
    pub(super) staged_endpoints: Vec<EndpointConfig>,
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
    let mut owned_gateways_list: Vec<(ResourceKey, &Gateway)> = ctx
        .snapshot
        .gateways
        .values()
        .filter(|gw| {
            if !owned_classes.contains(&gw.spec.gateway_class_name) {
                return false;
            }
            if let Some(ns_filter) = &ctx.ctrl.namespace {
                gw.metadata.namespace.as_deref() == Some(ns_filter.as_str())
            } else {
                true
            }
        })
        .map(|gw| (ResourceKey::from_meta(&gw.metadata), gw))
        .collect();
    owned_gateways_list
        .sort_by(|(_, a), (_, b)| sort_meta_key(&a.metadata).cmp(&sort_meta_key(&b.metadata)));

    let owned_gateways_map: HashMap<ResourceKey, &Gateway> = owned_gateways_list
        .iter()
        .map(|(k, gw)| (k.clone(), *gw))
        .collect();

    // Track listener status (`accepted`, `accepted_reason`, `resolved_refs`, `attached_routes`)
    let mut gw_listener_accepted: HashMap<(ResourceKey, String), (bool, &'static str)> =
        HashMap::new();
    let mut gw_listener_refs_ok: HashMap<(ResourceKey, String), bool> = HashMap::new();
    let gw_listener_attached: HashMap<(ResourceKey, String), usize> = HashMap::new();

    // Validate listeners & load TLS certificates (enforcing ReferenceGrant!)
    for (gw_key, gw) in &owned_gateways_list {
        for listener in &gw.spec.listeners {
            let mut accepted = true;
            let mut accept_reason = "Accepted";
            let mut refs_ok = true;

            let is_http = listener.protocol.eq_ignore_ascii_case("HTTP");
            let is_https = listener.protocol.eq_ignore_ascii_case("HTTPS");
            if !is_http && !is_https {
                accepted = false;
                accept_reason = "UnsupportedProtocol";
            }

            if is_https {
                if let Some(tls) = &listener.tls {
                    if let Some(mode) = tls.mode.as_deref() {
                        if !mode.eq_ignore_ascii_case("Terminate") {
                            accepted = false;
                            accept_reason = "UnsupportedValue";
                        }
                    }
                    if tls.certificate_refs.is_empty() {
                        refs_ok = false;
                    }
                    if accepted {
                        // Stage certs for this listener and commit only if ALL certificateRefs
                        // succeed (`refs_ok == true`), preventing an unprogrammed listener from
                        // leaking partial certs or shadowing valid Ingress/Gateway certs.
                        let mut staged_certs: Vec<(Option<String>, Vec<u8>, Vec<u8>)> = Vec::new();
                        for cert_ref in &tls.certificate_refs {
                            let ref_group = cert_ref.group.as_deref().unwrap_or("");
                            let ref_kind = cert_ref
                                .kind
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or("Secret");
                            if !is_core_group(ref_group) || ref_kind != "Secret" {
                                refs_ok = false;
                                continue;
                            }
                            let target_ns = cert_ref
                                .namespace
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or(gw_key.namespace.as_str());
                            if !is_ref_permitted(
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
                            ) {
                                warn!(
                                    gateway = %format!("{}/{}", gw_key.namespace, gw_key.name),
                                    listener = %listener.name,
                                    secret = %format!("{target_ns}/{}", cert_ref.name),
                                    "cross-namespace Gateway -> Secret ref denied (missing ReferenceGrant)"
                                );
                                refs_ok = false;
                                continue;
                            }

                            let Some((cert_pem, key_pem)) =
                                extract_tls_secret(ctx.snapshot, target_ns, &cert_ref.name)
                            else {
                                warn!(
                                    gateway = %format!("{}/{}", gw_key.namespace, gw_key.name),
                                    listener = %listener.name,
                                    secret = %format!("{target_ns}/{}", cert_ref.name),
                                    "Gateway TLS secret missing or invalid"
                                );
                                refs_ok = false;
                                continue;
                            };

                            if let Some(raw_h) =
                                listener.hostname.as_deref().filter(|s| !s.is_empty())
                            {
                                match normalize_route_host(raw_h) {
                                    Ok(norm)
                                        if !norm.starts_with('[')
                                            && norm.parse::<IpAddr>().is_err() =>
                                    {
                                        staged_certs.push((Some(norm), cert_pem, key_pem));
                                    }
                                    _ => {
                                        refs_ok = false;
                                    }
                                }
                            } else {
                                staged_certs.push((None, cert_pem, key_pem));
                            }
                        }
                        if refs_ok {
                            for (host_opt, cert_pem, key_pem) in staged_certs {
                                if let Some(norm) = host_opt {
                                    if acc.seen_tls_hosts.insert(norm.clone()) {
                                        acc.pem_certs.push(PemCertEntry {
                                            hosts: vec![norm],
                                            cert_pem,
                                            key_pem,
                                            default: false,
                                        });
                                    }
                                } else {
                                    // Defer hostnameless HTTPS listener certs to a second pass
                                    // after all explicit-hostname certs are registered so SAN
                                    // extraction never shadows an explicit listener/Ingress cert.
                                    acc.deferred_hostless_certs.push((cert_pem, key_pem));
                                }
                            }
                        }
                    }
                } else {
                    refs_ok = false;
                }
            }

            gw_listener_accepted.insert(
                (gw_key.clone(), listener.name.clone()),
                (accepted, accept_reason),
            );
            gw_listener_refs_ok.insert((gw_key.clone(), listener.name.clone()), refs_ok);
        }
    }

    let mut gw_state = GatewayTranslateState {
        owned_gateways_list,
        owned_gateways_map,
        listener_accepted: gw_listener_accepted,
        listener_refs_ok: gw_listener_refs_ok,
        listener_attached: gw_listener_attached,
    };

    translate_http_routes(ctx, &mut gw_state, acc);
    translate_grpc_routes(ctx, &mut gw_state, acc);

    // Emit Gateway `.status` patches with addresses + per-listener conditions & attachedRoutes
    for (gw_key, gw) in &gw_state.owned_gateways_list {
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
        let listeners: Vec<serde_json::Value> = gw
                .spec
                .listeners
                .iter()
                .map(|l| {
                    let (accepted, accept_reason) = gw_state.listener_accepted
                        .get(&(gw_key.clone(), l.name.clone()))
                        .copied()
                        .unwrap_or((false, "UnsupportedProtocol"));
                    let (supported_kinds, invalid_route_kinds) = if accepted {
                        listener_supported_kinds(l)
                    } else {
                        (Vec::new(), false)
                    };
                    let refs_ok = gw_state.listener_refs_ok
                        .get(&(gw_key.clone(), l.name.clone()))
                        .copied()
                        .unwrap_or(true)
                        && !invalid_route_kinds;
                    let refs_reason = if invalid_route_kinds {
                        "InvalidRouteKinds"
                    } else if refs_ok {
                        "ResolvedRefs"
                    } else {
                        "InvalidCertificateRef"
                    };
                    let attached = gw_state.listener_attached
                        .get(&(gw_key.clone(), l.name.clone()))
                        .copied()
                        .unwrap_or(0);
                    let programmed = accepted && refs_ok;
                    let supported_kinds_json: Vec<serde_json::Value> = supported_kinds
                        .into_iter()
                        .map(|k| {
                            serde_json::json!({
                                "group": "gateway.networking.k8s.io",
                                "kind": k
                            })
                        })
                        .collect();
                    serde_json::json!({
                        "name": l.name,
                        "supportedKinds": supported_kinds_json,
                        "attachedRoutes": attached,
                        "conditions": [
                            {
                                "type": "Accepted",
                                "status": if accepted { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": accept_reason,
                                "message": if accepted { "Listener accepted" } else { "Listener protocol or TLS mode unsupported" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            },
                            {
                                "type": "ResolvedRefs",
                                "status": if refs_ok { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": refs_reason,
                                "message": if refs_ok { "All listener refs resolved" } else if invalid_route_kinds { "One or more allowedRoutes.kinds are unsupported" } else { "Certificate reference invalid or not permitted" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            },
                            {
                                "type": "Programmed",
                                "status": if programmed { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": if programmed { "Programmed" } else { "Invalid" },
                                "message": if programmed { "Listener programmed in Axle" } else { "Listener not programmed" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            }
                        ]
                    })
                })
                .collect();

        let any_listener_accepted = listeners.iter().any(|l| {
            l["conditions"].as_array().is_some_and(|cs| {
                cs.iter()
                    .any(|c| c["type"] == "Accepted" && c["status"] == "True")
            })
        });
        let any_listener_programmed = listeners.iter().any(|l| {
            l["conditions"].as_array().is_some_and(|cs| {
                cs.iter()
                    .any(|c| c["type"] == "Programmed" && c["status"] == "True")
            })
        });
        let gw_accepted = listeners.is_empty() || any_listener_accepted;
        let gw_programmed = listeners.is_empty() || any_listener_programmed;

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
                            {
                                "type": "Accepted",
                                "status": if gw_accepted { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": if gw_accepted { "Accepted" } else { "ListenersNotValid" },
                                "message": if gw_accepted { "Gateway accepted by Axle" } else { "No valid listeners accepted by Axle" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            },
                            {
                                "type": "Programmed",
                                "status": if gw_programmed { "True" } else { "False" },
                                "observedGeneration": gen,
                                "reason": if gw_programmed { "Programmed" } else { "ListenersNotValid" },
                                "message": if gw_programmed { "Gateway programmed in Axle" } else { "No listeners could be programmed in Axle" },
                                "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                            }
                        ],
                        "listeners": listeners
                    }
                }),
            });
    }
}

pub(super) fn attach_route_to_gateways(
    meta: &RouteKindMeta,
    route_ns: &str,
    route_gen: i64,
    parent_refs: &[ParentReference],
    route_hostnames: &[String],
    gw_state: &GatewayTranslateState<'_>,
    controller_name: &str,
) -> GatewayRouteAttachment {
    let mut matched_any_owned_parent = false;
    let mut parent_statuses: Vec<serde_json::Value> = Vec::new();
    let mut attached_listeners: Vec<(ResourceKey, String)> = Vec::new();
    let mut http_hosts: Vec<String> = Vec::new();
    let mut http_unscoped = false;
    let mut https_hosts: Vec<String> = Vec::new();
    let mut https_unscoped = false;

    for parent_ref in parent_refs {
        let p_group = parent_ref
            .group
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("gateway.networking.k8s.io");
        let p_kind = parent_ref
            .kind
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Gateway");
        if p_group != "gateway.networking.k8s.io" || p_kind != "Gateway" {
            continue;
        }
        let p_ns = parent_ref
            .namespace
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(route_ns);
        let gw_key = ResourceKey::new(p_ns, &parent_ref.name);
        let Some(gw) = gw_state.owned_gateways_map.get(&gw_key) else {
            continue;
        };
        matched_any_owned_parent = true;

        let mut accepted = false;
        let mut reason = "NoMatchingParent";
        let mut listener_matched = false;

        for listener in &gw.spec.listeners {
            if let Some(sec) = parent_ref.section_name.as_deref().filter(|s| !s.is_empty()) {
                if listener.name != sec {
                    continue;
                }
            }
            if let Some(port) = parent_ref.port {
                if listener.port != port {
                    continue;
                }
            }
            let (l_accepted, _) = gw_state
                .listener_accepted
                .get(&(gw_key.clone(), listener.name.clone()))
                .copied()
                .unwrap_or((false, "UnsupportedProtocol"));
            if !l_accepted {
                continue;
            }
            // Fail closed on unprogrammed HTTPS listeners (e.g. denied ReferenceGrant or missing/invalid TLS Secret)
            // so routes are never served under an unrelated fallback/wildcard certificate.
            let is_https = listener.protocol.eq_ignore_ascii_case("HTTPS");
            if is_https
                && !gw_state
                    .listener_refs_ok
                    .get(&(gw_key.clone(), listener.name.clone()))
                    .copied()
                    .unwrap_or(false)
            {
                continue;
            }
            listener_matched = true;

            if !listener_allows_route_ns(listener, p_ns, route_ns)
                || !listener_allows_route_kind(listener, meta.kind)
            {
                reason = "NotAllowedByListeners";
                continue;
            }

            match intersect_hostnames(listener.hostname.as_deref(), route_hostnames) {
                HostIntersection::Unscoped => {
                    accepted = true;
                    if is_https {
                        https_unscoped = true;
                    } else {
                        http_unscoped = true;
                    }
                    attached_listeners.push((gw_key.clone(), listener.name.clone()));
                }
                HostIntersection::Matched(hs) => {
                    accepted = true;
                    let target = if is_https {
                        &mut https_hosts
                    } else {
                        &mut http_hosts
                    };
                    for h in hs {
                        if !target.contains(&h) {
                            target.push(h);
                        }
                    }
                    attached_listeners.push((gw_key.clone(), listener.name.clone()));
                }
                HostIntersection::None => {
                    if reason == "NoMatchingParent" {
                        reason = "NoMatchingListenerHostname";
                    }
                }
            }
        }

        if !listener_matched {
            reason = "NoMatchingParent";
        }
        if accepted {
            reason = "Accepted";
        }

        let mut parent_ref_json = serde_json::json!({
            "group": "gateway.networking.k8s.io",
            "kind": "Gateway",
            "namespace": p_ns,
            "name": parent_ref.name,
        });
        if let Some(sec) = parent_ref.section_name.as_deref().filter(|s| !s.is_empty()) {
            parent_ref_json["sectionName"] = serde_json::json!(sec);
        }
        if let Some(port) = parent_ref.port {
            parent_ref_json["port"] = serde_json::json!(port);
        }
        parent_statuses.push(serde_json::json!({
            "parentRef": parent_ref_json,
            "controllerName": controller_name,
            "conditions": [
                {
                    "type": "Accepted",
                    "status": if accepted { "True" } else { "False" },
                    "observedGeneration": route_gen,
                    "reason": reason,
                    "message": if accepted { meta.accepted_msg } else { meta.rejected_msg },
                    "lastTransitionTime": TRANSITION_TIME_PLACEHOLDER
                }
            ]
        }));
    }

    let mut protocol_scopes: Vec<(ListenerProtocol, Vec<String>)> = Vec::new();
    if http_unscoped || !http_hosts.is_empty() {
        let hs = if http_unscoped {
            Vec::new()
        } else {
            http_hosts.sort();
            http_hosts
        };
        protocol_scopes.push((ListenerProtocol::Http, hs));
    }
    if https_unscoped || !https_hosts.is_empty() {
        let hs = if https_unscoped {
            Vec::new()
        } else {
            https_hosts.sort();
            https_hosts
        };
        protocol_scopes.push((ListenerProtocol::Https, hs));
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
            *gw_state.listener_attached.entry(key).or_insert(0) += 1;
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

    // Attach ResolvedRefs (and update Accepted only if it was previously True,
    // preserving earlier parent rejection reasons like NotAllowedByListeners).
    for ps in &mut attachment.parent_statuses {
        if let Some(conds) = ps.get_mut("conditions").and_then(|c| c.as_array_mut()) {
            if let Some(err_reason) = rule_validation_error {
                if let Some(acc) = conds.iter_mut().find(|c| c["type"] == "Accepted") {
                    if acc["status"] == "True" {
                        acc["status"] = serde_json::json!("False");
                        acc["reason"] = serde_json::json!(err_reason);
                        acc["message"] = serde_json::json!(meta.invalid_rules_msg);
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

fn listener_allows_route_ns(
    listener: &crate::k8s::types::GatewayListener,
    gw_ns: &str,
    route_ns: &str,
) -> bool {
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
fn listener_supported_kinds(
    listener: &crate::k8s::types::GatewayListener,
) -> (Vec<&'static str>, bool) {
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

fn listener_allows_route_kind(
    listener: &crate::k8s::types::GatewayListener,
    route_kind: &str,
) -> bool {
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
