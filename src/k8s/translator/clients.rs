//! Which clients the listeners of Gateways accept.
//!
//! Axle serves all HTTPS ports and Gateways together, so who may connect is decided for each hostname, by
//! the listener that decides who may serve it.

use super::backend_tls::{resolve_ca_refs, CaRefError};
use super::hosts::{find_covering, tls_wildcard, HostOwners};
use super::*;
use crate::config::HostScopes;
use crate::k8s::types::FrontendValidation;
use crate::net::tls::{ClientPolicies, ClientValidation, HostClients};

/// What a listener demands of its clients, and what is wrong with it.
#[derive(Default)]
pub(super) struct ListenerClients {
    pub(super) clients: HostClients,
    /// Status reason and message for a reference that cannot be used. There can be others.
    pub(super) ref_error: Option<(&'static str, String)>,
    /// The same, if nobody can be accepted. The listener keeps its hostname then, as others could serve
    /// it to everybody.
    pub(super) refused: Option<(&'static str, String)>,
}

/// The settings for a listener: its own, else those for its port, else those of the Gateway.
fn validation_of<'a>(
    gw: &'a Gateway,
    listener: &'a GatewayListener,
) -> Option<&'a FrontendValidation> {
    let own = listener.tls.as_ref();
    let own = own.and_then(|tls| tls.frontend_validation.as_ref());
    let of_gateway = || {
        let frontend = gw.spec.tls.as_ref()?.frontend.as_ref()?;
        let mut ports = frontend.per_port.iter();
        let of_port = ports.find(|port| port.port == listener.port);
        let config = of_port.map(|port| &port.tls).or(frontend.default.as_ref());
        config?.validation.as_ref()
    };
    own.or_else(of_gateway)
}

pub(super) fn listener_clients(
    ctx: &TranslatorCtx<'_>,
    gw_key: &ResourceKey,
    gw: &Gateway,
    listener: &GatewayListener,
) -> ListenerClients {
    let Some(validation) = validation_of(gw, listener) else {
        return ListenerClients::default();
    };
    let refused = |reason, message: String, ref_error| ListenerClients {
        clients: HostClients::Refused,
        ref_error,
        refused: Some((reason, message)),
    };
    let mode = validation.mode.as_deref().filter(|mode| !mode.is_empty());
    let is_required = match mode.unwrap_or("AllowValidOnly") {
        "AllowValidOnly" => true,
        "AllowInsecureFallback" => false,
        mode => {
            let message = format!("Mode {mode:?} for validating clients is not supported");
            return refused("UnsupportedValue", message, None);
        }
    };
    let from = RefFrom {
        group: "gateway.networking.k8s.io",
        kind: "Gateway",
        namespace: &gw_key.namespace,
    };
    let cas = resolve_ca_refs(ctx, from, &validation.ca_certificate_refs);
    let ref_error = cas.error.map(|error| match error {
        CaRefError::Kind(message) => ("InvalidCACertificateKind", message),
        CaRefError::NotPermitted(message) => ("RefNotPermitted", message),
        CaRefError::Invalid(message) => ("InvalidCACertificateRef", message),
    });
    match cas.roots {
        Some(roots) => ListenerClients {
            clients: HostClients::Verified(ClientValidation { roots, is_required }),
            ref_error,
            refused: None,
        },
        None => {
            let message = "There is no valid CA to verify clients with".to_string();
            let none = || {
                (
                    "InvalidCACertificateRef",
                    "There is no reference to a CA".into(),
                )
            };
            let ref_error = ref_error.unwrap_or_else(none);
            refused("NoValidCACertificate", message, Some(ref_error))
        }
    }
}

/// What the HTTPS listeners of a namespace demand, by their hostname.
#[derive(Default)]
pub(super) struct ClientsByListener(HashMap<(String, Option<String>), HostClients>);

impl ClientsByListener {
    /// Returns false for another demand than that of an earlier listener with the same hostname.
    pub(super) fn add(&mut self, ns: &str, host: Option<String>, clients: &HostClients) -> bool {
        let known = self.0.entry((ns.to_string(), host));
        *known.or_insert_with(|| clients.clone()) == *clients
    }

    /// Of the listener that answers for a hostname in this namespace over HTTPS.
    fn find(&self, ns: &str, host: Option<&str>) -> HostClients {
        let get = |host: Option<&str>| self.0.get(&(ns.to_string(), host.map(str::to_string)));
        let named = host.and_then(|host| find_covering(host, |pattern| get(Some(pattern))));
        named.or_else(|| get(None)).cloned().unwrap_or_default()
    }

    /// Who may connect to which hostname, without those for which a wider one says the same.
    pub(super) fn policies(&self, owners: &HostOwners, scopes: &HostScopes) -> ClientPolicies {
        if self.0.values().all(|clients| *clients == HostClients::Any) {
            return ClientPolicies::default();
        }
        // Hostnames of Ingresses are for everybody.
        let clients_of = |host: Option<&str>| {
            let owner = owners.owner(host);
            owner.map_or(HostClients::Any, |owner| self.find(&owner.namespace, host))
        };
        let mut policies = ClientPolicies {
            default: clients_of(None),
            hosts: BTreeMap::new(),
        };
        let patterns = scopes.https.iter();
        let patterns = patterns.filter_map(|(host, scope)| Some((host.as_deref()?, scope)));
        let mut patterns: Vec<_> = patterns.collect();
        // From the widest to the narrowest.
        patterns.sort_by_key(|(host, _)| (!host.starts_with("*."), host.len()));
        for (host, scope) in patterns {
            let clients = clients_of(Some(host));
            let wider = find_covering(host, |pattern| {
                let (clients, is_one_label) = policies.hosts.get(pattern)?;
                let covers = || pattern == host || tls_wildcard(host).as_deref() == Some(pattern);
                (!is_one_label || covers()).then_some(clients)
            });
            if clients != *wider.unwrap_or(&policies.default) {
                let policy = (clients, scope.is_one_label);
                policies.hosts.insert(host.to_string(), policy);
            }
        }
        policies
    }
}
