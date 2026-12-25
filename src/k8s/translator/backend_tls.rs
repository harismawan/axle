//! How backends are verified over TLS: by a BackendTLSPolicy for their Service, or by the annotations of
//! an Ingress.
//!
//! A Service that a policy names is never reached in another way. If the policy cannot be used, requests
//! to the Service fail.

use super::*;
use crate::config::BackendTlsConfig;
use crate::k8s::types::{ConfigMap, PolicyTargetReference, SecretObjectReference};

const POLICIES: &str = "backendtlspolicies";

/// Status reason and message of a condition that is false.
type Problem = (&'static str, String);

/// A reference to certificate authorities that cannot be used.
pub(super) enum CaRefError {
    /// Neither a ConfigMap nor a Secret.
    Kind(String),
    NotPermitted(String),
    Invalid(String),
}

/// The authorities that a reference in `from` names.
pub(super) fn resolve_ca_ref<'a>(
    ctx: &TranslatorCtx<'a>,
    from: RefFrom<'_>,
    reference: &SecretObjectReference,
) -> Result<&'a TrustedRoots, CaRefError> {
    let group = reference.group.as_deref().unwrap_or("");
    let kind = reference.kind.as_deref().unwrap_or("");
    let name = &reference.name;
    if !is_core_group(group) || !matches!(kind, "ConfigMap" | "Secret") {
        let kind = format!("{group}/{kind} {name} is neither a ConfigMap nor a Secret");
        return Err(CaRefError::Kind(kind));
    }
    let ns = reference.namespace.as_deref().filter(|ns| !ns.is_empty());
    let ns = ns.unwrap_or(from.namespace);
    let to = RefTo {
        group: "",
        kind,
        namespace: ns,
        name,
    };
    let object = format!("{kind} {ns}/{name}");
    if !is_ref_permitted(ctx.snapshot, from, to) {
        let reason = "is in another namespace without a ReferenceGrant";
        return Err(CaRefError::NotPermitted(format!("{object} {reason}")));
    }
    let key = ResourceKey::new(ns, name);
    let ca = match kind {
        "Secret" => match ctx.snapshot.secrets.get(&key) {
            Some(secret) => secret.ca(),
            None => Err("does not exist or is not of type kubernetes.io/tls"),
        },
        _ => match ctx.snapshot.config_maps.get(&key).map(Arc::as_ref) {
            Some(config_map) => ConfigMap::ca(config_map),
            None if ctx.snapshot.unreadable.contains("configmaps") => {
                Err("cannot be read, as Axle has no permission to list and watch ConfigMaps")
            }
            None => Err("does not exist or has no ca.crt"),
        },
    };
    ca.map_err(|reason| CaRefError::Invalid(format!("{object} {reason}")))
}

/// The authorities that several references name together.
pub(super) struct ResolvedCas {
    /// `None` if no reference can be used.
    pub(super) roots: Option<TrustedRoots>,
    /// The first reference that cannot be used.
    pub(super) error: Option<CaRefError>,
}

pub(super) fn resolve_ca_refs(
    ctx: &TranslatorCtx<'_>,
    from: RefFrom<'_>,
    references: &[SecretObjectReference],
) -> ResolvedCas {
    let mut found = Vec::new();
    let mut error = None;
    for reference in references {
        match resolve_ca_ref(ctx, from, reference) {
            Ok(roots) if found.contains(&roots) => {}
            Ok(roots) => found.push(roots),
            Err(reason) => error = error.or(Some(reason)),
        }
    }
    if found.len() < 2 {
        let roots = found.first().map(|roots| (*roots).clone());
        return ResolvedCas { roots, error };
    }
    // Their certificates are copied, for each combination of bundles.
    let digests: Vec<[u8; 32]> = found.iter().map(|roots| *roots.digest()).collect();
    if let Some(known) = ctx.merged_roots.borrow().get(&digests) {
        let roots = Some(known.clone());
        return ResolvedCas { roots, error };
    }
    /// The list that is in use, and the next one while it is replaced.
    const COPIES: usize = 2;
    let bytes: usize = found.iter().map(|roots| roots.heap_bytes()).sum();
    if let Err(limit) = ctx.charge(from.namespace, Cost::bytes(COPIES * bytes)) {
        return ResolvedCas {
            roots: None,
            error: Some(CaRefError::Invalid(format!("The list of CAs {limit}"))),
        };
    }
    let merged = TrustedRoots::merged(&found);
    let mut known = ctx.merged_roots.borrow_mut();
    known.insert(digests, merged.clone());
    ResolvedCas {
        roots: Some(merged),
        error,
    }
}

/// Requests that wait can keep the authorities of a backend after they were replaced. All public ones take
/// about 70 KiB.
const MAX_BACKEND_CA_BYTES: usize = 128 * 1024;

pub(super) fn check_backend_cas(roots: &TrustedRoots) -> Result<(), &'static str> {
    match roots.heap_bytes() <= MAX_BACKEND_CA_BYTES {
        true => Ok(()),
        false => Err("has more CAs than fit into the 128 KiB for one backend"),
    }
}

/// A policy with what is wrong with it, whatever it is used for.
struct CheckedPolicy<'a> {
    policy: &'a BackendTlsPolicy,
    key: ResourceKey,
    accepted: Result<(), Problem>,
    resolved: Result<(), Problem>,
    /// For the backends of its targets, unless it is not accepted.
    tls: Option<BackendTlsConfig>,
}

impl<'a> CheckedPolicy<'a> {
    fn new(ctx: &TranslatorCtx<'_>, key: &ResourceKey, policy: &'a BackendTlsPolicy) -> Self {
        let mut checked = Self {
            policy,
            key: key.clone(),
            accepted: Ok(()),
            resolved: Ok(()),
            tls: None,
        };
        match checked.check(ctx) {
            Ok(tls) => checked.tls = Some(tls),
            Err(problem) => checked.accepted = Err(problem),
        }
        checked
    }

    fn check(&mut self, ctx: &TranslatorCtx<'_>) -> Result<BackendTlsConfig, Problem> {
        let invalid = |reason: &str| ("Invalid", reason.to_string());
        if let Some(reason) = self.policy.metadata.over_limit {
            return Err(invalid(&format!("Policy {reason}")));
        }
        let spec = &self.policy.spec;
        let validation = &spec.validation;
        let server_name = backend_server_name(&validation.hostname)
            .map_err(|reason| invalid(&format!("validation.hostname {reason}")))?;
        if !validation.subject_alt_names.is_empty() {
            return Err(invalid("validation.subjectAltNames is not supported"));
        }
        if spec.options.is_some() {
            return Err(invalid("options are not supported"));
        }
        let references = &validation.ca_certificate_refs;
        let well_known = validation.well_known_ca_certificates.as_deref();
        let roots = match well_known.filter(|name| !name.is_empty()) {
            Some(_) if !references.is_empty() => {
                let reason = "validation has both caCertificateRefs and wellKnownCACertificates";
                return Err(invalid(reason));
            }
            Some("System") => None,
            Some(name) => {
                let reason = format!("wellKnownCACertificates {name:?} is not supported");
                return Err(invalid(&reason));
            }
            None if references.is_empty() => {
                let reason = "validation has neither caCertificateRefs nor wellKnownCACertificates";
                return Err(invalid(reason));
            }
            None => {
                let from = RefFrom {
                    group: "gateway.networking.k8s.io",
                    kind: "BackendTLSPolicy",
                    namespace: &self.key.namespace,
                };
                // Other than for a Gateway, they cannot be in other namespaces.
                let references: Vec<SecretObjectReference> = references
                    .iter()
                    .map(|reference| SecretObjectReference {
                        namespace: None,
                        ..reference.clone()
                    })
                    .collect();
                let mut cas = resolve_ca_refs(ctx, from, &references);
                let is_too_large = |roots: &TrustedRoots| check_backend_cas(roots).err();
                if let Some(reason) = cas.roots.as_ref().and_then(is_too_large) {
                    let reason = format!("validation.caCertificateRefs {reason}");
                    cas = ResolvedCas {
                        roots: None,
                        error: Some(CaRefError::Invalid(reason)),
                    };
                }
                if let Some(error) = cas.error {
                    self.resolved = Err(match error {
                        CaRefError::Kind(reason) => ("InvalidKind", reason),
                        CaRefError::NotPermitted(reason) | CaRefError::Invalid(reason) => {
                            ("InvalidCACertificateRef", reason)
                        }
                    });
                }
                let none = || {
                    (
                        "NoValidCACertificate",
                        "No reference to a CA is valid".into(),
                    )
                };
                Some(cas.roots.ok_or_else(none)?)
            }
        };
        Ok(BackendTlsConfig {
            roots,
            server_name: Some(server_name),
            ..Default::default()
        })
    }
}

/// A name to verify the certificate of a backend by, and to send as SNI.
pub(super) fn backend_server_name(raw: &str) -> Result<String, String> {
    let is_name = |name: &String| normalize_sni_host(name).is_some() && !name.starts_with("*.");
    match normalize_route_host(raw.trim()) {
        Ok(name) if is_name(&name) => Ok(name),
        _ => Err(format!("{raw:?} is not a hostname")),
    }
}

/// Namespace and name of a Service, and the port of it that a policy is for, or all of them.
type Target = (String, String, Option<String>);

/// All policies, by what they are for.
#[derive(Default)]
pub(super) struct BackendTlsPolicies<'a> {
    policies: Vec<CheckedPolicy<'a>>,
    /// Indexes of `policies`, the oldest first, which is the one that counts.
    by_target: HashMap<Target, Vec<usize>>,
    /// Namespaces and names of the Services in `by_target`.
    services: HashSet<(String, String)>,
    /// Those of them with a policy for a port that they do not have, by its name. It could have been renamed,
    /// so it is not known which one the policy is for.
    unmatched: HashMap<(String, String), String>,
    /// Namespaces with policies of which it is not known what they are for.
    incomplete: HashSet<String>,
    /// Which Gateways lead to a port of a Service, by its name.
    used: RefCell<BTreeMap<Target, BTreeSet<ResourceKey>>>,
}

/// The Service and port name behind a reference.
pub(super) type UsedService = Target;

impl<'a> BackendTlsPolicies<'a> {
    pub(super) fn load(&mut self, ctx: &TranslatorCtx<'a>) {
        let refused = ctx.snapshot.incomplete.get(POLICIES);
        self.incomplete
            .extend(refused.into_iter().flatten().cloned());
        let mut sorted: Vec<(&ResourceKey, &BackendTlsPolicy)> = ctx
            .snapshot
            .backend_tls_policies
            .iter()
            .map(|(key, policy)| (key, policy.as_ref()))
            .collect();
        sorted.sort_by_key(|(_, policy)| sort_meta_key(&policy.metadata));
        for (key, policy) in sorted {
            let checked = CheckedPolicy::new(ctx, key, policy);
            let object = format!("BackendTLSPolicy {}/{}", key.namespace, key.name);
            for (_, reason) in [&checked.accepted, &checked.resolved]
                .into_iter()
                .filter_map(|result| result.as_ref().err())
            {
                ctx.issue(&object, reason.clone());
            }
            if policy.metadata.over_limit.is_some() {
                self.incomplete.insert(key.namespace.clone());
            }
            if let Some(other) = policy.spec.target_refs.iter().find(|t| !is_service(t)) {
                let PolicyTargetReference { group, kind, .. } = other;
                ctx.issue(
                    &object,
                    format!("targetRef to {group}/{kind} is not supported"),
                );
            }
            let index = self.policies.len();
            for target in targets(key, policy) {
                let service = (target.0.clone(), target.1.clone());
                let port = target.2.as_ref();
                if let Some(port) = port.filter(|port| !has_port(ctx, &target.0, &target.1, port)) {
                    self.unmatched.insert(service.clone(), port.clone());
                }
                self.services.insert(service);
                self.by_target.entry(target).or_default().push(index);
            }
            self.policies.push(checked);
        }
    }

    /// Whether there is a policy for any port of a Service.
    pub(super) fn concern(&self, ns: &str, service: &str) -> bool {
        !self.services.is_empty() && self.services.contains(&(ns.into(), service.into()))
    }

    /// The settings for a port of a Service that a policy is for, or why it must not be used.
    pub(super) fn find(
        &self,
        ns: &str,
        service: &str,
        port_name: &str,
    ) -> Result<Option<&BackendTlsConfig>, String> {
        let target = |port: Option<&str>| (ns.into(), service.into(), port.map(str::to_string));
        let of_port = self.by_target.get(&target(Some(port_name)));
        let of_port = of_port.filter(|_| !port_name.is_empty());
        let found = of_port.or_else(|| self.by_target.get(&target(None)));
        if let Some(index) = found.and_then(|indexes| indexes.first()) {
            let CheckedPolicy { key, tls, .. } = &self.policies[*index];
            return match tls {
                Some(tls) => Ok(Some(tls)),
                None => Err(format!("BackendTLSPolicy {} cannot be used", key.name)),
            };
        }
        if let Some(port) = self.unmatched.get(&(ns.into(), service.into())) {
            let reason = format!("a BackendTLSPolicy names its port {port}, which does not exist");
            return Err(reason);
        }
        if self.incomplete.contains(ns) {
            let reason =
                "a BackendTLSPolicy of its namespace is beyond a limit, which could be for \
                          this Service";
            return Err(reason.into());
        }
        Ok(None)
    }

    /// A Service that a rule refers to, or `None` if no policy is for it.
    pub(super) fn used_service(
        &self,
        ctx: &TranslatorCtx<'_>,
        ns: &str,
        service: &str,
        port: Option<u16>,
    ) -> Option<UsedService> {
        if self.policies.is_empty() {
            return None;
        }
        let object = ctx.snapshot.services.get(&ResourceKey::new(ns, service));
        let ports = object.and_then(|service| service.spec.as_ref());
        let mut ports = ports.into_iter().flat_map(|spec| &spec.ports);
        let port = ports.find(|p| Some(p.port) == port.map(i32::from));
        let port = port.and_then(|port| port.name.clone());
        Some((ns.into(), service.into(), port))
    }

    /// Remember that a Gateway leads to a Service.
    pub(super) fn add_use(&self, service: &UsedService, gateway: &ResourceKey) {
        let mut used = self.used.borrow_mut();
        let gateways = used.entry(service.clone()).or_default();
        if !gateways.contains(gateway) {
            gateways.insert(gateway.clone());
        }
    }

    /// What became of a policy for one of its targets.
    fn outcome(&self, ctx: &TranslatorCtx<'_>, index: usize, target: &Target) -> Option<Problem> {
        let (ns, service, port) = target;
        let first = self.by_target.get(target)?.first()?;
        if *first != index {
            let older = &self.policies[*first].key.name;
            let reason = format!("The older BackendTLSPolicy {older} is for Service {service} too");
            return Some(("Conflicted", reason));
        }
        if !(ctx.snapshot.services).contains_key(&ResourceKey::new(ns, service)) {
            return Some((
                "TargetNotFound",
                format!("Service {service} does not exist"),
            ));
        }
        let port = port.as_deref()?;
        (!has_port(ctx, ns, service, port)).then(|| {
            let reason = format!("Service {service} has no port {port}");
            ("TargetNotFound", reason)
        })
    }

    /// Write the status of all policies for each Gateway that leads to one of their Services.
    pub(super) fn emit_status(&self, ctx: &TranslatorCtx<'_>, patches: &mut Vec<StatusPatch>) {
        let used = self.used.borrow();
        for (index, checked) in self.policies.iter().enumerate() {
            let object = format!(
                "BackendTLSPolicy {}/{}",
                checked.key.namespace, checked.key.name
            );
            let mut ancestors: BTreeMap<&ResourceKey, Option<Problem>> = BTreeMap::new();
            for target in targets(&checked.key, checked.policy) {
                let problem = self.outcome(ctx, index, &target);
                if let Some((_, reason)) = &problem {
                    ctx.issue(&object, reason.clone());
                }
                let (ns, service, port) = &target;
                let ports = used.range((ns.clone(), service.clone(), None)..);
                let ports = ports.take_while(|((n, s, _), _)| n == ns && s == service);
                // One for a port that does not exist tells it wherever the Service is used.
                let is_unknown = matches!(problem, Some(("TargetNotFound", _)));
                let ports = ports.filter(|((.., p), _)| port.is_none() || p == port || is_unknown);
                for gateway in ports.flat_map(|(_, gateways)| gateways) {
                    let known = ancestors.entry(gateway).or_default();
                    *known = known.take().or(problem.clone());
                }
            }
            self.emit_policy_status(ctx, checked, &object, ancestors, patches);
        }
    }

    fn emit_policy_status(
        &self,
        ctx: &TranslatorCtx<'_>,
        checked: &CheckedPolicy<'_>,
        object: &str,
        ancestors: BTreeMap<&ResourceKey, Option<Problem>>,
        patches: &mut Vec<StatusPatch>,
    ) {
        /// As many as the Gateway API allows for all controllers together.
        const MAX_ANCESTORS: usize = 16;
        /// Of the names and messages of one of them.
        const ENTRY_BYTES: usize = 2048;

        let controller = ctx.ctrl.controller_name.as_str();
        let known = checked.policy.status.iter().flat_map(|s| &s.ancestors);
        let is_own = |entry: &&serde_json::Value| entry["controllerName"] == controller;
        let (own, foreign): (Vec<_>, Vec<_>) = known.partition(is_own);
        if ancestors.is_empty() && own.is_empty() {
            return;
        }
        let generation = checked.policy.metadata.generation.unwrap_or(1);
        let mut entries: Vec<serde_json::Value> = foreign.into_iter().cloned().collect();
        for (gateway, problem) in ancestors {
            let cost = Cost::bytes(ENTRY_BYTES);
            let fits =
                entries.len() < MAX_ANCESTORS && ctx.charge(&checked.key.namespace, cost).is_ok();
            if !fits {
                ctx.issue(object, "has no room for its status for all Gateways");
                break;
            }
            let condition = |kind: &str, problem: Option<&Problem>, reason: &str, text: &str| {
                let (reason, text) = match problem {
                    Some((reason, text)) => (*reason, text.as_str()),
                    None => (reason, text),
                };
                super::gateway::condition(kind, problem.is_none(), generation, reason, text)
            };
            let accepted = checked.accepted.as_ref().err().or(problem.as_ref());
            let resolved = checked.resolved.as_ref().err();
            entries.push(serde_json::json!({
                "ancestorRef": {
                    "group": "gateway.networking.k8s.io",
                    "kind": "Gateway",
                    "namespace": gateway.namespace,
                    "name": gateway.name
                },
                "controllerName": controller,
                "conditions": [
                    condition("Accepted", accepted, "Accepted", "Policy is used by Axle"),
                    condition("ResolvedRefs", resolved, "ResolvedRefs", "All references resolved")
                ]
            }));
        }
        let version = match checked.policy.api_version.as_deref() {
            Some("gateway.networking.k8s.io/v1alpha3") => "v1alpha3",
            _ => "v1",
        };
        let ns = percent_encode_component(&checked.key.namespace);
        let name = percent_encode_component(&checked.key.name);
        patches.push(StatusPatch::new(
            format!(
                "/apis/gateway.networking.k8s.io/{version}/namespaces/{ns}/{POLICIES}/{name}/status"
            ),
            &checked.policy.metadata.uid,
            &serde_json::json!({ "status": { "ancestors": entries } }),
        ));
    }
}

fn has_port(ctx: &TranslatorCtx<'_>, ns: &str, service: &str, port: &str) -> bool {
    let service = ctx.snapshot.services.get(&ResourceKey::new(ns, service));
    let ports = service.and_then(|service| service.spec.as_ref());
    let mut ports = ports.into_iter().flat_map(|spec| &spec.ports);
    ports.any(|p| p.name.as_deref() == Some(port))
}

fn is_service(target: &PolicyTargetReference) -> bool {
    is_core_group(&target.group) && target.kind == "Service"
}

/// The Services that a policy is for, all of which are in its namespace.
fn targets<'p>(
    key: &'p ResourceKey,
    policy: &'p BackendTlsPolicy,
) -> impl Iterator<Item = Target> + 'p {
    let services = policy.spec.target_refs.iter().filter(|t| is_service(t));
    let targets = services.map(|target| {
        let port = target.section_name.clone().filter(|name| !name.is_empty());
        (key.namespace.clone(), target.name.clone(), port)
    });
    // The same one twice would be in conflict with itself.
    targets.collect::<BTreeSet<Target>>().into_iter()
}
