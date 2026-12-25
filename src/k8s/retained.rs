//! What a decoded object occupies in memory, which can be many times its size as JSON: an empty entry of
//! a list takes three bytes there, and more than a hundred here.

use super::tls_secret::TlsCert;
use super::types::*;
use crate::net::trusted_roots::TrustedRoots;
use std::collections::BTreeMap;
use std::mem::size_of;
use std::sync::{Arc, OnceLock};

/// Memory outside of a value itself.
pub trait Retained {
    fn heap_bytes(&self) -> usize;
}

/// An allocation with what the allocator rounds it up to.
fn allocation(bytes: usize) -> usize {
    match bytes {
        0 => 0,
        _ => bytes.next_multiple_of(16),
    }
}

macro_rules! without_heap {
    ($($ty:ty)*) => {
        $(impl Retained for $ty {
            fn heap_bytes(&self) -> usize {
                0
            }
        })*
    };
}
without_heap!(bool u16 u32 i32 i64 &'static str UnsupportedFilter);

impl Retained for String {
    fn heap_bytes(&self) -> usize {
        allocation(self.capacity())
    }
}

impl<T: Retained> Retained for Option<T> {
    fn heap_bytes(&self) -> usize {
        self.as_ref().map_or(0, T::heap_bytes)
    }
}

impl<T: Retained> Retained for Box<T> {
    fn heap_bytes(&self) -> usize {
        allocation(size_of::<T>()) + T::heap_bytes(self)
    }
}

impl<T: Retained> Retained for Vec<T> {
    fn heap_bytes(&self) -> usize {
        let entries: usize = self.iter().map(T::heap_bytes).sum();
        allocation(self.capacity() * size_of::<T>()) + entries
    }
}

/// A map allocates nodes with room for eleven entries, which are at least half full except for one.
fn map_nodes<K, V>(len: usize) -> usize {
    len.div_ceil(6) * allocation(11 * (size_of::<K>() + size_of::<V>()) + 16)
}

impl Retained for BTreeMap<String, String> {
    fn heap_bytes(&self) -> usize {
        let entries = self.iter().map(|(k, v)| k.heap_bytes() + v.heap_bytes());
        map_nodes::<String, String>(self.len()) + entries.sum::<usize>()
    }
}

impl Retained for serde_json::Value {
    fn heap_bytes(&self) -> usize {
        use serde_json::Value;
        match self {
            Value::Null | Value::Bool(_) | Value::Number(_) => 0,
            Value::String(text) => text.heap_bytes(),
            Value::Array(items) => items.heap_bytes(),
            Value::Object(map) => {
                let entries = map.iter().map(|(k, v)| k.heap_bytes() + v.heap_bytes());
                map_nodes::<String, Value>(map.len()) + entries.sum::<usize>()
            }
        }
    }
}

impl Retained for IntOrString {
    fn heap_bytes(&self) -> usize {
        match self {
            IntOrString::Int(_) => 0,
            IntOrString::String(text) => text.heap_bytes(),
        }
    }
}

impl Retained for OnceLock<Result<Arc<TlsCert>, &'static str>> {
    fn heap_bytes(&self) -> usize {
        let Some(Ok(tls)) = self.get() else {
            return 0;
        };
        let chain = tls.key.cert.iter().map(|der| allocation(der.len()));
        tls.key_bytes + chain.sum::<usize>() + tls.dns_names.heap_bytes()
    }
}

impl Retained for OnceLock<Result<TrustedRoots, &'static str>> {
    fn heap_bytes(&self) -> usize {
        match self.get() {
            Some(Ok(ca)) => ca.heap_bytes(),
            _ => 0,
        }
    }
}

/// Implements [`Retained`] for objects. A new field does not compile until it is listed here, and then
/// the test of memory limits fails until it has a case for it.
macro_rules! object_fields {
    ($($ty:ident { $($field:ident),* })*) => {
        $(impl Retained for $ty {
            fn heap_bytes(&self) -> usize {
                let $ty { $($field),* } = self;
                0 $(+ $field.heap_bytes())*
            }
        })*

        /// All fields that come from users, by type.
        pub const OBJECT_FIELDS: &[(&str, &[&str])] = &[
            $((stringify!($ty), &[$(stringify!($field)),*])),*
        ];
    };
}

object_fields! {
    ObjectMeta { name, namespace, uid, resource_version, generation, creation_timestamp, labels, annotations, over_limit }
    Service { metadata, spec }
    ServiceSpec { cluster_ip, ports, service_type }
    ServicePort { name, port, target_port, protocol, app_protocol }
    Secret { metadata, secret_type, data, tls, ca }
    ConfigMap { metadata, data, ca }
    EndpointSlice { metadata, address_type, endpoints, ports }
    EndpointSliceEndpoint { addresses, conditions }
    EndpointConditions { ready, serving, terminating }
    EndpointSlicePort { name, port, protocol, app_protocol }
    IngressClass { metadata, spec }
    IngressClassSpec { controller }
    Ingress { metadata, spec }
    IngressSpec { ingress_class_name, default_backend, tls, rules }
    IngressTls { hosts, secret_name }
    IngressRule { host, http }
    HttpIngressRuleValue { paths }
    HttpIngressPath { path, path_type, backend }
    IngressBackend { service }
    IngressServiceBackend { name, port }
    ServiceBackendPort { name, number }
    GatewayClass { metadata, spec }
    GatewayClassSpec { controller_name }
    Gateway { metadata, spec }
    GatewaySpec { gateway_class_name, listeners, tls }
    GatewayTls { frontend, backend }
    FrontendTls { default, per_port }
    FrontendTlsPort { port, tls }
    FrontendTlsConfig { validation }
    FrontendValidation { ca_certificate_refs, mode }
    GatewayListener { name, hostname, port, protocol, tls, allowed_routes }
    GatewayTlsConfig { mode, certificate_refs, frontend_validation }
    SecretObjectReference { group, kind, name, namespace }
    AllowedRoutes { namespaces, kinds }
    RouteGroupKind { group, kind }
    RouteNamespaces { from, selector }
    LabelSelector { match_labels, match_expressions }
    LabelSelectorRequirement { key, operator, values }
    Namespace { metadata }
    HttpRoute { metadata, spec, status }
    HttpRouteStatus { parents }
    HttpRouteSpec { parent_refs, hostnames, rules }
    ParentReference { group, kind, namespace, name, section_name, port }
    HttpRouteRule { matches, filters, backend_refs, timeouts }
    HttpRouteMatch { path, method, headers, query_params }
    HttpHeaderMatch { match_type, name, value }
    HttpQueryParamMatch { match_type, name, value }
    HttpPathMatch { match_type, value }
    HttpRouteFilter { filter_type, request_header_modifier, response_header_modifier, request_redirect, url_rewrite, request_mirror }
    HttpRequestMirrorFilter { backend_ref, percent, fraction }
    BackendObjectReference { group, kind, name, namespace, port }
    Fraction { numerator, denominator }
    HttpHeaderFilter { set, add, remove }
    HttpHeader { name, value }
    HttpRequestRedirectFilter { scheme, hostname, path, port, status_code }
    HttpUrlRewriteFilter { hostname, path }
    HttpPathModifier { modifier_type, replace_full_path, replace_prefix_match }
    HttpBackendRef { group, kind, name, namespace, port, weight, filters }
    HttpRouteTimeouts { request, backend_request }
    GrpcRoute { metadata, spec, status }
    GrpcRouteSpec { parent_refs, hostnames, rules }
    GrpcRouteRule { matches, filters, backend_refs }
    GrpcRouteMatch { method, headers }
    GrpcMethodMatch { match_type, service, method }
    GrpcRouteFilter { filter_type, request_header_modifier, response_header_modifier, request_mirror }
    BackendTlsPolicy { api_version, metadata, spec, status }
    BackendTlsPolicySpec { target_refs, validation, options }
    PolicyTargetReference { group, kind, name, section_name }
    BackendTlsValidation { ca_certificate_refs, well_known_ca_certificates, hostname, subject_alt_names }
    PolicyStatus { ancestors }
    ReferenceGrant { metadata, spec }
    ReferenceGrantSpec { from, to }
    ReferenceGrantFrom { group, kind, namespace }
    ReferenceGrantTo { group, kind, name }
}
