use crate::k8s::limits::*;
use crate::k8s::retained::Retained;
use crate::k8s::tls_secret::TlsCert;
use crate::net::trusted_roots::{InvalidRoots, TrustedRoots};
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};

/// Deserialize an explicit JSON `null` as `T::default()`.
///
/// Kubernetes `kube-apiserver` (Go `encoding/json`) serializes nil slices and nil maps
/// without `omitempty` as JSON `null` (for example `EndpointSlice.endpoints: null` and
/// `EndpointSlice.ports: null` on headless/empty services), whereas `#[serde(default)]`
/// alone only handles absent fields.
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Stops reading the lists of an object that has too many entries, before they take many times the
/// memory of their JSON. Only active while [`crate::k8s::decode`] reads a response.
pub(super) mod entries {
    use crate::k8s::limits::{MAX_OBJECT_ENTRIES, MAX_PAGE_ENTRY_BYTES};
    use std::cell::Cell;

    thread_local! {
        static ACTIVE: Cell<bool> = const { Cell::new(false) };
        static OF_OBJECT: Cell<usize> = const { Cell::new(0) };
        static OF_PAGE: Cell<usize> = const { Cell::new(0) };
    }

    /// Run `decode` with the limits. The result also tells whether the page exceeded its own.
    pub(in crate::k8s) fn limited<R>(decode: impl FnOnce() -> R) -> (R, bool) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                ACTIVE.set(false);
            }
        }
        let _reset = Reset;
        ACTIVE.set(true);
        OF_OBJECT.set(0);
        OF_PAGE.set(0);
        let result = decode();
        (result, OF_PAGE.get() > MAX_PAGE_ENTRY_BYTES)
    }

    pub(in crate::k8s) fn start_object() {
        OF_OBJECT.set(0);
    }

    pub(in crate::k8s) fn object_is_over() -> bool {
        ACTIVE.get() && OF_OBJECT.get() > MAX_OBJECT_ENTRIES
    }

    /// Count one more entry of this type. False if it must not be kept.
    pub(super) fn count<T>() -> bool {
        if !ACTIVE.get() {
            return true;
        }
        OF_OBJECT.set(OF_OBJECT.get() + 1);
        OF_PAGE.set(OF_PAGE.get() + size_of::<T>());
        OF_OBJECT.get() <= MAX_OBJECT_ENTRIES && OF_PAGE.get() <= MAX_PAGE_ENTRY_BYTES
    }
}

/// A list that may be `null`, as far as [`entries`] allows.
fn deserialize_items<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Items<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Items<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list")
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_seq(self)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            loop {
                if entries::count::<T>() {
                    match seq.next_element()? {
                        Some(item) => items.push(item),
                        None => {
                            items.shrink_to_fit();
                            return Ok(items);
                        }
                    }
                } else if seq.next_element::<IgnoredAny>()?.is_none() {
                    return Ok(items);
                }
            }
        }
    }
    deserializer.deserialize_option(Items(PhantomData))
}

/// Selects the map entries worth keeping, so that the others are never copied out of a response.
trait KeepKey {
    fn keep(key: &str) -> bool;
    /// What `null` stands for, unless the entry is left out.
    const NULL: Option<&'static str> = None;
}

struct AllKeys;
impl KeepKey for AllKeys {
    fn keep(_: &str) -> bool {
        true
    }
    const NULL: Option<&'static str> = Some("");
}

struct UsedLabels;
impl KeepKey for UsedLabels {
    fn keep(key: &str) -> bool {
        key == "kubernetes.io/service-name"
    }
}

/// All annotations that Axle reads. Others are not kept, so they have to be listed here.
pub const USED_ANNOTATIONS: &[&str] = &[
    "axle.io/add-prefix",
    "axle.io/backend-ca-secret",
    "axle.io/backend-protocol",
    "axle.io/backend-server-name",
    "axle.io/cors-allow-origins",
    "axle.io/max-body-bytes",
    "axle.io/preserve-host",
    "axle.io/rate-limit-burst",
    "axle.io/rate-limit-rps",
    "axle.io/rate-limit-strategy",
    "axle.io/retries",
    "axle.io/strip-prefix",
    "axle.io/timeout",
    "ingressclass.kubernetes.io/is-default-class",
    "kubernetes.io/ingress.class",
];

/// Leaves out `kubectl.kubernetes.io/last-applied-configuration`, which repeats the whole object
/// including the values of a Secret.
struct UsedAnnotations;
impl KeepKey for UsedAnnotations {
    fn keep(key: &str) -> bool {
        USED_ANNOTATIONS.contains(&key)
    }
}

const CA_FILE: &str = "ca.crt";

struct TlsFiles;
impl KeepKey for TlsFiles {
    fn keep(key: &str) -> bool {
        key == "tls.crt" || key == "tls.key" || key == CA_FILE
    }
}

struct CaFile;
impl KeepKey for CaFile {
    fn keep(key: &str) -> bool {
        key == CA_FILE
    }
}

fn deserialize_kept<'de, D, K>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
    K: KeepKey,
{
    struct Key<K>(PhantomData<K>);
    impl<'de, K: KeepKey> DeserializeSeed<'de> for Key<K> {
        type Value = Option<String>;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_str(self)
        }
    }
    impl<K: KeepKey> Visitor<'_> for Key<K> {
        type Value = Option<String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string key")
        }
        fn visit_str<E>(self, key: &str) -> Result<Self::Value, E> {
            Ok(K::keep(key).then(|| key.to_string()))
        }
    }

    struct Entries<K>(PhantomData<K>);
    impl<'de, K: KeepKey> Visitor<'de> for Entries<K> {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map of strings")
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(BTreeMap::new())
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(BTreeMap::new())
        }
        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_map(self)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some(key) = map.next_key_seed(Key::<K>(PhantomData))? {
                match key {
                    Some(key) if entries::count::<(String, String)>() => {
                        let value = map.next_value::<Option<String>>()?;
                        if let Some(value) = value.or(K::NULL.map(str::to_string)) {
                            out.insert(key, value);
                        }
                    }
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(out)
        }
    }
    deserializer.deserialize_option(Entries::<K>(PhantomData))
}

/// Unique `(namespace, name)` resource key (`namespace` is `""` for cluster-scoped objects).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceKey {
    pub namespace: String,
    pub name: String,
}

impl ResourceKey {
    pub fn new(namespace: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    pub fn from_meta(meta: &ObjectMeta) -> Self {
        Self {
            namespace: meta.namespace.clone().unwrap_or_default(),
            name: meta.name.clone().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_timestamp: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_kept::<_, UsedLabels>",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    /// Only the labels Axle reads, which are all of a [`Namespace`].
    pub labels: BTreeMap<String, String>,
    #[serde(
        default,
        deserialize_with = "deserialize_kept::<_, UsedAnnotations>",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    /// Only the annotations Axle reads.
    pub annotations: BTreeMap<String, String>,
    /// Why the object was emptied by [`KubeObject::bound`].
    #[serde(skip)]
    pub over_limit: Option<&'static str>,
}

/// Metadata struct exclusively for `Lease` objects that round-trip via `GET -> PUT`,
/// preserving unknown server/controller fields (`ownerReferences`, `finalizers`, `managedFields`)
/// without bloating or deep-cloning `managedFields` on read-only watched K8s resources.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseObjectMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_timestamp: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub labels: BTreeMap<String, String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub annotations: BTreeMap<String, String>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListMeta {
    #[serde(default)]
    pub resource_version: Option<String>,
    #[serde(default)]
    pub r#continue: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "T: Deserialize<'de>"))]
pub struct KubeList<T> {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ListMeta,
    #[serde(default = "Vec::new", deserialize_with = "deserialize_null_default")]
    pub items: Vec<T>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeStatusObj {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub code: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IntOrString {
    Int(i32),
    String(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: Option<ServiceSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceSpec {
    #[serde(default, rename = "clusterIP")]
    pub cluster_ip: Option<String>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub ports: Vec<ServicePort>,
    #[serde(default, rename = "type")]
    pub service_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServicePort {
    #[serde(default)]
    pub name: Option<String>,
    pub port: i32,
    #[serde(default)]
    pub target_port: Option<IntOrString>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub app_protocol: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Secret {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default, rename = "type")]
    pub secret_type: Option<String>,
    /// `tls.crt`, `tls.key` and `ca.crt` in base64. [`KubeObject::bound`] parses and clears them.
    #[serde(default, deserialize_with = "deserialize_kept::<_, TlsFiles>")]
    pub data: BTreeMap<String, String>,
    #[serde(skip)]
    pub(super) tls: OnceLock<Result<Arc<TlsCert>, &'static str>>,
    #[serde(skip)]
    pub(super) ca: OnceLock<CaResult>,
}

/// The authorities in `ca.crt`, or why there are none.
pub(super) type CaResult = Result<TrustedRoots, &'static str>;

impl Secret {
    /// The certificate and key, or why they cannot be used.
    pub fn tls(&self) -> Result<&Arc<TlsCert>, &'static str> {
        self.tls
            .get_or_init(|| TlsCert::from_secret_data(&self.data))
            .as_ref()
            .map_err(|reason| *reason)
    }

    /// The authorities in `ca.crt`, or why they cannot be used.
    pub fn ca(&self) -> Result<&TrustedRoots, &'static str> {
        let ca = self.ca.get_or_init(|| {
            use base64::Engine as _;
            let encoded = self.data.get(CA_FILE).ok_or(NO_CA)?.trim();
            if encoded.len() > MAX_CA_PEM_BYTES.div_ceil(3) * 4 {
                return Err(CA_TOO_LARGE);
            }
            let pem = base64::engine::general_purpose::STANDARD.decode(encoded);
            parse_ca(&pem.map_err(|_| "has a ca.crt that is not valid base64")?)
        });
        ca.as_ref().map_err(|reason| *reason)
    }

    fn clear_data(&mut self) {
        for value in std::mem::take(&mut self.data).into_values() {
            crate::util::zeroize_bytes(&mut value.into_bytes());
        }
    }
}

const NO_CA: &str = "has no ca.crt";
const CA_TOO_LARGE: &str = "has a ca.crt of more than 512 KiB";

fn parse_ca(pem: &[u8]) -> CaResult {
    if pem.len() > MAX_CA_PEM_BYTES {
        return Err(CA_TOO_LARGE);
    }
    TrustedRoots::from_pem(pem).map_err(|reason| match reason {
        InvalidRoots::NotPem => "has a ca.crt that is not valid PEM",
        InvalidRoots::Empty => "has no certificate in ca.crt",
        InvalidRoots::TooMany => "has more than 500 certificates in ca.crt",
        InvalidRoots::Unusable => "has a certificate in ca.crt that cannot be used",
    })
}

/// Only what is in `ca.crt`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigMap {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    /// [`KubeObject::bound`] parses and clears it.
    #[serde(default, deserialize_with = "deserialize_kept::<_, CaFile>")]
    pub data: BTreeMap<String, String>,
    #[serde(skip)]
    pub(super) ca: OnceLock<CaResult>,
}

impl ConfigMap {
    /// The authorities in `ca.crt`, or why they cannot be used.
    pub fn ca(&self) -> Result<&TrustedRoots, &'static str> {
        let ca = self.ca.get_or_init(|| {
            let pem = self.data.get(CA_FILE).ok_or(NO_CA)?;
            parse_ca(pem.as_bytes())
        });
        ca.as_ref().map_err(|reason| *reason)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.clear_data();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("namespace", &self.metadata.namespace)
            .field("name", &self.metadata.name)
            .field("secret_type", &self.secret_type)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointSlice {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub address_type: String,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub endpoints: Vec<EndpointSliceEndpoint>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub ports: Vec<EndpointSlicePort>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointSliceEndpoint {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub conditions: Option<EndpointConditions>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointConditions {
    #[serde(default)]
    pub ready: Option<bool>,
    #[serde(default)]
    pub serving: Option<bool>,
    #[serde(default)]
    pub terminating: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointSlicePort {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub port: Option<i32>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub app_protocol: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressClass {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: Option<IngressClassSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressClassSpec {
    #[serde(default)]
    pub controller: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ingress {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: Option<IngressSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressSpec {
    #[serde(default)]
    pub ingress_class_name: Option<String>,
    #[serde(default)]
    pub default_backend: Option<IngressBackend>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub tls: Vec<IngressTls>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub rules: Vec<IngressRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressTls {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub secret_name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressRule {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub http: Option<HttpIngressRuleValue>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpIngressRuleValue {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub paths: Vec<HttpIngressPath>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpIngressPath {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub path_type: String,
    pub backend: IngressBackend,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressBackend {
    #[serde(default)]
    pub service: Option<IngressServiceBackend>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressServiceBackend {
    pub name: String,
    #[serde(default)]
    pub port: Option<ServiceBackendPort>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceBackendPort {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub number: Option<i32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClass {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub spec: GatewayClassSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayClassSpec {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub controller_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Gateway {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub spec: GatewaySpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewaySpec {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub gateway_class_name: String,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub listeners: Vec<GatewayListener>,
    #[serde(default)]
    pub tls: Option<GatewayTls>,
}

/// TLS settings for all listeners of a Gateway.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayTls {
    #[serde(default)]
    pub frontend: Option<FrontendTls>,
    /// Only noticed, as it is not supported.
    #[serde(default)]
    pub backend: Option<UnsupportedFilter>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendTls {
    #[serde(default)]
    pub default: Option<FrontendTlsConfig>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub per_port: Vec<FrontendTlsPort>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendTlsPort {
    pub port: u16,
    /// Instead of the default, even if it is empty.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tls: FrontendTlsConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendTlsConfig {
    #[serde(default)]
    pub validation: Option<FrontendValidation>,
}

/// How clients are verified.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendValidation {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub ca_certificate_refs: Vec<SecretObjectReference>,
    /// `"AllowValidOnly"` (default) or `"AllowInsecureFallback"`
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayListener {
    pub name: String,
    #[serde(default)]
    pub hostname: Option<String>,
    pub port: u16,
    pub protocol: String,
    #[serde(default)]
    pub tls: Option<GatewayTlsConfig>,
    #[serde(default)]
    pub allowed_routes: Option<AllowedRoutes>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayTlsConfig {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub certificate_refs: Vec<SecretObjectReference>,
    /// Where earlier versions of the Gateway API have it.
    #[serde(default)]
    pub frontend_validation: Option<FrontendValidation>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretObjectReference {
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    pub name: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowedRoutes {
    #[serde(default)]
    pub namespaces: Option<RouteNamespaces>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub kinds: Vec<RouteGroupKind>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteGroupKind {
    #[serde(default)]
    pub group: Option<String>,
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteNamespaces {
    /// `"Same"` (default), `"All"`, `"None"`, or `"Selector"`
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub selector: Option<LabelSelector>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelSelector {
    #[serde(default, deserialize_with = "deserialize_kept::<_, AllKeys>")]
    pub match_labels: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub match_expressions: Vec<LabelSelectorRequirement>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelSelectorRequirement {
    pub key: String,
    /// `"In"`, `"NotIn"`, `"Exists"`, or `"DoesNotExist"`
    pub operator: String,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub values: Vec<String>,
}

impl LabelSelector {
    fn terms(&self) -> usize {
        let expressions = self.match_expressions.iter().map(|e| 1 + e.values.len());
        self.match_labels.len() + expressions.sum::<usize>()
    }

    /// Why it selects nothing, whatever the labels are.
    pub fn error(&self) -> Option<String> {
        self.match_expressions.iter().find_map(|e| {
            let is_valid = match e.operator.as_str() {
                "In" | "NotIn" => !e.values.is_empty(),
                "Exists" | "DoesNotExist" => e.values.is_empty(),
                _ => false,
            };
            (!is_valid).then(|| {
                let (operator, key) = (&e.operator, &e.key);
                format!("invalid operator {operator:?} or values for label {key:?}")
            })
        })
    }

    /// Whether all of its terms hold, so an empty one selects everything.
    pub fn matches(&self, labels: &BTreeMap<String, String>) -> bool {
        let has_labels = self
            .match_labels
            .iter()
            .all(|(k, v)| labels.get(k) == Some(v));
        let holds = |e: &LabelSelectorRequirement| {
            let value = labels.get(&e.key);
            let is_listed = || value.is_some_and(|value| e.values.contains(value));
            match e.operator.as_str() {
                "In" => is_listed(),
                "NotIn" => !is_listed(),
                "Exists" => value.is_some(),
                "DoesNotExist" => value.is_none(),
                _ => false,
            }
        };
        self.error().is_none() && has_labels && self.match_expressions.iter().all(holds)
    }
}

/// A Namespace, of which only the labels matter.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "NamespaceWithLabels")]
pub struct Namespace {
    /// With all labels, unlike those of other objects.
    pub metadata: ObjectMeta,
}

#[derive(Default, Deserialize)]
struct NamespaceWithLabels {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    metadata: MetaWithLabels,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MetaWithLabels {
    name: Option<String>,
    resource_version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_kept::<_, AllKeys>")]
    labels: BTreeMap<String, String>,
}

impl From<NamespaceWithLabels> for Namespace {
    fn from(namespace: NamespaceWithLabels) -> Self {
        let MetaWithLabels {
            name,
            resource_version,
            labels,
        } = namespace.metadata;
        Self {
            metadata: ObjectMeta {
                name,
                resource_version,
                labels,
                ..Default::default()
            },
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRoute {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub spec: HttpRouteSpec,
    #[serde(default)]
    pub status: Option<HttpRouteStatus>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteStatus {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub parents: Vec<serde_json::Value>,
}

impl HttpRouteStatus {
    fn take_own(this: &mut Option<Self>, controller_name: &str) -> bool {
        let Some(status) = this else {
            return false;
        };
        let has_own = take_own_entries(&mut status.parents, controller_name);
        if status.parents.is_empty() {
            *this = None;
        }
        has_own
    }
}

fn take_own_entries(entries: &mut Vec<serde_json::Value>, controller_name: &str) -> bool {
    let before = entries.len();
    entries.retain(|entry| entry["controllerName"].as_str() != Some(controller_name));
    entries.len() < before
}

fn own_parent_mark(controller_name: &str) -> serde_json::Value {
    serde_json::json!({ "controllerName": controller_name })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteSpec {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub parent_refs: Vec<ParentReference>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub hostnames: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub rules: Vec<HttpRouteRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentReference {
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    pub name: String,
    #[serde(default)]
    pub section_name: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteRule {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub matches: Vec<HttpRouteMatch>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub filters: Vec<HttpRouteFilter>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub backend_refs: Vec<HttpBackendRef>,
    #[serde(default)]
    pub timeouts: Option<HttpRouteTimeouts>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteMatch {
    #[serde(default)]
    pub path: Option<HttpPathMatch>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub headers: Vec<HttpHeaderMatch>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub query_params: Vec<HttpQueryParamMatch>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHeaderMatch {
    /// `"Exact"` (default) or `"RegularExpression"`
    #[serde(default, rename = "type")]
    pub match_type: Option<String>,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpQueryParamMatch {
    /// `"Exact"` (default) or `"RegularExpression"`
    #[serde(default, rename = "type")]
    pub match_type: Option<String>,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpPathMatch {
    /// `"PathPrefix"` (default) or `"Exact"`
    #[serde(default, rename = "type")]
    pub match_type: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteFilter {
    #[serde(rename = "type")]
    pub filter_type: String,
    #[serde(default)]
    pub request_header_modifier: Option<Box<HttpHeaderFilter>>,
    #[serde(default)]
    pub response_header_modifier: Option<Box<HttpHeaderFilter>>,
    #[serde(default)]
    pub request_redirect: Option<Box<HttpRequestRedirectFilter>>,
    #[serde(default)]
    pub url_rewrite: Option<Box<HttpUrlRewriteFilter>>,
    #[serde(default)]
    pub request_mirror: Option<Box<HttpRequestMirrorFilter>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestMirrorFilter {
    pub backend_ref: BackendObjectReference,
    #[serde(default)]
    pub percent: Option<i32>,
    #[serde(default)]
    pub fraction: Option<Fraction>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendObjectReference {
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    pub name: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fraction {
    pub numerator: i32,
    #[serde(default)]
    pub denominator: Option<i32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHeaderFilter {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub set: Vec<HttpHeader>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub add: Vec<HttpHeader>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub remove: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestRedirectFilter {
    #[serde(default)]
    pub scheme: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub path: Option<HttpPathModifier>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub status_code: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpUrlRewriteFilter {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub path: Option<HttpPathModifier>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpPathModifier {
    /// `"ReplaceFullPath"` or `"ReplacePrefixMatch"`
    #[serde(rename = "type")]
    pub modifier_type: String,
    #[serde(default)]
    pub replace_full_path: Option<String>,
    #[serde(default)]
    pub replace_prefix_match: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UnsupportedFilter;

impl<'de> Deserialize<'de> for UnsupportedFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| Self)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpBackendRef {
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    pub name: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub weight: Option<u32>,
    /// Only counted, so that unsupported filters fail closed instead of being silently dropped.
    #[serde(default, deserialize_with = "deserialize_items")]
    pub filters: Vec<UnsupportedFilter>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRouteTimeouts {
    #[serde(default)]
    pub request: Option<String>,
    #[serde(default)]
    pub backend_request: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRoute {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub spec: GrpcRouteSpec,
    #[serde(default)]
    pub status: Option<HttpRouteStatus>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteSpec {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub parent_refs: Vec<ParentReference>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub hostnames: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub rules: Vec<GrpcRouteRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteRule {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub matches: Vec<GrpcRouteMatch>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub filters: Vec<GrpcRouteFilter>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub backend_refs: Vec<HttpBackendRef>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteMatch {
    #[serde(default)]
    pub method: Option<GrpcMethodMatch>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub headers: Vec<HttpHeaderMatch>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcMethodMatch {
    /// `"Exact"` (default) or `"RegularExpression"`
    #[serde(default, rename = "type")]
    pub match_type: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrpcRouteFilter {
    #[serde(rename = "type")]
    pub filter_type: String,
    #[serde(default)]
    pub request_header_modifier: Option<Box<HttpHeaderFilter>>,
    #[serde(default)]
    pub response_header_modifier: Option<Box<HttpHeaderFilter>>,
    #[serde(default)]
    pub request_mirror: Option<Box<HttpRequestMirrorFilter>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrant {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub spec: ReferenceGrantSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantSpec {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub from: Vec<ReferenceGrantFrom>,
    #[serde(default, deserialize_with = "deserialize_items")]
    pub to: Vec<ReferenceGrantTo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantFrom {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub group: String,
    pub kind: String,
    pub namespace: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceGrantTo {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub group: String,
    pub kind: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendTlsPolicy {
    /// To write the status to the version that the policy was read from.
    #[serde(default)]
    pub api_version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: ObjectMeta,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub spec: BackendTlsPolicySpec,
    #[serde(default)]
    pub status: Option<PolicyStatus>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendTlsPolicySpec {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub target_refs: Vec<PolicyTargetReference>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub validation: BackendTlsValidation,
    #[serde(default)]
    pub options: Option<UnsupportedFilter>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTargetReference {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub group: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default)]
    pub section_name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendTlsValidation {
    /// Always in the namespace of the policy.
    #[serde(default, deserialize_with = "deserialize_items")]
    pub ca_certificate_refs: Vec<SecretObjectReference>,
    #[serde(default, rename = "wellKnownCACertificates")]
    pub well_known_ca_certificates: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub hostname: String,
    /// Only counted, as they are not supported.
    #[serde(default, deserialize_with = "deserialize_items")]
    pub subject_alt_names: Vec<UnsupportedFilter>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyStatus {
    #[serde(default, deserialize_with = "deserialize_items")]
    pub ancestors: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lease {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub metadata: LeaseObjectMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<LeaseSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_duration_seconds: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquire_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_transitions: Option<i32>,
    /// Preserves K8s 1.31+ LeaseSpec fields (`strategy`, `preferredHolder`, etc.) on `PUT`.
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// A watched Kubernetes object.
pub trait KubeObject:
    Serialize + serde::de::DeserializeOwned + Default + Retained + Send + Sync + 'static
{
    /// The name of the resource in paths of the API.
    const PLURAL: &'static str;

    /// Counted against the budget of a namespace on top of the memory of the object, for what is worked
    /// out from its content, such as its status.
    fn derived_bytes(&self) -> usize {
        0
    }

    /// Whether something is less protected without the object, so that it matters if one of a namespace did
    /// not fit or cannot be read.
    const PROTECTS: bool = false;

    /// Whether [`Self::clear`] keeps what tells what the object protects.
    const PROTECTS_WHEN_CLEARED: bool = false;

    /// Whether anything can use the object. Others are not kept.
    fn is_needed(&self) -> bool {
        true
    }

    fn meta(&self) -> &ObjectMeta;
    fn meta_mut(&mut self) -> &mut ObjectMeta;

    /// Which cap of [`crate::k8s::limits`] the object exceeds.
    fn exceeded_cap(&self) -> Option<&'static str> {
        None
    }

    /// Keep only what tells whose object this is, to report in its status that it is not used.
    fn clear(&mut self);

    fn empty(&mut self, reason: &'static str) {
        self.clear();
        let meta = self.meta_mut();
        meta.labels.clear();
        meta.annotations
            .retain(|key, _| key == "kubernetes.io/ingress.class");
        meta.over_limit = Some(reason);
    }

    /// Remove what the given controller wrote into the status, so that its own writes do not count as
    /// changes. Returns whether there was anything.
    fn take_own_status(&mut self, _controller_name: &str) -> bool {
        false
    }

    /// Remember that there was something, without its content.
    fn mark_own_status(&mut self, _controller_name: &str) {}

    /// Drop what is not needed after decoding, and everything of an object beyond a cap.
    fn bound(&mut self) {
        if let Some(reason) = self.exceeded_cap() {
            self.empty(reason);
        }
    }
}

/// What the status for a `parentRef` or listener takes, which repeats names from the object and
/// comes with the times of its conditions.
const STATUS_ENTRY_BYTES: usize = 2048;

macro_rules! kube_object {
    ($ty:ident, $plural:literal, { $($methods:tt)* }) => {
        impl KubeObject for $ty {
            const PLURAL: &'static str = $plural;

            #[inline]
            fn meta(&self) -> &ObjectMeta {
                &self.metadata
            }
            #[inline]
            fn meta_mut(&mut self) -> &mut ObjectMeta {
                &mut self.metadata
            }
            $($methods)*
        }
    };
}

kube_object!(Service, "services", {
    fn exceeded_cap(&self) -> Option<&'static str> {
        let ports = self.spec.as_ref().map_or(0, |spec| spec.ports.len());
        (ports > MAX_SERVICE_PORTS).then_some("has more than 1000 ports")
    }
    fn clear(&mut self) {
        self.spec = None;
    }
});

kube_object!(Secret, "secrets", {
    fn clear(&mut self) {
        self.clear_data();
        self.tls = OnceLock::from(Err(DOES_NOT_FIT));
        self.ca = OnceLock::from(Err(DOES_NOT_FIT));
    }
    fn bound(&mut self) {
        let _ = (self.tls(), self.ca());
        self.clear_data();
    }
    fn derived_bytes(&self) -> usize {
        // A short name takes many times its size in the certificate.
        const NAME_BYTES: usize = 64;
        self.tls().map_or(0, |tls| tls.dns_names.len() * NAME_BYTES)
    }
});

const DOES_NOT_FIT: &str = "does not fit into the limits for objects";

kube_object!(ConfigMap, "configmaps", {
    fn is_needed(&self) -> bool {
        self.data.contains_key(CA_FILE) || !matches!(self.ca.get(), None | Some(Err(NO_CA)))
    }
    fn clear(&mut self) {
        self.data = BTreeMap::new();
        self.ca = OnceLock::from(Err(DOES_NOT_FIT));
    }
    fn bound(&mut self) {
        let _ = self.ca();
        self.data = BTreeMap::new();
    }
});

kube_object!(BackendTlsPolicy, "backendtlspolicies", {
    const PROTECTS: bool = true;

    fn exceeded_cap(&self) -> Option<&'static str> {
        if self.spec.target_refs.len() > MAX_POLICY_TARGETS {
            Some("has more than 16 targetRefs")
        } else if self.spec.validation.ca_certificate_refs.len() > MAX_CA_CERTIFICATE_REFS {
            Some("has more than 16 caCertificateRefs")
        } else {
            None
        }
    }
    fn clear(&mut self) {
        self.spec = BackendTlsPolicySpec::default();
    }
    fn take_own_status(&mut self, controller_name: &str) -> bool {
        let Some(status) = &mut self.status else {
            return false;
        };
        let has_own = take_own_entries(&mut status.ancestors, controller_name);
        if status.ancestors.is_empty() {
            self.status = None;
        }
        has_own
    }
    fn mark_own_status(&mut self, controller_name: &str) {
        let status = self.status.get_or_insert_default();
        status.ancestors.push(own_parent_mark(controller_name));
    }
});

kube_object!(EndpointSlice, "endpointslices", {
    fn exceeded_cap(&self) -> Option<&'static str> {
        (self.endpoints.len() > MAX_SLICE_ENDPOINTS || self.ports.len() > MAX_SLICE_PORTS)
            .then_some("has more than 1000 endpoints or ports")
    }
    fn clear(&mut self) {
        self.endpoints = Vec::new();
        self.ports = Vec::new();
    }
});

kube_object!(IngressClass, "ingressclasses", {
    fn clear(&mut self) {}
});

kube_object!(GatewayClass, "gatewayclasses", {
    fn clear(&mut self) {}
});

kube_object!(Ingress, "ingresses", {
    fn exceeded_cap(&self) -> Option<&'static str> {
        let spec = self.spec.as_ref()?;
        let paths = |r: &IngressRule| r.http.as_ref().map_or(1, |h| h.paths.len().max(1));
        let tls_hosts: usize = spec.tls.iter().map(|t| t.hosts.len()).sum();
        if spec.rules.iter().map(paths).sum::<usize>() > MAX_INGRESS_PATHS {
            Some("has more than 1000 paths")
        } else if spec.tls.len() > MAX_INGRESS_TLS_ENTRIES || tls_hosts > MAX_INGRESS_TLS_ENTRIES {
            Some("has more than 1000 spec.tls entries or hosts")
        } else {
            None
        }
    }
    fn clear(&mut self) {
        if let Some(spec) = &mut self.spec {
            spec.rules = Vec::new();
            spec.tls = Vec::new();
            spec.default_backend = None;
        }
    }
});

kube_object!(Gateway, "gateways", {
    const PROTECTS: bool = true;
    const PROTECTS_WHEN_CLEARED: bool = true;

    fn derived_bytes(&self) -> usize {
        match self.metadata.over_limit {
            Some(_) => 0,
            None => self.spec.listeners.len() * STATUS_ENTRY_BYTES,
        }
    }

    fn exceeded_cap(&self) -> Option<&'static str> {
        let listeners = &self.spec.listeners;
        let refs = |l: &GatewayListener| l.tls.as_ref().map_or(0, |t| t.certificate_refs.len());
        if listeners.len() > MAX_GATEWAY_LISTENERS {
            Some("has more than 64 listeners")
        } else if listeners
            .iter()
            .any(|l| refs(l) > MAX_LISTENER_CERTIFICATE_REFS)
        {
            Some("has a listener with more than 64 certificateRefs")
        } else if client_validations(&self.spec)
            .any(|v| v.ca_certificate_refs.len() > MAX_CA_CERTIFICATE_REFS)
        {
            Some("has more than 16 caCertificateRefs for clients of one port")
        } else if listeners
            .iter()
            .any(|l| selector_terms(l) > MAX_SELECTOR_TERMS)
        {
            Some("has a listener that selects namespaces by more than 1000 labels and values")
        } else {
            None
        }
    }
    /// Keeps the hostnames of listeners that verify clients, as others could serve them to everybody.
    fn clear(&mut self) {
        let listeners = self.spec.listeners.iter();
        let verifying = listeners.filter(|l| l.is_https() && self.client_validation(l).is_some());
        // Those also decide which routes get the hostname over plain HTTP.
        let allowed_routes = |listener: &GatewayListener| {
            let mut allowed = listener.allowed_routes.clone()?;
            if selector_terms(listener) > MAX_KEPT_SELECTOR_TERMS {
                allowed.namespaces.as_mut()?.selector = None;
            }
            Some(allowed)
        };
        let verifying = verifying.map(|listener| GatewayListener {
            name: listener.name.clone(),
            hostname: listener.hostname.clone(),
            port: listener.port,
            protocol: listener.protocol.clone(),
            tls: Some(GatewayTlsConfig {
                frontend_validation: Some(FrontendValidation::default()),
                ..Default::default()
            }),
            allowed_routes: allowed_routes(listener),
        });
        self.spec.listeners = verifying.collect();
        self.spec.tls = None;
    }
});

impl Gateway {
    /// How a listener verifies clients: its own settings, else those for its port, else those of the Gateway.
    pub fn client_validation<'a>(
        &'a self,
        listener: &'a GatewayListener,
    ) -> Option<&'a FrontendValidation> {
        let own = listener.tls.as_ref();
        let own = own.and_then(|tls| tls.frontend_validation.as_ref());
        let of_gateway = || {
            let frontend = self.spec.tls.as_ref()?.frontend.as_ref()?;
            let mut ports = frontend.per_port.iter();
            let of_port = ports.find(|port| port.port == listener.port);
            let config = of_port.map(|port| &port.tls).or(frontend.default.as_ref());
            config?.validation.as_ref()
        };
        own.or_else(of_gateway)
    }

    /// Whether it is not known which listeners it has.
    pub fn is_unknown(&self) -> bool {
        matches!(
            self.metadata.over_limit,
            Some(UNREADABLE | TOO_MANY_ENTRIES)
        )
    }
}

impl GatewayListener {
    pub fn is_https(&self) -> bool {
        self.protocol.eq_ignore_ascii_case("HTTPS")
    }
}

/// Reasons for an object without its content.
pub const UNREADABLE: &str = "cannot be read";
pub const TOO_MANY_ENTRIES: &str = "has more than 20000 list entries";

fn client_validations(spec: &GatewaySpec) -> impl Iterator<Item = &FrontendValidation> {
    let frontend = spec.tls.iter().flat_map(|tls| &tls.frontend);
    let of_ports = frontend
        .clone()
        .flat_map(|f| f.per_port.iter().map(|port| &port.tls));
    let configs = frontend.flat_map(|f| &f.default).chain(of_ports);
    let of_listeners = spec.listeners.iter().flat_map(|l| &l.tls);
    let of_listeners = of_listeners.flat_map(|tls| &tls.frontend_validation);
    configs
        .flat_map(|config| &config.validation)
        .chain(of_listeners)
}

fn selector_terms(listener: &GatewayListener) -> usize {
    let namespaces = listener
        .allowed_routes
        .as_ref()
        .and_then(|a| a.namespaces.as_ref());
    let selector = namespaces.and_then(|namespaces| namespaces.selector.as_ref());
    selector.map_or(0, LabelSelector::terms)
}

kube_object!(Namespace, "namespaces", {
    fn exceeded_cap(&self) -> Option<&'static str> {
        (self.metadata.labels.len() > MAX_NAMESPACE_LABELS).then_some("has more than 1000 labels")
    }
    fn clear(&mut self) {}
});

kube_object!(HttpRoute, "httproutes", {
    fn exceeded_cap(&self) -> Option<&'static str> {
        let spec = &self.spec;
        let matches = spec.rules.iter().map(|r| r.matches.len());
        let refs = spec.rules.iter().map(|r| r.backend_refs.len());
        route_over_limit(&spec.parent_refs, &spec.hostnames, matches, refs)
    }
    fn clear(&mut self) {
        self.spec.rules = Vec::new();
        self.spec.hostnames = Vec::new();
        self.spec.parent_refs.truncate(MAX_ROUTE_PARENT_REFS);
    }
    fn derived_bytes(&self) -> usize {
        self.spec.parent_refs.len() * STATUS_ENTRY_BYTES
    }
    fn take_own_status(&mut self, controller_name: &str) -> bool {
        HttpRouteStatus::take_own(&mut self.status, controller_name)
    }
    fn mark_own_status(&mut self, controller_name: &str) {
        let status = self.status.get_or_insert_default();
        status.parents.push(own_parent_mark(controller_name));
    }
});

kube_object!(GrpcRoute, "grpcroutes", {
    fn exceeded_cap(&self) -> Option<&'static str> {
        let spec = &self.spec;
        let matches = spec.rules.iter().map(|r| r.matches.len());
        let refs = spec.rules.iter().map(|r| r.backend_refs.len());
        route_over_limit(&spec.parent_refs, &spec.hostnames, matches, refs)
    }
    fn clear(&mut self) {
        self.spec.rules = Vec::new();
        self.spec.hostnames = Vec::new();
        self.spec.parent_refs.truncate(MAX_ROUTE_PARENT_REFS);
    }
    fn derived_bytes(&self) -> usize {
        self.spec.parent_refs.len() * STATUS_ENTRY_BYTES
    }
    fn take_own_status(&mut self, controller_name: &str) -> bool {
        HttpRouteStatus::take_own(&mut self.status, controller_name)
    }
    fn mark_own_status(&mut self, controller_name: &str) {
        let status = self.status.get_or_insert_default();
        status.parents.push(own_parent_mark(controller_name));
    }
});

kube_object!(ReferenceGrant, "referencegrants", {
    fn exceeded_cap(&self) -> Option<&'static str> {
        (self.spec.from.len() > MAX_GRANT_ENTRIES || self.spec.to.len() > MAX_GRANT_ENTRIES)
            .then_some("has more than 64 from or to entries")
    }
    fn clear(&mut self) {
        self.spec = ReferenceGrantSpec::default();
    }
});

fn route_over_limit(
    parent_refs: &[ParentReference],
    hostnames: &[String],
    matches_per_rule: impl Iterator<Item = usize>,
    mut refs_per_rule: impl Iterator<Item = usize>,
) -> Option<&'static str> {
    if parent_refs.len() > MAX_ROUTE_PARENT_REFS {
        Some("has more than 32 parentRefs")
    } else if hostnames.len() > MAX_ROUTE_HOSTNAMES {
        Some("has more than 64 hostnames")
    } else if matches_per_rule.map(|n| n.max(1)).sum::<usize>() > MAX_ROUTE_MATCHES {
        Some("has more than 1000 matches")
    } else if refs_per_rule.any(|n| n > MAX_RULE_BACKEND_REFS) {
        Some("has a rule with more than 64 backendRefs")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_kubernetes_explicit_null_slices_and_maps() {
        // Real kube-apiserver EndpointSliceList payload where empty slices serialize as `null`
        let ep_list_json = r#"{
            "metadata": {"resourceVersion": "42"},
            "items": [
                {
                    "metadata": {"name": "headless-svc-abc", "namespace": "default", "labels": null, "annotations": null},
                    "addressType": "IPv4",
                    "endpoints": null,
                    "ports": null
                },
                {
                    "metadata": {"name": "no-ports-svc-def", "namespace": "default"},
                    "addressType": "IPv4",
                    "endpoints": [{"addresses": null, "conditions": {"ready": true}}],
                    "ports": null
                }
            ]
        }"#;
        let list: KubeList<EndpointSlice> = serde_json::from_str(ep_list_json)
            .expect("EndpointSliceList with null fields must decode");
        assert_eq!(list.items.len(), 2);
        assert!(list.items[0].endpoints.is_empty());
        assert!(list.items[0].ports.is_empty());
        assert!(list.items[0].metadata.labels.is_empty());
        assert!(list.items[1].endpoints[0].addresses.is_empty());

        let empty_list: KubeList<Service> =
            serde_json::from_str(r#"{"metadata": null, "items": null}"#)
                .expect("KubeList with null items must decode");
        assert!(empty_list.items.is_empty());

        let secret: Secret = serde_json::from_str(r#"{"metadata": {"name": "s"}, "data": null}"#)
            .expect("Secret with null data must decode");
        assert!(secret.data.is_empty());

        let ing: Ingress = serde_json::from_str(
            r#"{"metadata": {"name": "i"}, "spec": {"tls": null, "rules": null}}"#,
        )
        .expect("Ingress with null tls/rules must decode");
        assert!(ing.spec.unwrap().rules.is_empty());

        let route: HttpRoute = serde_json::from_str(
            r#"{"metadata": {"name": "r"}, "spec": {"parentRefs": null, "hostnames": null, "rules": [{"matches": null, "filters": null, "backendRefs": null}]}}"#,
        )
        .expect("HttpRoute with null slices must decode");
        assert_eq!(route.spec.rules.len(), 1);
        assert!(route.spec.rules[0].backend_refs.is_empty());
    }

    fn bounded<T: KubeObject>(value: serde_json::Value) -> T {
        let mut object: T = serde_json::from_value(value).unwrap();
        object.bound();
        object
    }

    #[test]
    fn decoding_keeps_only_what_is_used() {
        let secret: Secret = serde_json::from_value(serde_json::json!({
            "metadata": {
                "name": "s",
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"tls.key\":\"c2VjcmV0\"}}",
                    "axle.io/timeout": "5s"
                },
                "labels": { "team": "a", "kubernetes.io/service-name": "svc" }
            },
            "data": { "tls.crt": "Y2VydA==", "tls.key": null, "ca.crt": "x", "filler": "y" }
        }))
        .unwrap();
        assert_eq!(secret.metadata.annotations.len(), 1);
        assert_eq!(secret.metadata.labels.len(), 1);
        assert_eq!(
            secret.data.keys().collect::<Vec<_>>(),
            ["ca.crt", "tls.crt"]
        );
        assert!(!format!("{secret:?}").contains("Y2VydA"));

        let namespace: Namespace = serde_json::from_value(serde_json::json!({
            "metadata": { "name": "n", "annotations": { "axle.io/timeout": "" }, "labels": { "a": "b" } },
            "spec": { "finalizers": ["kubernetes"] }
        }))
        .unwrap();
        assert_eq!(namespace.metadata.labels.len(), 1);
        assert!(namespace.metadata.annotations.is_empty());

        // Of all ConfigMaps, only those with certificate authorities are kept at all.
        let config_map = |data: serde_json::Value| -> ConfigMap {
            bounded(serde_json::json!({ "metadata": { "name": "c" }, "data": data }))
        };
        assert!(!config_map(serde_json::json!({ "other": "x" })).is_needed());
        assert!(!config_map(serde_json::Value::Null).is_needed());
        let invalid = config_map(serde_json::json!({ "ca.crt": "x", "other": "y" }));
        assert!(invalid.is_needed() && invalid.data.is_empty());
        assert_eq!(invalid.ca().unwrap_err(), "has no certificate in ca.crt");
    }

    #[test]
    fn bounding_a_secret_parses_it_once_and_clears_its_data() {
        crate::tls::ensure_crypto_provider();
        let data = crate::k8s::tls_secret::tests::secret_data(&["a.example.com"], 0);
        let encoded: usize = data.values().map(String::len).sum();
        let mut secret = Secret::default();
        secret.data = data;
        crate::util::CLEARED_BYTES.set(0);
        secret.bound();
        assert!(secret.data.is_empty());
        assert!(crate::util::CLEARED_BYTES.get() >= encoded);
        let copy = secret.clone();
        assert!(Arc::ptr_eq(secret.tls().unwrap(), copy.tls().unwrap()));

        // Its names count as well, as short ones occupy much more than their size in the certificate.
        let names: Vec<String> = (0..1000).map(|i| format!("a{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let data = crate::k8s::tls_secret::tests::secret_data(&names, 0);
        let mut secret = Secret::default();
        secret.data = data;
        secret.bound();
        assert_eq!(secret.derived_bytes(), 64 * 1000);
        let parents = vec![serde_json::json!({ "name": "gw" }); 32];
        let spec = serde_json::json!({ "parentRefs": parents, "rules": [] });
        let route: HttpRoute = bounded(serde_json::json!({ "metadata": {}, "spec": spec }));
        assert_eq!(route.derived_bytes(), 32 * STATUS_ENTRY_BYTES);
    }

    #[test]
    fn objects_beyond_a_cap_are_emptied_but_stay_identifiable() {
        let tls: Vec<_> = (0..1001)
            .map(|_| serde_json::json!({ "secretName": "big" }))
            .collect();
        let ing: Ingress = bounded(serde_json::json!({
            "metadata": { "name": "i", "namespace": "a" },
            "spec": { "ingressClassName": "axle", "tls": tls, "rules": [{ "host": "a.example.com" }] }
        }));
        assert!(ing.metadata.over_limit.unwrap().contains("spec.tls"));
        let spec = ing.spec.unwrap();
        assert!(spec.tls.is_empty() && spec.rules.is_empty());
        assert_eq!(spec.ingress_class_name.as_deref(), Some("axle"));

        let listeners: Vec<_> = (0..65)
            .map(|i| serde_json::json!({ "name": format!("l{i}"), "port": 80, "protocol": "HTTP" }))
            .collect();
        let gw: Gateway = bounded(serde_json::json!({
            "metadata": { "name": "g" },
            "spec": { "gatewayClassName": "axle", "listeners": listeners }
        }));
        assert!(gw.metadata.over_limit.is_some() && gw.spec.listeners.is_empty());
        assert_eq!(gw.spec.gateway_class_name, "axle");

        let matches: Vec<_> = (0..1001).map(|_| serde_json::json!({})).collect();
        let route: HttpRoute = bounded(serde_json::json!({
            "metadata": { "name": "r" },
            "spec": { "parentRefs": [{ "name": "g" }], "rules": [{ "matches": matches }] }
        }));
        assert!(route.metadata.over_limit.is_some() && route.spec.rules.is_empty());
        assert_eq!(route.spec.parent_refs.len(), 1);
    }
}
