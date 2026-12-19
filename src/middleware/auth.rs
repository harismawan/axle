use crate::cluster::ClusterIntrospectionCache;
use crate::config::{
    ApiKeyAuthConfig, AuthConfig, AuthorizationConfig, CircuitBreakerConfig, ConfigError,
    IntrospectionAuthConfig, IntrospectionClientAuth, JwtAuthConfig, MtlsAuthConfig,
};
use crate::middleware::circuit_breaker::CircuitBreaker;
use crate::middleware::rate_limit::IdentityBucketKey;
use crate::proxy::l7::aggregate::{read_limited_body, BodyReadError};
use crate::proxy::l7::client::{UpstreamBody, UpstreamClient};
use crate::sharded_map::FastShardedMap;
use arc_swap::ArcSwap;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, StatusCode};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use parking_lot::Mutex as SyncMutex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Mutex};
use tracing::warn;

#[derive(Debug, Clone)]
pub enum AuthError {
    Unauthorized(&'static str),
    Forbidden {
        message: &'static str,
        www_authenticate: Option<HeaderValue>,
    },
    ServiceUnavailable(&'static str),
}

/// Pre-compiled per-route scope and role authorization policy evaluated against token claims.
pub struct CompiledAuthorization {
    scopes_all: Vec<String>,
    scopes_any: Vec<String>,
    roles_all: Vec<String>,
    roles_any: Vec<String>,
    roles_claim_path: Vec<String>,
    scope_claim_path: Vec<String>,
    accept_scp_fallback: bool,
    insufficient_scope_header: HeaderValue,
}

impl CompiledAuthorization {
    pub fn compile(cfg: &AuthorizationConfig) -> Self {
        let roles_claim_path: Vec<String> = cfg
            .roles_claim
            .split('.')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let scope_claim_path: Vec<String> = cfg
            .scope_claim
            .split('.')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let accept_scp_fallback = scope_claim_path.len() == 1 && scope_claim_path[0] == "scope";

        // RFC 6750 §3.1: WWW-Authenticate: Bearer error="insufficient_scope"[, scope="..."]
        let mut scope_hint: Vec<&str> = Vec::new();
        for s in cfg.scopes_all.iter().chain(cfg.scopes_any.iter()) {
            if !scope_hint.contains(&s.as_str()) {
                scope_hint.push(s.as_str());
            }
        }
        let www_auth_str = if !scope_hint.is_empty()
            && scope_hint.iter().all(|s| {
                s.bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
            }) {
            format!(
                "Bearer error=\"insufficient_scope\", scope=\"{}\"",
                scope_hint.join(" ")
            )
        } else {
            "Bearer error=\"insufficient_scope\"".to_string()
        };
        let insufficient_scope_header = HeaderValue::from_str(&www_auth_str)
            .unwrap_or_else(|_| HeaderValue::from_static("Bearer error=\"insufficient_scope\""));

        Self {
            scopes_all: cfg.scopes_all.clone(),
            scopes_any: cfg.scopes_any.clone(),
            roles_all: cfg.roles_all.clone(),
            roles_any: cfg.roles_any.clone(),
            roles_claim_path,
            scope_claim_path,
            accept_scp_fallback,
            insufficient_scope_header,
        }
    }

    pub fn evaluate(&self, claims: &serde_json::Map<String, Value>) -> Result<(), AuthError> {
        if !self.scopes_all.is_empty() || !self.scopes_any.is_empty() {
            let scope_val = lookup_claim_path(claims, &self.scope_claim_path).or_else(|| {
                self.accept_scp_fallback
                    .then(|| claims.get("scp"))
                    .flatten()
            });
            check_required_tokens(scope_val, true, &self.scopes_all, &self.scopes_any, || {
                AuthError::Forbidden {
                    message: "insufficient scope",
                    www_authenticate: Some(self.insufficient_scope_header.clone()),
                }
            })?;
        }

        if !self.roles_all.is_empty() || !self.roles_any.is_empty() {
            let roles_val = lookup_claim_path(claims, &self.roles_claim_path);
            check_required_tokens(roles_val, false, &self.roles_all, &self.roles_any, || {
                AuthError::Forbidden {
                    message: "insufficient role",
                    www_authenticate: None,
                }
            })?;
        }

        Ok(())
    }
}

fn check_required_tokens(
    claim_val: Option<&Value>,
    split_array_whitespace: bool,
    required_all: &[String],
    required_any: &[String],
    on_denied: impl FnOnce() -> AuthError,
) -> Result<(), AuthError> {
    let mut tokens: smallvec::SmallVec<[&str; 8]> = smallvec::SmallVec::new();
    if let Some(val) = claim_val {
        collect_claim_tokens(val, split_array_whitespace, &mut tokens);
    }
    if !required_all
        .iter()
        .all(|req| tokens.contains(&req.as_str()))
        || (!required_any.is_empty()
            && !required_any
                .iter()
                .any(|req| tokens.contains(&req.as_str())))
    {
        return Err(on_denied());
    }
    Ok(())
}

fn compile_propagate_claims(
    cfg: &HashMap<String, String>,
) -> Result<Vec<(String, HeaderName)>, ConfigError> {
    let mut out = Vec::with_capacity(cfg.len());
    for (claim, hdr) in cfg {
        let hn = HeaderName::from_bytes(hdr.as_bytes()).map_err(|e| {
            ConfigError::Compile(format!("invalid propagate_claims header '{hdr}': {e}"))
        })?;
        let lower = hn.as_str();
        if matches!(
            lower,
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "upgrade"
                | "proxy-authenticate"
                | "proxy-authorization"
        ) {
            return Err(ConfigError::Compile(format!(
                "propagate_claims header '{hdr}' is a forbidden hop-by-hop or framing header"
            )));
        }
        out.push((claim.clone(), hn));
    }
    Ok(out)
}

#[inline]
fn process_verified_claims(
    claims: &serde_json::Map<String, Value>,
    authz: Option<&CompiledAuthorization>,
    rl_claim_path: Option<&[String]>,
    propagate_claims: &[(String, HeaderName)],
    propagated: &mut smallvec::SmallVec<[(HeaderName, HeaderValue); 4]>,
    rl_identity: &mut Option<IdentityBucketKey>,
) -> Result<(), AuthError> {
    if let Some(policy) = authz {
        policy.evaluate(claims)?;
    }
    if let Some(path) = rl_claim_path {
        *rl_identity = extract_identity_from_claims(claims, path);
    }
    for (claim_key, target_header) in propagate_claims {
        if let Some(claim_val) = claims.get(claim_key) {
            let hv_res = match claim_val {
                Value::String(s) => HeaderValue::from_str(s),
                other => HeaderValue::from_str(&other.to_string()),
            };
            if let Ok(hv) = hv_res {
                propagated.push((target_header.clone(), hv));
            }
        }
    }
    Ok(())
}

fn lookup_claim_path<'a>(
    claims: &'a serde_json::Map<String, Value>,
    path: &[String],
) -> Option<&'a Value> {
    let first = path.first()?;
    let mut curr = claims.get(first)?;
    for seg in &path[1..] {
        curr = curr.as_object()?.get(seg)?;
    }
    Some(curr)
}

#[inline]
fn extract_identity_from_claims(
    claims: &serde_json::Map<String, Value>,
    path: &[String],
) -> Option<IdentityBucketKey> {
    let val = lookup_claim_path(claims, path)?;
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty())
                .then(|| IdentityBucketKey::from_identity_bytes(trimmed.as_bytes()))
        }
        Value::Number(n) => {
            let s = n.to_string();
            Some(IdentityBucketKey::from_identity_bytes(s.as_bytes()))
        }
        Value::Bool(b) => Some(IdentityBucketKey::from_identity_bytes(if *b {
            b"true"
        } else {
            b"false"
        })),
        _ => None,
    }
}

fn collect_claim_tokens<'a>(
    val: &'a Value,
    split_ws: bool,
    out: &mut smallvec::SmallVec<[&'a str; 8]>,
) {
    match val {
        Value::String(s) => {
            if split_ws {
                for tok in s.split_whitespace() {
                    out.push(tok);
                }
            } else if !s.is_empty() {
                out.push(s.as_str());
            }
        }
        Value::Array(arr) => {
            // Never split JSON array elements on whitespace: an element like `"not admin"`
            // is a single role/scope identifier, not two separate tokens.
            for item in arr {
                if let Value::String(s) = item {
                    if !s.is_empty() {
                        out.push(s.as_str());
                    }
                }
            }
        }
        _ => {}
    }
}

/// Extract a bearer token from an auth header value.
/// Handles RFC 7235 case-insensitive `Bearer ` scheme, rejects other explicit schemes
/// (e.g., `Basic ...`), rejects bare scheme names or embedded whitespace, and preserves
/// raw schemeless tokens for custom headers.
fn extract_bearer_token(raw: &str) -> Result<&str, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("bearer") {
        return Err(AuthError::Unauthorized("empty bearer token"));
    }
    if trimmed.eq_ignore_ascii_case("basic") {
        return Err(AuthError::Unauthorized("unsupported authorization scheme"));
    }
    if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
        if scheme.eq_ignore_ascii_case("bearer") {
            let tok = rest.trim();
            if tok.is_empty() {
                return Err(AuthError::Unauthorized("empty bearer token"));
            }
            if tok.chars().any(char::is_whitespace) {
                return Err(AuthError::Unauthorized("malformed bearer token"));
            }
            return Ok(tok);
        }
        return Err(AuthError::Unauthorized("unsupported authorization scheme"));
    }
    Ok(trimmed)
}

/// Extract a single UTF-8 authentication header value, failing closed on duplicate headers
/// so smuggled secondary credentials cannot reach upstream services unvalidated.
fn single_auth_header<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
    missing_msg: &'static str,
    duplicate_msg: &'static str,
) -> Result<&'a str, AuthError> {
    let mut all = headers.get_all(name).iter();
    let first = all.next().ok_or(AuthError::Unauthorized(missing_msg))?;
    if all.next().is_some() {
        return Err(AuthError::Unauthorized(duplicate_msg));
    }
    first
        .to_str()
        .map_err(|_| AuthError::Unauthorized(missing_msg))
}

/// Pre-parsed X.509 certificate details for filtered Traefik `passTLSClientCert.info` formatting.
#[cfg(feature = "pangolin")]
#[derive(Debug, Clone)]
pub struct TraefikCertDetails {
    pub subject_attrs: Vec<(String, String)>,
    pub issuer_attrs: Vec<(String, String)>,
    pub not_before: u64,
    pub not_after: u64,
    pub serial_number: String,
}

/// Verified client certificate identity extracted once per TLS connection.
#[derive(Debug, Clone)]
pub struct ClientCertIdentity {
    pub subject: String,
    pub sans: Vec<String>,
    pub dns_sans_lower: Vec<String>,
    pub subject_header: HeaderValue,
    pub san_header: Option<HeaderValue>,
    /// Pre-formatted Traefik `X-Forwarded-Tls-Client-Cert-Info` header value
    /// (`passTLSClientCert` middleware default full format used by Pangolin mTLS).
    #[cfg(feature = "pangolin")]
    pub traefik_cert_info: Option<HeaderValue>,
    /// Pre-formatted Traefik `X-Forwarded-Tls-Client-Cert` header value (URL-encoded stripped PEM).
    #[cfg(feature = "pangolin")]
    pub traefik_cert_pem: Option<HeaderValue>,
    /// Pre-parsed X.509 fields for selective `passTLSClientCert.info` filtering.
    #[cfg(feature = "pangolin")]
    pub traefik_cert_details: Option<Arc<TraefikCertDetails>>,
}

impl ClientCertIdentity {
    /// Format an X.509 `Name` (`RdnSequence`) in forward DER order with `", "` between RDNs
    /// and `" + "` between multi-valued AVAs (preserving `x509-parser` output compatibility
    /// for `auth.mtls.allowed_subjects` and `X-Client-Cert-Subject`).
    fn format_subject_forward(name: &x509_cert::name::Name) -> String {
        use std::fmt::Write as _;

        let mut out = String::new();
        for (i, rdn) in name.as_ref().iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            for (j, atv) in rdn.as_ref().iter().enumerate() {
                if j > 0 {
                    out.push_str(" + ");
                }
                let _ = write!(out, "{atv}");
            }
        }
        out
    }

    /// Parse a verified DER-encoded leaf X.509 certificate into a `ClientCertIdentity`.
    pub fn from_der(der: &[u8]) -> Option<Self> {
        use x509_cert::der::Decode;
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::ext::pkix::SubjectAltName;

        let cert = x509_cert::Certificate::from_der(der).ok()?;
        let subject = Self::format_subject_forward(cert.tbs_certificate().subject());
        let mut sans = Vec::new();
        let mut dns_sans_lower = Vec::new();
        // Fail closed on malformed SAN extensions rather than silently ignoring them.
        if let Some((_, san_ext)) = cert
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .ok()?
        {
            for gn in &san_ext.0 {
                match gn {
                    GeneralName::DnsName(s) => {
                        let s_str = s.as_str();
                        sans.push(s_str.to_string());
                        dns_sans_lower.push(s_str.to_ascii_lowercase());
                    }
                    GeneralName::UniformResourceIdentifier(s) | GeneralName::Rfc822Name(s) => {
                        sans.push(s.as_str().to_string())
                    }
                    GeneralName::IpAddress(octets) => {
                        let bytes = octets.as_bytes();
                        if bytes.len() == 4 {
                            let ip =
                                std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                            sans.push(ip.to_string());
                        } else if bytes.len() == 16 {
                            let octets: [u8; 16] = bytes.try_into().ok()?;
                            let ip = std::net::Ipv6Addr::from(octets);
                            sans.push(ip.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        let subject_header = HeaderValue::from_str(&subject)
            .or_else(|_| HeaderValue::from_str(&percent_encode_header_bytes(&subject)))
            .ok()?;
        let san_header = if sans.is_empty() {
            None
        } else {
            let joined = sans.join(",");
            HeaderValue::from_str(&joined)
                .or_else(|_| HeaderValue::from_str(&percent_encode_header_bytes(&joined)))
                .ok()
        };
        #[cfg(feature = "pangolin")]
        let (traefik_cert_info, traefik_cert_pem, traefik_cert_details) = {
            let details = Self::extract_traefik_cert_details(&cert);
            let info = Self::format_traefik_cert_info_from_details(&details, &sans, None);
            let pem_b64 = base64::engine::general_purpose::STANDARD.encode(der);
            let pem_enc = crate::middleware::badger::percent_encode_component(&pem_b64);
            let pem = HeaderValue::from_str(&pem_enc).ok();
            (info, pem, Some(Arc::new(details)))
        };
        Some(Self {
            subject,
            sans,
            dns_sans_lower,
            subject_header,
            san_header,
            #[cfg(feature = "pangolin")]
            traefik_cert_info,
            #[cfg(feature = "pangolin")]
            traefik_cert_pem,
            #[cfg(feature = "pangolin")]
            traefik_cert_details,
        })
    }

    #[cfg(feature = "pangolin")]
    fn extract_traefik_cert_details(cert: &x509_cert::Certificate) -> TraefikCertDetails {
        let tbs = cert.tbs_certificate();
        let extract_dn = |name: &x509_cert::name::Name| -> Vec<(String, String)> {
            const ALLOWED_PREFIXES: &[&str] =
                &["CN", "O", "OU", "C", "L", "ST", "SERIALNUMBER", "DC"];
            let mut attrs = Vec::new();
            for rdn in name.as_ref().iter() {
                for atv in rdn.as_ref().iter() {
                    let s = format!("{atv}");
                    if let Some((k, _)) = s.split_once('=') {
                        let key_upper = k.trim().to_ascii_uppercase();
                        if ALLOWED_PREFIXES.contains(&key_upper.as_str()) {
                            attrs.push((key_upper, s));
                        }
                    }
                }
            }
            attrs
        };
        TraefikCertDetails {
            subject_attrs: extract_dn(tbs.subject()),
            issuer_attrs: extract_dn(tbs.issuer()),
            not_before: tbs.validity().not_before.to_unix_duration().as_secs(),
            not_after: tbs.validity().not_after.to_unix_duration().as_secs(),
            // Traefik uses Go's `big.Int.String()` (unsigned base-10 decimal) for SN.
            serial_number: be_bytes_to_decimal(tbs.serial_number().as_bytes()),
        }
    }

    #[cfg(feature = "pangolin")]
    fn format_traefik_cert_info_from_details(
        details: &TraefikCertDetails,
        sans: &[String],
        filter: Option<&crate::middleware::traefik_http::CompiledPassTlsClientCertInfo>,
    ) -> Option<HeaderValue> {
        let escape_quoted = |s: &str| -> String {
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                if ch == '\\' || ch == '"' {
                    out.push('\\');
                }
                out.push(ch);
            }
            out
        };

        let format_attrs =
            |attrs: &[(String, String)],
             dn_filter: Option<&crate::middleware::traefik_http::CompiledDistinguishedName>|
             -> String {
                let parts: Vec<&str> = attrs
                    .iter()
                    .filter(|(k, _)| dn_filter.is_none_or(|f| f.allows_attr(k)))
                    .map(|(_, full)| full.as_str())
                    .collect();
                escape_quoted(&parts.join(","))
            };

        let mut fields = Vec::with_capacity(6);
        match filter {
            None => {
                // Full Pangolin default (`passTLSClientCert: {}`)
                let subj = format_attrs(&details.subject_attrs, None);
                if !subj.is_empty() {
                    fields.push(format!("Subject=\"{subj}\""));
                }
                fields.push(format!("NB=\"{}\"", details.not_before));
                fields.push(format!("NA=\"{}\"", details.not_after));
                if !details.serial_number.is_empty() {
                    fields.push(format!("SN=\"{}\"", details.serial_number));
                }
                let iss = format_attrs(&details.issuer_attrs, None);
                if !iss.is_empty() {
                    fields.push(format!("Issuer=\"{iss}\""));
                }
                if !sans.is_empty() {
                    let escaped_sans = escape_quoted(&sans.join(","));
                    fields.push(format!("SAN=\"{escaped_sans}\""));
                }
            }
            Some(info) => {
                if let Some(ref subj_filter) = info.subject {
                    let subj = format_attrs(&details.subject_attrs, Some(subj_filter));
                    if !subj.is_empty() {
                        fields.push(format!("Subject=\"{subj}\""));
                    }
                }
                if info.not_before {
                    fields.push(format!("NB=\"{}\"", details.not_before));
                }
                if info.not_after {
                    fields.push(format!("NA=\"{}\"", details.not_after));
                }
                if info.serial_number && !details.serial_number.is_empty() {
                    fields.push(format!("SN=\"{}\"", details.serial_number));
                }
                if let Some(ref iss_filter) = info.issuer {
                    let iss = format_attrs(&details.issuer_attrs, Some(iss_filter));
                    if !iss.is_empty() {
                        fields.push(format!("Issuer=\"{iss}\""));
                    }
                }
                if info.sans && !sans.is_empty() {
                    let escaped_sans = escape_quoted(&sans.join(","));
                    fields.push(format!("SAN=\"{escaped_sans}\""));
                }
            }
        }
        if fields.is_empty() {
            return None;
        }
        let raw = fields.join(",");
        let encoded = crate::middleware::badger::percent_encode_component(&raw);
        HeaderValue::from_str(&encoded).ok()
    }

    /// Format `(X-Forwarded-Tls-Client-Cert, X-Forwarded-Tls-Client-Cert-Info)` according to
    /// `passTLSClientCert` (`pem` and `info` options).
    #[cfg(feature = "pangolin")]
    pub fn format_traefik_cert_headers(
        &self,
        cfg: &crate::middleware::traefik_http::CompiledPassTlsClientCert,
    ) -> (Option<HeaderValue>, Option<HeaderValue>) {
        let pem = if cfg.pem {
            self.traefik_cert_pem.clone()
        } else {
            None
        };
        let info = match &cfg.info {
            None => {
                if cfg.pem {
                    None
                } else {
                    self.traefik_cert_info.clone()
                }
            }
            Some(info_cfg) => self.traefik_cert_details.as_deref().and_then(|d| {
                Self::format_traefik_cert_info_from_details(d, &self.sans, Some(info_cfg))
            }),
        };
        (pem, info)
    }
}

/// Percent-encode any non-visible-ASCII bytes so valid UTF-8 client certificate subjects/SANs
/// (e.g. `O=Über GmbH`, `L=東京`) can always be represented in HTTP headers without rejecting the cert.
fn percent_encode_header_bytes(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Convert a big-endian unsigned integer byte slice (X.509 serial number) to base-10 decimal.
#[cfg(feature = "pangolin")]
fn be_bytes_to_decimal(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0];
    for &b in bytes {
        let mut carry = b as u32;
        for d in &mut digits {
            let v = (*d as u32) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && *digits.last().unwrap() == 0 {
        digits.pop();
    }
    digits
        .into_iter()
        .rev()
        .map(|d| (b'0' + d) as char)
        .collect()
}

struct CompiledMtls {
    required: bool,
    allowed_subjects: HashSet<String>,
    allowed_sans: HashSet<String>,
    allowed_sans_lower: HashSet<String>,
}

impl CompiledMtls {
    fn compile(cfg: &MtlsAuthConfig) -> Self {
        Self {
            required: cfg.required
                || !cfg.allowed_subjects.is_empty()
                || !cfg.allowed_sans.is_empty(),
            allowed_subjects: cfg.allowed_subjects.iter().cloned().collect(),
            allowed_sans: cfg.allowed_sans.iter().cloned().collect(),
            allowed_sans_lower: cfg
                .allowed_sans
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
        }
    }

    fn check(&self, client_cert: Option<&ClientCertIdentity>) -> Result<(), &'static str> {
        if !self.required {
            return Ok(());
        }
        let cert = client_cert.ok_or("client certificate required")?;
        if !self.allowed_subjects.is_empty() && !self.allowed_subjects.contains(&cert.subject) {
            return Err("client certificate subject not allowed");
        }
        if !self.allowed_sans.is_empty()
            && !cert.sans.iter().any(|s| self.allowed_sans.contains(s))
            && !cert
                .dns_sans_lower
                .iter()
                .any(|d| self.allowed_sans_lower.contains(d))
        {
            return Err("client certificate SAN not allowed");
        }
        Ok(())
    }
}

const MAX_INTROSPECTION_BODY_BYTES: usize = 1024 * 1024;
const MAX_INTROSPECTION_IN_FLIGHT: usize = 1024;
const DEFAULT_INTROSPECTION_CB_MAX_ERRORS: u32 = 5;
const DEFAULT_INTROSPECTION_CB_TIMEOUT: Duration = Duration::from_secs(30);

fn form_urlencode(input: &str) -> String {
    crate::util::percent_encode_unreserved(input)
}

#[derive(Clone)]
enum IntrospectionOutcome {
    Active(Arc<serde_json::Map<String, Value>>),
    Inactive,
    Unavailable(&'static str),
}

enum IntrospectionOrigin {
    L2(Duration),
    Idp,
}

struct IntrospectionCacheEntry {
    active: bool,
    claims: Arc<serde_json::Map<String, Value>>,
    expires_at: Instant,
    generation: u64,
}

struct InFlightCleanup<'a> {
    map: &'a FastShardedMap<[u8; 32], watch::Receiver<Option<IntrospectionOutcome>>>,
    key: [u8; 32],
    disarmed: bool,
}

impl<'a> InFlightCleanup<'a> {
    fn remove_now(&mut self) {
        if !self.disarmed {
            self.disarmed = true;
            self.map.remove(&self.key);
        }
    }
}

impl Drop for InFlightCleanup<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.map.remove(&self.key);
        }
    }
}

/// Bounded SHA-256 keyed cache, singleflight coalescer, and circuit breaker for
/// RFC 7662 OAuth2 token introspection. Raw tokens are never stored or logged.
pub struct IntrospectionCache {
    max_entries: usize,
    entries: FastShardedMap<[u8; 32], IntrospectionCacheEntry>,
    eviction_order: SyncMutex<VecDeque<([u8; 32], u64)>>,
    next_generation: std::sync::atomic::AtomicU64,
    in_flight: FastShardedMap<[u8; 32], watch::Receiver<Option<IntrospectionOutcome>>>,
    circuit_breaker: CircuitBreaker,
}

impl IntrospectionCache {
    pub fn new(max_entries: usize, cb_cfg: Option<&CircuitBreakerConfig>) -> Self {
        let cb = match cb_cfg {
            Some(c) => CircuitBreaker::from_config(c),
            None => CircuitBreaker::from_config(&CircuitBreakerConfig {
                max_errors: DEFAULT_INTROSPECTION_CB_MAX_ERRORS,
                timeout: DEFAULT_INTROSPECTION_CB_TIMEOUT,
                ..Default::default()
            }),
        };
        Self {
            max_entries: max_entries.max(1),
            entries: FastShardedMap::with_capacity(max_entries.min(1024)),
            eviction_order: SyncMutex::new(VecDeque::with_capacity(max_entries.min(1024))),
            next_generation: std::sync::atomic::AtomicU64::new(1),
            in_flight: FastShardedMap::with_capacity(64),
            circuit_breaker: cb,
        }
    }

    fn insert(
        &self,
        key: [u8; 32],
        active: bool,
        claims: Arc<serde_json::Map<String, Value>>,
        expires_at: Instant,
    ) {
        let generation = self
            .next_generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let entry = IntrospectionCacheEntry {
            active,
            claims,
            expires_at,
            generation,
        };
        let mut order = self.eviction_order.lock();
        self.entries.insert(key, entry);
        order.push_back((key, generation));

        let now = Instant::now();
        while self.entries.len() > self.max_entries {
            let Some((oldest_key, oldest_gen)) = order.pop_front() else {
                break;
            };
            if oldest_gen == generation {
                // Never evict the entry we just inserted; keep it in the queue.
                order.push_back((oldest_key, oldest_gen));
                break;
            }
            self.entries
                .remove_if(&oldest_key, |_, e| e.generation == oldest_gen);
        }

        // Prevent unbounded queue growth from lazy expiry / repeated key refreshes,
        // and purge expired entries from `self.entries` as well so they never orphan.
        let max_queue = self.max_entries.saturating_mul(2).max(64);
        if order.len() > max_queue {
            order.retain(|(k, g)| {
                let status = self
                    .entries
                    .get(k)
                    .map(|e| (e.generation == *g, now < e.expires_at));
                match status {
                    Some((true, true)) => true,
                    Some((true, false)) => {
                        self.entries
                            .remove_if(k, |_, e| e.generation == *g && now >= e.expires_at);
                        false
                    }
                    _ => false,
                }
            });
        }
    }
}

struct CompiledIntrospection {
    url: http::Uri,
    url_str: String,
    header: HeaderName,
    basic_auth_header: Option<HeaderValue>,
    post_credentials_suffix: Option<String>,
    token_type_hint_suffix: Option<String>,
    timeout: Duration,
    cache_ttl: Duration,
    negative_cache_ttl: Duration,
    propagate_claims: Vec<(String, HeaderName)>,
    cache: Arc<IntrospectionCache>,
    cluster: Option<Arc<ClusterIntrospectionCache>>,
    warn_throttle: crate::util::LogThrottle,
}

impl CompiledIntrospection {
    fn compile(
        cfg: &IntrospectionAuthConfig,
        cache: Arc<IntrospectionCache>,
        cluster: Option<Arc<ClusterIntrospectionCache>>,
    ) -> Result<Self, ConfigError> {
        let redacted_url = crate::config::redact_url_userinfo(&cfg.url).into_owned();
        let url = cfg.url.parse::<http::Uri>().map_err(|e| {
            ConfigError::Compile(format!("invalid introspection url '{redacted_url}': {e}"))
        })?;
        let header = HeaderName::from_bytes(cfg.header.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid introspection header: {e}")))?;

        let (basic_auth_header, post_credentials_suffix) = match cfg.client_auth {
            IntrospectionClientAuth::Basic => {
                let raw = format!(
                    "{}:{}",
                    form_urlencode(&cfg.client_id),
                    form_urlencode(&cfg.client_secret)
                );
                let encoded = BASE64_STANDARD.encode(raw.as_bytes());
                let mut hv = HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|e| {
                    ConfigError::Compile(format!("invalid introspection Basic auth header: {e}"))
                })?;
                hv.set_sensitive(true);
                (Some(hv), None)
            }
            IntrospectionClientAuth::Post => {
                let suffix = format!(
                    "&client_id={}&client_secret={}",
                    form_urlencode(&cfg.client_id),
                    form_urlencode(&cfg.client_secret)
                );
                (None, Some(suffix))
            }
        };

        let token_type_hint_suffix = cfg
            .token_type_hint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|h| format!("&token_type_hint={}", form_urlencode(h)));

        let propagate_claims = compile_propagate_claims(&cfg.propagate_claims)?;

        Ok(Self {
            url,
            url_str: redacted_url,
            header,
            basic_auth_header,
            post_credentials_suffix,
            token_type_hint_suffix,
            timeout: cfg.timeout,
            cache_ttl: cfg.cache_ttl,
            negative_cache_ttl: cfg.negative_cache_ttl,
            propagate_claims,
            cache,
            cluster,
            warn_throttle: crate::util::LogThrottle::new(30),
        })
    }

    async fn introspect(
        &self,
        token: &str,
        client: &UpstreamClient,
    ) -> Result<Arc<serde_json::Map<String, Value>>, AuthError> {
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();

        loop {
            // 1. Fast lock-free cache lookup
            let now = Instant::now();
            if let Some(entry) = self.cache.entries.get(&key) {
                if now < entry.expires_at {
                    return if entry.active {
                        Ok(Arc::clone(&entry.claims))
                    } else {
                        Err(AuthError::Unauthorized("inactive token"))
                    };
                }
            }
            self.cache
                .entries
                .remove_if(&key, |_, e| now >= e.expires_at);

            // 2. Singleflight coalescing: only one task performs the IdP call per token hash
            let role = self.cache.in_flight.with_entry(key, |entry| {
                use std::collections::hash_map::Entry;
                match entry {
                    Entry::Occupied(occ) => Ok(Err(occ.get().clone())),
                    Entry::Vacant(vac) => {
                        if self.cache.in_flight.len() >= MAX_INTROSPECTION_IN_FLIGHT {
                            return Err(AuthError::ServiceUnavailable(
                                "too many concurrent token introspection requests",
                            ));
                        }
                        let (tx, rx) = watch::channel(None);
                        vac.insert(rx);
                        Ok(Ok(tx))
                    }
                }
            })?;
            let leader_tx = match role {
                Ok(tx) => tx,
                Err(mut rx) => {
                    if rx.wait_for(|v| v.is_some()).await.is_ok() {
                        if let Some(outcome) = rx.borrow().clone() {
                            return match outcome {
                                IntrospectionOutcome::Active(claims) => Ok(claims),
                                IntrospectionOutcome::Inactive => {
                                    Err(AuthError::Unauthorized("inactive token"))
                                }
                                IntrospectionOutcome::Unavailable(msg) => {
                                    Err(AuthError::ServiceUnavailable(msg))
                                }
                            };
                        }
                    }
                    // Leader was cancelled before publishing; loop and retry cleanly
                    continue;
                }
            };

            let cleanup = InFlightCleanup {
                map: &self.cache.in_flight,
                key,
                disarmed: false,
            };

            let l2_hit = if !self.cache_ttl.is_zero() || !self.negative_cache_ttl.is_zero() {
                if let Some(cluster) = &self.cluster {
                    Box::pin(cluster.get(&key))
                        .await
                        .and_then(|(active, claims, remaining_ttl)| {
                            if (active && self.cache_ttl.is_zero())
                                || (!active && self.negative_cache_ttl.is_zero())
                            {
                                return None;
                            }
                            let outcome = if active {
                                IntrospectionOutcome::Active(claims)
                            } else {
                                IntrospectionOutcome::Inactive
                            };
                            Some((outcome, remaining_ttl))
                        })
                } else {
                    None
                }
            } else {
                None
            };

            let (outcome, origin) = match l2_hit {
                Some((outcome, remaining_ttl)) => (outcome, IntrospectionOrigin::L2(remaining_ttl)),
                None => (self.call_idp(token, client).await, IntrospectionOrigin::Idp),
            };

            return self.complete_introspection(key, outcome, origin, cleanup, leader_tx);
        }
    }

    fn complete_introspection(
        &self,
        key: [u8; 32],
        outcome: IntrospectionOutcome,
        origin: IntrospectionOrigin,
        mut cleanup: InFlightCleanup<'_>,
        leader_tx: watch::Sender<Option<IntrospectionOutcome>>,
    ) -> Result<Arc<serde_json::Map<String, Value>>, AuthError> {
        let write_l2 = matches!(origin, IntrospectionOrigin::Idp);

        // Validate exp/nbf and cache active/inactive outcomes (never cache 503 outage errors)
        let (waiter_outcome, result) = match outcome {
            IntrospectionOutcome::Active(claims) => {
                let mut ttl = match origin {
                    IntrospectionOrigin::L2(remaining_ttl) => remaining_ttl.min(self.cache_ttl),
                    IntrospectionOrigin::Idp => self.cache_ttl,
                };
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs_f64();
                let not_yet_valid = claims
                    .get("nbf")
                    .and_then(|v| v.as_f64())
                    .is_some_and(|nbf_secs| nbf_secs > now_unix);
                let expired = if let Some(exp_secs) = claims.get("exp").and_then(|v| v.as_f64()) {
                    if exp_secs <= now_unix {
                        true
                    } else {
                        if let Ok(remaining) =
                            Duration::try_from_secs_f64((exp_secs - now_unix).max(0.0))
                        {
                            ttl = ttl.min(remaining);
                        }
                        false
                    }
                } else {
                    false
                };

                if expired {
                    (
                        IntrospectionOutcome::Inactive,
                        Err(AuthError::Unauthorized("expired token")),
                    )
                } else if not_yet_valid {
                    (
                        IntrospectionOutcome::Inactive,
                        Err(AuthError::Unauthorized("token not yet valid")),
                    )
                } else {
                    if !ttl.is_zero() {
                        if let Some(expires_at) = Instant::now().checked_add(ttl) {
                            self.cache
                                .insert(key, true, Arc::clone(&claims), expires_at);
                        }
                        if write_l2 {
                            if let Some(cluster) = &self.cluster {
                                cluster.put_detached(&key, true, Some(claims.as_ref()), ttl);
                            }
                        }
                    }
                    (
                        IntrospectionOutcome::Active(Arc::clone(&claims)),
                        Ok(claims),
                    )
                }
            }
            IntrospectionOutcome::Inactive => {
                let ttl = match origin {
                    IntrospectionOrigin::L2(remaining_ttl) => {
                        remaining_ttl.min(self.negative_cache_ttl)
                    }
                    IntrospectionOrigin::Idp => self.negative_cache_ttl,
                };
                if !ttl.is_zero() {
                    if let Some(expires_at) = Instant::now().checked_add(ttl) {
                        self.cache
                            .insert(key, false, Arc::new(serde_json::Map::new()), expires_at);
                    }
                    if write_l2 {
                        if let Some(cluster) = &self.cluster {
                            cluster.put_detached(&key, false, None, ttl);
                        }
                    }
                }
                (
                    IntrospectionOutcome::Inactive,
                    Err(AuthError::Unauthorized("inactive token")),
                )
            }
            IntrospectionOutcome::Unavailable(msg) => (
                IntrospectionOutcome::Unavailable(msg),
                Err(AuthError::ServiceUnavailable(msg)),
            ),
        };

        cleanup.remove_now();
        let _ = leader_tx.send(Some(waiter_outcome));
        result
    }

    async fn call_idp(&self, token: &str, client: &UpstreamClient) -> IntrospectionOutcome {
        let Some(permit) = self.cache.circuit_breaker.acquire() else {
            if let Some(suppressed) = self.warn_throttle.should_log() {
                warn!(
                    url = %self.url_str,
                    suppressed,
                    "token introspection circuit breaker is open; failing closed with 503"
                );
            }
            return IntrospectionOutcome::Unavailable("token introspection service unavailable");
        };

        let mut form = String::with_capacity(token.len() + 64);
        form.push_str("token=");
        form.push_str(&form_urlencode(token));
        if let Some(hint) = &self.token_type_hint_suffix {
            form.push_str(hint);
        }
        if let Some(creds) = &self.post_credentials_suffix {
            form.push_str(creds);
        }

        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(self.url.clone())
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .header(ACCEPT, HeaderValue::from_static("application/json"));
        if let Some(basic) = &self.basic_auth_header {
            req_builder = req_builder.header(AUTHORIZATION, basic.clone());
        }
        let Ok(req) = req_builder.body(UpstreamBody::full(Bytes::from(form))) else {
            permit.record_failure();
            return IntrospectionOutcome::Unavailable("token introspection request build failed");
        };

        let deadline = tokio::time::Instant::now()
            .checked_add(self.timeout)
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(60));
        let resp = match tokio::time::timeout_at(deadline, client.request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => {
                permit.record_failure();
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        url = %self.url_str,
                        suppressed,
                        "token introspection request failed; failing closed with 503"
                    );
                }
                return IntrospectionOutcome::Unavailable(
                    "token introspection service unavailable",
                );
            }
            Err(_) => {
                permit.record_failure();
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        url = %self.url_str,
                        suppressed,
                        "token introspection request timed out; failing closed with 503"
                    );
                }
                return IntrospectionOutcome::Unavailable("token introspection service timed out");
            }
        };

        if resp.status() != StatusCode::OK {
            permit.record_failure();
            if let Some(suppressed) = self.warn_throttle.should_log() {
                warn!(
                    url = %self.url_str,
                    status = resp.status().as_u16(),
                    suppressed,
                    "token introspection returned non-200 status; failing closed with 503"
                );
            }
            return IntrospectionOutcome::Unavailable("token introspection service unavailable");
        }

        let body = match tokio::time::timeout_at(
            deadline,
            read_limited_body(resp.into_body(), MAX_INTROSPECTION_BODY_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(BodyReadError::TooLarge)) => {
                permit.record_failure();
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        url = %self.url_str,
                        suppressed,
                        "token introspection response exceeded 1 MiB limit; failing closed with 503"
                    );
                }
                return IntrospectionOutcome::Unavailable(
                    "token introspection service unavailable",
                );
            }
            Ok(Err(BodyReadError::Io(_))) | Err(_) => {
                permit.record_failure();
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        url = %self.url_str,
                        suppressed,
                        "token introspection response read failed; failing closed with 503"
                    );
                }
                return IntrospectionOutcome::Unavailable(
                    "token introspection service unavailable",
                );
            }
        };

        let parsed: serde_json::Map<String, Value> = match serde_json::from_slice(&body) {
            Ok(m) => m,
            Err(_) => {
                permit.record_failure();
                if let Some(suppressed) = self.warn_throttle.should_log() {
                    warn!(
                        url = %self.url_str,
                        suppressed,
                        "token introspection returned invalid JSON; failing closed with 503"
                    );
                }
                return IntrospectionOutcome::Unavailable(
                    "token introspection service unavailable",
                );
            }
        };

        let Some(active) = parsed.get("active").and_then(Value::as_bool) else {
            permit.record_failure();
            if let Some(suppressed) = self.warn_throttle.should_log() {
                warn!(
                    url = %self.url_str,
                    suppressed,
                    "token introspection response missing boolean 'active' field; failing closed with 503"
                );
            }
            return IntrospectionOutcome::Unavailable("token introspection service unavailable");
        };

        permit.record_success();

        if !active {
            return IntrospectionOutcome::Inactive;
        }

        if let Some(exp_secs) = parsed.get("exp").and_then(Value::as_f64) {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();
            if exp_secs <= now_unix {
                return IntrospectionOutcome::Inactive;
            }
        }

        IntrospectionOutcome::Active(Arc::new(parsed))
    }
}

pub struct CompiledAuth {
    api_key: Option<CompiledApiKey>,
    jwt: Option<CompiledJwt>,
    introspection: Option<CompiledIntrospection>,
    mtls: Option<CompiledMtls>,
    propagated_header_names: Vec<HeaderName>,
}

/// Constant-time 32-byte digest comparison (defeats timing side channels on API keys).
#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff == 0) as u8
}

/// SHA-256 hashed API key store: linear constant-time scan for typical key counts (<= 64),
/// HashSet of uniform SHA-256 digests for very large key lists.
enum ApiKeyStore {
    Linear(Vec<[u8; 32]>),
    HashedSet(HashSet<[u8; 32]>),
}

impl ApiKeyStore {
    fn from_keys(keys: &[String]) -> Self {
        if keys.len() <= 64 {
            let hashes = keys
                .iter()
                .map(|k| Sha256::digest(k.as_bytes()).into())
                .collect();
            Self::Linear(hashes)
        } else {
            let set = keys
                .iter()
                .map(|k| Sha256::digest(k.as_bytes()).into())
                .collect();
            Self::HashedSet(set)
        }
    }

    #[inline]
    fn matches(&self, candidate: &str) -> bool {
        let digest: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
        match self {
            Self::Linear(list) => {
                // Always scan every stored digest without early return so neither key length
                // nor matching index leaks through response timing.
                let mut found = 0u8;
                for stored in list {
                    found |= ct_eq_32(&digest, stored);
                }
                found != 0
            }
            Self::HashedSet(set) => set.contains(&digest),
        }
    }
}

struct CompiledApiKey {
    header: HeaderName,
    keys: ApiKeyStore,
}

enum JwtKeySource {
    Static(DecodingKey),
    Jwks(Arc<JwksCache>),
}

/// Maximum allowed JWKS response body size (1 MiB) to prevent memory exhaustion.
const MAX_JWKS_BODY_BYTES: usize = 1024 * 1024;
/// Default cooldown after a failed JWKS refresh (keeps serving stale keys without hammering).
const DEFAULT_JWKS_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct JwksKey {
    key: DecodingKey,
    alg: Option<Algorithm>,
}

struct JwksSnapshot {
    keys_by_kid: HashMap<String, JwksKey>,
    fallback_key: Option<JwksKey>,
    fetched_at: Option<Instant>,
    last_failure_at: Option<Instant>,
}

pub struct JwksCache {
    url: String,
    refresh_interval: Duration,
    failure_cooldown: Duration,
    snapshot: ArcSwap<JwksSnapshot>,
    refresh_lock: Mutex<()>,
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    kty: String,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

impl JwksCache {
    pub fn new(url: String, refresh_interval: Duration) -> Self {
        Self::with_cooldown(url, refresh_interval, DEFAULT_JWKS_FAILURE_COOLDOWN)
    }

    fn with_cooldown(url: String, refresh_interval: Duration, failure_cooldown: Duration) -> Self {
        Self {
            url,
            refresh_interval,
            failure_cooldown,
            snapshot: ArcSwap::from_pointee(JwksSnapshot {
                keys_by_kid: HashMap::new(),
                fallback_key: None,
                fetched_at: None,
                last_failure_at: None,
            }),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Maximum stale age for cached JWKS keys during prolonged JWKS endpoint outages (fails closed
    /// once exceeded so revoked keys cannot remain trusted indefinitely).
    #[inline]
    fn max_stale_age(&self) -> Duration {
        self.refresh_interval
            .saturating_mul(10)
            .max(Duration::from_secs(3600))
    }

    #[inline]
    fn is_within_stale_cap(&self, snap: &JwksSnapshot) -> bool {
        snap.fetched_at
            .is_some_and(|t| t.elapsed() < self.max_stale_age())
    }

    async fn resolve_key(
        &self,
        kid: Option<&str>,
        expected_alg: Option<Algorithm>,
        client: &UpstreamClient,
    ) -> Option<DecodingKey> {
        // Fast lock-free read path (drop Guard before any `.await` so thread-local `arc_swap`
        // fast debt slots are never pinned across suspension points).
        {
            let snap = self.snapshot.load();
            let is_fresh = snap
                .fetched_at
                .is_some_and(|t| t.elapsed() < self.refresh_interval);
            let in_failure_cooldown = snap
                .last_failure_at
                .is_some_and(|t| t.elapsed() < self.failure_cooldown);

            if is_fresh || in_failure_cooldown {
                if is_fresh || self.is_within_stale_cap(&snap) {
                    if let Some(key) = Self::lookup(&snap, kid, expected_alg) {
                        return Some(key);
                    }
                }
                // During failure cooldown or fresh-snapshot cooldown, return immediately without
                // contending on `refresh_lock` (blocks unauthenticated unknown-`kid` mutex floods).
                if in_failure_cooldown
                    || (is_fresh
                        && snap
                            .fetched_at
                            .is_some_and(|t| t.elapsed() < self.failure_cooldown))
                {
                    return None;
                }
            }
        }

        // Slow path: serialize refresh to prevent thundering herd
        let _guard = self.refresh_lock.lock().await;

        // Re-check after acquiring lock using `load_full()` so no `Guard` is held across `.await`.
        let snap2 = self.snapshot.load_full();
        if snap2
            .last_failure_at
            .is_some_and(|t| t.elapsed() < self.failure_cooldown)
        {
            return if self.is_within_stale_cap(&snap2) {
                Self::lookup(&snap2, kid, expected_alg)
            } else {
                None
            };
        }
        let is_fresh2 = snap2
            .fetched_at
            .is_some_and(|t| t.elapsed() < self.refresh_interval);
        if is_fresh2 {
            if let Some(key) = Self::lookup(&snap2, kid, expected_alg) {
                return Some(key);
            }
            // Cooldown prevents refresh storms on bogus/attacker-supplied `kid` while snapshot is fresh
            if snap2
                .fetched_at
                .is_some_and(|t| t.elapsed() < self.failure_cooldown)
            {
                return None;
            }
        }

        if let Err(err) = self.fetch_and_store(client).await {
            let keep_stale = self.is_within_stale_cap(&snap2);
            if keep_stale {
                warn!(jwks_url = %crate::config::redact_url_userinfo(&self.url), error = %err, "failed to refresh JWKS; serving stale keys during cooldown");
                self.snapshot.store(Arc::new(JwksSnapshot {
                    keys_by_kid: snap2.keys_by_kid.clone(),
                    fallback_key: snap2.fallback_key.clone(),
                    fetched_at: snap2.fetched_at,
                    last_failure_at: Some(Instant::now()),
                }));
            } else {
                warn!(jwks_url = %crate::config::redact_url_userinfo(&self.url), error = %err, "failed to refresh JWKS and stale key cap exceeded; failing closed");
                self.snapshot.store(Arc::new(JwksSnapshot {
                    keys_by_kid: HashMap::new(),
                    fallback_key: None,
                    fetched_at: None,
                    last_failure_at: Some(Instant::now()),
                }));
            }
        }

        let updated = self.snapshot.load();
        if self.is_within_stale_cap(&updated) {
            Self::lookup(&updated, kid, expected_alg)
        } else {
            None
        }
    }

    fn lookup(
        snap: &JwksSnapshot,
        kid: Option<&str>,
        expected_alg: Option<Algorithm>,
    ) -> Option<DecodingKey> {
        let entry = match kid {
            Some(id) => snap.keys_by_kid.get(id)?,
            None => snap.fallback_key.as_ref()?,
        };
        if let (Some(key_alg), Some(req_alg)) = (entry.alg, expected_alg) {
            if key_alg != req_alg {
                return None;
            }
        }
        Some(entry.key.clone())
    }

    async fn fetch_and_store(&self, client: &UpstreamClient) -> Result<(), String> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(&self.url)
            .body(UpstreamBody::empty())
            .map_err(|e| format!("invalid jwks request: {e}"))?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let resp = tokio::time::timeout_at(deadline, client.request(req))
            .await
            .map_err(|_| "jwks request timed out".to_string())?
            .map_err(|e| format!("jwks request failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("jwks returned HTTP {}", resp.status().as_u16()));
        }

        let body = tokio::time::timeout_at(
            deadline,
            read_limited_body(resp.into_body(), MAX_JWKS_BODY_BYTES),
        )
        .await
        .map_err(|_| "jwks body read timed out".to_string())?
        .map_err(|e| match e {
            BodyReadError::TooLarge => {
                format!("jwks response exceeded {} bytes limit", MAX_JWKS_BODY_BYTES)
            }
            BodyReadError::Io(msg) => format!("failed reading jwks body: {msg}"),
        })?;

        let doc: JwksDocument =
            serde_json::from_slice(&body).map_err(|e| format!("invalid jwks JSON: {e}"))?;

        let mut map: HashMap<String, JwksKey> = HashMap::with_capacity(doc.keys.len());
        let mut kidless_keys: Vec<JwksKey> = Vec::new();

        for entry in doc.keys {
            // RFC 7517 §4.2: ignore non-signature keys (e.g. `use: "enc"`).
            if entry.key_use.as_deref().is_some_and(|u| u != "sig") {
                continue;
            }
            // RFC 7517 §4.3: if `key_ops` is present, it MUST include `"verify"`.
            if entry
                .key_ops
                .as_deref()
                .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
            {
                continue;
            }
            // RFC 7517 §4.4: if `alg` is present, it MUST be a supported asymmetric signing algorithm.
            let jwk_alg = match entry.alg.as_deref() {
                None => None,
                Some("RS256") => Some(Algorithm::RS256),
                Some("RS384") => Some(Algorithm::RS384),
                Some("RS512") => Some(Algorithm::RS512),
                Some("ES256") => Some(Algorithm::ES256),
                Some("ES384") => Some(Algorithm::ES384),
                Some(_) => continue,
            };
            let parsed = match entry.kty.as_str() {
                "RSA" => match (entry.n.as_deref(), entry.e.as_deref()) {
                    (Some(n), Some(e)) => DecodingKey::from_rsa_components(n, e).ok(),
                    _ => None,
                },
                "EC" => match (entry.x.as_deref(), entry.y.as_deref()) {
                    (Some(x), Some(y)) => DecodingKey::from_ec_components(x, y).ok(),
                    _ => None,
                },
                _ => None,
            };

            if let Some(key) = parsed {
                let jk = JwksKey { key, alg: jwk_alg };
                if let Some(kid) = entry.kid {
                    map.insert(kid, jk);
                } else {
                    kidless_keys.push(jk);
                }
            }
        }

        // Only populate fallback_key when unambiguous: either exactly one kid-less key
        // exists, or the JWKS contains a single key overall.
        let fallback = if kidless_keys.len() == 1 {
            kidless_keys.pop()
        } else if kidless_keys.is_empty() && map.len() == 1 {
            map.values().next().cloned()
        } else {
            None
        };

        if map.is_empty() && fallback.is_none() {
            return Err("jwks response contained no usable signing keys".to_string());
        }

        self.snapshot.store(Arc::new(JwksSnapshot {
            keys_by_kid: map,
            fallback_key: fallback,
            fetched_at: Some(Instant::now()),
            last_failure_at: None,
        }));
        Ok(())
    }
}

struct CompiledJwt {
    header: HeaderName,
    key_source: JwtKeySource,
    validation: Validation,
    propagate_claims: Vec<(String, HeaderName)>,
}

#[derive(Deserialize)]
struct EmptyClaims {}

impl CompiledAuth {
    pub fn compile(cfg: &AuthConfig) -> Result<Self, ConfigError> {
        Self::compile_with_providers(
            cfg,
            &mut |url, interval| Arc::new(JwksCache::new(url.to_string(), interval)),
            &mut |intro| {
                Arc::new(IntrospectionCache::new(
                    intro.cache_max_entries,
                    intro.circuit_breaker.as_ref(),
                ))
            },
        )
    }

    pub fn compile_with_jwks(
        cfg: &AuthConfig,
        jwks_provider: &mut dyn FnMut(&str, Duration) -> Arc<JwksCache>,
    ) -> Result<Self, ConfigError> {
        Self::compile_with_providers(cfg, jwks_provider, &mut |intro| {
            Arc::new(IntrospectionCache::new(
                intro.cache_max_entries,
                intro.circuit_breaker.as_ref(),
            ))
        })
    }

    pub fn compile_with_caches(
        cfg: &AuthConfig,
        jwks_cache: Option<Arc<JwksCache>>,
        introspection_cache: Option<Arc<IntrospectionCache>>,
    ) -> Result<Self, ConfigError> {
        Self::compile_with_caches_and_cluster(cfg, jwks_cache, introspection_cache, None)
    }

    pub fn compile_with_caches_and_cluster(
        cfg: &AuthConfig,
        jwks_cache: Option<Arc<JwksCache>>,
        introspection_cache: Option<Arc<IntrospectionCache>>,
        cluster_introspection: Option<Arc<ClusterIntrospectionCache>>,
    ) -> Result<Self, ConfigError> {
        let mut jwks = jwks_cache;
        let mut intro_c = introspection_cache;
        Self::compile_with_providers_inner(
            cfg,
            &mut |url, interval| {
                jwks.take()
                    .unwrap_or_else(|| Arc::new(JwksCache::new(url.to_string(), interval)))
            },
            &mut |intro| {
                intro_c.take().unwrap_or_else(|| {
                    Arc::new(IntrospectionCache::new(
                        intro.cache_max_entries,
                        intro.circuit_breaker.as_ref(),
                    ))
                })
            },
            cluster_introspection,
        )
    }

    pub fn compile_with_providers(
        cfg: &AuthConfig,
        jwks_provider: &mut dyn FnMut(&str, Duration) -> Arc<JwksCache>,
        introspection_provider: &mut dyn FnMut(&IntrospectionAuthConfig) -> Arc<IntrospectionCache>,
    ) -> Result<Self, ConfigError> {
        Self::compile_with_providers_inner(cfg, jwks_provider, introspection_provider, None)
    }

    fn compile_with_providers_inner(
        cfg: &AuthConfig,
        jwks_provider: &mut dyn FnMut(&str, Duration) -> Arc<JwksCache>,
        introspection_provider: &mut dyn FnMut(&IntrospectionAuthConfig) -> Arc<IntrospectionCache>,
        cluster_introspection: Option<Arc<ClusterIntrospectionCache>>,
    ) -> Result<Self, ConfigError> {
        let api_key = match &cfg.api_key {
            Some(ak) => Some(CompiledApiKey::compile(ak)?),
            None => None,
        };
        let jwt = match &cfg.jwt {
            Some(j) => Some(CompiledJwt::compile_with_jwks(j, jwks_provider)?),
            None => None,
        };
        let introspection = match &cfg.introspection {
            Some(intro) => {
                let cache = introspection_provider(intro);
                Some(CompiledIntrospection::compile(
                    intro,
                    cache,
                    cluster_introspection,
                )?)
            }
            None => None,
        };
        let mtls = cfg.mtls.as_ref().map(CompiledMtls::compile);
        let mut propagated_header_names: Vec<HeaderName> = jwt
            .as_ref()
            .map(|j| j.propagate_claims.iter().map(|(_, h)| h.clone()).collect())
            .unwrap_or_default();
        if let Some(intro) = &introspection {
            for (_, h) in &intro.propagate_claims {
                if !propagated_header_names.contains(h) {
                    propagated_header_names.push(h.clone());
                }
            }
        }
        Ok(Self {
            api_key,
            jwt,
            introspection,
            mtls,
            propagated_header_names,
        })
    }

    /// Enforce per-route/global mTLS policy (missing cert or disallowed Subject/SAN -> 403).
    #[inline]
    pub fn check_mtls(&self, client_cert: Option<&ClientCertIdentity>) -> Result<(), &'static str> {
        match &self.mtls {
            Some(m) => m.check(client_cert),
            None => Ok(()),
        }
    }

    /// Returns all header names configured as targets of JWT claim propagation.
    #[inline]
    pub fn propagated_header_names(&self) -> &[HeaderName] {
        &self.propagated_header_names
    }

    /// Returns `true` if authentication may perform async network I/O (JWKS refresh or OAuth2
    /// introspection), so the caller can clamp it to `endpoint_deadline` without adding timer
    /// wheel overhead to purely synchronous static JWT / API key checks.
    #[inline]
    pub fn has_async_io(&self) -> bool {
        self.introspection.is_some()
            || matches!(
                self.jwt.as_ref().map(|j| &j.key_source),
                Some(JwtKeySource::Jwks(_))
            )
    }

    /// Validates incoming request headers. On success, returns any extra headers
    /// propagated from validated JWT claims.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        client: &UpstreamClient,
    ) -> Result<smallvec::SmallVec<[(HeaderName, HeaderValue); 4]>, &'static str> {
        self.authenticate_with_authz(headers, client, None)
            .await
            .map_err(|e| match e {
                AuthError::Unauthorized(msg) => msg,
                AuthError::Forbidden { message, .. } => message,
                AuthError::ServiceUnavailable(msg) => msg,
            })
    }

    /// Returns the configured API key header name when `api_key` auth is enabled.
    #[inline]
    pub fn api_key_header(&self) -> Option<&HeaderName> {
        self.api_key.as_ref().map(|ak| &ak.header)
    }

    /// Validates incoming request headers and enforces optional per-route claim authorization.
    /// Decodes JWT claims ONLY when `propagate_claims` or `authz` requires them, preserving
    /// the zero-allocation `EmptyClaims` fast path otherwise.
    pub async fn authenticate_with_authz(
        &self,
        headers: &HeaderMap,
        client: &UpstreamClient,
        authz: Option<&CompiledAuthorization>,
    ) -> Result<smallvec::SmallVec<[(HeaderName, HeaderValue); 4]>, AuthError> {
        self.authenticate_with_authz_and_rl_claim(headers, client, authz, None)
            .await
            .map(|(hdrs, _)| hdrs)
    }

    /// Full authentication & authorization path that also extracts an optional hashed
    /// `IdentityBucketKey` from a verified JWT/introspection claim when `rl_claim_path` is `Some`.
    pub async fn authenticate_with_authz_and_rl_claim(
        &self,
        headers: &HeaderMap,
        client: &UpstreamClient,
        authz: Option<&CompiledAuthorization>,
        rl_claim_path: Option<&[String]>,
    ) -> Result<
        (
            smallvec::SmallVec<[(HeaderName, HeaderValue); 4]>,
            Option<IdentityBucketKey>,
        ),
        AuthError,
    > {
        if let Some(ak) = &self.api_key {
            let val = single_auth_header(
                headers,
                &ak.header,
                "missing API key",
                "duplicate API key header",
            )?;
            if !ak.keys.matches(val) {
                return Err(AuthError::Unauthorized("invalid API key"));
            }
        }

        let mut propagated = smallvec::SmallVec::new();
        let mut rl_identity = None;
        if let Some(jwt) = &self.jwt {
            let raw = single_auth_header(
                headers,
                &jwt.header,
                "missing authorization token",
                "duplicate authorization header",
            )?;

            let token = extract_bearer_token(raw)?;

            let jwks_key;
            let decoding_key: &DecodingKey = match &jwt.key_source {
                JwtKeySource::Static(k) => k,
                JwtKeySource::Jwks(cache) => {
                    let header = jsonwebtoken::decode_header(token)
                        .map_err(|_| AuthError::Unauthorized("malformed JWT header"))?;
                    // Reject mismatched algorithm before triggering any JWKS refresh.
                    if !jwt.validation.algorithms.contains(&header.alg) {
                        return Err(AuthError::Unauthorized("invalid or expired JWT"));
                    }
                    jwks_key = cache
                        .resolve_key(header.kid.as_deref(), Some(header.alg), client)
                        .await
                        .ok_or(AuthError::Unauthorized("no matching JWKS key found"))?;
                    &jwks_key
                }
            };

            let need_claims =
                !jwt.propagate_claims.is_empty() || authz.is_some() || rl_claim_path.is_some();
            if !need_claims {
                // Zero-allocation fast path: skip deserializing claims into Map<String, Value>
                jsonwebtoken::decode::<EmptyClaims>(token, decoding_key, &jwt.validation)
                    .map_err(|_| AuthError::Unauthorized("invalid or expired JWT"))?;
            } else {
                let token_data = jsonwebtoken::decode::<serde_json::Map<String, Value>>(
                    token,
                    decoding_key,
                    &jwt.validation,
                )
                .map_err(|_| AuthError::Unauthorized("invalid or expired JWT"))?;

                process_verified_claims(
                    &token_data.claims,
                    authz,
                    rl_claim_path,
                    &jwt.propagate_claims,
                    &mut propagated,
                    &mut rl_identity,
                )?;
            }
        }

        if let Some(intro) = &self.introspection {
            let raw = single_auth_header(
                headers,
                &intro.header,
                "missing authorization token",
                "duplicate authorization header",
            )?;

            let token = extract_bearer_token(raw)?;

            let claims = intro.introspect(token, client).await?;

            process_verified_claims(
                &claims,
                authz,
                rl_claim_path,
                &intro.propagate_claims,
                &mut propagated,
                &mut rl_identity,
            )?;
        }

        Ok((propagated, rl_identity))
    }
}

impl CompiledApiKey {
    fn compile(cfg: &ApiKeyAuthConfig) -> Result<Self, ConfigError> {
        let header = HeaderName::from_bytes(cfg.header.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid api_key header: {e}")))?;
        let keys = ApiKeyStore::from_keys(&cfg.keys);
        Ok(Self { header, keys })
    }
}

impl CompiledJwt {
    fn compile_with_jwks(
        cfg: &JwtAuthConfig,
        jwks_provider: &mut dyn FnMut(&str, Duration) -> Arc<JwksCache>,
    ) -> Result<Self, ConfigError> {
        let header = HeaderName::from_bytes(cfg.header.as_bytes())
            .map_err(|e| ConfigError::Compile(format!("invalid jwt header: {e}")))?;

        let alg = match cfg.algorithm.to_uppercase().as_str() {
            "HS256" => Algorithm::HS256,
            "HS384" => Algorithm::HS384,
            "HS512" => Algorithm::HS512,
            "RS256" => Algorithm::RS256,
            "RS384" => Algorithm::RS384,
            "RS512" => Algorithm::RS512,
            "ES256" => Algorithm::ES256,
            "ES384" => Algorithm::ES384,
            other => {
                return Err(ConfigError::Compile(format!(
                    "unsupported JWT algorithm: {other}"
                )))
            }
        };

        let key_source = if let Some(jwks_url) = &cfg.jwks_url {
            if matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
                return Err(ConfigError::Compile(format!(
                    "jwt jwks_url requires an asymmetric algorithm (RS256/RS384/RS512/ES256/ES384), got {}",
                    cfg.algorithm
                )));
            }
            JwtKeySource::Jwks(jwks_provider(jwks_url, cfg.jwks_refresh_interval))
        } else {
            let secret = cfg
                .secret
                .as_deref()
                .ok_or_else(|| ConfigError::Compile("jwt requires secret or jwks_url".into()))?;
            let decoding_key = match alg {
                Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => {
                    DecodingKey::from_secret(secret.as_bytes())
                        .map_err(|e| ConfigError::Compile(format!("invalid JWT secret: {e}")))?
                }
                Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => {
                    DecodingKey::from_rsa_pem(secret.as_bytes()).map_err(|e| {
                        ConfigError::Compile(format!("invalid RSA public key PEM: {e}"))
                    })?
                }
                Algorithm::ES256 | Algorithm::ES384 => DecodingKey::from_ec_pem(secret.as_bytes())
                    .map_err(|e| ConfigError::Compile(format!("invalid EC public key PEM: {e}")))?,
                _ => unreachable!(),
            };
            JwtKeySource::Static(decoding_key)
        };

        let mut validation = Validation::new(alg);
        validation.validate_nbf = true;
        if let Some(iss) = &cfg.issuer {
            validation.set_issuer(&[iss]);
            validation.required_spec_claims.insert("iss".to_string());
        }
        if let Some(aud) = &cfg.audience {
            validation.set_audience(aud);
            validation.required_spec_claims.insert("aud".to_string());
        } else {
            validation.validate_aud = false;
        }

        let propagate_claims = compile_propagate_claims(&cfg.propagate_claims)?;

        Ok(Self {
            header,
            key_source,
            validation,
            propagate_claims,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use crate::proxy::l7::client::build_upstream_client;
    use jsonwebtoken::{EncodingKey, Header};
    use serde::Serialize;

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        exp: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        nbf: Option<usize>,
    }

    #[tokio::test]
    async fn jwt_validates_nbf_claim() {
        let secret = "0123456789abcdef0123456789abcdef";
        let cfg = AuthConfig {
            disabled: false,
            api_key: None,
            introspection: None,
            mtls: None,
            jwt: Some(JwtAuthConfig {
                secret: Some(secret.to_string()),
                jwks_url: None,
                jwks_refresh_interval: Duration::from_secs(300),
                algorithm: "HS256".to_string(),
                header: "Authorization".to_string(),
                issuer: None,
                audience: None,
                propagate_claims: HashMap::new(),
            }),
        };
        let auth = CompiledAuth::compile(&cfg).unwrap();
        let client = build_upstream_client(&ServerConfig::default());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as usize;

        // Future nbf (beyond default leeway) must be rejected
        let future_token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "alice".into(),
                exp: now + 3600,
                nbf: Some(now + 600),
            },
            &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
        )
        .unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {future_token}")).unwrap(),
        );
        assert!(auth.authenticate(&hdrs, &client).await.is_err());

        // Past nbf must succeed
        let valid_token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "alice".into(),
                exp: now + 3600,
                nbf: Some(now.saturating_sub(10)),
            },
            &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
        )
        .unwrap();
        hdrs.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {valid_token}")).unwrap(),
        );
        assert!(auth.authenticate(&hdrs, &client).await.is_ok());

        // Absent nbf must still succeed
        let no_nbf_token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "alice".into(),
                exp: now + 3600,
                nbf: None,
            },
            &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
        )
        .unwrap();
        hdrs.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {no_nbf_token}")).unwrap(),
        );
        assert!(auth.authenticate(&hdrs, &client).await.is_ok());
    }

    #[tokio::test]
    async fn jwks_failure_cooldown_serves_stale_keys_and_caps_body_size() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use bytes::Bytes;
        use http::{Response, StatusCode};
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        // Valid tiny RSA public exponent/modulus base64url strings just for JWK parsing
        let n_b64 = URL_SAFE_NO_PAD.encode([0x81u8; 256]);
        let e_b64 = URL_SAFE_NO_PAD.encode([0x01u8, 0x00, 0x01]);
        let valid_jwks = Arc::new(format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"k1","n":"{n_b64}","e":"{e_b64}"}}]}}"#
        ));

        // mode: 0 = valid JWKS, 1 = HTTP 500 outage, 2 = oversized > 1 MiB body
        let mode = Arc::new(AtomicUsize::new(0));
        let hits = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mode_srv = Arc::clone(&mode);
        let hits_srv = Arc::clone(&hits);
        let jwks_srv = Arc::clone(&valid_jwks);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let mode_c = Arc::clone(&mode_srv);
                let hits_c = Arc::clone(&hits_srv);
                let jwks_c = Arc::clone(&jwks_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |_req| {
                        let m = mode_c.load(Ordering::Relaxed);
                        hits_c.fetch_add(1, Ordering::Relaxed);
                        let jwks_body = Arc::clone(&jwks_c);
                        async move {
                            let resp = match m {
                                0 => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(jwks_body.as_bytes().to_vec())))
                                    .unwrap(),
                                1 => Response::builder()
                                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                                    .body(Full::new(Bytes::from_static(b"outage")))
                                    .unwrap(),
                                _ => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(vec![
                                        b' ';
                                        MAX_JWKS_BODY_BYTES + 1024
                                    ])))
                                    .unwrap(),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let client = build_upstream_client(&ServerConfig::default());
        let cache = JwksCache::with_cooldown(
            format!("http://{addr}/jwks.json"),
            Duration::from_millis(50),
            Duration::from_millis(250),
        );

        // 1. Initial fetch loads k1
        assert!(cache.resolve_key(Some("k1"), None, &client).await.is_some());
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // 2. Wait for refresh_interval to expire, then simulate outage (HTTP 500)
        tokio::time::sleep(Duration::from_millis(70)).await;
        mode.store(1, Ordering::Relaxed);

        // Multiple calls during failure cooldown must still serve stale k1 and hit JWKS only ONCE
        for _ in 0..5 {
            assert!(
                cache.resolve_key(Some("k1"), None, &client).await.is_some(),
                "stale key must remain available during JWKS outage"
            );
        }
        assert_eq!(
            hits.load(Ordering::Relaxed),
            2,
            "failure cooldown must prevent hammering JWKS server on every request"
        );

        // 3. Oversized JWKS response body (> 1 MiB) must be rejected cleanly
        mode.store(2, Ordering::Relaxed);
        let err = cache.fetch_and_store(&client).await.unwrap_err();
        assert!(err.contains("exceeded"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn jwks_unknown_kid_triggers_rotation_refresh_and_respects_cooldown() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use bytes::Bytes;
        use http::{Response, StatusCode};
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let n1 = URL_SAFE_NO_PAD.encode([0x81u8; 256]);
        let n2 = URL_SAFE_NO_PAD.encode([0x92u8; 256]);
        let e_b64 = URL_SAFE_NO_PAD.encode([0x01u8, 0x00, 0x01]);
        let jwks_v1 = Arc::new(format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"k1","n":"{n1}","e":"{e_b64}"}}]}}"#
        ));
        let jwks_v2 = Arc::new(format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"k2","n":"{n2}","e":"{e_b64}"}}]}}"#
        ));

        let version = Arc::new(AtomicUsize::new(1));
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let ver_srv = Arc::clone(&version);
        let hits_srv = Arc::clone(&hits);
        let v1_srv = Arc::clone(&jwks_v1);
        let v2_srv = Arc::clone(&jwks_v2);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let ver_c = Arc::clone(&ver_srv);
                let hits_c = Arc::clone(&hits_srv);
                let v1_c = Arc::clone(&v1_srv);
                let v2_c = Arc::clone(&v2_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |_req| {
                        let v = ver_c.load(Ordering::Relaxed);
                        hits_c.fetch_add(1, Ordering::Relaxed);
                        let body = if v == 1 {
                            v1_c.as_bytes().to_vec()
                        } else {
                            v2_c.as_bytes().to_vec()
                        };
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let client = build_upstream_client(&ServerConfig::default());
        // Long refresh_interval (60s), short cooldown (60ms)
        let cache = JwksCache::with_cooldown(
            format!("http://{addr}/jwks.json"),
            Duration::from_secs(60),
            Duration::from_millis(60),
        );

        // Initial fetch loads k1
        assert!(cache.resolve_key(Some("k1"), None, &client).await.is_some());
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Immediately querying an unknown kid within cooldown returns None without refetching
        assert!(cache
            .resolve_key(Some("bogus"), None, &client)
            .await
            .is_none());
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        // Rotate JWKS to k2 and wait past cooldown (still well within 60s refresh_interval)
        version.store(2, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Unknown kid "k2" must miss snapshot, trigger refresh, and find rotated key k2
        assert!(
            cache.resolve_key(Some("k2"), None, &client).await.is_some(),
            "rotated kid k2 must trigger JWKS refresh"
        );
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        // Bogus kid immediately after rotation must still be blocked by cooldown (no storm)
        assert!(cache
            .resolve_key(Some("still-bogus"), None, &client)
            .await
            .is_none());
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        // Token without kid still falls back to the loaded key
        assert!(cache.resolve_key(None, None, &client).await.is_some());
    }

    #[test]
    fn introspection_extreme_exp_does_not_panic_and_uses_cache_ttl() {
        let cache_ttl = Duration::from_secs(60);
        let cfg = IntrospectionAuthConfig {
            url: "http://127.0.0.1:9999/introspect".to_string(),
            client_id: "gw".to_string(),
            client_secret: "secret".to_string(),
            client_auth: IntrospectionClientAuth::Basic,
            token_type_hint: None,
            header: "Authorization".to_string(),
            timeout: Duration::from_secs(2),
            cache_ttl,
            negative_cache_ttl: Duration::from_secs(5),
            cache_max_entries: 64,
            propagate_claims: HashMap::new(),
            circuit_breaker: None,
        };
        let cache = Arc::new(IntrospectionCache::new(64, None));
        let intro = CompiledIntrospection::compile(&cfg, Arc::clone(&cache), None).unwrap();

        let key: [u8; 32] = Sha256::digest(b"extreme-exp-token").into();
        let (tx, rx) = watch::channel(None);
        cache.in_flight.insert(key, rx);
        let cleanup = InFlightCleanup {
            map: &cache.in_flight,
            key,
            disarmed: false,
        };

        let mut claims = serde_json::Map::new();
        claims.insert("active".to_string(), Value::Bool(true));
        claims.insert("sub".to_string(), Value::String("alice".to_string()));
        claims.insert("exp".to_string(), serde_json::json!(1e30));

        let before = Instant::now();
        let res = intro.complete_introspection(
            key,
            IntrospectionOutcome::Active(Arc::new(claims)),
            IntrospectionOrigin::Idp,
            cleanup,
            tx,
        );
        let after = Instant::now();

        let returned = res.expect("extreme exp must succeed without panicking");
        assert_eq!(returned.get("sub").and_then(Value::as_str), Some("alice"));

        let entry = cache
            .entries
            .get(&key)
            .expect("entry must be cached with configured cache_ttl");
        assert!(entry.active);
        assert!(
            entry.expires_at >= before + cache_ttl && entry.expires_at <= after + cache_ttl,
            "entry expires_at must match configured cache_ttl ({cache_ttl:?})"
        );
    }

    #[test]
    fn client_cert_identity_formats_multi_rdn_subject_in_forward_order() {
        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

        let mut params = CertificateParams::new(vec!["svc-a.internal".to_string()]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CountryName, "US");
        dn.push(DnType::OrganizationName, "Acme");
        dn.push(DnType::CommonName, "svc-a");
        params.distinguished_name = dn;
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let id = ClientCertIdentity::from_der(cert.der().as_ref()).expect("valid leaf cert");
        // Forward DER order with ", " separator (compatible with x509-parser format)
        assert_eq!(id.subject, "C=US, O=Acme, CN=svc-a");
        assert_eq!(id.sans, vec!["svc-a.internal".to_string()]);
    }

    #[test]
    fn introspection_cache_compaction_purges_expired_and_never_self_evicts() {
        let cache = IntrospectionCache::new(4, None);
        let past = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
        // Insert enough expired tokens to trigger `eviction_order` compaction (> max_queue = 64).
        for i in 0u32..100 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&i.to_be_bytes());
            cache.insert(key, true, Arc::new(serde_json::Map::new()), past);
        }
        // Now insert a live token: it must stay cached and never be self-evicted by orphaned entries.
        let fresh_key = [0xFFu8; 32];
        let future = Instant::now() + Duration::from_secs(60);
        cache.insert(fresh_key, true, Arc::new(serde_json::Map::new()), future);
        assert!(
            cache.entries.get(&fresh_key).is_some(),
            "fresh entry must remain cached after expired compaction"
        );
        assert!(
            cache.entries.len() <= 4,
            "cache size must remain bounded by max_entries, got {}",
            cache.entries.len()
        );
    }

    #[test]
    fn extract_bearer_token_rejects_bare_scheme_and_embedded_whitespace() {
        assert!(extract_bearer_token("").is_err());
        assert!(extract_bearer_token("   ").is_err());
        assert!(extract_bearer_token("Bearer").is_err());
        assert!(extract_bearer_token("bearer").is_err());
        assert!(extract_bearer_token("Bearer   ").is_err());
        assert!(extract_bearer_token("Basic").is_err());
        assert!(extract_bearer_token("Basic dXNlcjpwYXNz").is_err());
        assert!(extract_bearer_token("Bearer tok1 tok2").is_err());
        assert_eq!(
            extract_bearer_token("Bearer valid-tok").unwrap(),
            "valid-tok"
        );
        assert_eq!(
            extract_bearer_token("bEaReR  valid-tok ").unwrap(),
            "valid-tok"
        );
        assert_eq!(
            extract_bearer_token("raw-custom-token").unwrap(),
            "raw-custom-token"
        );
    }

    #[test]
    fn jwks_lookup_uses_fallback_key_exclusively_when_kid_absent() {
        let mut by_kid = HashMap::new();
        by_kid.insert(
            "k1".to_string(),
            JwksKey {
                key: DecodingKey::from_secret(b"key-with-kid").unwrap(),
                alg: Some(Algorithm::RS256),
            },
        );
        // Even with `keys_by_kid.len() == 1`, `fallback_key: None` (e.g. ambiguous kid-less keys)
        // must return `None` when the JWT omits `kid`.
        let snap_none = JwksSnapshot {
            keys_by_kid: by_kid.clone(),
            fallback_key: None,
            fetched_at: Some(Instant::now()),
            last_failure_at: None,
        };
        assert!(JwksCache::lookup(&snap_none, None, None).is_none());
        assert!(JwksCache::lookup(&snap_none, Some("k1"), Some(Algorithm::RS256)).is_some());
        assert!(JwksCache::lookup(&snap_none, Some("k1"), Some(Algorithm::RS384)).is_none());

        let snap_some = JwksSnapshot {
            keys_by_kid: by_kid,
            fallback_key: Some(JwksKey {
                key: DecodingKey::from_secret(b"kidless-key").unwrap(),
                alg: None,
            }),
            fetched_at: Some(Instant::now()),
            last_failure_at: None,
        };
        assert!(JwksCache::lookup(&snap_some, None, Some(Algorithm::RS256)).is_some());
    }
}
