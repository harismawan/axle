use super::*;
use crate::regex_engine::OutputTooLong;

/// Ordered Traefik/Pangolin path rewrite operation evaluated in exact middleware chain order.
#[derive(Debug, Clone)]
pub enum CompiledPathOp {
    StripPrefix(Vec<String>),
    StripPrefixRegex(Vec<crate::pangolin::regex::SimpleRegex>),
    AddPrefix(String),
    ReplacePath(String),
    ReplacePathRegex {
        regex: crate::pangolin::regex::SimpleRegex,
        replacement: String,
    },
}

/// `SameSite` attribute for Traefik/Pangolin sticky session cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieSameSite {
    None,
    Lax,
    Strict,
}

/// Pre-compiled cookie-based sticky session config (`loadBalancer.sticky.cookie`) with precomputed
/// host hashes so no SHA-256 work occurs per request.
#[derive(Debug, Clone)]
pub struct CompiledStickyCookie {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<CookieSameSite>,
    pub max_age: Option<i64>,
    pub path: String,
    pub domain: Option<String>,
    /// `(host_url, 16-char sha256 hex hash)` aligned 1:1 with `backend.hosts`.
    pub host_hashes: Vec<(String, String)>,
}

pub struct StickyCookieSpec {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<CookieSameSite>,
    pub max_age: Option<i64>,
    pub path: String,
    pub domain: Option<String>,
}

impl CompiledStickyCookie {
    pub fn compile(spec: StickyCookieSpec, hosts: &[String]) -> Self {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;

        let host_hashes = hosts
            .iter()
            .map(|h| {
                let digest = Sha256::digest(h.as_bytes());
                let mut hex = String::with_capacity(16);
                for b in &digest[..8] {
                    let _ = write!(hex, "{b:02x}");
                }
                (h.clone(), hex)
            })
            .collect();
        Self {
            name: spec.name,
            secure: spec.secure,
            http_only: spec.http_only,
            same_site: spec.same_site,
            max_age: spec.max_age,
            path: spec.path,
            domain: spec.domain,
            host_hashes,
        }
    }

    pub fn find_host_index_by_cookie(&self, cookie_val: &str) -> Option<usize> {
        self.host_hashes
            .iter()
            .position(|(_, hash)| hash == cookie_val)
    }

    pub fn build_set_cookie_for_index(&self, host_idx: usize) -> Option<HeaderValue> {
        use std::fmt::Write as _;

        let (_, hash) = self.host_hashes.get(host_idx)?;
        let mut val = format!("{}={hash}; Path={}", self.name, self.path);
        if let Some(ref domain) = self.domain {
            val.push_str("; Domain=");
            val.push_str(domain);
        }
        if let Some(max_age) = self.max_age {
            let _ = write!(val, "; Max-Age={max_age}");
        }
        if self.http_only {
            val.push_str("; HttpOnly");
        }
        if self.secure {
            val.push_str("; Secure");
        }
        if let Some(same_site) = self.same_site {
            val.push_str("; SameSite=");
            val.push_str(match same_site {
                CookieSameSite::None => "None",
                CookieSameSite::Lax => "Lax",
                CookieSameSite::Strict => "Strict",
            });
        }
        HeaderValue::from_str(&val).ok()
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRedirectRegex {
    pub regex: crate::pangolin::regex::SimpleRegex,
    pub replacement: String,
    pub status: StatusCode,
}

impl CompiledRedirectRegex {
    /// Evaluate `redirectRegex` against the full incoming URL (`scheme://host[:port]/path[?query]`).
    /// Returns `Some((status, Location))` when matched, the target is a safe `http://`/`https://`
    /// or origin-relative single-slash URL, and the target differs from both `full_url` and
    /// `incoming_pq` (preventing self-redirect loops on relative replacements). A target that is
    /// too long is an error, because the request must not reach the service instead.
    pub fn evaluate(
        &self,
        full_url: &str,
        incoming_pq: &str,
    ) -> Result<Option<(StatusCode, HeaderValue)>, OutputTooLong> {
        let target = self.regex.replace_all(full_url, &self.replacement)?;
        Ok(target.and_then(|target| self.checked_target(target, full_url, incoming_pq)))
    }

    fn checked_target(
        &self,
        target: String,
        full_url: &str,
        incoming_pq: &str,
    ) -> Option<(StatusCode, HeaderValue)> {
        if target.is_empty() || target == full_url || target == incoming_pq {
            return None;
        }
        // Reject CRLF/control/non-ASCII bytes to prevent HTTP response splitting.
        if target
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || !b.is_ascii())
        {
            return None;
        }
        // Allow only explicit `http://`/`https://` URLs or origin-relative single-slash paths
        // (reject protocol-relative `//evil.com`, backslash `/\evil.com`, and `javascript:`/`data:`).
        let is_safe_scheme = target.len() >= 7
            && (target[..7].eq_ignore_ascii_case("http://")
                || (target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://")));
        let is_safe_relative =
            target.starts_with('/') && !target.starts_with("//") && !target.starts_with("/\\");
        if !is_safe_scheme && !is_safe_relative {
            return None;
        }
        let hv = HeaderValue::from_str(&target).ok()?;
        Some((self.status, hv))
    }
}

/// Router-level `observability` opt-outs (everything is on by default, as in Traefik).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouterObservability {
    pub access_logs_off: bool,
    pub metrics_off: bool,
    pub tracing_off: bool,
}

/// Optional Pangolin/Traefik per-endpoint extensions (boxed so non-Pangolin endpoints pay only 8 bytes).
#[derive(Clone, Default)]
pub struct CompiledPangolinEndpoint {
    pub router_name: String,
    pub service_name: String,
    pub router_label: Arc<str>,
    pub service_label: Arc<str>,
    pub crowdsecs: Vec<Arc<crate::middleware::crowdsec::CompiledCrowdSec>>,
    pub geoblocks: Vec<Arc<crate::middleware::geoblock::CompiledGeoBlock>>,
    pub badgers: Vec<Arc<crate::middleware::badger::CompiledBadger>>,
    pub ip_allow_lists:
        Vec<Arc<crate::middleware::traefik_http::ip_allow_list::CompiledIpAllowList>>,
    pub basic_auths: Vec<Arc<crate::middleware::traefik_http::basic_auth::CompiledBasicAuth>>,
    pub digest_auths: Vec<Arc<crate::middleware::traefik_http::digest_auth::CompiledDigestAuth>>,
    pub forward_auths: Vec<Arc<crate::middleware::traefik_http::forward_auth::CompiledForwardAuth>>,
    pub in_flight_reqs: Vec<Arc<crate::middleware::traefik_http::in_flight::CompiledInFlightReq>>,
    pub errors: Vec<Arc<crate::middleware::traefik_http::errors::CompiledErrors>>,
    pub pass_tls_client_cert: Option<crate::middleware::traefik_http::CompiledPassTlsClientCert>,
    pub require_client_cert: bool,
    pub redirect_regexes: Vec<Arc<CompiledRedirectRegex>>,
    pub path_ops: Vec<Arc<CompiledPathOp>>,
    pub sticky_cookie: Option<CompiledStickyCookie>,
    pub noop_service: bool,
    pub max_response_body_bytes: Option<usize>,
    pub content_type_auto_detect: Option<bool>,
    pub rate_limit_ip_strategy: Option<crate::middleware::traefik_http::CompiledIpStrategy>,
    pub rate_limit_use_host: bool,
    pub grpc_web: bool,
    pub grpc_web_cors: Option<Arc<crate::middleware::traefik_http::grpc_web::GrpcWebCors>>,
    pub observability: RouterObservability,
    pub secure_headers:
        Vec<Arc<crate::middleware::traefik_http::secure_headers::CompiledSecureHeaders>>,
}

pub(super) fn normalize_rewritten_path(raw: &str, allow_encoded_slash: bool) -> String {
    if raw.is_empty() {
        "/".to_string()
    } else if raw.starts_with('/') {
        raw.to_string()
    } else if allow_encoded_slash
        && raw.len() >= 3
        && raw.as_bytes()[0] == b'%'
        && raw.as_bytes()[1] == b'2'
        && matches!(raw.as_bytes()[2], b'f' | b'F')
    {
        format!("/{}", &raw[3..])
    } else {
        format!("/{raw}")
    }
}

/// Longest path after any rewrite, which is also the longest URI the `http` crate accepts.
const MAX_REWRITTEN_PATH_BYTES: usize = u16::MAX as usize - 1;

impl CompiledPangolinEndpoint {
    /// Execute all configured path rewrite operations in exact Traefik middleware order,
    /// always normalizing empty or non-leading-slash outputs to start with `'/'`. Returns `Ok(None)`
    /// if no operation applies, and an error if the path gets longer than a URI may be.
    pub fn apply_path_ops(&self, path: &str) -> Result<Option<String>, OutputTooLong> {
        self.apply_path_ops_with_options(path, false)
    }

    /// Same as `apply_path_ops`, aligning `StripPrefix` and `ReplacePathRegex` with `%2F`-decoded
    /// Traefik rule matching when `allow_encoded_slash` is enabled while preserving encoded
    /// slashes in the unstripped remainder of the path.
    pub fn apply_path_ops_with_options(
        &self,
        path: &str,
        allow_encoded_slash: bool,
    ) -> Result<Option<String>, OutputTooLong> {
        if self.path_ops.is_empty() {
            return Ok(None);
        }
        let mut cur = path.to_string();
        let mut changed = false;
        for op in &self.path_ops {
            match &**op {
                CompiledPathOp::StripPrefix(prefixes) => {
                    for prefix in prefixes {
                        if let Some(raw_len) =
                            match_strip_prefix_len(&cur, prefix, allow_encoded_slash)
                        {
                            cur = normalize_rewritten_path(&cur[raw_len..], allow_encoded_slash);
                            changed = true;
                            break;
                        }
                    }
                }
                CompiledPathOp::StripPrefixRegex(regexes) => {
                    for re in regexes {
                        let raw_end = if allow_encoded_slash {
                            if let Some((decoded, byte_map)) = decode_encoded_slashes_with_map(&cur)
                            {
                                re.captures(&decoded)
                                    .and_then(|c| c.first().copied().flatten())
                                    .filter(|&(s, _)| s == 0)
                                    .and_then(|(_, e)| byte_map.get(e).copied())
                            } else {
                                re.captures(&cur)
                                    .and_then(|c| c.first().copied().flatten())
                                    .filter(|&(s, _)| s == 0)
                                    .map(|(_, e)| e)
                            }
                        } else {
                            re.captures(&cur)
                                .and_then(|c| c.first().copied().flatten())
                                .filter(|&(s, _)| s == 0)
                                .map(|(_, e)| e)
                        };
                        if let Some(end) = raw_end {
                            cur = normalize_rewritten_path(&cur[end..], allow_encoded_slash);
                            changed = true;
                            break;
                        }
                    }
                }
                CompiledPathOp::AddPrefix(prefix) => {
                    let p = prefix.trim().trim_end_matches('/');
                    if !p.is_empty() {
                        let lead = if p.starts_with('/') { "" } else { "/" };
                        if cur == "/" {
                            cur = format!("{lead}{p}/");
                        } else if cur.starts_with('/') {
                            cur = format!("{lead}{p}{cur}");
                        } else {
                            cur = format!("{lead}{p}/{cur}");
                        }
                        changed = true;
                    }
                }
                CompiledPathOp::ReplacePath(new_path) => {
                    let trimmed = new_path.trim();
                    cur = if trimmed.is_empty() {
                        "/".to_string()
                    } else if trimmed.starts_with('/') {
                        trimmed.to_string()
                    } else {
                        format!("/{trimmed}")
                    };
                    changed = true;
                }
                CompiledPathOp::ReplacePathRegex { regex, replacement } => {
                    let replaced = if allow_encoded_slash {
                        if let Some((decoded, byte_map)) = decode_encoded_slashes_with_map(&cur) {
                            regex.replace_all_mapped(&decoded, &cur, &byte_map, replacement)
                        } else {
                            regex.replace_all(&cur, replacement)
                        }
                    } else {
                        regex.replace_all(&cur, replacement)
                    };
                    if let Some(replaced) = replaced? {
                        cur = if replaced.starts_with('/') {
                            replaced
                        } else {
                            normalize_rewritten_path(&replaced, allow_encoded_slash)
                        };
                        changed = true;
                    }
                }
            }
            // Repeated rewrites can multiply the length, so stop before it gets out of hand.
            if cur.len() > MAX_REWRITTEN_PATH_BYTES {
                return Err(OutputTooLong);
            }
        }
        Ok(changed.then_some(cur))
    }
}

/// Match `prefix` against `path` at segment boundaries. When `allow_encoded_slash` is true,
/// `'/'` in `prefix` also matches `%2F`/`%2f` in `path`, returning the exact raw byte offset
/// to slice off so encoded slashes in the remainder are preserved untouched.
pub(super) fn match_strip_prefix_len(
    path: &str,
    prefix: &str,
    allow_encoded_slash: bool,
) -> Option<usize> {
    if !allow_encoded_slash || !path.contains('%') {
        if crate::pangolin::rule::matches_path_prefix(path, prefix) {
            return Some(prefix.trim_end_matches('/').len());
        }
        return None;
    }
    let clean_prefix = prefix.trim_end_matches('/');
    if clean_prefix.is_empty() {
        return path.starts_with('/').then_some(0);
    }
    let pb = path.as_bytes();
    let fb = clean_prefix.as_bytes();
    let mut pi = 0usize;
    let mut fi = 0usize;
    while fi < fb.len() {
        if pi >= pb.len() {
            return None;
        }
        if fb[fi] == b'/' {
            if pb[pi] == b'/' {
                pi += 1;
                fi += 1;
            } else if pb[pi] == b'%'
                && pi + 2 < pb.len()
                && pb[pi + 1] == b'2'
                && matches!(pb[pi + 2], b'f' | b'F')
            {
                pi += 3;
                fi += 1;
            } else {
                return None;
            }
        } else if pb[pi] == fb[fi] {
            pi += 1;
            fi += 1;
        } else {
            return None;
        }
    }
    let next_is_sep = pi < pb.len()
        && (pb[pi] == b'/'
            || (pb[pi] == b'%'
                && pi + 2 < pb.len()
                && pb[pi + 1] == b'2'
                && matches!(pb[pi + 2], b'f' | b'F')));
    if prefix.ends_with('/') {
        next_is_sep.then_some(pi)
    } else if pi == pb.len() || next_is_sep {
        Some(pi)
    } else {
        None
    }
}

pub(super) fn decode_encoded_slashes_with_map(path: &str) -> Option<(String, Vec<usize>)> {
    let bytes = path.as_bytes();
    if !bytes.contains(&b'%') {
        return None;
    }
    let mut i = 0usize;
    let mut out: Option<(String, Vec<usize>)> = None;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'2'
            && matches!(bytes[i + 2], b'f' | b'F')
        {
            let (buf, map) = out.get_or_insert_with(|| {
                let mut s = String::with_capacity(path.len());
                s.push_str(&path[..i]);
                let mut m = Vec::with_capacity(path.len() + 1);
                m.extend(0..i);
                (s, m)
            });
            map.push(i);
            buf.push('/');
            i += 3;
            continue;
        }
        if let Some((ref mut buf, ref mut map)) = out {
            let ch = path[i..].chars().next().unwrap();
            let clen = ch.len_utf8();
            for j in 0..clen {
                map.push(i + j);
            }
            buf.push(ch);
            i += clen;
        } else {
            i += 1;
        }
    }
    out.map(|(buf, mut map)| {
        map.push(path.len());
        (buf, map)
    })
}
