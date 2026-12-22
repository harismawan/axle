use super::*;
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Clone, Default)]
pub(super) struct ServicePlan {
    pub(super) backends: Vec<BackendConfig>,
    pub(super) fallback_backends: Vec<BackendConfig>,
    pub(super) mirror: Option<MirrorConfig>,
    pub(super) extra_mirrors: Vec<MirrorConfig>,
    pub(super) sticky_cookie: Option<CompiledStickyCookie>,
    pub(super) endpoint_timeout: Option<Duration>,
    pub(super) static_status: Option<u16>,
    pub(super) cyclic: bool,
    /// Rejected configuration: a parent `weighted` service must not hand this child's share to
    /// its siblings.
    pub(super) invalid: bool,
    /// Approximate size of the backend configuration, charged whenever a parent copies it.
    bytes: usize,
}

impl ServicePlan {
    pub(super) fn empty() -> Self {
        Self::default()
    }

    pub(super) fn status(code: u16) -> Self {
        Self {
            static_status: Some(code),
            ..Default::default()
        }
    }

    fn invalid() -> Self {
        Self {
            invalid: true,
            ..Self::status(503)
        }
    }

    pub(super) fn cyclic_error() -> Self {
        Self {
            static_status: Some(503),
            cyclic: true,
            ..Default::default()
        }
    }
}

pub(super) const MAX_SERVICE_RESOLUTION_DEPTH: usize = 8;

/// Parse a Traefik duration string into a bounded `Duration` (logging a warning on failure).
pub(super) fn parse_traefik_duration_opt(
    raw: &str,
    allow_zero: bool,
    label: &str,
) -> Option<Duration> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match parse_traefik_duration(trimmed, allow_zero) {
        Ok(d) => Some(d),
        Err(err) => {
            warn!(label, value = %clip(trimmed, 128), error = %err, "ignoring invalid Traefik duration");
            None
        }
    }
}

/// Validate RFC 6265 §4.1.1 cookie `Path` attribute (must start with `/`, printable ASCII, no `;` or CTLs).
#[inline]
pub(super) fn is_valid_cookie_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && path.starts_with('/')
        && path
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b';')
}

/// Validate RFC 6265 §5.2.3 cookie `Domain` attribute (DNS labels only, optional leading `.`, no `;`/CRLF/whitespace).
pub(super) fn is_valid_cookie_domain(raw: &str) -> bool {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('.').unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() > 253 {
        return false;
    }
    if stripped.starts_with('.') || stripped.ends_with('.') {
        return false;
    }
    for label in stripped.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

pub(super) fn compile_sticky_cookie(
    sticky: &TraefikHttpSticky,
    plain_host_urls: &[String],
) -> Option<CompiledStickyCookie> {
    let c = sticky.cookie.as_ref()?;
    let valid_name = c
        .name
        .as_deref()
        .filter(|n| is_valid_cookie_name(n))
        .map(String::from)
        .unwrap_or_else(|| "p_sticky".to_string());

    let same_site = c
        .same_site
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| {
            if s.eq_ignore_ascii_case("none") {
                Some(CookieSameSite::None)
            } else if s.eq_ignore_ascii_case("lax") {
                Some(CookieSameSite::Lax)
            } else if s.eq_ignore_ascii_case("strict") {
                Some(CookieSameSite::Strict)
            } else {
                warn!(same_site = %clip(s, 128), "ignoring invalid sticky.cookie.sameSite value");
                None
            }
        });

    let mut secure = c.secure.unwrap_or(false);
    if same_site == Some(CookieSameSite::None) && !secure {
        warn!(
            cookie = %valid_name,
            "sticky.cookie.sameSite=none requires Secure; automatically enabling Secure attribute"
        );
        secure = true;
    }

    let path = match c.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) if is_valid_cookie_path(p) => p.to_string(),
        Some(bad) => {
            warn!(
                cookie = %valid_name,
                path = %clip(bad, 128),
                "rejecting unsafe sticky.cookie.path; falling back to '/'"
            );
            "/".to_string()
        }
        None => "/".to_string(),
    };

    let domain = match c.domain.as_deref().map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) if is_valid_cookie_domain(d) => Some(d.to_string()),
        Some(bad) => {
            warn!(
                cookie = %valid_name,
                domain = %clip(bad, 128),
                "rejecting unsafe sticky.cookie.domain; omitting Domain attribute"
            );
            None
        }
        None => None,
    };

    Some(CompiledStickyCookie::compile(
        crate::config::compiled::StickyCookieSpec {
            name: valid_name,
            secure,
            http_only: c.http_only.unwrap_or(true),
            same_site,
            max_age: c.max_age,
            path,
            domain,
        },
        plain_host_urls,
    ))
}

/// Longest `Host` sent upstream: a DNS name (253 bytes) with a port.
const MAX_HOST_BYTES: usize = 260;
/// Health check settings are copied for every router that uses the service.
const MAX_HEALTH_CHECK_PATH_BYTES: usize = 2048;
const MAX_HEALTH_CHECK_METHOD_BYTES: usize = 32;
const MAX_HEALTH_CHECK_HEADER_BYTES: usize = 8 * 1024;

pub(super) fn translate_health_check(hc: &TraefikHealthCheck) -> Option<HealthCheckConfig> {
    let grpc = match hc.mode.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        None => false,
        Some(mode) if mode.eq_ignore_ascii_case("http") => false,
        Some(mode) if mode.eq_ignore_ascii_case("grpc") => true,
        Some(mode) => {
            warn!(
                mode = %clip(mode, 128),
                "unsupported Traefik loadBalancer.healthCheck.mode (expected 'http' or 'grpc'); skipping active health check"
            );
            return None;
        }
    };
    let path = if grpc {
        "/"
    } else {
        hc.path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())?
    };
    if !path.starts_with('/')
        || path.contains('#')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || path.len() > MAX_HEALTH_CHECK_PATH_BYTES
    {
        warn!(path = %clip(path, 128), "ignoring invalid Traefik loadBalancer.healthCheck.path");
        return None;
    }

    let interval = hc
        .interval
        .as_deref()
        .and_then(|s| parse_traefik_duration_opt(s, false, "healthCheck.interval"))
        .unwrap_or(Duration::from_secs(30));
    let unhealthy_interval = hc
        .unhealthy_interval
        .as_deref()
        .and_then(|s| parse_traefik_duration_opt(s, false, "healthCheck.unhealthyInterval"));
    let method = hc
        .method
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .and_then(|m| match http::Method::from_bytes(m.as_bytes()) {
            Ok(_) if m.len() <= MAX_HEALTH_CHECK_METHOD_BYTES => Some(m.to_string()),
            _ => {
                warn!(method = %clip(m, 128), "ignoring invalid Traefik healthCheck.method");
                None
            }
        });
    let timeout = hc
        .timeout
        .as_deref()
        .and_then(|s| parse_traefik_duration_opt(s, false, "healthCheck.timeout"))
        .unwrap_or(Duration::from_secs(5));

    let scheme = hc
        .scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| {
            if s.eq_ignore_ascii_case("http") {
                Some("http".to_string())
            } else if s.eq_ignore_ascii_case("https") {
                Some("https".to_string())
            } else {
                warn!(scheme = %clip(s, 128), "ignoring invalid Traefik healthCheck.scheme");
                None
            }
        });

    let port = hc.port.filter(|&p| p > 0);
    let hostname = hc
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .and_then(|h| {
            if h.len() <= MAX_HOST_BYTES
                && h.parse::<http::uri::Authority>().is_ok()
                && http::HeaderValue::from_str(h).is_ok()
            {
                Some(h.to_string())
            } else {
                warn!(hostname = %clip(h, 128), "ignoring invalid Traefik healthCheck.hostname");
                None
            }
        });

    let mut headers = HashMap::new();
    let mut header_budget = MAX_HEALTH_CHECK_HEADER_BYTES;
    let mut over_budget = 0usize;
    let mut invalid: Vec<&str> = Vec::new();
    let mut header_keys: Vec<&String> = hc.headers.keys().collect();
    header_keys.sort();
    for k in header_keys {
        let v = &hc.headers[k];
        // Counted like an HTTP/2 header list (RFC 9113 section 6.5.2).
        let Some(left) = header_budget.checked_sub(k.len() + v.len() + 32) else {
            over_budget += 1;
            continue;
        };
        let Ok(hn) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
            invalid.push(k);
            continue;
        };
        if is_forbidden_pangolin_header(hn.as_str()) {
            invalid.push(k);
            continue;
        }
        if hn == http::header::HOST {
            let trimmed = v.trim();
            if trimmed.is_empty()
                || trimmed.len() > MAX_HOST_BYTES
                || trimmed.parse::<http::uri::Authority>().is_err()
                || http::HeaderValue::from_str(trimmed).is_err()
            {
                invalid.push(k);
                continue;
            }
            headers.insert(hn.as_str().to_string(), trimmed.to_string());
            header_budget = left;
            continue;
        }
        if http::HeaderValue::from_str(v).is_err() {
            invalid.push(k);
            continue;
        }
        headers.insert(hn.as_str().to_string(), v.clone());
        header_budget = left;
    }
    if let Some(first) = invalid.first() {
        warn!(
            count = invalid.len(),
            header = %clip(first, 128),
            "skipping Traefik healthCheck.headers entries with an invalid or hop-by-hop/framing name or an invalid value"
        );
    }
    if over_budget > 0 {
        warn!(
            count = over_budget,
            "skipping Traefik healthCheck.headers entries beyond {MAX_HEALTH_CHECK_HEADER_BYTES} bytes"
        );
    }

    let (expected_status, accept_2xx_3xx) = match hc.status {
        Some(code) if (100..=599).contains(&code) => (code, false),
        Some(bad) => {
            warn!(status = bad, "ignoring invalid Traefik healthCheck.status");
            (200, true)
        }
        None => (200, true),
    };

    Some(HealthCheckConfig {
        path: path.to_string(),
        interval,
        timeout,
        healthy_threshold: 1,
        unhealthy_threshold: 1,
        expected_status,
        scheme,
        port,
        hostname,
        headers,
        accept_2xx_3xx,
        follow_redirects: hc.follow_redirects.unwrap_or(true),
        mode: if grpc {
            crate::config::HealthCheckMode::Grpc
        } else {
            crate::config::HealthCheckMode::Http
        },
        method,
        unhealthy_interval,
    })
}

/// Certificates of a `serversTransport`, checked by loading them.
#[derive(Default)]
pub(super) struct TransportTls {
    ca_files: Vec<String>,
    ca_pems: crate::config::PemBundles,
    client_cert_file: Option<String>,
    client_key_file: Option<String>,
    /// Why the client certificate cannot be used. Plain-HTTP servers never load it, so this only
    /// fails services that connect with TLS.
    client_cert_error: Option<String>,
}

fn compile_transport_tls(
    t: &TraefikHttpServersTransport,
    t_scope: ProviderScope,
    budget: &ResolutionBudget<'_>,
) -> Result<Arc<TransportTls>, String> {
    let ca_bytes = t.root_cas.iter().map(String::len).sum();
    if !budget.charge(t.root_cas.len(), ca_bytes) {
        return Err("rootCAs are too large".into());
    }
    let mut tls = TransportTls::default();
    let mut ca_pems = Vec::new();
    for raw_ca in &t.root_cas {
        let entry = raw_ca.trim();
        if entry.is_empty() {
            return Err("empty entry in rootCAs".into());
        }
        if entry.contains("-----BEGIN ") {
            crate::tls::load_root_cert_store_from_bytes(
                entry.as_bytes(),
                "inline rootCA",
                "serversTransport.rootCAs",
            )
            .map_err(|e| e.to_string())?;
            ca_pems.push(entry.to_string());
        } else {
            if t_scope == ProviderScope::Http {
                return Err("remote @http rootCAs may only contain inline PEM certificates, not local file paths".into());
            }
            crate::tls::load_root_cert_store(entry, "serversTransport.rootCAs")
                .map_err(|e| e.to_string())?;
            tls.ca_files.push(entry.to_string());
        }
    }
    tls.ca_pems = ca_pems.into();

    if !t.certificates.is_empty() && t_scope == ProviderScope::Http {
        return Err("remote @http certificates are disallowed (local filesystem paths)".into());
    }
    for cert in &t.certificates {
        let cf = cert.cert_file.trim();
        let kf = cert.key_file.trim();
        if cf.is_empty() || kf.is_empty() {
            return Err("certificates entry missing certFile or keyFile".into());
        }
        let (cert_pem, key_pem) = read_transport_client_cert_pair(cf, kf)?;
        if tls.client_cert_file.is_none() {
            // The backend's TLS client would refuse a mismatch, and with it the whole reload.
            tls.client_cert_error =
                crate::tls::parse_certified_key_from_pem(&cert_pem, &key_pem, cf)
                    .err()
                    .map(|e| e.to_string());
            tls.client_cert_file = Some(cf.to_string());
            tls.client_key_file = Some(kf.to_string());
        } else {
            debug!(
                cert_file = %cf,
                "multiple serversTransport.certificates entries configured; using first client certificate pair"
            );
        }
    }
    Ok(Arc::new(tls))
}

/// Read and validate a client certificate/key file pair, returning the raw PEM bytes.
pub(super) fn read_transport_client_cert_pair(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<u8>, crate::util::ZeroizingBytes), String> {
    // Inline PEM would otherwise be echoed as a "path" by file errors.
    if cert_path.contains("-----BEGIN") || key_path.contains("-----BEGIN") {
        return Err("serversTransport certFile/keyFile must be file paths, not inline PEM".into());
    }
    let cert_bytes = crate::tls::read_bounded_tls_file(
        cert_path,
        "serversTransport.certificates.certFile",
        crate::tls::MAX_TLS_FILE_BYTES,
    )
    .map_err(|e| e.to_string())?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("failed to parse PEM cert '{cert_path}': {e}"))?;
    if certs.is_empty() {
        return Err(format!("no certificates found in '{cert_path}'"));
    }

    let key_bytes = crate::tls::read_bounded_private_key_file(
        key_path,
        "serversTransport.certificates.keyFile",
        crate::tls::MAX_TLS_FILE_BYTES,
    )
    .map_err(|e| e.to_string())?;
    PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("failed to parse PEM private key '{key_path}': {e}"))?;
    Ok((cert_bytes, key_bytes))
}

use crate::util::{gcd_u128, lcm_u128};

/// Hide credentials, the query and the fragment of a rejected server URL.
fn redact_server_url(url: &str) -> String {
    use crate::config::redact_url_userinfo;
    let Some(i) = url.find(['?', '#']) else {
        return redact_url_userinfo(url).into_owned();
    };
    // With an `@` after it, this may be the query or a character of the password.
    if url[i..].contains('@') {
        let redacted = redact_url_userinfo(url);
        let scheme = redacted.split_once("[REDACTED]@").map_or("", |(s, _)| s);
        return format!("{scheme}[REDACTED]");
    }
    let before = redact_url_userinfo(&url[..i]);
    format!("{before}{}[REDACTED]", &url[i..=i])
}

#[derive(Clone, Copy)]
struct ServiceResolveCtx<'a> {
    reg: &'a ScopedRegistry<'a>,
    opts: &'a TranslatorOptions,
    host_override: Option<&'a str>,
    clear_host: bool,
    budget: &'a ResolutionBudget<'a>,
    resolved: &'a RefCell<HashMap<*const TraefikHttpService, Rc<ServicePlan>>>,
}

impl ServiceResolveCtx<'_> {
    /// Copy a shared plan, or `None` when the copy would exceed the budget.
    fn copy_plan(&self, plan: &ServicePlan) -> Option<ServicePlan> {
        self.budget.charge(1, plan.bytes).then(|| plan.clone())
    }
}

/// Length of the serialized backends: unlike a sum over chosen fields, it cannot miss one. Inline
/// CA certificates are left out because all copies of a plan share them.
fn backend_config_bytes(plan: &mut ServicePlan) -> usize {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn swap_ca_pems(plan: &mut ServicePlan, pems: &mut [crate::config::PemBundles]) {
        let tls = plan
            .backends
            .iter_mut()
            .chain(&mut plan.fallback_backends)
            .chain(plan.mirror.iter_mut().map(|m| &mut m.backend))
            .chain(plan.extra_mirrors.iter_mut().map(|m| &mut m.backend))
            .filter_map(|b| b.tls.as_mut());
        for (tls, pems) in tls.zip(pems) {
            std::mem::swap(&mut tls.ca_pems, pems);
        }
    }
    let backends = plan.backends.len()
        + plan.fallback_backends.len()
        + usize::from(plan.mirror.is_some())
        + plan.extra_mirrors.len();
    let mut ca_pems = vec![Default::default(); backends];
    swap_ca_pems(plan, &mut ca_pems);

    let mut counter = Counter(0);
    let parts = (
        &plan.backends,
        &plan.fallback_backends,
        &plan.mirror,
        &plan.extra_mirrors,
    );
    let bytes = match serde_json::to_writer(&mut counter, &parts) {
        Ok(()) => counter.0,
        Err(_) => usize::MAX,
    };
    swap_ca_pems(plan, &mut ca_pems);
    bytes
}

/// Charge for reading `svc` itself, excluding the services it references. Entry counts come first
/// so an exhausted budget is noticed before walking long lists.
fn charge_own_entries(svc: &TraefikHttpService, budget: &ResolutionBudget<'_>) -> bool {
    let children = svc.weighted.as_ref().map_or(&[][..], |w| &w.services);
    let mirrors = svc.mirroring.as_ref().map_or(&[][..], |m| &m.mirrors);
    let servers = svc.load_balancer.as_ref().map_or(&[][..], |lb| &lb.servers);
    budget.charge(1 + children.len() + mirrors.len() + servers.len(), 0)
        && budget.charge(
            0,
            children.iter().map(|c| c.name.len()).sum::<usize>()
                + mirrors.iter().map(|m| m.name.len()).sum::<usize>()
                + servers.iter().map(|s| s.url.len()).sum::<usize>(),
        )
}

pub(super) fn build_backend_for_service(
    (svc, svc_scope): (&TraefikHttpService, ProviderScope),
    router_scope: ProviderScope,
    reg: &ScopedRegistry<'_>,
    opts: &TranslatorOptions,
    host_override: Option<&str>,
    clear_host: bool,
) -> ServicePlan {
    let budget = reg.service_budget(router_scope);
    let ctx = ServiceResolveCtx {
        reg,
        opts,
        host_override,
        clear_host,
        budget: &budget,
        resolved: &RefCell::default(),
    };
    let mut visited = Vec::with_capacity(MAX_SERVICE_RESOLUTION_DEPTH + 1);
    let plan = resolve_service_plan(svc, svc_scope, &ctx, 0, &mut visited);
    Rc::unwrap_or_clone(plan)
}

/// Resolve a service once per router; repeated references share the result.
fn resolve_service_plan(
    svc: &TraefikHttpService,
    svc_scope: ProviderScope,
    ctx: &ServiceResolveCtx<'_>,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> Rc<ServicePlan> {
    let svc_ptr = svc as *const TraefikHttpService;
    if let Some(plan) = ctx.resolved.borrow().get(&svc_ptr) {
        return Rc::clone(plan);
    }
    if depth > MAX_SERVICE_RESOLUTION_DEPTH || visited.contains(&svc_ptr) {
        warn!(
            depth,
            provider = svc_scope.tag(),
            "cyclic or overly deep Traefik HTTP service reference; failing closed with 503"
        );
        return Rc::new(ServicePlan::cyclic_error());
    }

    let mut plan = if charge_own_entries(svc, ctx.budget) {
        visited.push(svc_ptr);
        let plan = build_service_plan(svc, svc_scope, ctx, depth, visited);
        visited.pop();
        plan
    } else {
        ServicePlan::invalid()
    };
    if plan.cyclic {
        return Rc::new(plan);
    }
    plan.bytes = backend_config_bytes(&mut plan);
    if svc.load_balancer.is_some() && !ctx.budget.charge_done(plan.bytes) {
        plan = ServicePlan::invalid();
    }
    let plan = Rc::new(plan);
    ctx.resolved.borrow_mut().insert(svc_ptr, Rc::clone(&plan));
    plan
}

fn build_service_plan(
    svc: &TraefikHttpService,
    svc_scope: ProviderScope,
    ctx: &ServiceResolveCtx<'_>,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> ServicePlan {
    match (
        &svc.load_balancer,
        &svc.weighted,
        &svc.mirroring,
        &svc.failover,
    ) {
        (Some(lb), None, None, None) => build_load_balancer_plan(lb, svc_scope, ctx),
        (None, Some(weighted), None, None) => {
            build_weighted_plan(weighted, svc_scope, ctx, depth, visited)
        }
        (None, None, Some(mirroring), None) => {
            build_mirroring_plan(mirroring, svc_scope, ctx, depth, visited)
        }
        (None, None, None, Some(failover)) => {
            build_failover_plan(failover, svc_scope, ctx, depth, visited)
        }
        (None, None, None, None) => {
            warn!(
                provider = svc_scope.tag(),
                "Traefik HTTP service has no supported service type; failing closed with 503"
            );
            ServicePlan::invalid()
        }
        _ => {
            warn!(
                provider = svc_scope.tag(),
                "Traefik HTTP service specifies multiple conflicting service types; failing closed with 503"
            );
            ServicePlan::invalid()
        }
    }
}

fn build_load_balancer_plan(
    lb: &TraefikHttpLoadBalancer,
    svc_scope: ProviderScope,
    ctx: &ServiceResolveCtx<'_>,
) -> ServicePlan {
    let &ServiceResolveCtx {
        reg,
        opts,
        host_override,
        clear_host,
        ..
    } = ctx;
    let mut plain_host_urls = Vec::new();
    let mut saw_h2c = false;
    let mut saw_http = false;
    let mut saw_https = false;

    let mut skipped: Vec<(&str, &str)> = Vec::new();
    let mut skip = |url, reason| {
        skipped.push((url, reason));
        None
    };
    let weighted_hosts: Vec<HostEntry> = lb
        .servers
        .iter()
        .filter_map(|s| {
            let raw = s.url.trim().trim_end_matches('/');
            if raw.is_empty() {
                return None;
            }
            if raw.contains('#') || raw.bytes().any(|b| b.is_ascii_whitespace()) {
                return skip(raw, "malformed");
            }
            let Ok(u) = raw.parse::<http::Uri>() else {
                return skip(raw, "malformed");
            };
            let (scheme_lower, is_h2c, is_https) = match u.scheme_str() {
                Some(sc) if sc.eq_ignore_ascii_case("http") => ("http", false, false),
                Some(sc) if sc.eq_ignore_ascii_case("https") => ("https", false, true),
                Some(sc) if sc.eq_ignore_ascii_case("h2c") => ("http", true, false),
                _ => {
                    return skip(raw, "unsupported scheme");
                }
            };
            let Some(auth) = u.authority() else {
                return skip(raw, "missing authority");
            };
            if u.query().is_some() {
                return skip(raw, "query not permitted");
            }
            let base_path = if s.preserve_path == Some(true) {
                let p = u.path().trim_end_matches('/');
                if !p.is_empty() {
                    if crate::config::compiled::validate_request_path(p).is_err() {
                        return skip(raw, "unsafe preservePath base path");
                    }
                    p
                } else {
                    ""
                }
            } else {
                ""
            };
            if is_h2c {
                saw_h2c = true;
            } else if is_https {
                saw_https = true;
            } else {
                saw_http = true;
            }
            let url = format!("{scheme_lower}://{}{base_path}", auth.as_str());
            plain_host_urls.push(url.clone());
            Some(match s.weight {
                Some(w) if w > 0 => HostEntry::Weighted { url, weight: w },
                _ => HostEntry::Url(url),
            })
        })
        .collect();

    if let Some((url, reason)) = skipped.first() {
        warn!(
            provider = svc_scope.tag(),
            url = %clip(&redact_server_url(url), 256),
            reason,
            count = skipped.len(),
            "skipping invalid Pangolin backend server URLs"
        );
    }

    if weighted_hosts.is_empty() {
        return ServicePlan::status(503);
    }

    if saw_h2c && (saw_http || saw_https) {
        warn!(
            provider = svc_scope.tag(),
            "loadBalancer mixes h2c:// with http:// or https:// servers; failing closed with 503"
        );
        return ServicePlan::invalid();
    }

    if let Some(rf) = &lb.response_forwarding {
        if let Some(fi) = rf
            .flush_interval
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !matches!(fi, "-1" | "-1ms" | "-1ns" | "0" | "0s") {
                let _ = parse_traefik_duration_opt(fi, true, "responseForwarding.flushInterval");
            }
        }
    }

    let resolved_transport = match lb
        .servers_transport
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_ref) => match reg.resolve_http_transport(raw_ref, svc_scope) {
            Some(pair) => Some(pair),
            None => {
                if strip_provider_suffix(raw_ref).eq_ignore_ascii_case("default") {
                    None
                } else {
                    warn!(
                        transport = %clip(raw_ref, 128),
                        provider = svc_scope.tag(),
                        "service references unknown HTTP serversTransport; failing closed with 503"
                    );
                    return ServicePlan::invalid();
                }
            }
        },
        None => None,
    };

    let mut transport_tls: Arc<TransportTls> = Arc::default();
    let mut server_name: Option<String> = None;
    let mut explicit_insecure: Option<bool> = None;
    let mut http1_only = false;
    let mut pool_max_idle_per_host: Option<usize> = None;
    let mut connect_timeout: Option<Duration> = None;
    let mut backend_timeout: Option<Duration> = None;
    let mut endpoint_timeout: Option<Duration> = None;
    let mut pool_idle_timeout: Option<Duration> = None;
    let mut http2_keep_alive_interval: Option<Duration> = None;
    let mut http2_keep_alive_timeout: Option<Duration> = None;

    if let Some((t, t_scope)) = resolved_transport {
        explicit_insecure = t.insecure_skip_verify;

        server_name = t
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|sn| {
                if sn.is_empty() {
                    return false;
                }
                if sn.len() > 253 {
                    warn!("ignoring overlong Pangolin serversTransport serverName");
                    return false;
                }
                if rustls::pki_types::ServerName::try_from((*sn).to_string()).is_ok() {
                    true
                } else {
                    warn!(server_name = %clip(sn, 128), "ignoring invalid Pangolin serversTransport serverName");
                    false
                }
            })
            .map(String::from);

        // Parsed once for all routers, so charged to the provider and not to the router that
        // happens to come first.
        let tls = reg.shared.transport_tls.compile(t, || {
            compile_transport_tls(t, t_scope, &reg.service_budget(t_scope))
        });
        match tls {
            Ok(tls) => transport_tls = tls,
            Err(e) => {
                warn!(
                    provider = t_scope.tag(),
                    error = %e,
                    "invalid serversTransport; failing closed with 503"
                );
                return ServicePlan::invalid();
            }
        }

        if t.disable_http2 == Some(true) {
            if saw_h2c {
                warn!(
                    provider = svc_scope.tag(),
                    "serversTransport.disableHTTP2=true conflicts with h2c:// backend; failing closed with 503"
                );
                return ServicePlan::invalid();
            }
            http1_only = true;
        }

        pool_max_idle_per_host = t.max_idle_conns_per_host;

        if let Some(ft) = &t.forwarding_timeouts {
            if let Some(ref raw) = ft.dial_timeout {
                connect_timeout =
                    parse_traefik_duration_opt(raw, false, "forwardingTimeouts.dialTimeout");
            }
            if let Some(ref raw) = ft.response_header_timeout {
                if let Some(d) = parse_traefik_duration_opt(
                    raw,
                    false,
                    "forwardingTimeouts.responseHeaderTimeout",
                ) {
                    backend_timeout = Some(d);
                    if d > opts.server.timeout {
                        endpoint_timeout = Some(d);
                    }
                }
            }
            if let Some(ref raw) = ft.idle_conn_timeout {
                pool_idle_timeout =
                    parse_traefik_duration_opt(raw, true, "forwardingTimeouts.idleConnTimeout");
            }
            if let Some(ref raw) = ft.read_idle_timeout {
                http2_keep_alive_interval =
                    parse_traefik_duration_opt(raw, true, "forwardingTimeouts.readIdleTimeout");
            }
            if let Some(ref raw) = ft.ping_timeout {
                http2_keep_alive_timeout =
                    parse_traefik_duration_opt(raw, false, "forwardingTimeouts.pingTimeout");
            }
        }
    }

    let lb_strategy = match lb.strategy.as_deref().map(str::trim).unwrap_or("") {
        "" => LbStrategy::RoundRobin,
        s if s.eq_ignore_ascii_case("wrr") => LbStrategy::RoundRobin,
        s if ["p2c", "leasttime", "leastconn"]
            .iter()
            .any(|k| s.eq_ignore_ascii_case(k)) =>
        {
            LbStrategy::LeastConnections
        }
        s if s.eq_ignore_ascii_case("hrw") => LbStrategy::Hrw,
        other => {
            warn!(
                provider = svc_scope.tag(),
                strategy = %clip(other, 128),
                "unsupported loadBalancer.strategy (expected wrr, p2c, hrw, or leasttime); failing closed with 503"
            );
            return ServicePlan::invalid();
        }
    };
    let outlier_detection = match &lb.passive_health_check {
        None => None,
        Some(phc) => {
            let window = phc
                .failure_window
                .as_deref()
                .and_then(|s| {
                    parse_traefik_duration_opt(s, false, "passiveHealthCheck.failureWindow")
                })
                .unwrap_or(Duration::from_secs(10));
            Some(crate::config::OutlierDetectionConfig {
                consecutive_failures: phc.max_failed_attempts.unwrap_or(1).max(1),
                base_ejection_time: window,
                max_ejection_time: window,
                ejection_decay: None,
            })
        }
    };

    let (preserve_host, host_header) = if let Some(explicit_host) = host_override {
        let trimmed = explicit_host.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= MAX_HOST_BYTES
            && http::HeaderValue::from_str(trimmed).is_ok()
            && trimmed.parse::<http::uri::Authority>().is_ok()
        {
            (false, Some(trimmed.to_string()))
        } else {
            warn!(host = %clip(explicit_host, 128), "ignoring invalid Host header override");
            (true, None)
        }
    } else if clear_host || lb.pass_host_header == Some(false) {
        (false, None)
    } else {
        (true, None)
    };

    let health_check = lb.health_check.as_ref().and_then(|hc| {
        reg.shared
            .health_checks
            .get(hc, || translate_health_check(hc))
    });
    let any_https = saw_https
        || health_check
            .as_ref()
            .and_then(|hc| hc.scheme.as_deref())
            .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    let TransportTls {
        ca_files,
        ca_pems,
        client_cert_file,
        client_key_file,
        client_cert_error,
    } = &*transport_tls;
    if let Some(error) = client_cert_error.as_ref().filter(|_| any_https) {
        warn!(
            provider = svc_scope.tag(),
            error = %clip(error, 512),
            "unusable serversTransport client certificate; failing closed with 503"
        );
        return ServicePlan::invalid();
    }
    let has_custom_root_cas = !ca_files.is_empty() || !ca_pems.is_empty();
    let tls_cfg = if any_https {
        let insecure = match explicit_insecure {
            Some(v) => v,
            None => {
                if has_custom_root_cas {
                    false
                } else {
                    opts.insecure_skip_verify
                }
            }
        };
        if insecure || server_name.is_some() || has_custom_root_cas || client_cert_file.is_some() {
            Some(BackendTlsConfig {
                ca_file: None,
                ca_files: ca_files.clone(),
                ca_pems: ca_pems.clone(),
                client_cert_file: client_cert_file.clone(),
                client_key_file: client_key_file.clone(),
                server_name,
                insecure_skip_verify: insecure,
            })
        } else {
            None
        }
    } else {
        None
    };

    let sticky_cookie = lb
        .sticky
        .as_ref()
        .and_then(|s| compile_sticky_cookie(s, &plain_host_urls));

    let backend = BackendConfig {
        hosts: weighted_hosts,
        lb_strategy,
        url_pattern: None,
        strip_prefix: None,
        add_prefix: None,
        method: None,
        timeout: backend_timeout,
        preserve_host,
        host_header,
        http2_only: saw_h2c,
        http1_only,
        connect_timeout,
        pool_max_idle_per_host,
        pool_idle_timeout,
        http2_keep_alive_interval,
        http2_keep_alive_timeout,
        tls: tls_cfg,
        health_check,
        outlier_detection,
        ..Default::default()
    };

    ServicePlan {
        backends: vec![backend],
        fallback_backends: Vec::new(),
        mirror: None,
        extra_mirrors: Vec::new(),
        sticky_cookie,
        endpoint_timeout,
        static_status: None,
        cyclic: false,
        invalid: false,
        bytes: 0,
    }
}

fn build_weighted_plan(
    weighted: &crate::pangolin::traefik_types::TraefikWeightedService,
    svc_scope: ProviderScope,
    ctx: &ServiceResolveCtx<'_>,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> ServicePlan {
    let mut resolved_children: Vec<(u32, Rc<ServicePlan>)> = Vec::new();
    let mut has_fallbacks = false;
    let mut unknown: Vec<&str> = Vec::new();
    for entry in &weighted.services {
        let child_weight = entry.weight.unwrap_or(1);
        if child_weight == 0 {
            continue;
        }
        let Some((child_svc, child_scope)) = ctx.reg.resolve_service(&entry.name, svc_scope) else {
            unknown.push(&entry.name);
            continue;
        };
        let child_plan = resolve_service_plan(child_svc, child_scope, ctx, depth + 1, visited);
        if child_plan.cyclic {
            return ServicePlan::cyclic_error();
        }
        if child_plan.invalid {
            return ServicePlan::invalid();
        }
        has_fallbacks |= !child_plan.fallback_backends.is_empty();
        let Some(backend) = child_plan.backends.first().filter(|b| !b.hosts.is_empty()) else {
            continue;
        };
        // Every reference contributes its own copy of the child's host list.
        let host_bytes = backend.hosts.iter().map(|h| h.url().len()).sum();
        if !ctx.budget.charge(backend.hosts.len(), host_bytes) {
            return ServicePlan::invalid();
        }
        resolved_children.push((child_weight, child_plan));
    }

    if let Some(first) = unknown.first() {
        warn!(
            child = %clip(first, 128),
            count = unknown.len(),
            provider = svc_scope.tag(),
            "weighted service references unknown child services; skipping them"
        );
    }

    if resolved_children.is_empty() {
        return ServicePlan::status(503);
    }

    // Children share one host pool, so a fallback attached to a mixed pool would also receive
    // the siblings' failed requests. It is only equivalent to Traefik with a single child.
    let keep_fallbacks = has_fallbacks && resolved_children.len() == 1;
    if has_fallbacks && !keep_fallbacks {
        warn!(
            provider = svc_scope.tag(),
            "failover fallbacks nested under a weighted service with several children are not used"
        );
    }

    // Fail closed if weighted children have incompatible transport/TLS/Host policies so we never
    // silently downgrade TLS verification, drop custom rootCAs/mTLS, or mix protocol modes.
    let first_plan = Rc::clone(&resolved_children[0].1);
    let first = &first_plan.backends[0];
    // Repeated references share one plan, so compare each distinct plan once.
    let mut seen = std::collections::HashSet::from([Rc::as_ptr(&first_plan)]);
    let others: Vec<&BackendConfig> = resolved_children
        .iter()
        .filter(|(_, plan)| seen.insert(Rc::as_ptr(plan)))
        .map(|(_, plan)| &plan.backends[0])
        .collect();
    if others.iter().any(|b| {
        b.http2_only != first.http2_only
            || b.http1_only != first.http1_only
            || b.tls != first.tls
            || b.preserve_host != first.preserve_host
            || b.host_header != first.host_header
    }) {
        warn!(
            provider = svc_scope.tag(),
            "weighted service mixes incompatible child transport/TLS/Host policies; failing closed with 503"
        );
        return ServicePlan::invalid();
    }

    let pool_policy =
        |b: &BackendConfig| serde_json::json!([b.lb_strategy, b.health_check, b.outlier_detection]);
    let first_policy = pool_policy(first);
    if others.iter().any(|b| pool_policy(b) != first_policy) {
        warn!(
            provider = svc_scope.tag(),
            "weighted children use different strategy/healthCheck/passiveHealthCheck settings; the first child's apply to all"
        );
    }

    // Exact relative weight preservation across children with differing host counts/weights:
    // Each child i has service weight W_i and internal host weight sum S_i.
    // Let L = lcm(S_1, ..., S_k). Then each host j in child i receives raw weight:
    //   raw_{i,j} = W_i * w_{i,j} * (L / S_i)
    // so sum_j(raw_{i,j}) = W_i * L (exact W_i / sum(W) share!) and within child i each host keeps
    // exact w_{i,j} / S_i share. Finally divide all raw weights by their overall GCD.
    let child_sums: Vec<u128> = resolved_children
        .iter()
        .map(|(_, plan)| {
            plan.backends[0]
                .hosts
                .iter()
                .map(|h| h.weight().max(1) as u128)
                .sum::<u128>()
                .max(1)
        })
        .collect();
    let mut common_lcm: u128 = 1;
    let mut lcm_overflowed = false;
    for &s in &child_sums {
        match lcm_u128(common_lcm, s) {
            Some(v) => common_lcm = v,
            None => {
                lcm_overflowed = true;
                break;
            }
        }
    }

    let exact_entries: Option<Vec<(String, u128)>> = if !lcm_overflowed {
        let mut entries = Vec::new();
        let mut overflowed = false;
        'exact: for ((child_weight, plan), child_sum) in
            resolved_children.iter().zip(child_sums.iter().copied())
        {
            let factor = common_lcm / child_sum;
            for h in &plan.backends[0].hosts {
                let hw = h.weight().max(1) as u128;
                match (*child_weight as u128)
                    .checked_mul(hw)
                    .and_then(|v| v.checked_mul(factor))
                {
                    Some(raw) => entries.push((h.url().to_string(), raw.max(1))),
                    None => {
                        overflowed = true;
                        break 'exact;
                    }
                }
            }
        }
        (!overflowed).then_some(entries)
    } else {
        None
    };

    let raw_entries: Vec<(String, u128)> = match exact_entries {
        Some(entries) => entries,
        None => {
            // Uniform scaled fallback so no child is asymmetrically clamped on u128 overflow.
            let mut entries = Vec::new();
            for ((child_weight, plan), child_sum) in
                resolved_children.iter().zip(child_sums.iter().copied())
            {
                for h in &plan.backends[0].hosts {
                    let hw = h.weight().max(1) as u128;
                    let raw = ((*child_weight as u128)
                        .saturating_mul(hw)
                        .saturating_mul(1_000_000)
                        / child_sum)
                        .max(1);
                    entries.push((h.url().to_string(), raw));
                }
            }
            entries
        }
    };

    let mut overall_gcd = raw_entries[0].1;
    for (_, w) in &raw_entries[1..] {
        overall_gcd = gcd_u128(overall_gcd, *w);
    }
    let reduced: Vec<(String, u128)> = raw_entries
        .into_iter()
        .map(|(url, w)| (url, (w / overall_gcd).max(1)))
        .collect();
    let max_w = reduced.iter().map(|(_, w)| *w).max().unwrap_or(1);
    let scale_down = if max_w > u32::MAX as u128 {
        (max_w / (u32::MAX as u128)) + 1
    } else {
        1
    };

    let mut plain_host_urls = Vec::with_capacity(reduced.len());
    let mut combined_hosts = Vec::with_capacity(reduced.len());
    for (url, w) in reduced {
        let final_w = ((w / scale_down).max(1)).min(u32::MAX as u128) as u32;
        plain_host_urls.push(url.clone());
        combined_hosts.push(HostEntry::Weighted {
            url,
            weight: final_w,
        });
    }

    let endpoint_timeout = resolved_children
        .iter()
        .filter_map(|(_, plan)| plan.endpoint_timeout)
        .max();
    let Some(mut copied) = ctx.copy_plan(&first_plan) else {
        return ServicePlan::invalid();
    };
    let mut combined_backend = copied.backends.swap_remove(0);
    combined_backend.hosts = combined_hosts;

    let sticky_cookie = weighted
        .sticky
        .as_ref()
        .and_then(|s| compile_sticky_cookie(s, &plain_host_urls));

    ServicePlan {
        backends: vec![combined_backend],
        fallback_backends: if keep_fallbacks {
            copied.fallback_backends
        } else {
            Vec::new()
        },
        mirror: None,
        extra_mirrors: Vec::new(),
        sticky_cookie,
        endpoint_timeout,
        static_status: None,
        cyclic: false,
        invalid: false,
        bytes: 0,
    }
}

fn build_mirroring_plan(
    mirroring: &crate::pangolin::traefik_types::TraefikMirroringService,
    svc_scope: ProviderScope,
    ctx: &ServiceResolveCtx<'_>,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> ServicePlan {
    let Some((primary_svc, primary_scope)) = ctx.reg.resolve_service(&mirroring.service, svc_scope)
    else {
        warn!(
            service = %clip(&mirroring.service, 128),
            provider = svc_scope.tag(),
            "mirroring service references unknown primary service; returning 503"
        );
        return ServicePlan::status(503);
    };
    let plan = resolve_service_plan(primary_svc, primary_scope, ctx, depth + 1, visited);
    if plan.cyclic {
        return ServicePlan::cyclic_error();
    }
    if plan.backends.is_empty() {
        return if plan.invalid {
            ServicePlan::invalid()
        } else {
            ServicePlan::status(503)
        };
    }
    let Some(mut plan) = ctx.copy_plan(&plan) else {
        return ServicePlan::invalid();
    };

    const MAX_MIRROR_CAP: usize = 1024 * 1024;
    let max_body_size = match mirroring.max_body_size {
        None | Some(-1) => None,
        Some(n) if n >= 0 => Some(
            usize::try_from(n)
                .unwrap_or(MAX_MIRROR_CAP)
                .min(MAX_MIRROR_CAP),
        ),
        Some(bad) => {
            warn!(
                max_body_size = bad,
                "ignoring invalid negative mirroring.maxBodySize (expected -1 or >= 0)"
            );
            None
        }
    };

    let mut unknown: Vec<&str> = Vec::new();
    for m in &mirroring.mirrors {
        if m.percent == 0 {
            continue;
        }
        let Some((mirror_svc, mirror_scope)) = ctx.reg.resolve_service(&m.name, svc_scope) else {
            unknown.push(&m.name);
            continue;
        };
        let mirror_plan = resolve_service_plan(mirror_svc, mirror_scope, ctx, depth + 1, visited);
        if mirror_plan.cyclic {
            return ServicePlan::cyclic_error();
        }
        if ctx.budget.is_exhausted() {
            return ServicePlan::invalid();
        }
        // A broken mirror must not take the primary down; its own resolution logged the reason.
        if mirror_plan.invalid {
            continue;
        }
        if !mirror_plan.backends.is_empty() {
            let Some(mut copied) = ctx.copy_plan(&mirror_plan) else {
                return ServicePlan::invalid();
            };
            let mirror_backend = copied.backends.swap_remove(0);
            let cfg = MirrorConfig {
                backend: mirror_backend,
                percentage: (m.percent.min(100)) as f64,
                max_body_size,
            };
            if plan.mirror.is_none() {
                plan.mirror = Some(cfg);
            } else {
                plan.extra_mirrors.push(cfg);
            }
        }
    }

    if let Some(first) = unknown.first() {
        warn!(
            mirror = %clip(first, 128),
            count = unknown.len(),
            provider = svc_scope.tag(),
            "mirroring service references unknown mirror services; skipping them"
        );
    }

    plan
}

fn build_failover_plan(
    failover: &crate::pangolin::traefik_types::TraefikFailoverService,
    svc_scope: ProviderScope,
    ctx: &ServiceResolveCtx<'_>,
    depth: usize,
    visited: &mut Vec<*const TraefikHttpService>,
) -> ServicePlan {
    let primary_plan = ctx
        .reg
        .resolve_service(&failover.service, svc_scope)
        .map(|(s, sc)| resolve_service_plan(s, sc, ctx, depth + 1, visited));
    if primary_plan.as_ref().is_some_and(|p| p.cyclic) {
        return ServicePlan::cyclic_error();
    }

    let fallback_plan = ctx
        .reg
        .resolve_service(&failover.fallback, svc_scope)
        .map(|(s, sc)| resolve_service_plan(s, sc, ctx, depth + 1, visited));
    if fallback_plan.as_ref().is_some_and(|p| p.cyclic) {
        return ServicePlan::cyclic_error();
    }

    let rejected = [&primary_plan, &fallback_plan]
        .into_iter()
        .flatten()
        .any(|p| p.invalid);
    let copy = |plan: Option<Rc<ServicePlan>>| match plan {
        Some(p) => ctx.copy_plan(&p).map(Some),
        None => Some(None),
    };
    let (Some(primary_plan), Some(fallback_plan)) = (copy(primary_plan), copy(fallback_plan))
    else {
        return ServicePlan::invalid();
    };
    match (primary_plan, fallback_plan) {
        (Some(mut primary), Some(fallback)) if !primary.backends.is_empty() => {
            primary.fallback_backends.extend(fallback.backends);
            primary.fallback_backends.extend(fallback.fallback_backends);
            if let Some(fb_to) = fallback.endpoint_timeout {
                primary.endpoint_timeout = Some(match primary.endpoint_timeout {
                    Some(p_to) => p_to.max(fb_to),
                    None => fb_to,
                });
            }
            primary.static_status = None;
            primary
        }
        (_, Some(fallback)) if !fallback.backends.is_empty() => fallback,
        (Some(primary), _) if !primary.backends.is_empty() => primary,
        _ => {
            warn!(
                primary = %clip(&failover.service, 128),
                fallback = %clip(&failover.fallback, 128),
                provider = svc_scope.tag(),
                "failover service has neither resolvable primary nor fallback service; returning 503"
            );
            if rejected {
                ServicePlan::invalid()
            } else {
                ServicePlan::status(503)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::redact_server_url;

    #[test]
    fn rejected_server_urls_hide_credentials_query_and_fragment() {
        for (url, logged) in [
            ("ftp://10.0.0.5/a", "ftp://10.0.0.5/a"),
            ("ftp://u:SECRET@10.0.0.5/a", "ftp://[REDACTED]@10.0.0.5/a"),
            (
                "http://10.0.0.5/hook?key=SECRET",
                "http://10.0.0.5/hook?[REDACTED]",
            ),
            (
                "http://u:SECRET@10.0.0.5/a#SECRET",
                "http://[REDACTED]@10.0.0.5/a#[REDACTED]",
            ),
            (
                "http://10.0.0.5/hook?notify=ops@example.com&key=SECRET",
                "http://[REDACTED]",
            ),
            (
                "http://10.0.0.5/hook#ops@example.com&key=SECRET",
                "http://[REDACTED]",
            ),
            ("http://u:SEC?RET@10.0.0.5/a", "http://[REDACTED]"),
            (
                "http://u:SEC?RET@10.0.0.5/a?key=SECRET",
                "http://[REDACTED]",
            ),
            ("admin:SECRET@http://10.0.0.5", "[REDACTED]://10.0.0.5"),
            (
                "admin:SECRET@http://10.0.0.5?key=SECRET",
                "[REDACTED]://10.0.0.5?[REDACTED]",
            ),
            (
                "admin:SECRET@http://10.0.0.5/?x=a@b",
                "[REDACTED]://[REDACTED]",
            ),
            ("u:SECRET@host/a", "[REDACTED]@host/a"),
            ("u:SECRET@host?x=a@b", "[REDACTED]"),
            ("u:SECRET@x://host?x=a@b", "[REDACTED]://[REDACTED]"),
        ] {
            assert_eq!(redact_server_url(url), logged, "{url}");
        }
    }
}
