use super::services::build_backend_for_service;
use super::*;

#[derive(Default)]
pub(super) struct CompiledHttpMiddlewareChain {
    pub(super) crowdsecs: Vec<Arc<CompiledCrowdSec>>,
    pub(super) geoblocks: Vec<Arc<CompiledGeoBlock>>,
    pub(super) badgers: Vec<Arc<CompiledBadger>>,
    pub(super) ip_allow_lists: Vec<Arc<CompiledIpAllowList>>,
    pub(super) basic_auths: Vec<Arc<CompiledBasicAuth>>,
    pub(super) digest_auths: Vec<Arc<CompiledDigestAuth>>,
    pub(super) forward_auths: Vec<Arc<CompiledForwardAuth>>,
    pub(super) in_flight_reqs: Vec<Arc<CompiledInFlightReq>>,
    pub(super) errors_mws: Vec<Arc<CompiledErrors>>,
    pub(super) redirect_cfg: Option<RedirectConfig>,
    pub(super) redirect_regexes: Vec<crate::config::compiled::CompiledRedirectRegex>,
    pub(super) pass_tls_client_cert: Option<CompiledPassTlsClientCert>,
    pub(super) req_headers: HashMap<String, String>,
    pub(super) remove_req_headers: Vec<String>,
    pub(super) set_resp_headers: HashMap<String, String>,
    pub(super) remove_resp_headers: Vec<String>,
    pub(super) path_ops: Vec<CompiledPathOp>,
    pub(super) rate_limit: Option<RateLimitConfig>,
    rate_limit_from_file: bool,
    pub(super) rate_limit_ip_strategy: Option<CompiledIpStrategy>,
    pub(super) rate_limit_use_host: bool,
    pub(super) compression: Option<CompressionConfig>,
    pub(super) cors: Option<CorsConfig>,
    pub(super) circuit_breaker: Option<CircuitBreakerConfig>,
    pub(super) retry_cfg: Option<(u32, Duration)>,
    pub(super) max_request_body_bytes: Option<usize>,
    pub(super) max_response_body_bytes: Option<usize>,
    pub(super) content_type_auto_detect: Option<bool>,
    pub(super) secure_headers: Vec<Arc<CompiledSecureHeaders>>,
    pub(super) rate_limit_redis: Option<crate::config::ClusterRedisConfig>,
    pub(super) grpc_web: bool,
    pub(super) grpc_web_cors: Option<crate::middleware::traefik_http::grpc_web::GrpcWebCors>,
    pub(super) any_failed: bool,
}

#[derive(Clone, Copy)]
pub(super) struct RouterMwCompileCtx<'a> {
    pub(super) router_name: &'a str,
    pub(super) scope: ProviderScope,
    pub(super) effective_proto: Option<ListenerProtocol>,
    pub(super) reg: &'a ScopedRegistry<'a>,
    pub(super) opts: &'a TranslatorOptions,
}

pub(super) fn compile_router_middlewares(
    ctx: &RouterMwCompileCtx<'_>,
    router_middlewares: &[String],
) -> CompiledHttpMiddlewareChain {
    let mut chain = CompiledHttpMiddlewareChain::default();
    let flat_mws = flatten_router_and_cli_middlewares(ctx, router_middlewares, &mut chain);

    for (mw_ref, mw_owner, is_injected) in &flat_mws {
        chain.apply_single_middleware(ctx, mw_ref, *mw_owner, *is_injected);
    }
    if chain.grpc_web && chain.max_response_body_bytes.is_some() {
        warn!(
            router = %ctx.router_name,
            provider = ctx.scope.tag(),
            "grpcWeb cannot be combined with buffering.maxResponseBodyBytes (gRPC trailers would be lost); failing closed with 500"
        );
        chain.any_failed = true;
    }

    chain
}

fn flatten_router_and_cli_middlewares(
    ctx: &RouterMwCompileCtx<'_>,
    router_middlewares: &[String],
    chain: &mut CompiledHttpMiddlewareChain,
) -> Vec<(String, ProviderScope, bool)> {
    // Track `(middleware_ref, owner_scope, is_injected_from_cli_entrypoint)`.
    let mut flat_mws: Vec<(String, ProviderScope, bool)> = Vec::new();
    let ep_mws_for_router: Vec<&str> = {
        let mut list = Vec::new();
        let on_https =
            ctx.effective_proto.is_none() || ctx.effective_proto == Some(ListenerProtocol::Https);
        let on_http =
            ctx.effective_proto.is_none() || ctx.effective_proto == Some(ListenerProtocol::Http);
        if on_https {
            for mw in &ctx.opts.websecure_middlewares {
                if !list.contains(&mw.as_str()) {
                    list.push(mw.as_str());
                }
            }
        }
        if on_http {
            for mw in &ctx.opts.web_middlewares {
                if !list.contains(&mw.as_str()) {
                    list.push(mw.as_str());
                }
            }
        }
        list
    };

    // Always evaluate CLI-injected middlewares with `is_injected = true` (even if the router
    // also references the same name) and fail closed if a chain (or any nested sub-chain)
    // is empty or cyclic.
    for mw in &ep_mws_for_router {
        let single = vec![(*mw).to_string()];
        let (flattened, broken_chain) =
            ctx.reg.flatten_middlewares(&single, ProviderScope::File, 0);
        if flattened.is_empty() || broken_chain {
            warn!(
                router = %ctx.router_name,
                provider = ctx.scope.tag(),
                middleware = %mw,
                "CLI-injected entrypoint middleware chain is empty or cyclic; failing closed with 500"
            );
            chain.any_failed = true;
        } else {
            for (m, s) in flattened {
                flat_mws.push((m, s, true));
            }
        }
    }

    let remaining_router_mws: Vec<String> = router_middlewares
        .iter()
        .filter(|r| {
            !ep_mws_for_router
                .iter()
                .any(|cli_mw| ctx.reg.refers_to_same_middleware(r, ctx.scope, cli_mw))
        })
        .cloned()
        .collect();
    let (router_flattened, router_broken_chain) =
        ctx.reg
            .flatten_middlewares(&remaining_router_mws, ctx.scope, 0);
    if router_broken_chain {
        warn!(
            router = %ctx.router_name,
            provider = ctx.scope.tag(),
            "router middleware chain is cyclic or exceeds max depth; failing closed with 500"
        );
        chain.any_failed = true;
    }
    for (m, s) in router_flattened {
        flat_mws.push((m, s, false));
    }

    flat_mws
}

impl CompiledHttpMiddlewareChain {
    fn apply_single_middleware(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_owner: ProviderScope,
        is_injected: bool,
    ) {
        let resolved_mw = ctx.reg.resolve_middleware(mw_ref, mw_owner);
        if let Some((mw, _)) = resolved_mw {
            if !mw.extra.is_empty() {
                let mut unknown_mws: Vec<&str> = mw.extra.keys().map(String::as_str).collect();
                unknown_mws.sort_unstable();
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    unsupported_keys = ?abbreviate_keys(&unknown_mws),
                    "middleware uses unsupported Traefik middleware type(s); failing closed with 500"
                );
                self.any_failed = true;
                return;
            }
            if let Some(plugin) = &mw.plugin {
                let unknown_keys = plugin.unknown_plugin_keys();
                if !unknown_keys.is_empty() {
                    warn!(
                        router = %ctx.router_name,
                        provider = ctx.scope.tag(),
                        middleware = %mw_ref,
                        plugin_keys = ?abbreviate_keys(&unknown_keys),
                        "middleware uses unrecognized Traefik plugin key(s) (expected 'badger', 'crowdsec', or 'geoblock'); failing closed with 500"
                    );
                    self.any_failed = true;
                    return;
                }
            }
        }

        let handled_plugin = self.apply_plugins(ctx, mw_ref, mw_owner);

        let Some((mw, mw_scope)) = resolved_mw else {
            if !handled_plugin {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    injected = is_injected,
                    "referenced middleware could not be resolved; failing closed with 500"
                );
                self.any_failed = true;
            }
            return;
        };

        let has_recognized_feature = handled_plugin || mw.has_any_non_chain_field();
        if is_injected && !has_recognized_feature {
            warn!(
                router = %ctx.router_name,
                provider = ctx.scope.tag(),
                middleware = %mw_ref,
                "CLI-injected entrypoint middleware has no recognized Axle feature; failing closed with 500"
            );
            self.any_failed = true;
            return;
        }

        if let Some(rs) = &mw.redirect_scheme {
            self.apply_redirect_scheme(ctx, rs);
        }
        if let Some(rr) = &mw.redirect_regex {
            self.apply_redirect_regex(ctx, mw_ref, rr);
        }
        if let Some(hdrs) = &mw.headers {
            self.apply_headers_middleware(ctx, mw_ref, hdrs);
        }
        self.apply_path_middlewares(ctx, mw_ref, mw);
        if let Some(ptc) = &mw.pass_tls_client_cert {
            self.pass_tls_client_cert = Some(CompiledPassTlsClientCert::from_traefik(ptc));
        }
        if let Some(rl) = &mw.rate_limit {
            self.apply_rate_limit(ctx, mw_ref, mw_scope, rl);
        }
        if let Some(comp) = &mw.compress {
            self.apply_compress(ctx, mw_ref, comp);
        }
        if let Some(cb) = &mw.circuit_breaker {
            match parse_circuit_breaker_config(cb) {
                Ok(cfg) => self.circuit_breaker = Some(cfg),
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        provider = ctx.scope.tag(),
                        middleware = %mw_ref,
                        error = %e,
                        "invalid circuitBreaker middleware; failing closed with 500"
                    );
                    self.any_failed = true;
                }
            }
        }
        if let Some(rt) = &mw.retry {
            self.apply_retry(ctx, mw_ref, rt);
        }
        self.apply_auth_and_access_middlewares(ctx, mw_ref, mw_scope, mw);
        if let Some(buf) = &mw.buffering {
            self.apply_buffering(ctx, mw_ref, mw_scope, buf);
        }
        if mw.in_flight_req.is_some() {
            self.apply_in_flight_req(ctx, mw_ref, mw_owner);
        }
        if let Some(err_mw) = &mw.errors {
            self.apply_errors(ctx, mw_ref, mw_scope, err_mw);
        }
        if let Some(gw) = &mw.grpc_web {
            self.grpc_web = true;
            self.grpc_web_cors =
                crate::middleware::traefik_http::grpc_web::GrpcWebCors::new(&gw.allow_origins)
                    .or(self.grpc_web_cors.take());
        }
        if let Some(ct) = &mw.content_type {
            self.content_type_auto_detect = Some(ct.auto_detect.unwrap_or(false));
        }
    }

    fn apply_plugins(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_owner: ProviderScope,
    ) -> bool {
        let mut handled_plugin = false;
        match ctx.reg.resolve_crowdsec(mw_ref, mw_owner) {
            PluginResolution::Compiled(cs) => {
                if !self
                    .crowdsecs
                    .iter()
                    .any(|existing| Arc::ptr_eq(existing, &cs))
                {
                    self.crowdsecs.push(cs);
                }
                handled_plugin = true;
            }
            PluginResolution::Disabled => handled_plugin = true,
            PluginResolution::Failed(err) => {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    error = %err,
                    "CrowdSec middleware failed to compile; failing closed with 500"
                );
                self.any_failed = true;
                handled_plugin = true;
            }
            PluginResolution::NotPlugin => {}
        }

        match ctx.reg.resolve_geoblock(mw_ref, mw_owner) {
            PluginResolution::Compiled(gb) => {
                if !self
                    .geoblocks
                    .iter()
                    .any(|existing| Arc::ptr_eq(existing, &gb))
                {
                    self.geoblocks.push(gb);
                }
                handled_plugin = true;
            }
            PluginResolution::Disabled => handled_plugin = true,
            PluginResolution::Failed(err) => {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    error = %err,
                    "GeoBlock middleware failed to compile; failing closed with 500"
                );
                self.any_failed = true;
                handled_plugin = true;
            }
            PluginResolution::NotPlugin => {}
        }

        match ctx.reg.resolve_badger(mw_ref, mw_owner) {
            BadgerResolution::Compiled(cb) => {
                if !self
                    .badgers
                    .iter()
                    .any(|existing| Arc::ptr_eq(existing, &cb))
                {
                    self.badgers.push(cb);
                }
                handled_plugin = true;
            }
            BadgerResolution::Failed(err) => {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    error = %err,
                    "Badger middleware failed to compile; failing closed with 500"
                );
                self.any_failed = true;
                handled_plugin = true;
            }
            BadgerResolution::NotBadger => {}
        }

        handled_plugin
    }

    fn apply_redirect_scheme(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        rs: &crate::pangolin::traefik_types::TraefikRedirectScheme,
    ) {
        let scheme_raw = if rs.scheme.trim().is_empty() {
            "https"
        } else {
            rs.scheme.trim()
        };
        let scheme = if scheme_raw.eq_ignore_ascii_case("https") {
            Some("https".to_string())
        } else if scheme_raw.eq_ignore_ascii_case("http") {
            Some("http".to_string())
        } else {
            warn!(
                router = %ctx.router_name,
                provider = ctx.scope.tag(),
                scheme = %scheme_raw,
                "rejecting unsafe redirectScheme (only http/https allowed)"
            );
            self.any_failed = true;
            None
        };
        let port = match rs.port.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n > 0 => Some(n),
                _ => {
                    warn!(
                        router = %ctx.router_name,
                        port = %p,
                        "ignoring invalid redirectScheme port"
                    );
                    None
                }
            },
            None => None,
        };
        if let Some(scheme) = scheme {
            // Keep explicit `port` intact (e.g. `https:443` or `https:8443`) so
            // explicit port redirects from non-default ports like `:8443 -> :443`
            // work per spec while runtime `is_scheme_only_self_redirect` prevents
            // same-scheme+same-port loops (with `router.service` retained below).
            let is_noop_same_scheme_redirect = port.is_none()
                && ((ctx.effective_proto == Some(ListenerProtocol::Https) && scheme == "https")
                    || (ctx.effective_proto == Some(ListenerProtocol::Http) && scheme == "http"));
            if !is_noop_same_scheme_redirect {
                let status = if rs.permanent == Some(true) { 301 } else { 302 };
                self.redirect_cfg = Some(RedirectConfig {
                    scheme: Some(scheme),
                    hostname: None,
                    port,
                    path: None,
                    replace_prefix: None,
                    status_code: status,
                });
            }
        }
    }

    fn apply_redirect_regex(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        rr: &crate::pangolin::traefik_types::TraefikRedirectRegex,
    ) {
        if rr.regex.is_empty() {
            return;
        }
        match SimpleRegex::new(&rr.regex) {
            Ok(compiled) => {
                let status = if rr.permanent == Some(true) {
                    http::StatusCode::MOVED_PERMANENTLY
                } else {
                    http::StatusCode::FOUND
                };
                self.redirect_regexes
                    .push(crate::config::compiled::CompiledRedirectRegex {
                        regex: compiled,
                        replacement: rr.replacement.clone(),
                        status,
                    });
            }
            Err(e) => {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    regex = %rr.regex,
                    error = %e,
                    "invalid redirectRegex middleware pattern; failing closed"
                );
                self.any_failed = true;
            }
        }
    }

    fn apply_headers_middleware(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        hdrs: &crate::pangolin::traefik_types::TraefikHeadersMiddleware,
    ) {
        if !hdrs.extra.is_empty() {
            let mut unknown: Vec<&str> = hdrs.extra.keys().map(String::as_str).collect();
            unknown.sort_unstable();
            warn!(
                router = %ctx.router_name,
                provider = ctx.scope.tag(),
                middleware = %mw_ref,
                unsupported_keys = ?abbreviate_keys(&unknown),
                "headers middleware uses unsupported option(s); failing closed with 500"
            );
            self.any_failed = true;
            return;
        }
        let is_dev = hdrs.is_development == Some(true);
        let on_https = ctx.effective_proto == Some(ListenerProtocol::Https);
        let mut ssl_only: Vec<(http::header::HeaderName, http::HeaderValue)> = Vec::new();
        let mut req_keys: Vec<&String> = hdrs.custom_request_headers.keys().collect();
        req_keys.sort();
        for k in req_keys {
            let v = &hdrs.custom_request_headers[k];
            let Ok(hn) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
                warn!(
                    router = %ctx.router_name,
                    header = %k,
                    "skipping invalid customRequestHeaders name"
                );
                continue;
            };
            if is_forbidden_pangolin_header(hn.as_str()) {
                warn!(
                    router = %ctx.router_name,
                    header = %k,
                    "skipping hop-by-hop/framing customRequestHeaders entry"
                );
                continue;
            }
            if v.is_empty() {
                remove_case_insensitive(&mut self.req_headers, k);
                if !self
                    .remove_req_headers
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(k))
                {
                    self.remove_req_headers.push(k.clone());
                }
            } else if http::HeaderValue::from_str(v).is_err() {
                warn!(
                    router = %ctx.router_name,
                    header = %k,
                    "skipping invalid customRequestHeaders value"
                );
            } else {
                self.remove_req_headers
                    .retain(|x| !x.eq_ignore_ascii_case(k));
                remove_case_insensitive(&mut self.req_headers, k);
                self.req_headers.insert(k.clone(), v.clone());
            }
        }

        // Apply Traefik shorthand security headers before explicit customResponseHeaders
        // so explicit overrides or deletions in customResponseHeaders win.
        let mut apply_shorthand_resp = |name: &str, val: String| {
            if http::HeaderValue::from_str(&val).is_err() {
                warn!(
                    router = %ctx.router_name,
                    header = name,
                    "skipping Traefik shorthand security header with invalid header value"
                );
                return;
            }
            self.remove_resp_headers
                .retain(|x| !x.eq_ignore_ascii_case(name));
            remove_case_insensitive(&mut self.set_resp_headers, name);
            self.set_resp_headers.insert(name.to_string(), val);
            if let Ok(header) = http::header::HeaderName::from_bytes(name.as_bytes()) {
                for earlier in &mut self.secure_headers {
                    Arc::make_mut(earlier).drop_ssl_only_header(&header);
                }
            }
        };
        if hdrs.content_type_nosniff == Some(true) {
            apply_shorthand_resp("X-Content-Type-Options", "nosniff".to_string());
        }
        if let Some(ref val) = hdrs.custom_frame_options_value {
            if !val.trim().is_empty() {
                apply_shorthand_resp("X-Frame-Options", val.trim().to_string());
            }
        } else if hdrs.frame_deny == Some(true) {
            apply_shorthand_resp("X-Frame-Options", "DENY".to_string());
        }
        if let Some(ref val) = hdrs.referrer_policy {
            if !val.trim().is_empty() {
                apply_shorthand_resp("Referrer-Policy", val.trim().to_string());
            }
        }
        if let Some(secs) = hdrs.sts_seconds.filter(|&s| s > 0 && !is_dev) {
            let mut hsts = format!("max-age={secs}");
            if hdrs.sts_include_subdomains == Some(true) {
                hsts.push_str("; includeSubDomains");
            }
            if hdrs.sts_preload == Some(true) {
                hsts.push_str("; preload");
            }
            if on_https || hdrs.force_sts_header == Some(true) {
                apply_shorthand_resp("Strict-Transport-Security", hsts);
            } else if let Ok(hv) = http::HeaderValue::from_str(&hsts) {
                ssl_only.push((http::header::STRICT_TRANSPORT_SECURITY, hv));
            }
        }
        if let Some(pk) = hdrs
            .public_key
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty() && !is_dev)
        {
            if on_https {
                apply_shorthand_resp("Public-Key-Pins", pk.to_string());
            } else if let Ok(hv) = http::HeaderValue::from_str(pk) {
                ssl_only.push((http::header::HeaderName::from_static("public-key-pins"), hv));
            }
        }
        if let Some(v) = hdrs
            .custom_browser_xss_value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            apply_shorthand_resp("X-XSS-Protection", v.to_string());
        } else if hdrs.browser_xss_filter == Some(true) {
            apply_shorthand_resp("X-XSS-Protection", "1; mode=block".to_string());
        }
        if let Some(ref val) = hdrs.content_security_policy_report_only {
            if !val.trim().is_empty() {
                apply_shorthand_resp(
                    "Content-Security-Policy-Report-Only",
                    val.trim().to_string(),
                );
            }
        }
        if let Some(ref val) = hdrs.content_security_policy {
            if !val.trim().is_empty() {
                apply_shorthand_resp("Content-Security-Policy", val.trim().to_string());
            }
        }
        if let Some(ref val) = hdrs.permissions_policy {
            if !val.trim().is_empty() {
                apply_shorthand_resp("Permissions-Policy", val.trim().to_string());
            }
        }

        let mut resp_keys: Vec<&String> = hdrs.custom_response_headers.keys().collect();
        resp_keys.sort();
        for k in resp_keys {
            let v = &hdrs.custom_response_headers[k];
            let Ok(hn) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
                warn!(
                    router = %ctx.router_name,
                    header = %k,
                    "skipping invalid customResponseHeaders name"
                );
                continue;
            };
            if is_forbidden_pangolin_header(hn.as_str()) {
                warn!(
                    router = %ctx.router_name,
                    header = %k,
                    "skipping hop-by-hop/framing customResponseHeaders entry"
                );
                continue;
            }
            if v.is_empty() {
                remove_case_insensitive(&mut self.set_resp_headers, k);
                if !self
                    .remove_resp_headers
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(k))
                {
                    self.remove_resp_headers.push(k.clone());
                }
            } else if http::HeaderValue::from_str(v).is_err() {
                warn!(
                    router = %ctx.router_name,
                    header = %k,
                    "skipping invalid customResponseHeaders value"
                );
            } else {
                self.remove_resp_headers
                    .retain(|x| !x.eq_ignore_ascii_case(k));
                remove_case_insensitive(&mut self.set_resp_headers, k);
                self.set_resp_headers.insert(k.clone(), v.clone());
            }
        }

        if hdrs.has_cors_fields() {
            match build_cors_from_traefik_headers(hdrs) {
                Ok(c) => self.cors = Some(c),
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        provider = ctx.scope.tag(),
                        middleware = %mw_ref,
                        error = %e,
                        "invalid CORS configuration in headers middleware; failing closed with 500"
                    );
                    self.any_failed = true;
                }
            }
        }

        // Explicit customResponseHeaders (set or removed) win over the shorthand options, here and
        // for middlewares earlier in the chain.
        for key in hdrs.custom_response_headers.keys() {
            if let Ok(name) = http::header::HeaderName::from_bytes(key.as_bytes()) {
                for earlier in &mut self.secure_headers {
                    Arc::make_mut(earlier).drop_ssl_only_header(&name);
                }
            }
        }
        ssl_only.retain(|(name, _)| {
            !hdrs
                .custom_response_headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case(name.as_str()))
        });
        let allowed_hosts: &[String] = if is_dev { &[] } else { &hdrs.allowed_hosts };
        match CompiledSecureHeaders::compile(SecureHeadersSpec {
            allowed_hosts,
            hosts_proxy_headers: &hdrs.hosts_proxy_headers,
            ssl_proxy_headers: &hdrs.ssl_proxy_headers,
            ssl_only_response_headers: ssl_only,
        }) {
            Ok(Some(compiled)) => self.secure_headers.push(Arc::new(compiled)),
            Ok(None) => {}
            Err(e) => {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    error = %e,
                    "invalid allowedHosts/hostsProxyHeaders/sslProxyHeaders in headers middleware; failing closed with 500"
                );
                self.any_failed = true;
            }
        }
    }

    fn apply_path_middlewares(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw: &TraefikHttpMiddleware,
    ) {
        if let Some(sp) = &mw.strip_prefix {
            let prefixes: Vec<String> = sp
                .prefixes
                .iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
            if !prefixes.is_empty() {
                self.path_ops.push(CompiledPathOp::StripPrefix(prefixes));
            }
        }

        if let Some(spr) = &mw.strip_prefix_regex {
            let mut compiled_list = Vec::with_capacity(spr.regex.len());
            let mut regex_ok = true;
            for pat in &spr.regex {
                let trimmed = pat.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let anchored = if trimmed.starts_with('^') {
                    trimmed.to_string()
                } else {
                    format!("^(?:{trimmed})")
                };
                match SimpleRegex::new(&anchored) {
                    Ok(re) => compiled_list.push(re),
                    Err(e) => {
                        warn!(
                            router = %ctx.router_name,
                            provider = ctx.scope.tag(),
                            middleware = %mw_ref,
                            regex = %pat,
                            error = %e,
                            "invalid stripPrefixRegex pattern; failing closed with 500"
                        );
                        self.any_failed = true;
                        regex_ok = false;
                        break;
                    }
                }
            }
            if regex_ok && !compiled_list.is_empty() {
                self.path_ops
                    .push(CompiledPathOp::StripPrefixRegex(compiled_list));
            }
        }

        if let Some(ap) = &mw.add_prefix {
            let p = ap.prefix.trim();
            if !p.is_empty() {
                self.path_ops.push(CompiledPathOp::AddPrefix(p.to_string()));
            }
        }

        if let Some(rp) = &mw.replace_path {
            let p = rp.path.trim();
            if p.bytes()
                .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
            {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    "invalid replacePath value containing control/whitespace bytes; failing closed with 500"
                );
                self.any_failed = true;
            } else if !p.is_empty() {
                self.path_ops
                    .push(CompiledPathOp::ReplacePath(p.to_string()));
            }
        }

        if let Some(rpr) = &mw.replace_path_regex {
            match SimpleRegex::new(&rpr.regex) {
                Ok(re) => self.path_ops.push(CompiledPathOp::ReplacePathRegex {
                    regex: re,
                    replacement: rpr.replacement.clone(),
                }),
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        regex = %rpr.regex,
                        error = %e,
                        "invalid replacePathRegex pattern; failing closed"
                    );
                    self.any_failed = true;
                }
            }
        }
    }

    fn apply_rate_limit(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_scope: ProviderScope,
        rl: &crate::pangolin::traefik_types::TraefikRateLimit,
    ) {
        let period_dur = match rl.period.as_deref() {
            Some(raw) => match parse_traefik_duration(raw, false) {
                Ok(d) => d,
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        middleware = %mw_ref,
                        error = %e,
                        "invalid rateLimit period; failing closed with 500"
                    );
                    self.any_failed = true;
                    return;
                }
            },
            None => Duration::from_secs(1),
        };

        let per_sec = rl.average / period_dur.as_secs_f64();
        if !(per_sec.is_finite() && per_sec > 0.0) {
            if !rl.average.is_finite()
                || rl.average < 0.0
                || !per_sec.is_finite()
                || (rl.average != 0.0 && per_sec <= 0.0)
            {
                warn!(
                    router = %ctx.router_name,
                    middleware = %mw_ref,
                    average = rl.average,
                    "invalid or overflowing rateLimit average/period; failing closed with 500"
                );
                self.any_failed = true;
            }
            return;
        }

        let mut strategy = RateLimitStrategy::Ip;
        let mut header_name: Option<String> = None;
        let mut ip_strat: Option<CompiledIpStrategy> = None;
        let mut use_host = false;
        if let Some(sc) = &rl.source_criterion {
            if let Some(hdr) = sc
                .request_header_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match parse_safe_header_name(hdr, "rateLimit.sourceCriterion.requestHeaderName") {
                    Ok(hn) => {
                        strategy = RateLimitStrategy::Header;
                        header_name = Some(hn.as_str().to_string());
                    }
                    Err(e) => {
                        warn!(
                            router = %ctx.router_name,
                            middleware = %mw_ref,
                            error = %e,
                            "invalid rateLimit sourceCriterion header; failing closed with 500"
                        );
                        self.any_failed = true;
                        return;
                    }
                }
            } else if sc.request_host == Some(true) {
                strategy = RateLimitStrategy::Header;
                header_name = Some("host".to_string());
                use_host = true;
            } else if let Some(ips) = &sc.ip_strategy {
                match CompiledIpStrategy::compile(Some(ips)) {
                    Ok(compiled) => ip_strat = Some(compiled),
                    Err(e) => {
                        warn!(
                            router = %ctx.router_name,
                            middleware = %mw_ref,
                            error = %e,
                            "invalid rateLimit sourceCriterion ipStrategy; failing closed with 500"
                        );
                        self.any_failed = true;
                        return;
                    }
                }
            }
        }

        let candidate = RateLimitConfig {
            disabled: false,
            per_second: per_sec,
            burst: rl.burst.filter(|&b| b > 0),
            strategy,
            header: header_name,
            claim: None,
            overflow_multiplier: 10,
            cluster_mode: None,
        };
        if let Some(redis) = &rl.redis {
            let compiled = match compile_rate_limit_redis(redis) {
                Ok(c) if self.rate_limit_redis.as_ref().is_none_or(|r| *r == c) => c,
                Ok(_) => {
                    warn!(
                        router = %ctx.router_name,
                        middleware = %mw_ref,
                        "chained rateLimit middlewares use different redis settings; failing closed with 500"
                    );
                    self.any_failed = true;
                    return;
                }
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        middleware = %mw_ref,
                        error = %e,
                        "invalid rateLimit.redis; failing closed with 500"
                    );
                    self.any_failed = true;
                    return;
                }
            };
            self.rate_limit_redis = Some(compiled);
        }
        let cand_from_file = mw_scope == ProviderScope::File;
        match &mut self.rate_limit {
            None => {
                self.rate_limit = Some(candidate);
                self.rate_limit_from_file = cand_from_file;
                self.rate_limit_ip_strategy = ip_strat;
                self.rate_limit_use_host = use_host;
            }
            Some(existing) => {
                let eff_existing_burst = crate::middleware::rate_limit::effective_burst(existing);
                let eff_cand_burst = crate::middleware::rate_limit::effective_burst(&candidate);
                // Always clamp BOTH rate and effective burst to the stricter minimum so chained
                // limiters cannot weaken either dimension (including `burst: None` vs large
                // explicit burst, or slightly lower rate + huge burst).
                let merged_per_second = existing.per_second.min(candidate.per_second);
                let merged_burst =
                    Some(eff_existing_burst.min(eff_cand_burst).min(u32::MAX as u64) as u32);

                // Keying strategy precedence:
                // - Operator `@file` strategy ALWAYS wins over remote `@http` regardless of
                //   middleware ordering (prevents remote `@http` from hijacking a `@file` per-IP
                //   limit with a spoofable `requestHeaderName` sourceCriterion).
                // - Within the same provider scope, adopt the stricter rate's keying strategy
                //   (tie-break on smaller burst).
                let adopt_cand_keying = if self.rate_limit_from_file && !cand_from_file {
                    false
                } else if !self.rate_limit_from_file && cand_from_file {
                    true
                } else {
                    candidate.per_second < existing.per_second
                        || (candidate.per_second == existing.per_second
                            && eff_cand_burst <= eff_existing_burst)
                };

                if adopt_cand_keying {
                    existing.strategy = candidate.strategy;
                    existing.header = candidate.header;
                    self.rate_limit_ip_strategy = ip_strat;
                    self.rate_limit_use_host = use_host;
                }
                existing.per_second = merged_per_second;
                existing.burst = merged_burst;
                self.rate_limit_from_file = self.rate_limit_from_file || cand_from_file;
            }
        }
        if self.rate_limit_redis.is_some() {
            if let Some(limit) = &mut self.rate_limit {
                limit.cluster_mode = Some(crate::config::ClusterRateLimitMode::Exact);
            }
        }
    }

    fn apply_compress(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        comp: &crate::pangolin::traefik_types::TraefikCompress,
    ) {
        let default_encoding = match comp
            .default_encoding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(enc)
                if enc.eq_ignore_ascii_case("gzip")
                    || enc.eq_ignore_ascii_case("br")
                    || enc.eq_ignore_ascii_case("brotli")
                    || enc.eq_ignore_ascii_case("identity") =>
            {
                Some(enc.to_ascii_lowercase())
            }
            Some(bad) => {
                warn!(
                    router = %ctx.router_name,
                    middleware = %mw_ref,
                    default_encoding = %clip(bad, 128),
                    "unsupported compress defaultEncoding; failing closed with 500"
                );
                self.any_failed = true;
                return;
            }
            None => None,
        };
        let mut gzip_rank = None;
        let mut brotli_rank = None;
        for (rank, raw) in comp.encodings.iter().enumerate() {
            match raw.trim().to_ascii_lowercase().as_str() {
                "gzip" => gzip_rank = gzip_rank.or(Some(rank)),
                "br" => brotli_rank = brotli_rank.or(Some(rank)),
                "zstd" => debug!(
                    router = %ctx.router_name,
                    middleware = %mw_ref,
                    "compress.encodings zstd is not available; using the remaining encodings"
                ),
                bad => {
                    warn!(
                        router = %ctx.router_name,
                        middleware = %mw_ref,
                        encoding = %clip(bad, 128),
                        "unsupported compress.encodings entry; failing closed with 500"
                    );
                    self.any_failed = true;
                    return;
                }
            }
        }
        let default_set = comp.encodings.is_empty();
        self.compression = Some(CompressionConfig {
            enabled: default_set || gzip_rank.is_some() || brotli_rank.is_some(),
            min_bytes: comp.min_response_body_bytes.unwrap_or(1024),
            gzip: default_set || gzip_rank.is_some(),
            brotli: default_set || brotli_rank.is_some(),
            excluded_content_types: comp.excluded_content_types.clone(),
            included_content_types: comp.included_content_types.clone(),
            default_encoding,
            prefer_gzip: matches!((gzip_rank, brotli_rank), (Some(g), Some(b)) if g < b),
        });
    }

    fn apply_retry(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        rt: &crate::pangolin::traefik_types::TraefikRetry,
    ) {
        let attempts = rt.attempts.unwrap_or(1);
        if attempts == 0 {
            warn!(
                router = %ctx.router_name,
                middleware = %mw_ref,
                "retry.attempts must be >= 1; failing closed with 500"
            );
            self.any_failed = true;
            return;
        }
        let backoff_res = match rt.initial_interval.as_deref() {
            Some(raw) => parse_traefik_duration(raw, true),
            None => Ok(Duration::from_millis(100)),
        };
        match backoff_res {
            Ok(backoff) => {
                let retries = attempts.saturating_sub(1).min(16);
                self.retry_cfg = Some((retries, backoff));
            }
            Err(e) => {
                warn!(
                    router = %ctx.router_name,
                    middleware = %mw_ref,
                    error = %e,
                    "invalid retry.initialInterval; failing closed with 500"
                );
                self.any_failed = true;
            }
        }
    }

    fn apply_auth_and_access_middlewares(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_scope: ProviderScope,
        mw: &TraefikHttpMiddleware,
    ) {
        for ip_cfg in mw.ip_allow_list.iter().chain(mw.ip_white_list.iter()) {
            match CompiledIpAllowList::compile(ip_cfg) {
                Ok(compiled) => self.ip_allow_lists.push(Arc::new(compiled)),
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        provider = ctx.scope.tag(),
                        middleware = %mw_ref,
                        error = %e,
                        "invalid ipAllowList/ipWhiteList middleware; failing closed with 500"
                    );
                    self.any_failed = true;
                }
            }
        }

        if let Some(ba) = &mw.basic_auth {
            let allow_users_file = mw_scope == ProviderScope::File;
            match CompiledBasicAuth::compile(ba, allow_users_file) {
                Ok(compiled) => self.basic_auths.push(Arc::new(compiled)),
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        provider = ctx.scope.tag(),
                        middleware = %mw_ref,
                        error = %e,
                        "invalid basicAuth middleware; failing closed with 500"
                    );
                    self.any_failed = true;
                }
            }
        }

        if let Some(da) = &mw.digest_auth {
            let allow_users_file = mw_scope == ProviderScope::File;
            match CompiledDigestAuth::compile(da, allow_users_file) {
                Ok(compiled) => self.digest_auths.push(Arc::new(compiled)),
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        provider = ctx.scope.tag(),
                        middleware = %mw_ref,
                        error = %e,
                        "invalid digestAuth middleware; failing closed with 500"
                    );
                    self.any_failed = true;
                }
            }
        }

        if let Some(fa) = &mw.forward_auth {
            match CompiledForwardAuth::compile(fa, &ctx.opts.server) {
                Ok(compiled) => self.forward_auths.push(Arc::new(compiled)),
                Err(e) => {
                    warn!(
                        router = %ctx.router_name,
                        provider = ctx.scope.tag(),
                        middleware = %mw_ref,
                        error = %e,
                        "invalid forwardAuth middleware; failing closed with 500"
                    );
                    self.any_failed = true;
                }
            }
        }
    }

    fn apply_buffering(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_scope: ProviderScope,
        buf: &crate::pangolin::traefik_types::TraefikBuffering,
    ) {
        if let Some(max_req) = buf.max_request_body_bytes {
            match usize::try_from(max_req) {
                Err(_) => {
                    warn!(
                        router = %ctx.router_name,
                        middleware = %mw_ref,
                        value = max_req,
                        "invalid/overflowing buffering.maxRequestBodyBytes; failing closed with 500"
                    );
                    self.any_failed = true;
                }
                Ok(0) => {}
                Ok(raw_lim) => {
                    // Remote `@http` config can only tighten (never raise) server max_body_bytes.
                    let lim = if mw_scope == ProviderScope::Http {
                        raw_lim.min(ctx.opts.server.max_body_bytes)
                    } else {
                        raw_lim
                    };
                    self.max_request_body_bytes = Some(
                        self.max_request_body_bytes
                            .map_or(lim, |prev| prev.min(lim)),
                    );
                }
            }
        }
        if let Some(max_resp) = buf.max_response_body_bytes {
            match usize::try_from(max_resp) {
                Err(_) => {
                    warn!(
                        router = %ctx.router_name,
                        middleware = %mw_ref,
                        value = max_resp,
                        "invalid/overflowing buffering.maxResponseBodyBytes; failing closed with 500"
                    );
                    self.any_failed = true;
                }
                Ok(0) => {}
                Ok(raw_lim) => {
                    // Cap response buffering limit at server.max_body_bytes to prevent OOM.
                    let lim = raw_lim.min(ctx.opts.server.max_body_bytes);
                    self.max_response_body_bytes = Some(
                        self.max_response_body_bytes
                            .map_or(lim, |prev| prev.min(lim)),
                    );
                }
            }
        }
    }

    fn apply_in_flight_req(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_owner: ProviderScope,
    ) {
        match ctx.reg.resolve_in_flight(mw_ref, mw_owner) {
            Some(Ok(compiled)) => {
                if !self
                    .in_flight_reqs
                    .iter()
                    .any(|existing| Arc::ptr_eq(existing, &compiled))
                {
                    self.in_flight_reqs.push(compiled);
                }
            }
            Some(Err(e)) => {
                warn!(
                    router = %ctx.router_name,
                    provider = ctx.scope.tag(),
                    middleware = %mw_ref,
                    error = %e,
                    "invalid inFlightReq middleware; failing closed with 500"
                );
                self.any_failed = true;
            }
            None => {
                warn!(
                    router = %ctx.router_name,
                    middleware = %mw_ref,
                    "inFlightReq middleware could not be resolved; failing closed with 500"
                );
                self.any_failed = true;
            }
        }
    }

    fn apply_errors(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_scope: ProviderScope,
        err_mw: &crate::pangolin::traefik_types::TraefikErrors,
    ) {
        match ctx.reg.resolve_service(&err_mw.service, mw_scope) {
            Some((err_svc, err_svc_scope)) => {
                let err_plan = build_backend_for_service(
                    (err_svc, err_svc_scope),
                    ctx.scope,
                    ctx.reg,
                    ctx.opts,
                    None,
                    false,
                );
                if let (None, Some(err_backend)) =
                    (err_plan.static_status, err_plan.backends.first())
                {
                    match CompiledErrors::compile(err_mw, err_backend, &ctx.opts.server) {
                        Ok(compiled) => self.errors_mws.push(Arc::new(compiled)),
                        Err(e) => {
                            warn!(
                                router = %ctx.router_name,
                                middleware = %mw_ref,
                                error = %e,
                                "invalid errors middleware; failing closed with 500"
                            );
                            self.any_failed = true;
                        }
                    }
                } else {
                    warn!(
                        router = %ctx.router_name,
                        middleware = %mw_ref,
                        service = %clip(&err_mw.service, 128),
                        "errors middleware references service with no valid servers; failing closed with 500"
                    );
                    self.any_failed = true;
                }
            }
            None => {
                warn!(
                    router = %ctx.router_name,
                    middleware = %mw_ref,
                    service = %clip(&err_mw.service, 128),
                    "errors middleware references unknown service; failing closed with 500"
                );
                self.any_failed = true;
            }
        }
    }
}

pub(super) fn compile_default_badger(opts: &TranslatorOptions) -> Result<CompiledBadger, String> {
    let cfg = BadgerConfig {
        api_base_url: opts.api_base_url.clone(),
        trust_ip: opts.trust_ips.clone(),
        disable_default_cf_ips: opts.disable_default_cf_ips,
        ..Default::default()
    };
    CompiledBadger::compile(&cfg, Some(&opts.api_base_url))
}

#[inline]
pub(super) fn is_forbidden_pangolin_header(lower: &str) -> bool {
    matches!(
        lower,
        "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
    )
}

pub(super) fn precompile_in_flights(
    http: &TraefikHttpConfig,
) -> HashMap<String, Result<Arc<CompiledInFlightReq>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        if let Some(ifr) = &mw.in_flight_req {
            match CompiledInFlightReq::compile(ifr) {
                Ok(compiled) => {
                    map.insert(name.clone(), Ok(Arc::new(compiled)));
                }
                Err(e) => {
                    warn!(middleware = %name, error = %e, "failed to compile inFlightReq middleware; referencing routes will fail closed");
                    map.insert(name.clone(), Err(e));
                }
            }
        }
    }
    map
}

/// Build the shared Redis backend config for `rateLimit.redis` (single endpoint only).
fn compile_rate_limit_redis(
    r: &crate::pangolin::traefik_types::TraefikRateLimitRedis,
) -> Result<crate::config::ClusterRedisConfig, String> {
    let endpoint = match r.endpoints.as_slice() {
        [one] => one.trim().to_string(),
        [] => "127.0.0.1:6379".to_string(),
        _ => return Err("multiple redis.endpoints (Redis Cluster) are not supported".into()),
    };
    // Go-style `:6379` means the local host.
    let endpoint = match endpoint.strip_prefix(':') {
        Some(port) => format!("127.0.0.1:{port}"),
        None => endpoint,
    };
    if endpoint.contains(['@', '/', '#', '?'])
        || endpoint
            .parse::<http::uri::Authority>()
            .ok()
            .and_then(|a| a.port_u16())
            .is_none()
    {
        return Err("redis.endpoints entry must be host:port".into());
    }
    let (scheme, fragment) = match &r.tls {
        None => ("redis", ""),
        Some(tls) if !tls.extra.is_empty() => {
            return Err(format!(
                "unsupported redis.tls option(s) {:?}",
                abbreviate_keys(tls.extra.keys())
            ));
        }
        Some(tls) if tls.insecure_skip_verify == Some(true) => ("rediss", "#insecure"),
        Some(_) => ("rediss", ""),
    };
    let url = format!("{scheme}://{endpoint}/{}{fragment}", r.db.unwrap_or(0));
    // Checked here so a bad endpoint fails this router instead of the whole snapshot.
    if redis::IntoConnectionInfo::into_connection_info(url.as_str()).is_err() {
        return Err("redis.endpoints entry must be a valid host:port".into());
    }
    let non_empty = |v: &Option<String>| v.clone().filter(|s| !s.is_empty());
    let mut cfg = crate::config::ClusterRedisConfig {
        url,
        username: non_empty(&r.username),
        password: non_empty(&r.password),
        ..Default::default()
    };
    if let Some(n) = r.pool_size.filter(|&n| n > 0) {
        cfg.pool_size = n.min(256);
    }
    if let Some(t) = r.read_timeout.as_deref() {
        cfg.timeout = parse_traefik_duration(t, false)?;
    }
    Ok(cfg)
}

fn build_cors_from_traefik_headers(
    hdrs: &crate::pangolin::traefik_types::TraefikHeadersMiddleware,
) -> Result<CorsConfig, String> {
    let allow_credentials = hdrs.access_control_allow_credentials.unwrap_or(false);
    let allow_origins: Vec<String> = hdrs
        .access_control_allow_origin_list
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if allow_credentials && allow_origins.iter().any(|o| o == "*") {
        return Err(
            "cannot combine accessControlAllowOriginList '*' with accessControlAllowCredentials: true"
                .to_string(),
        );
    }
    let mut allow_origin_regexes =
        Vec::with_capacity(hdrs.access_control_allow_origin_list_regex.len());
    for pat in &hdrs.access_control_allow_origin_list_regex {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        SimpleRegex::new(trimmed)
            .map_err(|e| format!("invalid accessControlAllowOriginListRegex '{trimmed}': {e}"))?;
        allow_origin_regexes.push(trimmed.to_string());
    }
    let allow_methods: Vec<String> = hdrs
        .access_control_allow_methods
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !allow_methods.is_empty() && http::HeaderValue::from_str(&allow_methods.join(", ")).is_err()
    {
        return Err("invalid accessControlAllowMethods header value".to_string());
    }
    let allow_headers: Vec<String> = hdrs
        .access_control_allow_headers
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !allow_headers.is_empty() && http::HeaderValue::from_str(&allow_headers.join(", ")).is_err()
    {
        return Err("invalid accessControlAllowHeaders header value".to_string());
    }
    let expose_headers: Vec<String> = hdrs
        .access_control_expose_headers
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !expose_headers.is_empty()
        && http::HeaderValue::from_str(&expose_headers.join(", ")).is_err()
    {
        return Err("invalid accessControlExposeHeaders header value".to_string());
    }
    let max_age = match hdrs.access_control_max_age {
        Some(n) if n < 0 => return Err("accessControlMaxAge must be >= 0".to_string()),
        Some(n) => Duration::from_secs(n as u64),
        None => Duration::from_secs(0),
    };
    Ok(CorsConfig {
        disabled: false,
        allow_origins,
        allow_origin_regexes,
        allow_methods,
        allow_headers,
        expose_headers,
        allow_credentials,
        max_age,
        add_vary_header: hdrs.add_vary_header.unwrap_or(false),
    })
}

/// Map a Traefik `circuitBreaker` middleware expression + durations to Axle's `CircuitBreakerConfig`.
pub(super) fn parse_circuit_breaker_config(
    cb: &TraefikCircuitBreaker,
) -> Result<CircuitBreakerConfig, String> {
    let expr = cb.expression.trim();
    if expr.is_empty() {
        return Err("circuitBreaker.expression must not be empty".to_string());
    }
    let has_network_ratio = expr.contains("NetworkErrorRatio(");
    let has_code_ratio = expr.contains("ResponseCodeRatio(");
    let has_latency = expr.contains("LatencyAtQuantileMS(");
    if !has_network_ratio && !has_code_ratio && !has_latency {
        return Err(format!(
            "unrecognized circuitBreaker.expression '{expr}' (expected NetworkErrorRatio, ResponseCodeRatio, or LatencyAtQuantileMS)"
        ));
    }

    if let Some(cp) = cb.check_period.as_deref() {
        parse_traefik_duration(cp, false)?;
    }

    let parsed_recovery = match cb.recovery_duration.as_deref() {
        Some(rec) => Some(parse_traefik_duration(rec, false)?),
        None => None,
    };
    let timeout = if let Some(fb) = cb.fallback_duration.as_deref() {
        parse_traefik_duration(fb, false)?
    } else if let Some(rec) = parsed_recovery {
        rec
    } else {
        Duration::from_secs(10)
    };

    if let Some(code) = cb.response_code {
        if !(200..=599).contains(&code) {
            return Err(format!("invalid circuitBreaker.responseCode '{code}'"));
        }
    }

    // Extract the lowest ratio threshold from NetworkErrorRatio / ResponseCodeRatio clauses
    // (e.g. `> 0.30` -> 3 consecutive errors, `> 0.25` -> 3, `> 0.10` -> 1, `> 0.50` -> 5).
    let mut min_ratio: Option<f64> = None;
    for marker in ["NetworkErrorRatio(", "ResponseCodeRatio("] {
        let mut search = expr;
        while let Some(idx) = search.find(marker) {
            let after_marker = &search[idx + marker.len()..];
            if let Some(close_paren) = after_marker.find(')') {
                let after_paren = after_marker[close_paren + 1..].trim_start();
                let after_op = after_paren
                    .strip_prefix(">=")
                    .or_else(|| after_paren.strip_prefix('>'))
                    .map(str::trim_start);
                if let Some(num_start) = after_op {
                    let num_end = num_start
                        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                        .unwrap_or(num_start.len());
                    if let Ok(r) = num_start[..num_end].parse::<f64>() {
                        if r.is_finite() && (0.0..=1.0).contains(&r) {
                            min_ratio = Some(min_ratio.map_or(r, |prev| prev.min(r)));
                        }
                    }
                }
                search = &after_marker[close_paren + 1..];
            } else {
                break;
            }
        }
    }

    let max_errors = match min_ratio {
        Some(r) if r <= 0.0 => 1,
        Some(r) => ((r * 10.0).ceil() as u32).clamp(1, 20),
        None => 5,
    };

    Ok(CircuitBreakerConfig {
        max_errors,
        timeout,
        response_code: cb.response_code,
    })
}

pub(super) fn precompile_badgers(
    http: &TraefikHttpConfig,
    opts: &TranslatorOptions,
) -> HashMap<String, Result<Arc<CompiledBadger>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        if let Some(bcfg) = mw.plugin.as_ref().and_then(|p| p.badger.as_ref()) {
            let mut merged = bcfg.clone();
            if merged.trust_ip.is_empty() && !opts.trust_ips.is_empty() {
                merged.trust_ip = opts.trust_ips.clone();
            }
            if opts.disable_default_cf_ips {
                merged.disable_default_cf_ips = true;
            }
            match CompiledBadger::compile(&merged, Some(&opts.api_base_url)) {
                Ok(compiled) => {
                    map.insert(name.clone(), Ok(Arc::new(compiled)));
                }
                Err(e) => {
                    warn!(middleware = %name, error = %e, "failed to compile Badger middleware; referencing routes will fail closed");
                    map.insert(name.clone(), Err(e));
                }
            }
        }
    }
    map
}

pub(super) fn precompile_crowdsecs(
    http: &TraefikHttpConfig,
    scope: ProviderScope,
    server_cfg: &crate::config::ServerConfig,
    prev_crowdsecs: Option<&CrowdSecStateCache>,
) -> HashMap<String, Result<Option<Arc<CompiledCrowdSec>>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        let Some(cfg_res) = mw.plugin.as_ref().and_then(|p| p.extract_crowdsec()) else {
            continue;
        };
        let cfg = match cfg_res {
            Ok(c) => c,
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to parse CrowdSec plugin config; referencing routes will fail closed");
                map.insert(name.clone(), Err(e));
                continue;
            }
        };
        // Never allow remotely polled `@http` config to specify arbitrary local filesystem paths
        // or custom `captchaVerifyUrl` endpoints (prevents remote local file reads, `/dev/zero`
        // hangs, SSRF, or secret exfiltration).
        if scope == ProviderScope::Http {
            let disallowed_field = if !cfg.crowdsec_lapi_key_file.trim().is_empty() {
                Some("crowdsecLapiKeyFile")
            } else if !cfg.ban_html_file_path.trim().is_empty() {
                Some("banHTMLFilePath")
            } else if !cfg.captcha_html_file_path.trim().is_empty() {
                Some("captchaHTMLFilePath")
            } else if !cfg
                .crowdsec_lapi_tls_certificate_authority_file
                .trim()
                .is_empty()
            {
                Some("crowdsecLapiTLSCertificateAuthorityFile")
            } else if !cfg.captcha_verify_url.trim().is_empty() {
                Some("captchaVerifyUrl")
            } else {
                None
            };
            if let Some(field) = disallowed_field {
                let err = format!(
                    "{field} is disallowed in remote @http config (configure in local @file only)"
                );
                warn!(middleware = %name, field, error = %err, "rejecting disallowed remote CrowdSec setting; failing closed");
                map.insert(name.clone(), Err(err));
                continue;
            }
        }
        if let Some(prev_cs) = prev_crowdsecs
            .and_then(|cache| cache.get(&(scope.tag().to_string(), name.clone())))
            .filter(|existing| existing.matches_config(&cfg))
        {
            map.insert(name.clone(), Ok(Some(Arc::clone(prev_cs))));
            continue;
        }
        match CompiledCrowdSec::compile_with_server_cfg(&cfg, server_cfg) {
            Ok(compiled) => {
                map.insert(name.clone(), Ok(compiled.map(Arc::new)));
            }
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to compile CrowdSec middleware; referencing routes will fail closed");
                map.insert(name.clone(), Err(e));
            }
        }
    }
    map
}

pub(super) fn precompile_geoblocks(
    http: &TraefikHttpConfig,
    scope: ProviderScope,
    prev_geoblocks: Option<&GeoBlockStateCache>,
) -> HashMap<String, Result<Option<Arc<CompiledGeoBlock>>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        let Some(cfg_res) = mw.plugin.as_ref().and_then(|p| p.extract_geoblock()) else {
            continue;
        };
        let cfg = match cfg_res {
            Ok(c) => c,
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to parse GeoBlock plugin config; referencing routes will fail closed");
                map.insert(name.clone(), Err(e));
                continue;
            }
        };
        // Never allow remotely polled `@http` config to read arbitrary local filesystem paths.
        if scope == ProviderScope::Http && !cfg.database_file_path.trim().is_empty() {
            let err = "geoblock databaseFilePath is disallowed in remote @http config (configure in local @file only)".to_string();
            warn!(middleware = %name, error = %err, "rejecting remote geoblock databaseFilePath; failing closed");
            map.insert(name.clone(), Err(err));
            continue;
        }
        if let Some(prev_gb) = prev_geoblocks
            .and_then(|cache| cache.get(&(scope.tag().to_string(), name.clone())))
            .filter(|existing| existing.matches_config(&cfg))
        {
            map.insert(name.clone(), Ok(Some(Arc::clone(prev_gb))));
            continue;
        }
        match CompiledGeoBlock::compile(&cfg) {
            Ok(compiled) => {
                map.insert(name.clone(), Ok(compiled.map(Arc::new)));
            }
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to compile GeoBlock middleware; referencing routes will fail closed");
                map.insert(name.clone(), Err(e));
            }
        }
    }
    map
}
