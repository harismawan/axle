use super::services::build_backend_for_service;
use super::*;
use crate::core::storage::Reads;
use crate::middleware::traefik_http::grpc_web::GrpcWebCors;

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
    pub(super) redirect_regexes: Vec<Arc<CompiledRedirectRegex>>,
    pub(super) pass_tls_client_cert: Option<CompiledPassTlsClientCert>,
    header_layers: Vec<Arc<HeaderLayer>>,
    pub(super) headers: Arc<MergedHeaders>,
    pub(super) path_ops: Vec<Arc<CompiledPathOp>>,
    pub(super) rate_limit: Option<RateLimitConfig>,
    rate_limit_from_file: bool,
    pub(super) rate_limit_ip_strategy: Option<CompiledIpStrategy>,
    pub(super) rate_limit_use_host: bool,
    pub(super) compression: Option<CompiledCompression>,
    pub(super) cors: Option<Arc<CompiledCors>>,
    pub(super) circuit_breaker: Option<CircuitBreakerConfig>,
    pub(super) retry_cfg: Option<(u32, Duration)>,
    pub(super) max_request_body_bytes: Option<usize>,
    pub(super) max_response_body_bytes: Option<usize>,
    pub(super) content_type_auto_detect: Option<bool>,
    pub(super) rate_limit_redis: Option<Arc<crate::config::ClusterRedisConfig>>,
    pub(super) grpc_web: bool,
    pub(super) grpc_web_cors: Option<Arc<GrpcWebCors>>,
    pub(super) any_failed: bool,
    problems: ProblemLog,
    /// Shared parts already in this chain whose repetition would only repeat work per request.
    used: std::collections::HashSet<*const ()>,
    /// Like `used`, for the `basicAuth` uses that read the current `Authorization` header.
    used_basic_auths: std::collections::HashSet<*const CompiledBasicAuth>,
    /// Entries of `stripPrefix` and `stripPrefixRegex`, counting every use.
    strip_prefix_entries: usize,
    /// Entries of the `forwardAuth` header and cookie lists, counting every use.
    forward_auth_entries: usize,
}

/// Header entries accepted in one `headers` middleware, and in total for one router.
const MAX_HEADER_ENTRIES: usize = 1024;

/// Entries that one router's `stripPrefix` and `stripPrefixRegex` middlewares may have in total.
/// Every use tries them one by one for each request, and dropping a repeated use could change the
/// path.
const MAX_STRIP_PREFIX_ENTRIES: usize = 1024;

/// Entries that the header and cookie lists of one router's `forwardAuth` middlewares may have in
/// total. Every use walks its lists for each request.
const MAX_FORWARD_AUTH_ENTRIES: usize = 1024;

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
    // Whatever a layer sets, its last use decides, so earlier uses of the same layer change nothing.
    let mut seen = std::collections::HashSet::new();
    chain.header_layers.reverse();
    chain
        .header_layers
        .retain(|layer| seen.insert(Arc::as_ptr(layer)));
    chain.header_layers.reverse();
    let headers = ctx.reg.shared.merged_headers(&chain.header_layers);
    if let Some(headers) = chain.check(ctx, "(all headers middlewares)", "headers", headers) {
        chain.headers = headers;
    }
    if chain.grpc_web && chain.max_response_body_bytes.is_some() {
        chain.fail(
            ctx,
            "(grpcWeb with buffering)",
            "grpcWeb",
            "cannot be combined with buffering.maxResponseBodyBytes (gRPC trailers would be lost)",
        );
    }

    chain.problems.finish(ctx.router_name, ctx.scope);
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
    /// Fail the router closed because of the middleware `mw_ref`.
    fn fail(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        kind: &'static str,
        error: &str,
    ) {
        self.any_failed = true;
        if self.problems.should_log(mw_ref, kind) {
            warn!(
                router = %ctx.router_name,
                provider = ctx.scope.tag(),
                middleware = %clip(mw_ref, 128),
                kind,
                error = %clip(error, 512),
                "invalid middleware; failing closed with 500"
            );
        }
    }

    /// Whether `part` is new to this chain. It must be shared, not created for this router.
    fn first_use<T: ?Sized>(&mut self, part: &Arc<T>) -> bool {
        self.used.insert(Arc::as_ptr(part).cast())
    }

    /// Unwrap a compile result, failing the router closed on an error.
    fn check<T>(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        kind: &'static str,
        result: Compiled<T>,
    ) -> Option<T> {
        result.map_err(|e| self.fail(ctx, mw_ref, kind, &e)).ok()
    }

    fn apply_single_middleware(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_owner: ProviderScope,
        is_injected: bool,
    ) {
        let shared = &ctx.reg.shared;
        let resolved_mw = ctx.reg.resolve_middleware(mw_ref, mw_owner);
        if let Some((mw, _)) = resolved_mw {
            if !mw.extra.is_empty() {
                let keys = shared
                    .unknown_keys
                    .get(&mw.extra, || abbreviate_keys(mw.extra.keys()).into());
                self.fail(
                    ctx,
                    mw_ref,
                    "middleware",
                    &format!("unsupported Traefik middleware type(s) {keys:?}"),
                );
                return;
            }
            if let Some(plugin) = &mw.plugin {
                let keys = shared.unknown_plugin_keys.get(plugin, || {
                    abbreviate_keys(plugin.unknown_plugin_keys()).into()
                });
                if !keys.is_empty() {
                    self.fail(
                        ctx,
                        mw_ref,
                        "plugin",
                        &format!("unrecognized plugin key(s) {keys:?} (expected 'badger', 'crowdsec', or 'geoblock')"),
                    );
                    return;
                }
            }
        }

        let handled_plugin = self.apply_plugins(ctx, mw_ref, mw_owner);

        let Some((mw, mw_scope)) = resolved_mw else {
            if !handled_plugin {
                self.fail(ctx, mw_ref, "middleware", "could not be resolved");
            }
            return;
        };

        let has_recognized_feature = handled_plugin || mw.has_any_non_chain_field();
        if is_injected && !has_recognized_feature {
            self.fail(
                ctx,
                mw_ref,
                "middleware",
                "CLI-injected entrypoint middleware has no recognized Axle feature",
            );
            return;
        }

        if let Some(rs) = &mw.redirect_scheme {
            self.apply_redirect_scheme(ctx, mw_ref, rs);
        }
        if let Some(rr) = mw.redirect_regex.as_ref().filter(|rr| !rr.regex.is_empty()) {
            let compiled = shared
                .redirect_regexes
                .compile(rr, || compile_redirect_regex(rr));
            if let Some(compiled) = self.check(ctx, mw_ref, "redirectRegex", compiled) {
                if self.first_use(&compiled) {
                    self.redirect_regexes.push(compiled);
                }
            }
        }
        if let Some(hdrs) = &mw.headers {
            let layer = shared.header_layer(hdrs, ctx.effective_proto, mw_ref);
            if let Some(layer) = self.check(ctx, mw_ref, "headers", layer) {
                if let Some(cors) = layer.cors.clone() {
                    if let Some(cors) = self.check(ctx, mw_ref, "headers (CORS)", cors) {
                        self.cors = Some(cors);
                    }
                }
                if let Err(e) = &layer.secure {
                    self.fail(ctx, mw_ref, "headers (allowedHosts and proxy headers)", e);
                }
                self.header_layers.push(layer);
            }
        }
        let prefixes = mw.strip_prefix.as_ref().map_or(0, |s| s.prefixes.len())
            + mw.strip_prefix_regex.as_ref().map_or(0, |s| s.regex.len());
        self.strip_prefix_entries = self.strip_prefix_entries.saturating_add(prefixes);
        if prefixes > 0 && self.strip_prefix_entries > MAX_STRIP_PREFIX_ENTRIES {
            self.fail(
                ctx,
                mw_ref,
                "stripPrefix",
                &format!(
                    "the router's stripPrefix and stripPrefixRegex middlewares have more than {MAX_STRIP_PREFIX_ENTRIES} entries in total"
                ),
            );
        } else {
            let ops = shared.path_ops.compile(mw, || compile_path_ops(mw));
            if let Some(ops) = self.check(ctx, mw_ref, "path rewrite", ops) {
                self.path_ops.extend(ops.iter().cloned());
            }
        }
        if let Some(ptc) = &mw.pass_tls_client_cert {
            self.pass_tls_client_cert = Some(CompiledPassTlsClientCert::from_traefik(ptc));
        }
        if let Some(rl) = &mw.rate_limit {
            let candidate = shared.rate_limits.compile(rl, || compile_rate_limit(rl));
            if let Some(Some(candidate)) = self.check(ctx, mw_ref, "rateLimit", candidate) {
                self.apply_rate_limit(ctx, mw_ref, mw_scope, candidate);
            }
        }
        if let Some(comp) = &mw.compress {
            let compiled = shared.compressions.compile(comp, || compile_compress(comp));
            if let Some(compiled) = self.check(ctx, mw_ref, "compress", compiled) {
                self.compression = Some(compiled);
            }
        }
        if let Some(cb) = &mw.circuit_breaker {
            let cfg = shared
                .circuit_breakers
                .compile(cb, || parse_circuit_breaker_config(cb));
            if let Some(cfg) = self.check(ctx, mw_ref, "circuitBreaker", cfg) {
                self.circuit_breaker = Some(cfg);
            }
        }
        if let Some(rt) = &mw.retry {
            let cfg = shared.retries.compile(rt, || compile_retry(rt));
            if let Some(cfg) = self.check(ctx, mw_ref, "retry", cfg) {
                self.retry_cfg = Some(cfg);
            }
        }
        self.apply_auth_and_access_middlewares(ctx, mw_ref, mw_scope, mw);
        if let Some(buf) = &mw.buffering {
            self.apply_buffering(ctx, mw_ref, mw_scope, buf);
        }
        if mw.in_flight_req.is_some() {
            self.apply_in_flight_req(ctx, mw_ref, mw_owner);
        }
        if let Some(err_mw) = &mw.errors {
            let compiled = shared
                .errors
                .compile(err_mw, || compile_errors(ctx, mw_scope, err_mw));
            // Only the first match handles a response.
            if let Some(compiled) = self.check(ctx, mw_ref, "errors", compiled) {
                if self.first_use(&compiled) {
                    let own = compiled.with_own_state(&ctx.opts.server);
                    self.errors_mws.push(Arc::new(own));
                }
            }
        }
        if let Some(gw) = &mw.grpc_web {
            self.grpc_web = true;
            let cors = shared
                .grpc_web_cors
                .get(gw, || GrpcWebCors::new(&gw.allow_origins).map(Arc::new));
            self.grpc_web_cors = cors.or(self.grpc_web_cors.take());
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
                self.fail(ctx, mw_ref, "crowdsec", &err);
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
                self.fail(ctx, mw_ref, "geoblock", &err);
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
                self.fail(ctx, mw_ref, "badger", &err);
                handled_plugin = true;
            }
            BadgerResolution::NotBadger => {}
        }

        handled_plugin
    }

    fn apply_redirect_scheme(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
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
            let error = format!("unsafe scheme '{}'", clip(scheme_raw, 128));
            self.fail(ctx, mw_ref, "redirectScheme", &error);
            None
        };
        let port = match rs.port.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => match p.parse::<u16>() {
                Ok(n) if n > 0 => Some(n),
                _ => {
                    if self.problems.should_log(mw_ref, "redirectScheme port") {
                        warn!(
                            router = %ctx.router_name,
                            port = %clip(p, 128),
                            "ignoring invalid redirectScheme port"
                        );
                    }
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

    fn apply_rate_limit(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_scope: ProviderScope,
        candidate: SharedRateLimit,
    ) {
        let SharedRateLimit {
            config: candidate,
            ip_strategy,
            use_host,
            redis,
        } = candidate;
        if let Some(redis) = redis {
            if self
                .rate_limit_redis
                .as_ref()
                .is_some_and(|r| !same_redis(r, &redis))
            {
                self.fail(
                    ctx,
                    mw_ref,
                    "rateLimit",
                    "chained rateLimit middlewares use different redis settings",
                );
                return;
            }
            self.rate_limit_redis = Some(redis);
        }
        let cand_from_file = mw_scope == ProviderScope::File;
        match &mut self.rate_limit {
            None => {
                self.rate_limit = Some(candidate);
                self.rate_limit_from_file = cand_from_file;
                self.rate_limit_ip_strategy = ip_strategy;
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
                    self.rate_limit_ip_strategy = ip_strategy;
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

    fn apply_auth_and_access_middlewares(
        &mut self,
        ctx: &RouterMwCompileCtx<'_>,
        mw_ref: &str,
        mw_scope: ProviderScope,
        mw: &TraefikHttpMiddleware,
    ) {
        let shared = &ctx.reg.shared;
        for ip_cfg in mw.ip_allow_list.iter().chain(mw.ip_white_list.iter()) {
            let list = shared.ip_allow_lists.compile(ip_cfg, || {
                CompiledIpAllowList::compile(ip_cfg).map(Arc::new)
            });
            if let Some(list) = self.check(ctx, mw_ref, "ipAllowList", list) {
                if self.first_use(&list) {
                    self.ip_allow_lists.push(list);
                }
            }
        }

        let allow_users_file = mw_scope == ProviderScope::File;
        if let Some(ba) = &mw.basic_auth {
            let compiled = shared.basic_auths.compile(ba, || {
                CompiledBasicAuth::compile(ba, allow_users_file).map(Arc::new)
            });
            if let Some(compiled) = self.check(ctx, mw_ref, "basicAuth", compiled) {
                if self.used_basic_auths.insert(Arc::as_ptr(&compiled)) {
                    if compiled.edits_authorization() {
                        self.used_basic_auths.clear();
                    }
                    self.basic_auths.push(compiled);
                }
            }
        }

        if let Some(da) = &mw.digest_auth {
            let compiled = shared
                .digest_auths
                .compile(da, || {
                    CompiledDigestAuth::compile(da, allow_users_file).map(Arc::new)
                })
                .and_then(|shared| Ok(Arc::new(shared.with_own_state()?)));
            let compiled = self.check(ctx, mw_ref, "digestAuth", compiled);
            self.digest_auths.extend(compiled);
        }

        if let Some(fa) = &mw.forward_auth {
            let entries = fa.auth_response_headers.len()
                + fa.auth_request_headers.len()
                + fa.add_auth_cookies_to_response.len();
            self.forward_auth_entries = self.forward_auth_entries.saturating_add(entries);
            if entries > 0 && self.forward_auth_entries > MAX_FORWARD_AUTH_ENTRIES {
                self.fail(
                    ctx,
                    mw_ref,
                    "forwardAuth",
                    &format!(
                        "the router's forwardAuth middlewares list more than {MAX_FORWARD_AUTH_ENTRIES} headers and cookies in total"
                    ),
                );
                return;
            }
            let compiled = shared
                .forward_auths
                .compile(fa, || {
                    CompiledForwardAuth::compile(fa, &ctx.opts.server).map(Arc::new)
                })
                .map(|shared| Arc::new(shared.with_own_state(&ctx.opts.server)));
            let compiled = self.check(ctx, mw_ref, "forwardAuth", compiled);
            self.forward_auths.extend(compiled);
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
                    self.fail(
                        ctx,
                        mw_ref,
                        "buffering",
                        &format!("invalid/overflowing maxRequestBodyBytes {max_req}"),
                    );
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
                    self.fail(
                        ctx,
                        mw_ref,
                        "buffering",
                        &format!("invalid/overflowing maxResponseBodyBytes {max_resp}"),
                    );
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
            Some(Err(e)) => self.fail(ctx, mw_ref, "inFlightReq", &e),
            None => self.fail(ctx, mw_ref, "inFlightReq", "could not be resolved"),
        }
    }
}

fn compile_redirect_regex(
    rr: &crate::pangolin::traefik_types::TraefikRedirectRegex,
) -> Result<Arc<CompiledRedirectRegex>, String> {
    let status = if rr.permanent == Some(true) {
        http::StatusCode::MOVED_PERMANENTLY
    } else {
        http::StatusCode::FOUND
    };
    Ok(Arc::new(CompiledRedirectRegex {
        replacer: compile_replacer(&rr.regex, &rr.replacement)?,
        status,
    }))
}

/// Compile `pattern`, naming it `configured` in errors.
fn compile_regex(pattern: &str, configured: &str) -> Result<SimpleRegex, String> {
    SimpleRegex::new(pattern).map_err(|e| invalid_regex(configured, &e))
}

fn compile_replacer(pattern: &str, replacement: &str) -> Result<RegexReplacer, String> {
    RegexReplacer::new(pattern, replacement).map_err(|e| invalid_regex(pattern, &e))
}

fn invalid_regex(pattern: &str, error: &str) -> String {
    format!(
        "invalid regex '{}': {}",
        clip(pattern, 128),
        clip(error, 256)
    )
}

/// Header changes made by one `headers` middleware, or by several applied in order.
#[derive(Default)]
struct HeaderEdits {
    set: HashMap<http::HeaderName, http::HeaderValue>,
    remove: std::collections::HashSet<http::HeaderName>,
}

impl HeaderEdits {
    fn set(&mut self, name: http::HeaderName, value: http::HeaderValue) {
        self.remove.remove(&name);
        self.set.insert(name, value);
    }

    fn remove(&mut self, name: http::HeaderName) {
        self.set.remove(&name);
        self.remove.insert(name);
    }

    fn len(&self) -> usize {
        self.set.len() + self.remove.len()
    }

    fn apply(&mut self, later: &Self) {
        for name in &later.remove {
            self.remove(name.clone());
        }
        for (name, value) in &later.set {
            self.set(name.clone(), value.clone());
        }
    }

    /// Apply `customRequestHeaders` / `customResponseHeaders`, where an empty value removes the
    /// header. Returns the number of skipped entries and the first of them.
    fn apply_custom<'a>(&mut self, headers: &'a HashMap<String, String>) -> (usize, &'a str) {
        let mut skipped = (0, "");
        let mut keys: Vec<&String> = headers.keys().collect();
        keys.sort();
        for key in keys {
            let value = &headers[key];
            let name = http::HeaderName::from_bytes(key.as_bytes())
                .ok()
                .filter(|name| !is_forbidden_pangolin_header(name.as_str()));
            match (name, http::HeaderValue::from_str(value)) {
                (Some(name), _) if value.is_empty() => self.remove(name),
                (Some(name), Ok(value)) => self.set(name, value),
                _ => {
                    if skipped.0 == 0 {
                        skipped.1 = key;
                    }
                    skipped.0 += 1;
                }
            }
        }
        skipped
    }
}

/// One compiled `headers` middleware.
pub(super) struct HeaderLayer {
    request: HeaderEdits,
    response: HeaderEdits,
    cors: Option<Compiled<Arc<CompiledCors>>>,
    /// Checks made for each request, if any.
    secure: Compiled<Option<Arc<CompiledSecureHeaders>>>,
    /// The headers of [`SSL_ONLY_HEADERS`] that this middleware sets, removes or names, which
    /// replaces what earlier middlewares send on requests that a proxy received over HTTPS.
    overridden_ssl_only: Vec<http::HeaderName>,
}

/// Headers that a plain-HTTP endpoint sends only when `sslProxyHeaders` match.
const SSL_ONLY_HEADERS: [http::HeaderName; 2] = [
    http::header::STRICT_TRANSPORT_SECURITY,
    http::HeaderName::from_static("public-key-pins"),
];

pub(super) fn compile_header_layer(
    hdrs: &crate::pangolin::traefik_types::TraefikHeadersMiddleware,
    on_https: bool,
    mw_ref: &str,
) -> Result<Arc<HeaderLayer>, String> {
    if !hdrs.extra.is_empty() {
        return Err(format!(
            "unsupported option(s) {:?}",
            abbreviate_keys(hdrs.extra.keys())
        ));
    }
    let entries = hdrs.custom_request_headers.len() + hdrs.custom_response_headers.len();
    if entries > MAX_HEADER_ENTRIES {
        return Err(format!(
            "{entries} header entries (at most {MAX_HEADER_ENTRIES} are allowed)"
        ));
    }
    let mut request = HeaderEdits::default();
    let mut response = HeaderEdits::default();
    let is_dev = hdrs.is_development == Some(true);
    let mut ssl_only: Vec<(http::HeaderName, http::HeaderValue)> = Vec::new();
    let warn_skipped = |field: &str, (count, first): (usize, &str)| {
        if count > 0 {
            warn!(
                middleware = %clip(mw_ref, 128),
                field,
                count,
                header = %clip(first, 128),
                "skipping entries with an invalid or hop-by-hop/framing header name or an invalid value"
            );
        }
    };
    warn_skipped(
        "customRequestHeaders",
        request.apply_custom(&hdrs.custom_request_headers),
    );

    // Apply Traefik shorthand security headers before explicit customResponseHeaders
    // so explicit overrides or deletions in customResponseHeaders win.
    let mut apply_shorthand_resp =
        |name: &'static str, val: String| match http::HeaderValue::from_str(&val) {
            Ok(value) => response.set(http::HeaderName::from_static(name), value),
            Err(_) => warn!(
                middleware = %clip(mw_ref, 128),
                header = name,
                "skipping Traefik shorthand security header with invalid header value"
            ),
        };
    if hdrs.content_type_nosniff == Some(true) {
        apply_shorthand_resp("x-content-type-options", "nosniff".to_string());
    }
    if let Some(ref val) = hdrs.custom_frame_options_value {
        if !val.trim().is_empty() {
            apply_shorthand_resp("x-frame-options", val.trim().to_string());
        }
    } else if hdrs.frame_deny == Some(true) {
        apply_shorthand_resp("x-frame-options", "DENY".to_string());
    }
    if let Some(ref val) = hdrs.referrer_policy {
        if !val.trim().is_empty() {
            apply_shorthand_resp("referrer-policy", val.trim().to_string());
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
            apply_shorthand_resp("strict-transport-security", hsts);
        } else if let Ok(value) = http::HeaderValue::from_str(&hsts) {
            ssl_only.push((http::header::STRICT_TRANSPORT_SECURITY, value));
        }
    }
    let trimmed = |value: &Option<String>| {
        let value = value.as_deref()?.trim();
        (!value.is_empty()).then(|| value.to_string())
    };
    if let Some(pins) = trimmed(&hdrs.public_key).filter(|_| !is_dev) {
        if on_https {
            apply_shorthand_resp("public-key-pins", pins);
        } else if let Ok(value) = http::HeaderValue::from_str(&pins) {
            ssl_only.push((http::HeaderName::from_static("public-key-pins"), value));
        }
    }
    if let Some(value) = trimmed(&hdrs.custom_browser_xss_value) {
        apply_shorthand_resp("x-xss-protection", value);
    } else if hdrs.browser_xss_filter == Some(true) {
        apply_shorthand_resp("x-xss-protection", "1; mode=block".to_string());
    }
    if let Some(value) = trimmed(&hdrs.content_security_policy_report_only) {
        apply_shorthand_resp("content-security-policy-report-only", value);
    }
    if let Some(ref val) = hdrs.content_security_policy {
        if !val.trim().is_empty() {
            apply_shorthand_resp("content-security-policy", val.trim().to_string());
        }
    }
    if let Some(ref val) = hdrs.permissions_policy {
        if !val.trim().is_empty() {
            apply_shorthand_resp("permissions-policy", val.trim().to_string());
        }
    }

    warn_skipped(
        "customResponseHeaders",
        response.apply_custom(&hdrs.custom_response_headers),
    );

    let cors = hdrs.has_cors_fields().then(|| {
        build_cors_from_traefik_headers(hdrs)
            .and_then(|cfg| CompiledCors::compile(&cfg).map_err(|e| e.to_string()))
            .map(Arc::new)
            .map_err(|e| Arc::from(clip(&e, 512)))
    });

    // Explicit customResponseHeaders win over the shorthand options.
    let is_custom = |name: &http::HeaderName| {
        hdrs.custom_response_headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case(name.as_str()))
    };
    ssl_only.retain(|(name, _)| !is_custom(name));
    let secure = CompiledSecureHeaders::compile(SecureHeadersSpec {
        allowed_hosts: if is_dev { &[] } else { &hdrs.allowed_hosts },
        hosts_proxy_headers: &hdrs.hosts_proxy_headers,
        ssl_proxy_headers: &hdrs.ssl_proxy_headers,
        ssl_only_response_headers: ssl_only,
    })
    .map(|secure| secure.map(Arc::new))
    .map_err(|e| Arc::from(clip(&e, 512)));
    let overridden_ssl_only = SSL_ONLY_HEADERS
        .into_iter()
        .filter(|name| response.set.contains_key(name) || is_custom(name))
        .collect();
    Ok(Arc::new(HeaderLayer {
        request,
        response,
        cors,
        secure,
        overridden_ssl_only,
    }))
}

/// Combined effect of a router's `headers` middlewares.
#[derive(Default)]
pub(super) struct MergedHeaders {
    pub(super) headers: Arc<StaticHeaders>,
    /// `Host` sent upstream, applied by the service rather than as an ordinary header.
    pub(super) host_override: Option<String>,
    pub(super) clear_host: bool,
    pub(super) secure_headers: Vec<Arc<CompiledSecureHeaders>>,
}

pub(super) fn merge_header_layers(
    layers: &[Arc<HeaderLayer>],
) -> Result<Arc<MergedHeaders>, String> {
    let mut request = HeaderEdits::default();
    let mut response = HeaderEdits::default();
    for layer in layers {
        request.apply(&layer.request);
        response.apply(&layer.response);
        if request.len() + response.len() > MAX_HEADER_ENTRIES {
            return Err(format!(
                "the router's headers middlewares combine to more than {MAX_HEADER_ENTRIES} entries"
            ));
        }
    }
    let mut secure_headers = Vec::new();
    let mut overridden: Vec<&http::HeaderName> = Vec::new();
    for layer in layers.iter().rev() {
        if let Ok(Some(secure)) = &layer.secure {
            let mut secure = Arc::clone(secure);
            for name in &overridden {
                if secure.has_ssl_only_header(name) {
                    Arc::make_mut(&mut secure).drop_ssl_only_header(name);
                }
            }
            secure_headers.push(secure);
        }
        for name in &layer.overridden_ssl_only {
            if !overridden.contains(&name) {
                overridden.push(name);
            }
        }
    }
    secure_headers.reverse();
    let host_override = request
        .set
        .remove(&http::header::HOST)
        .and_then(|v| v.to_str().map(str::to_string).ok());
    Ok(Arc::new(MergedHeaders {
        host_override,
        secure_headers,
        clear_host: request.remove.contains(&http::header::HOST),
        headers: Arc::new(StaticHeaders {
            set_request: request.set.into_iter().collect(),
            remove_request: request.remove.into_iter().collect(),
            set_response: response.set.into_iter().collect(),
            remove_response: response.remove.into_iter().collect(),
            ..Default::default()
        }),
    }))
}

fn compile_path_ops(mw: &TraefikHttpMiddleware) -> Result<Arc<[Arc<CompiledPathOp>]>, String> {
    let mut ops = Vec::new();
    if let Some(sp) = &mw.strip_prefix {
        let prefixes: Vec<String> = sp
            .prefixes
            .iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        if !prefixes.is_empty() {
            ops.push(CompiledPathOp::StripPrefix(prefixes));
        }
    }

    if let Some(spr) = &mw.strip_prefix_regex {
        let mut compiled_list = Vec::with_capacity(spr.regex.len());
        for pat in &spr.regex {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            compiled_list.push(if trimmed.starts_with('^') {
                compile_regex(trimmed, pat)?
            } else {
                compile_regex(&format!("^(?:{trimmed})"), pat)?
            });
        }
        if !compiled_list.is_empty() {
            ops.push(CompiledPathOp::StripPrefixRegex(compiled_list));
        }
    }

    if let Some(ap) = &mw.add_prefix {
        let p = ap.prefix.trim();
        if !p.is_empty() {
            ops.push(CompiledPathOp::AddPrefix(p.to_string()));
        }
    }

    if let Some(rp) = &mw.replace_path {
        let p = rp.path.trim();
        if p.bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
        {
            return Err("replacePath contains control/whitespace bytes".into());
        }
        if !p.is_empty() {
            ops.push(CompiledPathOp::ReplacePath(p.to_string()));
        }
    }

    if let Some(rpr) = &mw.replace_path_regex {
        ops.push(CompiledPathOp::ReplacePathRegex(compile_replacer(
            &rpr.regex,
            &rpr.replacement,
        )?));
    }
    Ok(ops.into_iter().map(Arc::new).collect())
}

/// The name is copied into the rate limit settings of every router.
const MAX_SOURCE_HEADER_NAME_BYTES: usize = 256;

/// One compiled `rateLimit` middleware. The limiter itself is created per endpoint.
#[derive(Clone)]
pub(super) struct SharedRateLimit {
    config: RateLimitConfig,
    ip_strategy: Option<CompiledIpStrategy>,
    use_host: bool,
    redis: Option<Arc<crate::config::ClusterRedisConfig>>,
}

pub(super) fn same_redis(
    a: &Arc<crate::config::ClusterRedisConfig>,
    b: &Arc<crate::config::ClusterRedisConfig>,
) -> bool {
    Arc::ptr_eq(a, b) || a == b
}

/// Returns `Ok(None)` when the middleware does not limit anything (`average: 0`).
fn compile_rate_limit(
    rl: &crate::pangolin::traefik_types::TraefikRateLimit,
) -> Result<Option<SharedRateLimit>, String> {
    let period_dur = match rl.period.as_deref() {
        Some(raw) => {
            parse_traefik_duration(raw, false).map_err(|e| format!("invalid period: {e}"))?
        }
        None => Duration::from_secs(1),
    };

    let per_sec = rl.average / period_dur.as_secs_f64();
    if !(per_sec.is_finite() && per_sec > 0.0) {
        if !rl.average.is_finite()
            || rl.average < 0.0
            || !per_sec.is_finite()
            || (rl.average != 0.0 && per_sec <= 0.0)
        {
            return Err(format!(
                "invalid or overflowing average/period (average {})",
                rl.average
            ));
        }
        return Ok(None);
    }

    let mut strategy = RateLimitStrategy::Ip;
    let mut header_name: Option<String> = None;
    let mut ip_strategy: Option<CompiledIpStrategy> = None;
    let mut use_host = false;
    if let Some(sc) = &rl.source_criterion {
        if let Some(hdr) = sc
            .request_header_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if hdr.len() > MAX_SOURCE_HEADER_NAME_BYTES {
                return Err(format!(
                    "sourceCriterion.requestHeaderName is longer than {MAX_SOURCE_HEADER_NAME_BYTES} bytes"
                ));
            }
            let hn = parse_safe_header_name(hdr, "rateLimit.sourceCriterion.requestHeaderName")?;
            strategy = RateLimitStrategy::Header;
            header_name = Some(hn.as_str().to_string());
        } else if sc.request_host == Some(true) {
            strategy = RateLimitStrategy::Header;
            header_name = Some("host".to_string());
            use_host = true;
        } else if let Some(ips) = &sc.ip_strategy {
            ip_strategy = Some(CompiledIpStrategy::compile(Some(ips))?);
        }
    }

    let redis = match &rl.redis {
        Some(redis) => Some(Arc::new(
            compile_rate_limit_redis(redis).map_err(|e| format!("invalid redis settings: {e}"))?,
        )),
        None => None,
    };
    Ok(Some(SharedRateLimit {
        config: RateLimitConfig {
            disabled: false,
            per_second: per_sec,
            burst: rl.burst.filter(|&b| b > 0),
            strategy,
            header: header_name,
            claim: None,
            overflow_multiplier: 10,
            cluster_mode: None,
        },
        ip_strategy,
        use_host,
        redis,
    }))
}

fn compile_compress(
    comp: &crate::pangolin::traefik_types::TraefikCompress,
) -> Result<CompiledCompression, String> {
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
            return Err(format!("unsupported defaultEncoding '{}'", clip(bad, 128)));
        }
        None => None,
    };
    let mut gzip_rank = None;
    let mut brotli_rank = None;
    for (rank, raw) in comp.encodings.iter().enumerate() {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gzip" => gzip_rank = gzip_rank.or(Some(rank)),
            "br" => brotli_rank = brotli_rank.or(Some(rank)),
            "zstd" => {
                debug!("compress.encodings zstd is not available; using the remaining encodings")
            }
            bad => return Err(format!("unsupported encodings entry '{}'", clip(bad, 128))),
        }
    }
    let default_set = comp.encodings.is_empty();
    Ok(CompiledCompression::compile(&CompressionConfig {
        enabled: default_set || gzip_rank.is_some() || brotli_rank.is_some(),
        min_bytes: comp.min_response_body_bytes.unwrap_or(1024),
        gzip: default_set || gzip_rank.is_some(),
        brotli: default_set || brotli_rank.is_some(),
        excluded_content_types: comp.excluded_content_types.clone(),
        included_content_types: comp.included_content_types.clone(),
        default_encoding,
        prefer_gzip: matches!((gzip_rank, brotli_rank), (Some(g), Some(b)) if g < b),
    }))
}

fn compile_retry(
    rt: &crate::pangolin::traefik_types::TraefikRetry,
) -> Result<(u32, Duration), String> {
    let attempts = rt.attempts.unwrap_or(1);
    if attempts == 0 {
        return Err("attempts must be >= 1".into());
    }
    let backoff = match rt.initial_interval.as_deref() {
        Some(raw) => parse_traefik_duration(raw, true)
            .map_err(|e| format!("invalid initialInterval: {e}"))?,
        None => Duration::from_millis(100),
    };
    Ok((attempts.saturating_sub(1).min(16), backoff))
}

fn compile_errors(
    ctx: &RouterMwCompileCtx<'_>,
    mw_scope: ProviderScope,
    err_mw: &crate::pangolin::traefik_types::TraefikErrors,
) -> Result<Arc<CompiledErrors>, String> {
    let name = clip(&err_mw.service, 128);
    let (err_svc, err_svc_scope) = ctx
        .reg
        .resolve_service(&err_mw.service, mw_scope)
        .ok_or_else(|| format!("unknown service '{name}'"))?;
    // The result is shared, so who pays must not depend on which router happens to come first. An
    // `@http` service pays for itself. An `@file` service still pays for the `@http` services it
    // references, as it does when a router uses it.
    let payer = if err_svc_scope == ProviderScope::Http {
        ProviderScope::Http
    } else {
        mw_scope
    };
    let err_plan = build_backend_for_service(
        (err_svc, err_svc_scope),
        payer,
        ctx.reg,
        ctx.opts,
        None,
        false,
    );
    match (err_plan.static_status, err_plan.backends.first()) {
        (None, Some(backend)) => {
            let tls = match &backend.tls {
                Some(tls) => Some(ctx.reg.shared.upstream_tls(tls)?),
                None => None,
            };
            CompiledErrors::compile(err_mw, backend, tls, &ctx.opts.server).map(Arc::new)
        }
        _ => Err(format!("service '{name}' has no valid servers")),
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
    scope: ProviderScope,
    kept: &KeptState,
) -> HashMap<String, Result<Arc<CompiledInFlightReq>, String>> {
    let mut map = HashMap::new();
    for (name, mw) in &http.middlewares {
        if let Some(ifr) = &mw.in_flight_req {
            let counts = |new| {
                let same = InFlightCounts::has_same_keys;
                kept.http_in_flight.take_over(scope, name, new, same)
            };
            match CompiledInFlightReq::compile(ifr, counts) {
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

/// A plugin middleware compiled in advance, whether or not a router uses it.
pub(super) struct PrecompiledPlugin<T> {
    pub(super) result: Result<Option<Arc<T>>, String>,
    /// The files read for it, which matter only if a router uses it.
    pub(super) reads: Reads,
}

fn precompile_plugins<T>(
    http: &TraefikHttpConfig,
    compile: impl Fn(&String, &TraefikHttpMiddleware) -> Option<Result<Option<Arc<T>>, String>>,
) -> HashMap<String, PrecompiledPlugin<T>> {
    let plugins = http.middlewares.iter().filter_map(|(name, mw)| {
        let (result, reads) = crate::core::storage::observe(|| compile(name, mw));
        let plugin = PrecompiledPlugin {
            result: result?,
            reads,
        };
        Some((name.clone(), plugin))
    });
    plugins.collect()
}

pub(super) fn precompile_crowdsecs(
    http: &TraefikHttpConfig,
    scope: ProviderScope,
    server_cfg: &crate::config::ServerConfig,
    prev_crowdsecs: Option<&CrowdSecStateCache>,
) -> HashMap<String, PrecompiledPlugin<CompiledCrowdSec>> {
    precompile_plugins(http, |name, mw| {
        let cfg_res = mw.plugin.as_ref().and_then(|p| p.extract_crowdsec())?;
        let cfg = match cfg_res {
            Ok(c) => c,
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to parse CrowdSec plugin config; referencing routes will fail closed");
                return Some(Err(e));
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
                return Some(Err(err));
            }
        }
        if let Some(prev_cs) = prev_crowdsecs
            .and_then(|cache| cache.get(&(scope.tag().to_string(), name.clone())))
            .filter(|existing| existing.matches_config(&cfg))
        {
            return Some(Ok(Some(Arc::clone(prev_cs))));
        }
        match CompiledCrowdSec::compile_with_server_cfg(&cfg, server_cfg) {
            Ok(compiled) => Some(Ok(compiled.map(Arc::new))),
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to compile CrowdSec middleware; referencing routes will fail closed");
                Some(Err(e))
            }
        }
    })
}

pub(super) fn precompile_geoblocks(
    http: &TraefikHttpConfig,
    scope: ProviderScope,
    prev_geoblocks: Option<&GeoBlockStateCache>,
) -> HashMap<String, PrecompiledPlugin<CompiledGeoBlock>> {
    precompile_plugins(http, |name, mw| {
        let cfg_res = mw.plugin.as_ref().and_then(|p| p.extract_geoblock())?;
        let cfg = match cfg_res {
            Ok(c) => c,
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to parse GeoBlock plugin config; referencing routes will fail closed");
                return Some(Err(e));
            }
        };
        // Never allow remotely polled `@http` config to read arbitrary local filesystem paths.
        if scope == ProviderScope::Http && !cfg.database_file_path.trim().is_empty() {
            let err = "geoblock databaseFilePath is disallowed in remote @http config (configure in local @file only)".to_string();
            warn!(middleware = %name, error = %err, "rejecting remote geoblock databaseFilePath; failing closed");
            return Some(Err(err));
        }
        if let Some(prev_gb) = prev_geoblocks
            .and_then(|cache| cache.get(&(scope.tag().to_string(), name.clone())))
            .filter(|existing| existing.matches_config(&cfg))
        {
            return Some(Ok(Some(Arc::clone(prev_gb))));
        }
        match CompiledGeoBlock::compile(&cfg) {
            Ok(compiled) => Some(Ok(compiled.map(Arc::new))),
            Err(e) => {
                warn!(middleware = %name, error = %e, "failed to compile GeoBlock middleware; referencing routes will fail closed");
                Some(Err(e))
            }
        }
    })
}
