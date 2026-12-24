use super::http_middlewares::PrecompiledPlugin;
use super::*;
use std::cell::Cell;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProviderRef<'a> {
    Unqualified(&'a str),
    Scoped(&'a str, ProviderScope),
    External(&'a str, &'a str),
}

/// Split `"name@provider"` preserving explicit `@file` / `@http` vs unknown external providers.
pub(super) fn split_provider_ref(raw: &str) -> ProviderRef<'_> {
    match raw.split_once('@') {
        Some((name, "file")) => ProviderRef::Scoped(name, ProviderScope::File),
        Some((name, "http")) => ProviderRef::Scoped(name, ProviderScope::Http),
        Some((name, other)) => ProviderRef::External(name, other),
        None => ProviderRef::Unqualified(raw),
    }
}

pub(super) enum BadgerResolution {
    NotBadger,
    Compiled(Arc<CompiledBadger>),
    Failed(String),
}

pub(super) enum PluginResolution<T> {
    NotPlugin,
    Disabled,
    Compiled(Arc<T>),
    Failed(String),
}

/// Work allowed for resolving services, per router and per translation. One
/// unit is a service, a listed child, a server, or 256 bytes of copied configuration.
/// Each provider's routers draw on their own total, so remote config cannot starve `@file`.
const MAX_ROUTER_RESOLUTION_COST: usize = 65_536;
const MAX_TOTAL_RESOLUTION_COST: usize = 1 << 20;

/// Middlewares one router may use, after expanding `chain`.
pub(super) const MAX_ROUTER_MIDDLEWARES: usize = 1024;

pub(super) struct ResolutionBudget<'a> {
    scope: ProviderScope,
    router: Cell<usize>,
    refused: Cell<bool>,
    total: &'a Cell<usize>,
}

impl ResolutionBudget<'_> {
    /// Reserve budget before doing the work. Returns `false`, permanently for this router, once
    /// either limit is exceeded; the refused work costs the provider nothing.
    pub(super) fn charge(&self, units: usize, bytes: usize) -> bool {
        self.take(units.saturating_add(bytes / 256), 1)
    }

    /// Like [`Self::charge`], for work already done: an overrun still counts toward the total.
    pub(super) fn charge_done(&self, bytes: usize) -> bool {
        self.take(bytes / 256, bytes / 256)
    }

    pub(super) fn is_exhausted(&self) -> bool {
        self.refused.get()
    }

    fn take(&self, cost: usize, on_overrun: usize) -> bool {
        let refused = self.refused.get();
        let within = !refused && cost <= self.router.get() && cost <= self.total.get();
        if within {
            self.router.set(self.router.get() - cost);
        } else if !refused {
            self.refused.set(true);
            warn!(
                provider = self.scope.tag(),
                provider_total_exhausted = cost > self.total.get(),
                "router's services expand to too much configuration; failing closed"
            );
        }
        let used = if within { cost } else { on_overrun };
        self.total.set(self.total.get().saturating_sub(used));
        within
    }
}

pub(super) struct ScopedRegistry<'a> {
    pub(super) file: &'a TraefikDynamicConfig,
    pub(super) http: &'a TraefikDynamicConfig,
    file_badgers: HashMap<String, Result<Arc<CompiledBadger>, String>>,
    http_badgers: HashMap<String, Result<Arc<CompiledBadger>, String>>,
    default_http_badger: Result<Arc<CompiledBadger>, String>,
    file_crowdsecs: HashMap<String, PrecompiledPlugin<CompiledCrowdSec>>,
    http_crowdsecs: HashMap<String, PrecompiledPlugin<CompiledCrowdSec>>,
    file_in_flights: HashMap<String, Result<Arc<CompiledInFlightReq>, String>>,
    http_in_flights: HashMap<String, Result<Arc<CompiledInFlightReq>, String>>,
    file_geoblocks: HashMap<String, PrecompiledPlugin<CompiledGeoBlock>>,
    http_geoblocks: HashMap<String, PrecompiledPlugin<CompiledGeoBlock>>,
    file_resolution_budget: Cell<usize>,
    http_resolution_budget: Cell<usize>,
    file_default_tls: Option<&'a TraefikTlsOption>,
    http_default_tls: Option<&'a TraefikTlsOption>,
    pub(super) shared: SharedParts,
    pub(super) kept: &'a KeptState,
}

fn find_default_tls_option(cfg: &TraefikDynamicConfig) -> Option<&TraefikTlsOption> {
    let options = &cfg.tls.as_ref()?.options;
    options.get("default").or_else(|| {
        options
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("default"))
            .map(|(_, v)| v)
    })
}

impl<'a> ScopedRegistry<'a> {
    /// Budget for one router defined by `router_scope`.
    pub(super) fn service_budget(&self, router_scope: ProviderScope) -> ResolutionBudget<'_> {
        ResolutionBudget {
            scope: router_scope,
            router: Cell::new(MAX_ROUTER_RESOLUTION_COST),
            refused: Cell::new(false),
            total: match router_scope {
                ProviderScope::File => &self.file_resolution_budget,
                ProviderScope::Http => &self.http_resolution_budget,
            },
        }
    }

    pub(super) fn new(
        file: &'a TraefikDynamicConfig,
        http: &'a TraefikDynamicConfig,
        opts: &TranslatorOptions,
        prev_crowdsecs: Option<&CrowdSecStateCache>,
        prev_geoblocks: Option<&GeoBlockStateCache>,
        kept: &'a KeptState,
    ) -> Self {
        let file_badgers = file
            .http
            .as_ref()
            .map(|h| precompile_badgers(h, opts))
            .unwrap_or_default();
        let http_badgers = http
            .http
            .as_ref()
            .map(|h| precompile_badgers(h, opts))
            .unwrap_or_default();
        let default_http_badger = compile_default_badger(opts).map(Arc::new);
        if let Err(ref e) = default_http_badger {
            warn!(error = %e, "failed to compile default Badger middleware; Badger-protected routes will fail closed");
        }
        let file_crowdsecs = file
            .http
            .as_ref()
            .map(|h| precompile_crowdsecs(h, ProviderScope::File, &opts.server, prev_crowdsecs))
            .unwrap_or_default();
        let http_crowdsecs = http
            .http
            .as_ref()
            .map(|h| precompile_crowdsecs(h, ProviderScope::Http, &opts.server, prev_crowdsecs))
            .unwrap_or_default();
        let file_in_flights = file
            .http
            .as_ref()
            .map(|h| precompile_in_flights(h, ProviderScope::File, kept))
            .unwrap_or_default();
        let http_in_flights = http
            .http
            .as_ref()
            .map(|h| precompile_in_flights(h, ProviderScope::Http, kept))
            .unwrap_or_default();
        let file_geoblocks = file
            .http
            .as_ref()
            .map(|h| precompile_geoblocks(h, ProviderScope::File, prev_geoblocks))
            .unwrap_or_default();
        let http_geoblocks = http
            .http
            .as_ref()
            .map(|h| precompile_geoblocks(h, ProviderScope::Http, prev_geoblocks))
            .unwrap_or_default();
        Self {
            kept,
            file,
            http,
            file_badgers,
            http_badgers,
            default_http_badger,
            file_crowdsecs,
            http_crowdsecs,
            file_in_flights,
            http_in_flights,
            file_geoblocks,
            http_geoblocks,
            file_resolution_budget: Cell::new(MAX_TOTAL_RESOLUTION_COST),
            http_resolution_budget: Cell::new(MAX_TOTAL_RESOLUTION_COST),
            file_default_tls: find_default_tls_option(file),
            http_default_tls: find_default_tls_option(http),
            shared: SharedParts::default(),
        }
    }

    pub(super) fn resolve_scoped<T>(
        raw_ref: &str,
        owner: ProviderScope,
        allow_cross_fallback: impl Fn(&str, ProviderScope) -> bool,
        lookup: impl Fn(ProviderScope, &str) -> Option<T>,
    ) -> Option<(T, ProviderScope)> {
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => return lookup(target, n).map(|v| (v, target)),
            ProviderRef::Unqualified(n) => n,
        };
        if let Some(v) = lookup(owner, name) {
            return Some((v, owner));
        }
        if !allow_cross_fallback(name, owner) {
            return None;
        }
        let other = Self::other_scope(owner);
        lookup(other, name).map(|v| (v, other))
    }

    pub(super) fn resolve_in_flight(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<Result<Arc<CompiledInFlightReq>, String>> {
        Self::resolve_scoped(
            raw_ref,
            owner,
            |_, _| true,
            |scope, name| match scope {
                ProviderScope::File => self.file_in_flights.get(name),
                ProviderScope::Http => self.http_in_flights.get(name),
            },
        )
        .map(|(v, _)| match v {
            Ok(compiled) => Ok(Arc::clone(compiled)),
            Err(e) => Err(clip(e, 512).to_string()),
        })
    }

    pub(super) fn export_crowdsec_cache(&self) -> CrowdSecStateCache {
        let mut out = CrowdSecStateCache::new();
        for (name, plugin) in &self.file_crowdsecs {
            if let Ok(Some(cs)) = &plugin.result {
                out.insert(("file".to_string(), name.clone()), Arc::clone(cs));
            }
        }
        for (name, plugin) in &self.http_crowdsecs {
            if let Ok(Some(cs)) = &plugin.result {
                out.insert(("http".to_string(), name.clone()), Arc::clone(cs));
            }
        }
        out
    }

    pub(super) fn export_geoblock_cache(&self) -> GeoBlockStateCache {
        let mut out = GeoBlockStateCache::new();
        for (name, plugin) in &self.file_geoblocks {
            if let Ok(Some(gb)) = &plugin.result {
                out.insert(("file".to_string(), name.clone()), Arc::clone(gb));
            }
        }
        for (name, plugin) in &self.http_geoblocks {
            if let Ok(Some(gb)) = &plugin.result {
                out.insert(("http".to_string(), name.clone()), Arc::clone(gb));
            }
        }
        out
    }

    pub(super) fn http_section(&self, scope: ProviderScope) -> Option<&'a TraefikHttpConfig> {
        match scope {
            ProviderScope::File => self.file.http.as_ref(),
            ProviderScope::Http => self.http.http.as_ref(),
        }
    }

    pub(super) fn other_scope(scope: ProviderScope) -> ProviderScope {
        match scope {
            ProviderScope::File => ProviderScope::Http,
            ProviderScope::Http => ProviderScope::File,
        }
    }

    /// Resolve a Badger middleware reference honoring exact provider scoping and fail-closed errors:
    /// - `badger@file` (or unqualified `badger` from a `@file` router) resolves ONLY in `@file`.
    /// - `badger@http` (or unqualified `badger` from an `@http` router) resolves in `@http`,
    ///   falling back to the default forward-auth Badger (NEVER to `@file`'s `disableForwardAuth: true`!).
    /// - Any Badger middleware that failed to compile returns `BadgerResolution::Failed` so callers
    ///   fail closed (500) rather than exposing protected routes unauthenticated.
    pub(super) fn resolve_badger(&self, raw_ref: &str, owner: ProviderScope) -> BadgerResolution {
        let (name, target) = match split_provider_ref(raw_ref) {
            ProviderRef::External(n, _) => {
                if n.eq_ignore_ascii_case("badger") {
                    return BadgerResolution::Failed(format!(
                        "unresolved external Badger middleware '{raw_ref}'"
                    ));
                }
                return BadgerResolution::NotBadger;
            }
            ProviderRef::Scoped(n, s) => (n, s),
            ProviderRef::Unqualified(n) => (n, owner),
        };
        match target {
            ProviderScope::File => match self.file_badgers.get(name) {
                Some(Ok(cb)) => BadgerResolution::Compiled(Arc::clone(cb)),
                Some(Err(e)) => BadgerResolution::Failed(clip(e, 512).to_string()),
                None if name.eq_ignore_ascii_case("badger") => BadgerResolution::Failed(format!(
                    "Badger middleware '{raw_ref}' not defined in @file provider"
                )),
                None => BadgerResolution::NotBadger,
            },
            ProviderScope::Http => match self.http_badgers.get(name) {
                Some(Ok(cb)) => BadgerResolution::Compiled(Arc::clone(cb)),
                Some(Err(e)) => BadgerResolution::Failed(clip(e, 512).to_string()),
                None if name.eq_ignore_ascii_case("badger") => match &self.default_http_badger {
                    Ok(cb) => BadgerResolution::Compiled(Arc::clone(cb)),
                    Err(e) => BadgerResolution::Failed(clip(e, 512).to_string()),
                },
                None => BadgerResolution::NotBadger,
            },
        }
    }

    pub(super) fn resolve_optional_plugin<T>(
        raw_ref: &str,
        owner: ProviderScope,
        canonical_name: &str,
        label: &str,
        file_map: &HashMap<String, PrecompiledPlugin<T>>,
        http_map: &HashMap<String, PrecompiledPlugin<T>>,
    ) -> PluginResolution<T> {
        let lookup = |scope: ProviderScope, name: &str| match scope {
            ProviderScope::File => file_map.get(name),
            ProviderScope::Http => http_map.get(name),
        };
        let to_res = |entry: &PrecompiledPlugin<T>| {
            entry.reads.repeat();
            match &entry.result {
                Ok(Some(v)) => PluginResolution::Compiled(Arc::clone(v)),
                Ok(None) => PluginResolution::Disabled,
                Err(e) => PluginResolution::Failed(clip(e, 512).to_string()),
            }
        };
        match split_provider_ref(raw_ref) {
            ProviderRef::External(n, _) => {
                if n.eq_ignore_ascii_case(canonical_name) {
                    PluginResolution::Failed(format!(
                        "unresolved external {label} middleware '{raw_ref}'"
                    ))
                } else {
                    PluginResolution::NotPlugin
                }
            }
            ProviderRef::Scoped(n, target) => match lookup(target, n) {
                Some(entry) => to_res(entry),
                None if n.eq_ignore_ascii_case(canonical_name) => {
                    PluginResolution::Failed(format!(
                        "{label} middleware '{raw_ref}' not defined in @{} provider",
                        target.tag()
                    ))
                }
                None => PluginResolution::NotPlugin,
            },
            ProviderRef::Unqualified(n) => {
                if let Some(entry) = lookup(owner, n) {
                    return to_res(entry);
                }
                if let Some(entry) = lookup(Self::other_scope(owner), n) {
                    return to_res(entry);
                }
                if n.eq_ignore_ascii_case(canonical_name) {
                    PluginResolution::Failed(format!(
                        "{label} middleware '{raw_ref}' not defined in any provider"
                    ))
                } else {
                    PluginResolution::NotPlugin
                }
            }
        }
    }

    pub(super) fn resolve_crowdsec(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> PluginResolution<CompiledCrowdSec> {
        Self::resolve_optional_plugin(
            raw_ref,
            owner,
            "crowdsec",
            "CrowdSec",
            &self.file_crowdsecs,
            &self.http_crowdsecs,
        )
    }

    pub(super) fn resolve_geoblock(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> PluginResolution<CompiledGeoBlock> {
        Self::resolve_optional_plugin(
            raw_ref,
            owner,
            "geoblock",
            "GeoBlock",
            &self.file_geoblocks,
            &self.http_geoblocks,
        )
    }

    pub(super) fn export_middleware_errors(&self) -> HashMap<String, Vec<String>> {
        fn collect_errors<'a, T: 'a>(
            errs: &mut HashMap<String, Vec<String>>,
            scope: &str,
            compiled: impl IntoIterator<Item = (&'a String, &'a Result<T, String>)>,
        ) {
            for (k, v) in compiled {
                if let Err(e) = v {
                    errs.entry(format!("{k}@{scope}"))
                        .or_default()
                        .push(e.clone());
                }
            }
        }
        fn results<T>(
            plugins: &HashMap<String, PrecompiledPlugin<T>>,
        ) -> impl Iterator<Item = (&String, &Result<Option<Arc<T>>, String>)> {
            plugins.iter().map(|(name, plugin)| (name, &plugin.result))
        }
        let mut errs: HashMap<String, Vec<String>> = HashMap::new();
        collect_errors(&mut errs, "file", &self.file_badgers);
        collect_errors(&mut errs, "http", &self.http_badgers);
        collect_errors(&mut errs, "file", results(&self.file_crowdsecs));
        collect_errors(&mut errs, "http", results(&self.http_crowdsecs));
        collect_errors(&mut errs, "file", results(&self.file_geoblocks));
        collect_errors(&mut errs, "http", results(&self.http_geoblocks));
        collect_errors(&mut errs, "file", &self.file_in_flights);
        collect_errors(&mut errs, "http", &self.http_in_flights);
        errs
    }

    pub(super) fn resolve_middleware(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikHttpMiddleware, ProviderScope)> {
        // Unqualified: owner provider first; fallback to other provider only for non-badger middlewares.
        Self::resolve_scoped(
            raw_ref,
            owner,
            |name, _| name != "badger",
            |scope, name| {
                self.http_section(scope)
                    .and_then(|h| h.middlewares.get(name))
            },
        )
    }

    pub(super) fn resolve_service(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikHttpService, ProviderScope)> {
        Self::resolve_scoped(
            raw_ref,
            owner,
            |_, _| true,
            |scope, name| self.http_section(scope).and_then(|h| h.services.get(name)),
        )
    }

    pub(super) fn resolve_http_transport(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikHttpServersTransport, ProviderScope)> {
        Self::resolve_scoped(
            raw_ref,
            owner,
            |_, _| true,
            |scope, name| {
                self.http_section(scope)
                    .and_then(|h| h.servers_transports.get(name))
            },
        )
    }

    pub(super) fn resolve_tls_option(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikTlsOption, ProviderScope)> {
        // Never allow untrusted remote `@http` to backfill an unqualified `@file` TLS option.
        Self::resolve_scoped(
            raw_ref,
            owner,
            |_, o| o == ProviderScope::Http,
            |scope, name| {
                let map = match scope {
                    ProviderScope::File => self.file.tls.as_ref().map(|t| &t.options),
                    ProviderScope::Http => self.http.tls.as_ref().map(|t| &t.options),
                }?;
                map.get(name)
            },
        )
    }

    pub(super) fn resolve_default_tls_option_with_client_auth(
        &self,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikTlsOption, ProviderScope)> {
        let lookup_default = |scope: ProviderScope| {
            match scope {
                ProviderScope::File => self.file_default_tls,
                ProviderScope::Http => self.http_default_tls,
            }
            .filter(|o| {
                o.client_auth.as_ref().is_some_and(|ca| {
                    let t = ca.client_auth_type.trim();
                    !t.is_empty() && !t.eq_ignore_ascii_case("NoClientCert")
                })
            })
            .map(|o| (o, scope))
        };
        // `@file` operator-configured default.clientAuth takes precedence over `@http` so
        // remote `@http` configs cannot clear or downgrade operator global mTLS defaults.
        lookup_default(ProviderScope::File)
            .or_else(|| lookup_default(owner))
            .or_else(|| lookup_default(Self::other_scope(owner)))
    }

    pub(super) fn resolve_tcp_middleware(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikTcpMiddleware, ProviderScope, String)> {
        let lookup = |scope: ProviderScope, n: &str| {
            let map = match scope {
                ProviderScope::File => self.file.tcp.as_ref().map(|t| &t.middlewares),
                ProviderScope::Http => self.http.tcp.as_ref().map(|t| &t.middlewares),
            }?;
            map.get(n).map(|m| (m, scope, n.to_string()))
        };
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => return lookup(target, n),
            ProviderRef::Unqualified(n) => n,
        };
        // Never allow untrusted remote `@http` to backfill an unqualified `@file` TCP middleware.
        match owner {
            ProviderScope::File => lookup(ProviderScope::File, name),
            ProviderScope::Http => {
                lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
            }
        }
    }

    pub(super) fn resolve_tcp_transport(
        &self,
        raw_ref: &str,
        owner: ProviderScope,
    ) -> Option<(&'a TraefikTcpServersTransport, ProviderScope)> {
        let lookup = |scope: ProviderScope, n: &str| {
            match scope {
                ProviderScope::File => self
                    .file
                    .tcp
                    .as_ref()
                    .and_then(|t| t.servers_transports.get(n)),
                ProviderScope::Http => self
                    .http
                    .tcp
                    .as_ref()
                    .and_then(|t| t.servers_transports.get(n)),
            }
            .map(|t| (t, scope))
        };
        let name = match split_provider_ref(raw_ref) {
            ProviderRef::External(_, _) => return None,
            ProviderRef::Scoped(n, target) => return lookup(target, n),
            ProviderRef::Unqualified(n) => n,
        };
        // Never allow untrusted remote `@http` to backfill an unqualified `@file` TCP transport.
        match owner {
            ProviderScope::File => lookup(ProviderScope::File, name),
            ProviderScope::Http => {
                lookup(ProviderScope::Http, name).or_else(|| lookup(ProviderScope::File, name))
            }
        }
    }

    pub(super) fn flatten_middlewares(
        &self,
        names: &[String],
        owner: ProviderScope,
        depth: usize,
    ) -> (Vec<(String, ProviderScope)>, bool) {
        if depth > 8 {
            return (Vec::new(), true);
        }
        let mut out = Vec::with_capacity(names.len().min(MAX_ROUTER_MIDDLEWARES));
        for raw in names {
            if let Some((mw, mw_scope)) = self.resolve_middleware(raw, owner) {
                if let Some(chain) = &mw.chain {
                    let has_sibling = mw.has_any_non_chain_field();
                    if chain.middlewares.is_empty() || !mw.extra.is_empty() || has_sibling {
                        return (out, true);
                    }
                    let (sub, sub_broken) =
                        self.flatten_middlewares(&chain.middlewares, mw_scope, depth + 1);
                    out.extend(sub);
                    // A broken chain fails the router, so stop instead of expanding further.
                    if sub_broken || out.len() > MAX_ROUTER_MIDDLEWARES {
                        return (out, true);
                    }
                    continue;
                }
            }
            out.push((raw.clone(), owner));
            if out.len() > MAX_ROUTER_MIDDLEWARES {
                return (out, true);
            }
        }
        (out, false)
    }

    pub(super) fn refers_to_same_middleware(
        &self,
        router_ref: &str,
        router_scope: ProviderScope,
        cli_ref: &str,
    ) -> bool {
        match (
            self.resolve_middleware(router_ref, router_scope),
            self.resolve_middleware(cli_ref, ProviderScope::File),
        ) {
            (Some((mw_r, _)), Some((mw_c, _))) => std::ptr::eq(mw_r, mw_c),
            (None, None) => {
                fn norm(raw: &str, owner: ProviderScope) -> Option<(&str, ProviderScope)> {
                    match split_provider_ref(raw) {
                        ProviderRef::Scoped(n, s) => Some((n, s)),
                        ProviderRef::Unqualified(n) => Some((n, owner)),
                        ProviderRef::External(_, _) => None,
                    }
                }
                match (
                    norm(router_ref, router_scope),
                    norm(cli_ref, ProviderScope::File),
                ) {
                    (Some(a), Some(b)) => a == b,
                    _ => router_ref == cli_ref,
                }
            }
            _ => false,
        }
    }
}
