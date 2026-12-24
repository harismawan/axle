//! Imports a Traefik *static* configuration (`traefik_config.yml`) by translating it to the
//! equivalent `axle pangolin` flags, so every value goes through normal flag validation and
//! explicit command-line flags can override it.

use serde_json::{Map, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// Flags may contain credentials, so this type has no `Debug` implementation.
#[derive(Default)]
pub struct StaticImport {
    pub args: Vec<String>,
    /// Settings with no Axle equivalent. They never include configured values that may be secret.
    pub warnings: Vec<String>,
}

type Warnings = RefCell<Vec<String>>;

/// A config object that remembers which keys were read, so leftovers can be reported.
/// Traefik matches keys case-insensitively.
struct Section<'a> {
    path: String,
    map: Option<&'a Map<String, Value>>,
    used: RefCell<BTreeSet<&'a str>>,
    warnings: &'a Warnings,
}

impl<'a> Section<'a> {
    fn new(path: String, value: Option<&'a Value>, warnings: &'a Warnings) -> Self {
        let map = value.and_then(Value::as_object);
        if map.is_none() && value.is_some_and(|v| !v.is_null()) {
            warnings
                .borrow_mut()
                .push(format!("{path}: expected a mapping; ignored"));
        }
        Self {
            path,
            map,
            used: RefCell::new(BTreeSet::new()),
            warnings,
        }
    }

    fn get(&self, key: &str) -> Option<&'a Value> {
        let (k, v) = self
            .map?
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))?;
        self.used.borrow_mut().insert(k.as_str());
        Some(v)
    }

    /// Whether the key is present at all (Traefik enables features with an empty `{}` / null).
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    fn section(&self, key: &str) -> Section<'a> {
        let path = if self.path.is_empty() {
            key.to_string()
        } else {
            format!("{}.{key}", self.path)
        };
        Section::new(path, self.get(key), self.warnings)
    }

    fn string(&self, key: &str) -> Option<String> {
        match self.get(key)? {
            Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    fn bool(&self, key: &str) -> Option<bool> {
        match self.get(key)? {
            Value::Bool(b) => Some(*b),
            Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" => Some(true),
                "false" | "no" | "off" => Some(false),
                _ => {
                    self.warn(key, "expected true or false; ignored");
                    None
                }
            },
            _ => None,
        }
    }

    /// Traefik durations are Go duration strings or a bare number of seconds. Zero means
    /// "disabled" or "unlimited" in Traefik and is reported instead of being translated.
    fn duration(&self, key: &str) -> Option<String> {
        let raw = self.string(key)?;
        let Ok(parsed) = crate::middleware::traefik_http::parse_traefik_duration(&raw, true) else {
            self.warn(key, "invalid duration; default kept");
            return None;
        };
        if parsed.is_zero() {
            self.warn(key, "a zero duration has no Axle equivalent; default kept");
            return None;
        }
        // Go forms such as `1.5s` are valid here but not in Axle's flag syntax.
        Some(if crate::config::duration::parse_duration(&raw).is_ok() {
            raw
        } else {
            format!("{}ms", parsed.as_millis().max(1))
        })
    }

    fn strings(&self, key: &str) -> Vec<String> {
        match self.get(key) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.trim().to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .collect(),
            Some(Value::String(s)) => s
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect(),
            _ => Vec::new(),
        }
    }

    fn entries(&self) -> Vec<(&'a str, &'a Value)> {
        let Some(map) = self.map else {
            return Vec::new();
        };
        for k in map.keys() {
            self.used.borrow_mut().insert(k.as_str());
        }
        map.iter().map(|(k, v)| (k.as_str(), v)).collect()
    }

    /// Accept keys that need no translation.
    fn ignore(&self, keys: &[&str]) {
        for k in keys {
            self.get(k);
        }
    }

    fn warn_at(&self, path: &str, msg: &str) {
        self.warnings.borrow_mut().push(format!("{path}: {msg}"));
    }

    fn warn(&self, key: &str, msg: &str) {
        self.warnings
            .borrow_mut()
            .push(format!("{}.{key}: {msg}", self.path));
    }

    /// Report keys nobody read.
    fn finish(self) {
        let Some(map) = self.map else { return };
        let used = self.used.borrow();
        for k in map.keys().filter(|k| !used.contains(k.as_str())) {
            let sep = if self.path.is_empty() { "" } else { "." };
            self.warnings.borrow_mut().push(format!(
                "{}{sep}{k}: not supported by Axle; ignored",
                self.path
            ));
        }
    }
}

struct EntryPoint {
    name: String,
    /// `ip:port`, ready for a listen flag.
    listen: String,
    port: u16,
    udp: bool,
}

fn parse_entry_point_address(name: &str, raw: &str) -> Result<EntryPoint, String> {
    let (addr, proto) = raw.rsplit_once('/').unwrap_or((raw, "tcp"));
    let invalid = || format!("entryPoints.{name}.address: invalid address '{raw}'");
    let (host, port) = addr.rsplit_once(':').ok_or_else(invalid)?;
    let port: u16 = port.parse().map_err(|_| invalid())?;
    let udp = match proto.to_ascii_lowercase().as_str() {
        "tcp" => false,
        "udp" => true,
        _ => return Err(invalid()),
    };
    let host = if host.is_empty() { "0.0.0.0" } else { host };
    Ok(EntryPoint {
        name: name.to_string(),
        listen: format!("{host}:{port}"),
        port,
        udp,
    })
}

/// Read a static config file, rejecting non-regular, oversized, TOML, and non-UTF-8 files.
pub fn read_static_config_file(path: &std::path::Path, max_bytes: u64) -> Result<String, String> {
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
    {
        return Err("TOML is not supported; convert the file to YAML".into());
    }
    let label = "Traefik static config";
    let read = || crate::util::read_bounded_regular_file(path, label, max_bytes, true);
    let bytes = crate::server::wait_for_storage_before_logging(read).map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|_| "file is not valid UTF-8".to_string())
}

#[derive(Default)]
struct Args(Vec<String>);

impl Args {
    fn flag(&mut self, name: &str) {
        self.0.push(name.to_string());
    }

    fn value(&mut self, name: &str, value: impl std::fmt::Display) {
        self.0.push(format!("{name}={value}"));
    }

    fn opt(&mut self, name: &str, value: Option<impl std::fmt::Display>) {
        if let Some(v) = value {
            self.value(name, v);
        }
    }
}

/// Translate a Traefik static YAML document into `axle pangolin` flags.
pub fn import_traefik_static_config(yaml: &str) -> Result<StaticImport, String> {
    // The file may hold tokens, so parse errors must not quote source lines.
    let mut options = serde_saphyr::Options::default();
    options.with_snippet = false;
    let doc: Value = serde_saphyr::from_str_with_options(yaml, options)
        .map_err(|e| format!("invalid Traefik static configuration: {e}"))?;
    if !doc.is_object() {
        return Err("invalid Traefik static configuration: expected a YAML mapping".into());
    }
    let warnings = Warnings::default();
    let mut args = Args::default();
    let root = Section::new(String::new(), Some(&doc), &warnings);

    let entry_points = import_entry_points(&root, &mut args)?;
    import_providers(&root, &mut args);
    import_cert_resolvers(&root, &mut args);
    import_api_and_ping(&root, &entry_points, &mut args);
    import_logs(&root, &mut args);
    import_metrics(&root, &mut args);
    import_tracing(&root, &mut args);

    let transport = root.section("serversTransport");
    if transport.bool("insecureSkipVerify") == Some(true) {
        args.flag("--insecure-skip-verify");
    }
    let timeouts = transport.section("forwardingTimeouts");
    args.opt("--connect-timeout", timeouts.duration("dialTimeout"));
    timeouts.finish();
    transport.finish();

    let core = root.section("core");
    args.opt("--default-rule-syntax", core.string("defaultRuleSyntax"));
    core.finish();

    let experimental = root.section("experimental");
    for kind in ["plugins", "localPlugins"] {
        for (name, plugin) in experimental.section(kind).entries() {
            let module = plugin
                .get("moduleName")
                .and_then(Value::as_str)
                .unwrap_or(name)
                .to_ascii_lowercase();
            if !["badger", "crowdsec", "geoblock"]
                .iter()
                .any(|known| module.contains(known))
            {
                experimental.warn(
                    &format!("{kind}.{name}"),
                    "Axle cannot run Traefik plugins; middlewares using it will fail closed",
                );
            }
        }
    }
    experimental.finish();
    root.ignore(&["global"]);
    root.finish();

    Ok(StaticImport {
        args: args.0,
        warnings: warnings.into_inner(),
    })
}

/// Pick the entry point playing the plain-HTTP or HTTPS role: conventional name first, then port.
fn pick_role(eps: &[EntryPoint], name: &str, port: u16) -> Option<usize> {
    let candidates = || eps.iter().enumerate().filter(|(_, e)| !e.udp);
    candidates()
        .find(|(_, e)| e.name.eq_ignore_ascii_case(name))
        .or_else(|| candidates().find(|(_, e)| e.port == port))
        .map(|(i, _)| i)
}

fn import_entry_points(root: &Section<'_>, args: &mut Args) -> Result<Vec<EntryPoint>, String> {
    let section = root.section("entryPoints");
    let raw = section.entries();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut eps = Vec::with_capacity(raw.len());
    for (name, _) in &raw {
        let ep = section.section(name);
        let address = ep
            .string("address")
            .ok_or_else(|| format!("entryPoints.{name}.address is required"))?;
        eps.push(parse_entry_point_address(name, &address)?);
    }
    let http = pick_role(&eps, "web", 80);
    let https = pick_role(&eps, "websecure", 443)
        .filter(|i| Some(*i) != http)
        .or_else(|| {
            // Fall back to the entry point that terminates TLS by default.
            (0..eps.len()).find(|&i| {
                Some(i) != http
                    && !eps[i].udp
                    && section.section(&eps[i].name).section("http").has("tls")
            })
        });

    let metrics = root.section("metrics");
    let metrics_ep = metrics.has("prometheus").then(|| {
        metrics
            .section("prometheus")
            .string("entryPoint")
            .unwrap_or_else(|| "traefik".into())
    });
    let api_listen = (root.section("api").bool("insecure") == Some(true))
        .then(|| internal_listen(&eps).to_string());
    let mut encoded_slash: Vec<bool> = Vec::new();
    let mut trusted: Vec<(String, BTreeSet<String>)> = Vec::new();
    let mut proxy_protocol: Vec<(String, BTreeSet<String>)> = Vec::new();
    let mut idle: Vec<String> = Vec::new();
    let mut write: Vec<String> = Vec::new();

    for (i, ep) in eps.iter().enumerate() {
        let s = section.section(&ep.name);
        s.ignore(&["address", "asDefault", "reusePort"]);
        let is_http = Some(i) == http;
        let is_https = Some(i) == https;
        if !is_http && !is_https {
            if ep.udp {
                args.value("--udp-entrypoint", format!("{}={}", ep.name, ep.port));
            } else if api_listen.as_deref() == Some(ep.listen.as_str()) {
                // The imported API listener already serves `/metrics` and `/ping` here.
            } else if metrics_ep.as_deref() == Some(ep.name.as_str()) {
                args.value("--admin-listen", &ep.listen);
            } else if !ep.name.eq_ignore_ascii_case("traefik") {
                args.value("--tcp-entrypoint", format!("{}={}", ep.name, ep.port));
            }
            s.finish();
            continue;
        }
        let (listen_flag, name_flag, mw_flag) = if is_http {
            ("--http-listen", "--http-entrypoint", "--web-middlewares")
        } else {
            ("--listen", "--https-entrypoint", "--websecure-middlewares")
        };
        args.value(listen_flag, &ep.listen);
        args.value(name_flag, &ep.name);

        let http_opts = s.section("http");
        let middlewares = http_opts.strings("middlewares");
        if !middlewares.is_empty() {
            args.value(mw_flag, middlewares.join(","));
        }
        let redirect = http_opts.section("redirections").section("entryPoint");
        if redirect.map.is_some() {
            import_redirect(&redirect, is_http, &eps, https, args);
        }
        redirect.finish();
        let tls = http_opts.section("tls");
        if tls.has("domains") {
            tls.warn(
                "domains",
                "not inherited, so these certificates are not requested; set tls.domains on a router",
            );
        }
        if tls.has("certResolver") {
            tls.warn(
                "certResolver",
                "not inherited by routers; set tls.certResolver on each router (Pangolin does)",
            );
        }
        if tls.has("options") {
            tls.warn(
                "options",
                "NOT ENFORCED for the entry point, including any client certificate requirement; set tls.options on each router or define tls.options.default",
            );
        }
        tls.finish();
        let encoded = http_opts.section("encodedCharacters");
        encoded_slash.push(encoded.bool("allowEncodedSlash") == Some(true));
        encoded.finish();
        http_opts.finish();

        let fwd = s.section("forwardedHeaders");
        if fwd.bool("insecure") == Some(true) {
            fwd.warn(
                "insecure",
                "not imported: X-Forwarded-* stays untrusted; list proxies in --trusted-proxies",
            );
        }
        let ips: BTreeSet<String> = fwd.strings("trustedIPs").into_iter().collect();
        trusted.push((ep.name.clone(), ips));
        fwd.finish();

        let pp = s.section("proxyProtocol");
        if pp.bool("insecure") == Some(true) {
            pp.warn(
                "insecure",
                "not imported: set --proxy-protocol with --proxy-protocol-trusted-proxies",
            );
        }
        let ips: BTreeSet<String> = pp.strings("trustedIPs").into_iter().collect();
        proxy_protocol.push((ep.name.clone(), ips));
        pp.finish();

        let transport = s.section("transport");
        let timeouts = transport.section("respondingTimeouts");
        idle.extend(timeouts.duration("idleTimeout"));
        write.extend(timeouts.duration("writeTimeout"));
        if timeouts.has("readTimeout") {
            timeouts.warn(
                "readTimeout",
                "not imported: Axle bounds the whole request with --default-timeout (30m)",
            );
        }
        timeouts.finish();
        transport.finish();

        let http3 = s.section("http3");
        if s.has("http3") && is_https {
            args.flag("--http3");
            args.opt("--http3-advertised-port", http3.string("advertisedPort"));
        }
        http3.finish();
        s.finish();
    }

    if encoded_slash.contains(&true) {
        if encoded_slash.contains(&false) {
            section.warn(
                "*.http.encodedCharacters.allowEncodedSlash",
                "entry points differ; Axle allows encoded slashes on every listener",
            );
        }
        args.flag("--allow-encoded-slash");
    }

    let union = |lists: &[(String, BTreeSet<String>)]| -> String {
        let all: BTreeSet<&str> = lists
            .iter()
            .flat_map(|(_, ips)| ips.iter().map(String::as_str))
            .collect();
        all.into_iter().collect::<Vec<_>>().join(",")
    };
    let differs = |lists: &[(String, BTreeSet<String>)]| lists.windows(2).any(|w| w[0].1 != w[1].1);
    let trusted_csv = union(&trusted);
    if !trusted_csv.is_empty() {
        if differs(&trusted) {
            section.warn(
                "*.forwardedHeaders.trustedIPs",
                "entry points trust different proxies; Axle trusts the union on every listener",
            );
        }
        args.value("--trusted-proxies", trusted_csv);
    }
    let pp_csv = union(&proxy_protocol);
    if !pp_csv.is_empty() {
        if differs(&proxy_protocol) {
            section.warn(
                "*.proxyProtocol.trustedIPs",
                "entry points differ; Axle expects PROXY protocol on every public listener",
            );
        }
        args.flag("--proxy-protocol");
        args.value("--proxy-protocol-trusted-proxies", pp_csv);
    }
    let longest = |values: &[String]| {
        values
            .iter()
            .max_by_key(|v| crate::config::duration::parse_duration(v).unwrap_or_default())
            .cloned()
    };
    args.opt("--idle-timeout", longest(&idle));
    args.opt("--write-timeout", longest(&write));
    if http.is_none() {
        args.value("--http-listen", "none");
    }
    if https.is_none() {
        section.warn(
            "websecure",
            "no HTTPS entry point found; --listen keeps its default",
        );
    }
    Ok(eps)
}

fn import_redirect(
    redirect: &Section<'_>,
    is_http: bool,
    eps: &[EntryPoint],
    https: Option<usize>,
    args: &mut Args,
) {
    redirect.ignore(&["priority"]);
    let to = redirect.string("to").unwrap_or_default();
    let scheme = redirect.string("scheme").unwrap_or_else(|| "https".into());
    let permanent = redirect.bool("permanent").unwrap_or(true);
    let port = match to.strip_prefix(':') {
        Some(p) => p.parse::<u16>().ok(),
        None => eps.iter().find(|e| e.name == to).map(|e| e.port),
    };
    let targets_https = https.is_some_and(|i| port == Some(eps[i].port));
    let Some(port) = port.filter(|_| {
        is_http && scheme.eq_ignore_ascii_case("https") && (targets_https || to.starts_with(':'))
    }) else {
        redirect.warn("to", "only plain HTTP to HTTPS redirections are supported");
        return;
    };
    args.flag("--https-redirect");
    if !permanent {
        args.flag("--https-redirect-temporary");
    }
    if port != 443 {
        args.value("--https-redirect-port", port);
    }
}

fn import_providers(root: &Section<'_>, args: &mut Args) {
    let providers = root.section("providers");
    providers.ignore(&["providersThrottleDuration"]);
    let http = providers.section("http");
    args.opt("--endpoint", http.string("endpoint"));
    args.opt("--poll-interval", http.duration("pollInterval"));
    http.ignore(&["pollTimeout"]);
    let headers = http.section("headers");
    if let Some(auth) = headers.string("Authorization") {
        match auth.split_once(' ') {
            Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => {
                args.value("--config-token", token.trim());
            }
            _ => headers.warn("Authorization", "only Bearer tokens are supported"),
        }
    }
    headers.finish();
    http.finish();

    let file = providers.section("file");
    file.ignore(&["watch", "debugLogGeneratedTemplate"]);
    args.opt(
        "--dynamic-config",
        file.string("filename").or_else(|| file.string("directory")),
    );
    file.finish();
    providers.finish();
}

fn import_cert_resolvers(root: &Section<'_>, args: &mut Args) {
    let resolvers = root.section("certificatesResolvers");
    let mut globals: BTreeMap<&str, String> = BTreeMap::new();
    let mut set_global =
        |acme: &Section<'_>, flag: &'static str, key: &str, value: Option<String>| {
            let Some(value) = value else { return };
            match globals.get(flag) {
                Some(existing) if *existing != value => acme.warn(
                    key,
                    "differs from another resolver; Axle uses one value for all resolvers",
                ),
                _ => {
                    globals.insert(flag, value);
                }
            }
        };
    for (name, _) in resolvers.entries() {
        let resolver = resolvers.section(name);
        let acme = resolver.section("acme");
        set_global(&acme, "--acme-email", "email", acme.string("email"));
        set_global(
            &acme,
            "--acme-directory",
            "caServer",
            acme.string("caServer"),
        );
        if let Some(storage) = acme.string("storage") {
            let dir = std::path::Path::new(&storage)
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map_or_else(|| ".".to_string(), |d| d.to_string_lossy().into_owned());
            set_global(&acme, "--acme-storage", "storage", Some(dir));
            // `<acme-storage>/acme.json` is already the default import source.
            if !storage.ends_with("/acme.json") && storage != "acme.json" {
                set_global(&acme, "--import-traefik-acme", "storage", Some(storage));
            }
        }
        let eab = acme.section("eab");
        set_global(&eab, "--acme-eab-kid", "kid", eab.string("kid"));
        set_global(
            &eab,
            "--acme-eab-hmac",
            "hmacEncoded",
            eab.string("hmacEncoded"),
        );
        eab.finish();

        if acme.has("dnsChallenge") {
            let dns = acme.section("dnsChallenge");
            // An unknown provider is rejected by flag validation unless overridden there.
            set_global(
                &dns,
                "--acme-dns-provider",
                "provider",
                dns.string("provider"),
            );
            let propagation = dns.section("propagation");
            let delay = propagation
                .duration("delayBeforeChecks")
                .or_else(|| dns.duration("delayBeforeCheck"));
            set_global(
                &dns,
                "--acme-dns-propagation-delay",
                "delayBeforeCheck",
                delay,
            );
            propagation.finish();
            dns.finish();
            args.value("--acme-resolver", format!("{name}=dns01"));
        } else if acme.has("tlsChallenge") {
            args.value("--acme-resolver", format!("{name}=tlsalpn01"));
        } else if acme.has("httpChallenge") {
            args.value("--acme-resolver", format!("{name}=http01"));
        }
        acme.finish();
        resolver.finish();
    }
    for (flag, value) in globals {
        args.value(flag, value);
    }
}

/// Address of Traefik's internal `traefik` entry point.
fn internal_listen(eps: &[EntryPoint]) -> &str {
    eps.iter()
        .find(|e| e.name.eq_ignore_ascii_case("traefik"))
        .map_or("0.0.0.0:8080", |e| e.listen.as_str())
}

fn import_api_and_ping(root: &Section<'_>, eps: &[EntryPoint], args: &mut Args) {
    let api = root.section("api");
    api.ignore(&["debug", "disableDashboardAd"]);
    if api.bool("dashboard") == Some(true) {
        api.warn("dashboard", "the dashboard UI is not included");
    }
    if api.bool("insecure") == Some(true) {
        args.value("--traefik-api-listen", internal_listen(eps));
    } else if root.has("api") {
        // Serving it on an imported listener would expose what Traefik keeps behind a router.
        root.warn_at(
            "api",
            "not served: Traefik only exposes a secure API through a router to api@internal, which Axle does not support; add --traefik-api to serve it on --admin-listen",
        );
    }
    api.finish();

    if root.has("ping") {
        let ping = root.section("ping");
        let target = ping
            .string("entryPoint")
            .unwrap_or_else(|| "traefik".into());
        if pick_role(eps, "web", 80).is_some_and(|i| eps[i].name == target) {
            args.flag("--ping-on-web");
        } else {
            ping.warn(
                "entryPoint",
                "/ping is served on --admin-listen and --traefik-api-listen",
            );
        }
        ping.finish();
    }
}

fn import_logs(root: &Section<'_>, args: &mut Args) {
    let log = root.section("log");
    if let Some(level) = log.string("level") {
        let level = match level.to_ascii_lowercase().as_str() {
            "fatal" | "panic" => "error".to_string(),
            other => other.to_string(),
        };
        args.value("--log-level", level);
    }
    if let Some(format) = log.string("format") {
        let mapped = if format.eq_ignore_ascii_case("json") {
            "json"
        } else {
            "pretty"
        };
        args.value("--log-format", mapped);
    }
    log.ignore(&["noColor", "maxSize", "maxBackups", "maxAge", "compress"]);
    if log.has("filePath") {
        log.warn("filePath", "Axle logs to stdout; redirect it instead");
    }
    log.finish();

    if !root.has("accessLog") {
        return;
    }
    let access = root.section("accessLog");
    access.ignore(&["bufferingSize"]);
    match access.string("filePath") {
        Some(path) => args.value("--access-log-file", path),
        None => access.warn(
            "filePath",
            "required: Axle writes Traefik-format access logs to a file only",
        ),
    }
    args.value(
        "--access-log-format",
        access.string("format").unwrap_or_else(|| "common".into()),
    );
    let filters = access.section("filters");
    let codes = filters.strings("statusCodes");
    if !codes.is_empty() {
        args.value("--access-log-status-codes", codes.join(","));
    }
    if filters.bool("retryAttempts") == Some(true) {
        args.flag("--access-log-retry-attempts");
    }
    args.opt("--access-log-min-duration", filters.duration("minDuration"));
    filters.finish();

    let fields = access.section("fields");
    args.opt("--access-log-fields-default", fields.string("defaultMode"));
    let import_names = |section: &Section<'_>, flag: &str, args: &mut Args| {
        for (name, mode) in section.section("names").entries() {
            match mode.as_str() {
                Some(mode) => args.value(flag, format!("{name}={mode}")),
                None => section.warn(&format!("names.{name}"), "expected keep, drop, or redact"),
            }
        }
    };
    import_names(&fields, "--access-log-field", args);
    let headers = fields.section("headers");
    args.opt(
        "--access-log-headers-default",
        headers.string("defaultMode"),
    );
    import_names(&headers, "--access-log-header", args);
    headers.finish();
    fields.finish();
    access.finish();
}

fn import_metrics(root: &Section<'_>, args: &mut Args) {
    let metrics = root.section("metrics");
    const LABEL_OPTIONS: [&str; 3] = [
        "addEntryPointsLabels",
        "addRoutersLabels",
        "addServicesLabels",
    ];
    if metrics.has("prometheus") {
        let prom = metrics.section("prometheus");
        prom.ignore(&LABEL_OPTIONS);
        let ep = prom.string("entryPoint");
        let on_proxy_port = ep.is_some_and(|ep| {
            let http = format!("--http-entrypoint={ep}");
            let https = format!("--https-entrypoint={ep}");
            args.0.iter().any(|a| *a == http || *a == https)
        });
        let served = args
            .0
            .iter()
            .any(|a| a.starts_with("--admin-listen=") || a.starts_with("--traefik-api-listen="));
        if on_proxy_port {
            prom.warn(
                "entryPoint",
                "/metrics is not served on this entry point; set --admin-listen and scrape that address, or use --traefik-api-listen if enabled",
            );
        } else if !served {
            prom.warn(
                "entryPoint",
                "no listener was imported for /metrics; it needs --admin-listen",
            );
        }
        args.flag("--traefik-metrics");
        prom.finish();
    }
    let mut push_intervals: Vec<String> = Vec::new();
    for (key, flag_base) in [
        ("statsD", "--metrics-statsd"),
        ("datadog", "--metrics-datadog"),
    ] {
        if metrics.has(key) {
            let s = metrics.section(key);
            s.ignore(&LABEL_OPTIONS);
            let address = s
                .string("address")
                .unwrap_or_else(|| "localhost:8125".into());
            args.value(&format!("{flag_base}-address"), address);
            args.opt(&format!("{flag_base}-prefix"), s.string("prefix"));
            push_intervals.extend(s.duration("pushInterval"));
            s.finish();
        }
    }
    if metrics.has("influxDB2") {
        let s = metrics.section("influxDB2");
        s.ignore(&LABEL_OPTIONS);
        let address = s
            .string("address")
            .unwrap_or_else(|| "http://localhost:8086".into());
        args.value("--metrics-influxdb2-address", address);
        args.opt("--metrics-influxdb2-token", s.string("token"));
        args.opt("--metrics-influxdb2-org", s.string("org"));
        args.opt("--metrics-influxdb2-bucket", s.string("bucket"));
        push_intervals.extend(s.duration("pushInterval"));
        s.finish();
    }
    if metrics.has("otlp") {
        let s = metrics.section("otlp");
        s.ignore(&LABEL_OPTIONS);
        s.ignore(&["explicitBoundaries"]);
        if s.has("grpc") {
            s.warn(
                "grpc",
                "metrics are pushed over OTLP/HTTP only; set --metrics-otlp-endpoint",
            );
        } else {
            let http = s.section("http");
            let endpoint = http
                .string("endpoint")
                .unwrap_or_else(|| "https://localhost:4318/v1/metrics".into());
            args.value("--metrics-otlp-endpoint", endpoint);
            for (name, value) in http.section("headers").entries() {
                if let Some(v) = value.as_str() {
                    args.value("--metrics-otlp-header", format!("{name}={v}"));
                }
            }
            http.finish();
        }
        push_intervals.extend(s.duration("pushInterval"));
        s.finish();
    }
    if push_intervals.windows(2).any(|w| w[0] != w[1]) {
        metrics.warn(
            "*.pushInterval",
            "exporters share one interval; the first configured value is used",
        );
    }
    args.opt("--metrics-push-interval", push_intervals.first());
    metrics.finish();
}

fn import_tracing(root: &Section<'_>, args: &mut Args) {
    if !root.has("tracing") {
        return;
    }
    let tracing = root.section("tracing");
    let otlp = tracing.section("otlp");
    if !tracing.has("otlp") {
        tracing.warn("otlp", "only OTLP tracing is supported; tracing stays off");
        tracing.finish();
        return;
    }
    args.flag("--tracing-enabled");
    args.opt("--tracing-service-name", tracing.string("serviceName"));
    args.opt("--tracing-sample-ratio", tracing.string("sampleRate"));
    let is_grpc = otlp.has("grpc");
    let target = otlp.section(if is_grpc { "grpc" } else { "http" });
    args.value("--tracing-protocol", if is_grpc { "grpc" } else { "http" });
    if let Some(endpoint) = target.string("endpoint") {
        let insecure = target.bool("insecure") == Some(true);
        let url = if endpoint.contains("://") {
            endpoint
        } else {
            let scheme = if insecure { "http" } else { "https" };
            format!("{scheme}://{endpoint}")
        };
        args.value("--tracing-endpoint", url);
    }
    if target.has("headers") {
        target.warn("headers", "set OTEL_EXPORTER_OTLP_HEADERS instead");
    }
    target.finish();
    otlp.finish();
    tracing.finish();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The static config shipped by the Pangolin installer (with CrowdSec logging).
    const PANGOLIN: &str = r#"
api:
  insecure: true
  dashboard: true
providers:
  http:
    endpoint: "http://pangolin:3001/api/v1/traefik-config"
    pollInterval: "5s"
  file:
    filename: "/etc/traefik/dynamic_config.yml"
experimental:
  plugins:
    badger: {moduleName: "github.com/fosrl/badger", version: "v1.2.0"}
    other: {moduleName: "github.com/x/unknown", version: "v1"}
log:
  level: "INFO"
  format: "common"
accessLog:
  filePath: "/var/log/traefik/access.log"
  format: json
  filters:
    statusCodes: ["200-299", "400-499"]
    retryAttempts: true
    minDuration: "100ms"
  bufferingSize: 100
  fields:
    defaultMode: drop
    names: {ClientAddr: keep, RequestHost: keep}
    headers:
      defaultMode: drop
      names: {User-Agent: keep}
certificatesResolvers:
  letsencrypt:
    acme:
      httpChallenge: {entryPoint: web}
      email: "admin@example.com"
      storage: "/letsencrypt/acme.json"
      caServer: "https://acme-v02.api.letsencrypt.org/directory"
entryPoints:
  web:
    address: ":80"
    http:
      redirections: {entryPoint: {to: websecure, scheme: https, permanent: false}}
  websecure:
    address: ":443"
    transport: {respondingTimeouts: {readTimeout: "30m", idleTimeout: 180}}
    http:
      tls: {certResolver: "letsencrypt"}
      middlewares: ["crowdsec@file"]
      encodedCharacters: {allowEncodedSlash: true}
    http3: {advertisedPort: 443}
    forwardedHeaders: {trustedIPs: ["10.0.0.0/8"]}
  tcp-5432: {address: ":5432/tcp"}
  wg: {address: ":51820/udp"}
  metrics: {address: ":8082"}
metrics: {prometheus: {entryPoint: metrics}}
serversTransport:
  insecureSkipVerify: true
ping:
  entryPoint: "web"
"#;

    #[test]
    fn imports_pangolin_installer_config() {
        let import = import_traefik_static_config(PANGOLIN).unwrap();
        for expected in [
            "--traefik-api-listen=0.0.0.0:8080",
            "--endpoint=http://pangolin:3001/api/v1/traefik-config",
            "--poll-interval=5s",
            "--dynamic-config=/etc/traefik/dynamic_config.yml",
            "--log-level=info",
            "--log-format=pretty",
            "--access-log-file=/var/log/traefik/access.log",
            "--access-log-format=json",
            "--access-log-status-codes=200-299,400-499",
            "--access-log-retry-attempts",
            "--access-log-min-duration=100ms",
            "--access-log-fields-default=drop",
            "--access-log-field=ClientAddr=keep",
            "--access-log-header=User-Agent=keep",
            "--acme-resolver=letsencrypt=http01",
            "--acme-email=admin@example.com",
            "--acme-storage=/letsencrypt",
            "--allow-encoded-slash",
            "--admin-listen=0.0.0.0:8082",
            "--http-listen=0.0.0.0:80",
            "--listen=0.0.0.0:443",
            "--https-redirect",
            "--https-redirect-temporary",
            "--websecure-middlewares=crowdsec@file",
            "--http3",
            "--idle-timeout=180000ms",
            "--trusted-proxies=10.0.0.0/8",
            "--tcp-entrypoint=tcp-5432=5432",
            "--udp-entrypoint=wg=51820",
            "--insecure-skip-verify",
            "--ping-on-web",
        ] {
            assert!(
                import.args.iter().any(|a| a == expected),
                "missing {expected}: {:?}",
                import.args
            );
        }
        assert!(!import
            .args
            .iter()
            .any(|a| a.starts_with("--import-traefik-acme")));
        assert!(!import.args.iter().any(|a| a.contains("metrics=8082")));
        let warned = |s: &str| import.warnings.iter().any(|w| w.contains(s));
        assert!(warned("api.dashboard"));
        assert!(warned("experimental.plugins.other"));
        assert!(!warned("plugins.badger"));
        assert!(warned("respondingTimeouts.readTimeout"));
        assert!(!warned("not supported by Axle"), "{:?}", import.warnings);
    }

    #[test]
    fn imports_observability_and_dns_resolvers() {
        let import = import_traefik_static_config(
            r#"
providers: {http: {endpoint: "http://p/x", headers: {authorization: "Bearer hunter2"}}, docker: {}}
certificatesResolvers:
  dns: {acme: {email: a@example.com, dnsChallenge: {provider: cloudflare, delayBeforeCheck: 5}}}
  tls: {acme: {email: b@example.com, tlsChallenge: {}}}
metrics:
  prometheus: {addRoutersLabels: true}
  statsD: {prefix: edge, pushInterval: 20s}
  otlp: {http: {endpoint: "http://otel:4318/v1/metrics", headers: {X-Key: v}}}
tracing: {serviceName: edge, sampleRate: 0.5, otlp: {grpc: {endpoint: "otel:4317", insecure: true}}}
core: {defaultRuleSyntax: v2}
"#,
        )
        .unwrap();
        for expected in [
            "--config-token=hunter2",
            "--acme-resolver=dns=dns01",
            "--acme-resolver=tls=tlsalpn01",
            "--acme-dns-provider=cloudflare",
            "--acme-dns-propagation-delay=5000ms",
            "--acme-email=a@example.com",
            "--traefik-metrics",
            "--metrics-statsd-address=localhost:8125",
            "--metrics-statsd-prefix=edge",
            "--metrics-push-interval=20s",
            "--metrics-otlp-endpoint=http://otel:4318/v1/metrics",
            "--metrics-otlp-header=X-Key=v",
            "--tracing-enabled",
            "--tracing-sample-ratio=0.5",
            "--tracing-protocol=grpc",
            "--tracing-endpoint=http://otel:4317",
            "--default-rule-syntax=v2",
        ] {
            assert!(
                import.args.iter().any(|a| a == expected),
                "missing {expected}: {:?}",
                import.args
            );
        }
        let all = import.warnings.join("\n");
        assert!(all.contains("providers.docker"), "{all}");
        assert!(all.contains("email: differs"), "{all}");
        assert!(!all.contains("hunter2"));
    }

    #[test]
    fn parse_errors_never_quote_the_document() {
        let bad = "metrics:\n  influxDB2:\n    token: hunter2\n    token: hunter2\n   org: [";
        let err = import_traefik_static_config(bad).err().unwrap();
        assert!(!err.contains("hunter2"), "{err}");
    }

    #[test]
    fn normalizes_go_durations_and_warns_about_unenforced_settings() {
        let import = import_traefik_static_config(
            r#"
entryPoints:
  web: {address: ":80", http: {encodedCharacters: {allowEncodedSlash: false}}}
  websecure:
    address: ":443"
    http: {tls: {options: mtls@file}, encodedCharacters: {allowEncodedSlash: yes}}
    transport: {respondingTimeouts: {idleTimeout: 1.5s, writeTimeout: 0}}
  wg: {address: ":51820/udp", udp: {timeout: 10s}}
certificatesResolvers: {r: {acme: {storage: /le/certs.json, dnsChallenge: {provider: route53, resolvers: ["1.1.1.1:53"]}}}}
"#,
        )
        .unwrap();
        for expected in [
            "--idle-timeout=1500ms",
            "--allow-encoded-slash",
            "--import-traefik-acme=/le/certs.json",
        ] {
            assert!(
                import.args.iter().any(|a| a == expected),
                "{expected}: {:?}",
                import.args
            );
        }
        for path in [
            "websecure.http.tls.options",
            "writeTimeout",
            "wg.udp",
            "dnsChallenge.resolvers",
            "encodedCharacters",
        ] {
            assert!(
                import.warnings.iter().any(|w| w.contains(path)),
                "{path}: {:?}",
                import.warnings
            );
        }
    }

    #[test]
    fn metrics_entry_point_never_collides_with_the_api_listener() {
        for eps in [
            "traefik: {address: ':8080'}",
            "metrics: {address: ':8080'}, traefik: {address: ':8080'}",
            "metrics: {address: ':8080'}",
        ] {
            let ep = eps.split(':').next().unwrap();
            let import = import_traefik_static_config(&format!(
                "api: {{insecure: true}}\n\
                 entryPoints: {{web: {{address: ':80'}}, websecure: {{address: ':443', http: {{tls: {{domains: [{{main: a.example.com}}]}}}}}}, {eps}}}\n\
                 metrics: {{prometheus: {{entryPoint: {ep}}}}}\n"
            ))
            .unwrap();
            assert!(import
                .args
                .iter()
                .any(|a| a == "--traefik-api-listen=0.0.0.0:8080"));
            assert!(
                !import
                    .args
                    .iter()
                    .any(|a| a.starts_with("--admin-listen") || a.starts_with("--tcp-entrypoint")),
                "{:?}",
                import.args
            );
            assert!(import.warnings.iter().any(|w| w.contains("tls.domains")));
        }
    }

    #[test]
    fn metrics_on_the_traefik_entry_point_keep_a_dedicated_listener() {
        for prometheus in ["{entryPoint: traefik}", "{}"] {
            let import = import_traefik_static_config(&format!(
            "api: {{dashboard: false}}\n\
             entryPoints: {{web: {{address: ':80'}}, websecure: {{address: ':443'}}, traefik: {{address: ':8082'}}}}\n\
             metrics: {{prometheus: {prometheus}}}\n",
        ))
        .unwrap();
            assert!(!import.args.iter().any(|a| a.starts_with("--traefik-api")));
            assert!(import
                .warnings
                .iter()
                .any(|w| w.starts_with("api: not served")));
            assert!(import
                .args
                .iter()
                .any(|a| a == "--admin-listen=0.0.0.0:8082"));
            assert!(!import.warnings.iter().any(|w| w.contains("/metrics")));
            assert!(!import
                .args
                .iter()
                .any(|a| a.starts_with("--tcp-entrypoint")));
        }
    }

    #[test]
    fn warns_when_nothing_serves_metrics() {
        let warned = |ep: &str, insecure_api: bool, text: &str| {
            import_traefik_static_config(&format!(
                "api: {{insecure: {insecure_api}}}\n\
                 entryPoints: {{web: {{address: ':80'}}, websecure: {{address: ':443'}}}}\n\
                 metrics: {{prometheus: {ep}}}\n"
            ))
            .unwrap()
            .warnings
            .iter()
            .any(|w| w.contains(text))
        };
        for ep in ["{}", "{entryPoint: traefik}"] {
            assert!(warned(ep, false, "needs --admin-listen"), "{ep}");
            assert!(!warned(ep, true, "/metrics"), "{ep}");
        }
        for insecure_api in [false, true] {
            assert!(warned(
                "{entryPoint: web}",
                insecure_api,
                "not served on this entry point"
            ));
        }
    }

    #[test]
    fn rejects_malformed_documents() {
        for bad in [
            "[1, 2]",
            "entryPoints: {web: {}}",
            "entryPoints: {web: {address: nope}}",
        ] {
            assert!(import_traefik_static_config(bad).is_err(), "{bad}");
        }
    }
}
