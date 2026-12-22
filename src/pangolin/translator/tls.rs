use super::*;

/// Filter `caFiles` from `ProviderScope::Http` so remote configs can only supply inline PEM
/// certificates (never arbitrary local filesystem paths like `/dev/zero` or `/etc/shadow`).
/// Returns `Ok(entries)` when valid, or `Err(reason)` when any remote entry is a local path.
pub(super) fn validate_ca_entries_for_scope(
    ca_files: &[String],
    scope: ProviderScope,
) -> Result<Vec<String>, &'static str> {
    if scope == ProviderScope::Http {
        for entry in ca_files {
            if !entry.contains("-----BEGIN ") {
                return Err("remote @http tls.options.clientAuth.caFiles may only contain inline PEM certificates, not local file paths");
            }
        }
    }
    Ok(ca_files.to_vec())
}

/// Extract `@file`-only `tls.certificates` and `tls.stores.default.defaultCertificate`,
/// warn & reject any remote `@http` local certificate/key paths, and feed `defaultGeneratedCert`
/// domains into `cert_orders`.
pub(super) fn extract_file_tls_certs_and_store_orders(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
    cert_orders: &mut BTreeSet<DesiredCertOrder>,
) -> Vec<FileTlsCertRef> {
    let mut out = Vec::new();

    // Strict @file vs @http isolation: NEVER load local certFile/keyFile paths from remote @http!
    if let Some(http_tls) = &http_cfg.tls {
        if !http_tls.certificates.is_empty() {
            warn!(
                count = http_tls.certificates.len(),
                "ignoring tls.certificates from remote @http provider (local certFile/keyFile paths are only allowed in @file)"
            );
        }
        for (store_name, store) in &http_tls.stores {
            if let Some(def_cert) = &store.default_certificate {
                if !def_cert.cert_file.trim().is_empty() || !def_cert.key_file.trim().is_empty() {
                    warn!(
                        store = %store_name,
                        "ignoring tls.stores.{store_name}.defaultCertificate from remote @http provider (local paths are only allowed in @file)"
                    );
                }
            }
            if let Some(gen) = &store.default_generated_cert {
                collect_default_generated_cert_order(gen, cert_orders);
            }
        }
    }

    if let Some(file_tls) = &file_cfg.tls {
        // 1. Default store defaultCertificate (highest default fallback priority)
        for (store_name, store) in &file_tls.stores {
            if store_name.eq_ignore_ascii_case("default") {
                if let Some(def_cert) = &store.default_certificate {
                    let cf = def_cert.cert_file.trim();
                    let kf = def_cert.key_file.trim();
                    if !cf.is_empty() && !kf.is_empty() {
                        out.push(FileTlsCertRef {
                            cert_file: cf.to_string(),
                            key_file: kf.to_string(),
                            is_default: true,
                        });
                    } else if !cf.is_empty() || !kf.is_empty() {
                        warn!(
                            store = %store_name,
                            "ignoring incomplete tls.stores.{store_name}.defaultCertificate (both certFile and keyFile required)"
                        );
                    }
                }
            }
            if let Some(gen) = &store.default_generated_cert {
                collect_default_generated_cert_order(gen, cert_orders);
            }
        }

        // 2. Static tls.certificates entries targeting default store (or unspecified stores)
        for cert in &file_tls.certificates {
            let targets_default = cert.stores.is_empty()
                || cert
                    .stores
                    .iter()
                    .any(|s| s.trim().eq_ignore_ascii_case("default"));
            if !targets_default {
                continue;
            }
            let cf = cert.cert_file.trim();
            let kf = cert.key_file.trim();
            if cf.is_empty() || kf.is_empty() {
                warn!("ignoring incomplete @file tls.certificates entry (both certFile and keyFile required)");
                continue;
            }
            out.push(FileTlsCertRef {
                cert_file: cf.to_string(),
                key_file: kf.to_string(),
                is_default: false,
            });
        }
    }

    out
}

pub(super) fn collect_default_generated_cert_order(
    gen: &crate::pangolin::traefik_types::TraefikDefaultGeneratedCert,
    out: &mut BTreeSet<DesiredCertOrder>,
) {
    let Some(domain) = &gen.domain else {
        return;
    };
    let main = domain
        .main
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if main.is_empty() {
        return;
    }
    let sans: Vec<String> = domain
        .sans
        .iter()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != &main)
        .collect();
    let resolver = gen
        .resolver
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    out.insert(DesiredCertOrder {
        main,
        sans,
        resolver,
    });
}

/// Upper bound on distinct `alpnProtocols` entries. rustls keeps the list by value per host.
const MAX_ALPN_PROTOCOLS: usize = 16;
/// Longest protocol name the ALPN extension can carry (RFC 7301).
const MAX_ALPN_NAME_BYTES: usize = 255;

/// Check and normalize a translated option, marking it `fail_closed` if it cannot be honored.
fn validate_tls_versions_ciphers_curves_and_alpn(
    out: &mut crate::tls::TlsServerOptions,
    opt_label: &str,
) {
    if out.min_tls13 && out.max_tls12 {
        warn!(option = %opt_label, "tls.options minVersion=1.3 > maxVersion=1.2; failing closed");
        out.fail_closed = true;
    }
    if !out.cipher_suites.is_empty()
        && !out
            .cipher_suites
            .iter()
            .any(|s| crate::tls::resolve_cipher_suite(s).is_some())
    {
        warn!(
            option = %opt_label,
            cipher_suites = ?abbreviate_keys(&out.cipher_suites),
            "tls.options cipherSuites has no supported suites; failing closed"
        );
        out.fail_closed = true;
    }
    if !out.curve_preferences.is_empty()
        && !out
            .curve_preferences
            .iter()
            .any(|c| crate::tls::is_supported_kx_group(c))
    {
        warn!(
            option = %opt_label,
            curve_preferences = ?abbreviate_keys(&out.curve_preferences),
            "tls.options curvePreferences has no supported groups; failing closed"
        );
        out.fail_closed = true;
    }
    // Unsupported names are never negotiated, and each host and route handles these lists itself.
    keep_supported(&mut out.cipher_suites, |s| {
        crate::tls::resolve_cipher_suite(s).is_some()
    });
    keep_supported(
        &mut out.curve_preferences,
        crate::tls::is_supported_kx_group,
    );

    let mut seen = std::collections::HashSet::new();
    let alpn: Vec<&str> = out
        .alpn_protocols
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty() && seen.insert(*p))
        .collect();
    if alpn.len() > MAX_ALPN_PROTOCOLS || alpn.iter().any(|p| p.len() > MAX_ALPN_NAME_BYTES) {
        warn!(
            option = %opt_label,
            count = alpn.len(),
            "tls.options alpnProtocols has more than {MAX_ALPN_PROTOCOLS} protocols or a name longer than {MAX_ALPN_NAME_BYTES} bytes; failing closed"
        );
        out.alpn_protocols = Vec::new();
        out.fail_closed = true;
    } else {
        out.alpn_protocols = alpn.into_iter().map(String::from).collect();
    }
}

/// Drop unsupported and repeated TLS algorithm names, keeping the order.
fn keep_supported(names: &mut Vec<String>, supported: impl Fn(&str) -> bool) {
    let mut seen = std::collections::HashSet::new();
    names.retain(|name| supported(name) && seen.insert(name.trim().to_ascii_lowercase()));
}

/// Apply `clientAuth` from a Traefik TLS option onto `out`, failing closed identically for both
/// `tls.options.default` and named per-host TLS options. Returns `(applied, mtls_req)`.
pub(super) fn apply_tls_client_auth(
    ca: &crate::pangolin::traefik_types::TraefikClientAuth,
    scope: ProviderScope,
    opt_label: &str,
    out: &mut crate::tls::TlsServerOptions,
) -> (bool, Option<bool>) {
    let auth_type = ca.client_auth_type.trim();
    if auth_type.is_empty() || auth_type.eq_ignore_ascii_case("NoClientCert") {
        return (false, None);
    }
    let Some(require) = parse_client_auth_type(auth_type) else {
        warn!(
            option = %opt_label,
            client_auth_type = %clip(auth_type, 128),
            provider = scope.tag(),
            "unrecognized mTLS clientAuthType; failing closed"
        );
        out.default_client_auth = Some((Vec::new(), true));
        out.fail_closed = true;
        return (true, Some(true));
    };

    match validate_ca_entries_for_scope(&ca.ca_files, scope) {
        Ok(validated_cas) if !validated_cas.is_empty() => {
            out.default_client_auth = Some((validated_cas, require));
            (true, Some(require))
        }
        Ok(_) if require => {
            warn!(
                option = %opt_label,
                provider = scope.tag(),
                "mTLS tls.options requires client cert but caFiles is empty; failing closed"
            );
            out.default_client_auth = Some((Vec::new(), true));
            out.fail_closed = true;
            (true, Some(true))
        }
        Ok(_) => (false, None),
        Err(reason) => {
            warn!(
                option = %opt_label,
                provider = scope.tag(),
                reason,
                "rejecting invalid mTLS caFiles; failing closed"
            );
            out.default_client_auth = Some((Vec::new(), true));
            out.fail_closed = true;
            (true, Some(true))
        }
    }
}

pub(super) fn extract_default_tls_options(
    file_cfg: &TraefikDynamicConfig,
    http_cfg: &TraefikDynamicConfig,
) -> crate::tls::TlsServerOptions {
    let mut out = crate::tls::TlsServerOptions::default();
    let mut file_set_min_version = false;
    let mut file_set_max_version = false;
    let mut file_set_ciphers = false;
    let mut file_set_curves = false;
    let mut file_set_sni_strict = false;
    let mut file_set_alpn = false;
    let mut file_set_client_auth = false;
    for (cfg, scope) in [
        (file_cfg, ProviderScope::File),
        (http_cfg, ProviderScope::Http),
    ] {
        let Some(opt) = cfg.tls.as_ref().and_then(|t| {
            t.options.get("default").or_else(|| {
                t.options
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("default"))
                    .map(|(_, v)| v)
            })
        }) else {
            continue;
        };
        if let Some(min_v) = opt.min_version.as_deref() {
            if !(scope == ProviderScope::Http && file_set_min_version) {
                match crate::tls::parse_tls_min_version_is_13(min_v) {
                    Ok(is_13) => out.min_tls13 = is_13,
                    Err(e) => {
                        warn!(
                            error = %clip(&e, 256),
                            provider = scope.tag(),
                            "invalid tls.options.default.minVersion; failing closed"
                        );
                        out.fail_closed = true;
                    }
                }
                if scope == ProviderScope::File {
                    file_set_min_version = true;
                }
            }
        }
        if let Some(max_v) = opt.max_version.as_deref() {
            if !(scope == ProviderScope::Http && file_set_max_version) {
                match crate::tls::parse_tls_max_version_is_12(max_v) {
                    Ok(is_12) => out.max_tls12 = is_12,
                    Err(e) => {
                        warn!(
                            error = %clip(&e, 256),
                            provider = scope.tag(),
                            "invalid tls.options.default.maxVersion; failing closed"
                        );
                        out.fail_closed = true;
                    }
                }
                if scope == ProviderScope::File {
                    file_set_max_version = true;
                }
            }
        }
        if !opt.cipher_suites.is_empty() && !(scope == ProviderScope::Http && file_set_ciphers) {
            out.cipher_suites = opt.cipher_suites.clone();
            if scope == ProviderScope::File {
                file_set_ciphers = true;
            }
        }
        if !opt.curve_preferences.is_empty() && !(scope == ProviderScope::Http && file_set_curves) {
            out.curve_preferences = opt.curve_preferences.clone();
            if scope == ProviderScope::File {
                file_set_curves = true;
            }
        }
        if let Some(strict) = opt.sni_strict {
            if !(scope == ProviderScope::Http && file_set_sni_strict) {
                out.sni_strict = strict;
                if scope == ProviderScope::File {
                    file_set_sni_strict = true;
                }
            }
        }
        if !opt.alpn_protocols.is_empty() && !(scope == ProviderScope::Http && file_set_alpn) {
            out.alpn_protocols = opt.alpn_protocols.clone();
            if scope == ProviderScope::File {
                file_set_alpn = true;
            }
        }
        if let Some(ca) = &opt.client_auth {
            // Keep operator `@file` default.clientAuth authoritative over `@http`.
            if scope == ProviderScope::Http && file_set_client_auth {
                continue;
            }
            let (applied, _) = apply_tls_client_auth(ca, scope, "default", &mut out);
            if applied && scope == ProviderScope::File {
                file_set_client_auth = true;
            }
        }
    }
    validate_tls_versions_ciphers_curves_and_alpn(&mut out, "default");
    out
}

pub(super) fn collect_cert_orders_from_domains(
    tls_domains: &[TraefikTlsDomain],
    cert_resolver: Option<&str>,
    rule_domains: &[String],
    out: &mut BTreeSet<DesiredCertOrder>,
) {
    let resolver = cert_resolver
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if !tls_domains.is_empty() {
        for d in tls_domains {
            let main = d.main.trim().trim_end_matches('.').to_ascii_lowercase();
            if main.is_empty() {
                continue;
            }
            let sans: Vec<String> = d
                .sans
                .iter()
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty() && s != &main)
                .collect();
            out.insert(DesiredCertOrder {
                main,
                sans,
                resolver: resolver.clone(),
            });
        }
        return;
    }

    if let Some(first) = rule_domains.first() {
        let sans = rule_domains[1..].to_vec();
        out.insert(DesiredCertOrder {
            main: first.clone(),
            sans,
            resolver,
        });
    }
}

pub(super) fn collect_cert_orders(
    tls: &crate::pangolin::traefik_types::TraefikRouterTls,
    rule: &TraefikRule,
    out: &mut BTreeSet<DesiredCertOrder>,
) {
    let domains = rule.extract_domains();
    collect_cert_orders_from_domains(&tls.domains, tls.cert_resolver.as_deref(), &domains, out);
}

fn merge_mtls_host_entry(
    out: &mut BTreeMap<String, (Arc<[String]>, bool)>,
    domain: String,
    ca_files: Arc<[String]>,
    require: bool,
    reg: &ScopedRegistry<'_>,
) {
    match out.get_mut(&domain) {
        None => {
            out.insert(domain, (ca_files, require));
        }
        Some((existing_cas, existing_req)) => {
            if *existing_req == require && reg.shared.same(existing_cas, &ca_files) {
                return;
            }
            // Never silently downgrade a required mTLS host or replace an incompatible CA bundle
            // when multiple routers share the same hostname: fail closed on conflict.
            if *existing_req || require {
                warn!(
                    host = %domain,
                    "conflicting per-host mTLS tls.options across routers on shared host; failing closed"
                );
                *existing_cas = Arc::clone(&reg.shared.reject_tls().client_cas);
                *existing_req = true;
            }
        }
    }
}

fn merge_host_tls_entry(
    out: &mut BTreeMap<String, Arc<crate::tls::TlsServerOptions>>,
    domain: String,
    opts: Arc<crate::tls::TlsServerOptions>,
    reg: &ScopedRegistry<'_>,
) {
    match out.get_mut(&domain) {
        None => {
            out.insert(domain, opts);
        }
        Some(existing) => {
            if reg.shared.same(existing, &opts) {
                return;
            }
            warn!(
                host = %domain,
                "conflicting per-host tls.options across routers on shared host; failing closed"
            );
            *existing = Arc::clone(&reg.shared.reject_tls().options);
        }
    }
}

fn translate_named_tls_option(
    opt: &TraefikTlsOption,
    opt_scope: ProviderScope,
    opt_label: &str,
) -> (crate::tls::TlsServerOptions, Option<bool>) {
    let mut compiled = crate::tls::TlsServerOptions::default();

    if let Some(min_v) = opt.min_version.as_deref() {
        match crate::tls::parse_tls_min_version_is_13(min_v) {
            Ok(is_13) => compiled.min_tls13 = is_13,
            Err(e) => {
                warn!(option = %opt_label, error = %clip(&e, 256), "invalid tls.options minVersion; failing closed");
                compiled.fail_closed = true;
            }
        }
    }
    if let Some(max_v) = opt.max_version.as_deref() {
        match crate::tls::parse_tls_max_version_is_12(max_v) {
            Ok(is_12) => compiled.max_tls12 = is_12,
            Err(e) => {
                warn!(option = %opt_label, error = %clip(&e, 256), "invalid tls.options maxVersion; failing closed");
                compiled.fail_closed = true;
            }
        }
    }
    if !opt.cipher_suites.is_empty() {
        compiled.cipher_suites = opt.cipher_suites.clone();
    }
    if !opt.curve_preferences.is_empty() {
        compiled.curve_preferences = opt.curve_preferences.clone();
    }
    if let Some(strict) = opt.sni_strict {
        compiled.sni_strict = strict;
    }
    if !opt.alpn_protocols.is_empty() {
        compiled.alpn_protocols = opt.alpn_protocols.clone();
    }
    validate_tls_versions_ciphers_curves_and_alpn(&mut compiled, opt_label);

    let mtls_req = opt
        .client_auth
        .as_ref()
        .and_then(|ca| apply_tls_client_auth(ca, opt_scope, opt_label, &mut compiled).1);

    (compiled, mtls_req)
}

/// Parse Traefik `clientAuthType` into `Some(require_client_cert)`, or `None` if unrecognized.
pub(super) fn parse_client_auth_type(auth_type: &str) -> Option<bool> {
    if auth_type.eq_ignore_ascii_case("RequireAndVerifyClientCert")
        || auth_type.eq_ignore_ascii_case("RequireAnyClientCert")
    {
        Some(true)
    } else if auth_type.eq_ignore_ascii_case("VerifyClientCertIfGiven")
        || auth_type.eq_ignore_ascii_case("RequestClientCert")
    {
        Some(false)
    } else {
        None
    }
}

pub(super) struct HostTlsCollectOut<'a> {
    pub(super) mtls_out: &'a mut BTreeMap<String, (Arc<[String]>, bool)>,
    pub(super) host_tls_out: &'a mut BTreeMap<String, Arc<crate::tls::TlsServerOptions>>,
}

pub(super) fn collect_host_tls_options(
    explicit_opt: Option<&str>,
    owner: ProviderScope,
    tls: &crate::pangolin::traefik_types::TraefikRouterTls,
    rule: &TraefikRule,
    reg: &ScopedRegistry<'_>,
    default_tls_options: &crate::tls::TlsServerOptions,
    out: HostTlsCollectOut<'_>,
) -> Option<bool> {
    let HostTlsCollectOut {
        mtls_out,
        host_tls_out,
    } = out;
    let mut domains = DomainSet::default();
    for d in rule.extract_domains() {
        domains.insert(d);
    }
    for d in &tls.domains {
        let main = d.main.trim().trim_end_matches('.').to_ascii_lowercase();
        if !main.is_empty() {
            domains.insert(main);
        }
        for s in &d.sans {
            let norm = s.trim().trim_end_matches('.').to_ascii_lowercase();
            if !norm.is_empty() {
                domains.insert(norm);
            }
        }
    }
    let domains = domains.into_vec();

    let trimmed_opt = explicit_opt.map(str::trim).filter(|s| !s.is_empty());
    let is_implicit_default = match trimmed_opt {
        None => true,
        Some(raw) if raw.eq_ignore_ascii_case("default") => true,
        Some(_) => false,
    };

    if is_implicit_default {
        // Implicit default: apply default.clientAuth if defined (non-clientAuth fields of
        // `tls.options.default` are already applied to the default ServerConfig).
        let (o, sc) = reg.resolve_default_tls_option_with_client_auth(owner)?;
        let compiled = reg.shared.implicit_tls_options.get(o, || {
            let (mut compiled, mtls_req) = translate_named_tls_option(o, sc, "default");
            // Keep listener-level default protocol/curve/cipher/sni settings alongside default clientAuth.
            compiled.min_tls13 = default_tls_options.min_tls13;
            compiled.max_tls12 = default_tls_options.max_tls12;
            compiled.cipher_suites = default_tls_options.cipher_suites.clone();
            compiled.curve_preferences = default_tls_options.curve_preferences.clone();
            compiled.sni_strict = default_tls_options.sni_strict;
            compiled.alpn_protocols = default_tls_options.alpn_protocols.clone();
            compiled.fail_closed |= default_tls_options.fail_closed;
            SharedTlsOption::new(compiled, mtls_req)
        });
        if let Some(req) = compiled.requires_client_cert() {
            for domain in &domains {
                merge_mtls_host_entry(
                    mtls_out,
                    domain.clone(),
                    Arc::clone(&compiled.client_cas),
                    req,
                    reg,
                );
                merge_host_tls_entry(
                    host_tls_out,
                    domain.clone(),
                    Arc::clone(&compiled.options),
                    reg,
                );
            }
        }
        return compiled.mtls_req;
    }

    let raw = trimmed_opt.unwrap();
    let Some((opt, opt_scope)) = reg.resolve_tls_option(raw, owner) else {
        warn!(
            option = %clip(raw, 128),
            provider = owner.tag(),
            "router references unknown tls.options; failing closed"
        );
        let reject = reg.shared.reject_tls();
        for domain in domains {
            merge_mtls_host_entry(
                mtls_out,
                domain.clone(),
                Arc::clone(&reject.client_cas),
                true,
                reg,
            );
            merge_host_tls_entry(host_tls_out, domain, Arc::clone(&reject.options), reg);
        }
        return Some(true);
    };

    let compiled = shared_tls_option(opt, opt_scope, raw, reg);
    for domain in domains {
        if let Some(req) = compiled.requires_client_cert() {
            merge_mtls_host_entry(
                mtls_out,
                domain.clone(),
                Arc::clone(&compiled.client_cas),
                req,
                reg,
            );
        }
        merge_host_tls_entry(host_tls_out, domain, Arc::clone(&compiled.options), reg);
    }
    compiled.mtls_req
}

/// Compile a named option on first use, so its values are copied and logged only once.
pub(super) fn shared_tls_option(
    opt: &TraefikTlsOption,
    opt_scope: ProviderScope,
    raw_ref: &str,
    reg: &ScopedRegistry<'_>,
) -> Arc<SharedTlsOption> {
    reg.shared.tls_options.get(opt, || {
        let (options, mtls_req) = translate_named_tls_option(opt, opt_scope, clip(raw_ref, 128));
        SharedTlsOption::new(options, mtls_req)
    })
}
