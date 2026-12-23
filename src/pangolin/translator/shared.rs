//! Parts compiled once per translation and shared by every router that references them, so that
//! their cost follows the size of the configuration rather than the number of routers.

use super::http_middlewares::{
    compile_header_layer, merge_header_layers, HeaderLayer, MergedHeaders, SharedRateLimit,
};
use super::services::TransportTls;
use super::*;
use crate::middleware::traefik_http::grpc_web::GrpcWebCors;
use crate::pangolin::traefik_types::{
    TraefikBasicAuth, TraefikCompress, TraefikDigestAuth, TraefikErrors, TraefikForwardAuth,
    TraefikGrpcWeb, TraefikHeadersMiddleware, TraefikIpAllowList, TraefikPluginMiddleware,
    TraefikRateLimit, TraefikRedirectRegex, TraefikRetry, TraefikTcpIpAllowList,
};
use crate::proxy::l7::client::ParsedUpstreamTls;
use crate::tls::{CaVerifierCell, TlsServerOptions};
use crate::util::SharedEq;
use std::cell::{OnceCell, RefCell};

/// Results keyed by the address of the configuration object they were compiled from. Every key
/// lives in one of the two documents borrowed by [`ScopedRegistry`] for the whole translation, so
/// its address identifies the provider, the name and the kind of object. Anything else a result
/// depends on must be part of the choice of memo.
pub(super) struct Memo<K, V>(RefCell<HashMap<*const K, V>>);

impl<K, V> Default for Memo<K, V> {
    fn default() -> Self {
        Self(RefCell::default())
    }
}

impl<K, V: Clone> Memo<K, V> {
    pub(super) fn get(&self, key: &K, init: impl FnOnce() -> V) -> V {
        let ptr = std::ptr::from_ref(key);
        if let Some(hit) = self.0.borrow().get(&ptr) {
            return hit.clone();
        }
        let value = init();
        self.0.borrow_mut().insert(ptr, value.clone());
        value
    }
}

/// Outcome of compiling a configuration object. Errors are shortened, since each router that uses
/// the object reports them.
pub(super) type Compiled<T> = Result<T, Arc<str>>;

impl<K, T: Clone> Memo<K, Compiled<T>> {
    pub(super) fn compile(&self, key: &K, init: impl FnOnce() -> Result<T, String>) -> Compiled<T> {
        self.get(key, || init().map_err(|e| Arc::from(clip(&e, 512))))
    }
}

/// A `tls.options` entry together with the views of it that routes and hosts need.
pub(super) struct SharedTlsOption {
    pub(super) options: Arc<TlsServerOptions>,
    pub(super) client_cas: Arc<[String]>,
    pub(super) tcp_auth: TcpRouteTlsAuth,
    pub(super) mtls_req: Option<bool>,
}

impl SharedTlsOption {
    pub(super) fn new(options: TlsServerOptions, mtls_req: Option<bool>) -> Arc<Self> {
        let client_cas: Arc<[String]> = match &options.default_client_auth {
            Some((cas, _)) => Arc::from(cas.as_slice()),
            None => Arc::default(),
        };
        let tcp_auth = match &options.default_client_auth {
            _ if options.fail_closed => TcpRouteTlsAuth::FailClosed,
            Some((_, require)) => TcpRouteTlsAuth::ClientAuth {
                ca_entries: Arc::clone(&client_cas),
                require: *require,
                verifier: Arc::new(CaVerifierCell::default()),
            },
            None => TcpRouteTlsAuth::NoClientAuth,
        };
        Arc::new(Self {
            options: Arc::new(options),
            client_cas,
            tcp_auth,
            mtls_req,
        })
    }

    /// `Some(required)` when the option configures client certificates.
    pub(super) fn requires_client_cert(&self) -> Option<bool> {
        self.options.default_client_auth.as_ref().map(|(_, r)| *r)
    }
}

#[derive(Default)]
pub(super) struct SharedParts {
    /// Abbreviated names of the unrecognized settings of one middleware.
    pub(super) unknown_keys: Memo<HashMap<String, serde_json::Value>, Arc<[String]>>,
    pub(super) unknown_plugin_keys: Memo<TraefikPluginMiddleware, Arc<[String]>>,
    pub(super) tcp_ip_allow_lists: Memo<TraefikTcpIpAllowList, Compiled<Arc<IpSet>>>,
    pub(super) ip_allow_lists: Memo<TraefikIpAllowList, Compiled<Arc<CompiledIpAllowList>>>,
    pub(super) basic_auths: Memo<TraefikBasicAuth, Compiled<Arc<CompiledBasicAuth>>>,
    /// Templates: each router gets its own nonces, connection pools and counters.
    pub(super) digest_auths: Memo<TraefikDigestAuth, Compiled<Arc<CompiledDigestAuth>>>,
    pub(super) forward_auths: Memo<TraefikForwardAuth, Compiled<Arc<CompiledForwardAuth>>>,
    pub(super) errors: Memo<TraefikErrors, Compiled<Arc<CompiledErrors>>>,
    pub(super) redirect_regexes: Memo<TraefikRedirectRegex, Compiled<Arc<CompiledRedirectRegex>>>,
    pub(super) path_ops: Memo<TraefikHttpMiddleware, Compiled<Arc<[Arc<CompiledPathOp>]>>>,
    pub(super) rate_limits: Memo<TraefikRateLimit, Compiled<Option<SharedRateLimit>>>,
    pub(super) compressions: Memo<TraefikCompress, Compiled<CompiledCompression>>,
    pub(super) grpc_web_cors: Memo<TraefikGrpcWeb, Option<Arc<GrpcWebCors>>>,
    pub(super) circuit_breakers: Memo<TraefikCircuitBreaker, Compiled<CircuitBreakerConfig>>,
    pub(super) retries: Memo<TraefikRetry, Compiled<(u32, Duration)>>,
    pub(super) transport_tls: Memo<TraefikHttpServersTransport, Compiled<Arc<TransportTls>>>,
    pub(super) health_checks: Memo<TraefikHealthCheck, Option<HealthCheckConfig>>,
    http_header_layers: Memo<TraefikHeadersMiddleware, Compiled<Arc<HeaderLayer>>>,
    https_header_layers: Memo<TraefikHeadersMiddleware, Compiled<Arc<HeaderLayer>>>,
    merged_headers: RefCell<HashMap<Vec<*const HeaderLayer>, Compiled<Arc<MergedHeaders>>>>,
    /// Upstream TLS of `errors` services. Several middlewares may use one `serversTransport`.
    upstream_tls: RefCell<HashMap<BackendTlsConfig, Compiled<Arc<ParsedUpstreamTls>>>>,
    pub(super) tls_options: Memo<TraefikTlsOption, Arc<SharedTlsOption>>,
    /// `tls.options.default` as applied to HTTP routers without an explicit option.
    pub(super) implicit_tls_options: Memo<TraefikTlsOption, Arc<SharedTlsOption>>,
    pub(super) default_tcp_client_cas: Arc<CaVerifierCell>,
    reject_tls: OnceCell<Arc<SharedTlsOption>>,
    equal: RefCell<SharedEq>,
}

impl SharedParts {
    /// Options for hosts whose TLS policy is unknown or contradictory.
    pub(super) fn reject_tls(&self) -> &SharedTlsOption {
        self.reject_tls.get_or_init(|| {
            let options = TlsServerOptions {
                default_client_auth: Some((Vec::new(), true)),
                fail_closed: true,
                ..Default::default()
            };
            SharedTlsOption::new(options, Some(true))
        })
    }

    /// Local client CA files of all TLS options used so far and of the listener default.
    pub(super) fn client_ca_files(&self, default: &TlsServerOptions) -> BTreeSet<String> {
        let mut files: BTreeSet<String> = crate::tls::local_client_ca_files(default)
            .cloned()
            .collect();
        for memo in [&self.tls_options, &self.implicit_tls_options] {
            for option in memo.0.borrow().values() {
                files.extend(crate::tls::local_client_ca_files(&option.options).cloned());
            }
        }
        files
    }

    /// A compiled `headers` middleware. HTTPS endpoints send HSTS and key pins unconditionally.
    pub(super) fn header_layer(
        &self,
        hdrs: &TraefikHeadersMiddleware,
        proto: Option<ListenerProtocol>,
        mw_ref: &str,
    ) -> Compiled<Arc<HeaderLayer>> {
        let on_https = proto == Some(ListenerProtocol::Https);
        let memo = if on_https {
            &self.https_header_layers
        } else {
            &self.http_header_layers
        };
        memo.compile(hdrs, || compile_header_layer(hdrs, on_https, mw_ref))
    }

    /// Combine layers obtained from [`Self::header_layer`], once per distinct sequence.
    pub(super) fn merged_headers(
        &self,
        layers: &[Arc<HeaderLayer>],
    ) -> Compiled<Arc<MergedHeaders>> {
        let key = layers.iter().map(Arc::as_ptr).collect();
        self.merged_headers
            .borrow_mut()
            .entry(key)
            .or_insert_with(|| merge_header_layers(layers).map_err(Arc::from))
            .clone()
    }

    /// Upstream TLS settings with their certificates loaded.
    pub(super) fn upstream_tls(
        &self,
        tls: &BackendTlsConfig,
    ) -> Result<Arc<ParsedUpstreamTls>, String> {
        if let Some(parsed) = self.upstream_tls.borrow().get(tls) {
            return parsed.clone().map_err(|e| e.to_string());
        }
        let parsed = ParsedUpstreamTls::parse(tls)
            .map(Arc::new)
            .map_err(|e| Arc::from(clip(&format!("failed to build TLS client: {e}"), 512)));
        self.upstream_tls
            .borrow_mut()
            .insert(tls.clone(), parsed.clone());
        parsed.map_err(|e: Arc<str>| e.to_string())
    }

    /// Equality of two values owned by this registry's memos.
    pub(super) fn same<T: PartialEq + ?Sized>(&self, a: &Arc<T>, b: &Arc<T>) -> bool {
        self.equal.borrow_mut().eq(a, b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::util::captured_logs;
    use crate::proxy::l4::tcp::enforce_tcp_middlewares;
    use crate::tls::PerHostTlsEntry;
    use serde_json::{json, Value};

    fn opts() -> TranslatorOptions {
        TranslatorOptions {
            server: ServerConfig::default(),
            http_entrypoint: "web".into(),
            https_entrypoint: "websecure".into(),
            web_middlewares: Vec::new(),
            websecure_middlewares: Vec::new(),
            api_base_url: "http://pangolin:3001/api/v1".into(),
            insecure_skip_verify: false,
            trust_ips: vec![],
            disable_default_cf_ips: false,
            allow_raw_resources: true,
            tcp_entrypoints: Default::default(),
            udp_entrypoints: Default::default(),
            default_rule_syntax: Default::default(),
        }
    }

    fn translate_with(file: Value, http: Value, opts: &TranslatorOptions) -> TranslatedPangolin {
        translate_pangolin_configs(
            &serde_json::from_value(file).unwrap(),
            &serde_json::from_value(http).unwrap(),
            opts,
        )
    }

    fn translate(http: Value) -> TranslatedPangolin {
        translate_with(json!({}), http, &opts())
    }

    fn self_signed_pem(host: &str) -> String {
        rcgen::generate_simple_self_signed(vec![host.to_string()])
            .unwrap()
            .cert
            .pem()
    }

    fn tcp_router(entry_points: Value, options: &str) -> Value {
        json!({
            "rule": "HostSNI(`db.example.com`)",
            "service": "db",
            "entryPoints": entry_points,
            "tls": { "options": options }
        })
    }

    #[test]
    fn tls_options_are_translated_once_and_shared_by_tcp_routes_and_hosts() {
        let host_router = |host: &str| {
            json!({
                "rule": format!("Host(`{host}`)"),
                "service": "app",
                "entryPoints": ["websecure"],
                "tls": { "options": "mtls" }
            })
        };
        let out = translate(json!({
            "tls": { "options": { "mtls": {
                "alpnProtocols": ["h2"],
                "clientAuth": {
                    "clientAuthType": "RequireAndVerifyClientCert",
                    "caFiles": [self_signed_pem("ca.example.com")]
                }
            } } },
            "http": {
                "routers": { "a": host_router("a.example.com"), "b": host_router("b.example.com") },
                "services": { "app": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:1" }] } } }
            },
            "tcp": {
                "routers": {
                    "a": tcp_router(json!(["tcp-7001"]), "mtls"),
                    "b": tcp_router(json!(["tcp-7002"]), "mtls@http")
                },
                "services": { "db": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:5432" }] } } }
            }
        }));

        let route = |port: u16| &out.l4_state.tcp_ports[&port].routes[0];
        let (a, b) = (route(7001), route(7002));
        assert!(Arc::ptr_eq(
            a.tls_options.as_ref().unwrap(),
            b.tls_options.as_ref().unwrap()
        ));
        let (
            TcpRouteTlsAuth::ClientAuth {
                ca_entries: a_cas,
                verifier: a_verifier,
                require: true,
            },
            TcpRouteTlsAuth::ClientAuth {
                ca_entries: b_cas,
                verifier: b_verifier,
                require: true,
            },
        ) = (&a.tls_auth, &b.tls_auth)
        else {
            panic!("both routes must require client certificates");
        };
        assert!(Arc::ptr_eq(a_cas, b_cas) && Arc::ptr_eq(a_verifier, b_verifier));

        assert_eq!(out.host_tls_entries.len(), 2);
        for (entry, (_, cas, required)) in out.host_tls_entries.iter().zip(&out.mtls_hosts) {
            assert!(Arc::ptr_eq(&entry.options, a.tls_options.as_ref().unwrap()));
            assert!(Arc::ptr_eq(cas, a_cas) && *required);
        }
    }

    #[test]
    fn same_option_name_in_both_providers_is_not_mixed_up() {
        let option = |min: &str| json!({ "options": { "strict": { "minVersion": min } } });
        let tcp = |port: &str, opt: &str| {
            json!({
                "routers": { "r": tcp_router(json!([port]), opt) },
                "services": { "db": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
            })
        };
        let mut http = json!({ "tls": option("VersionTLS12"), "tcp": tcp("tcp-7002", "strict") });
        http["tcp"]["routers"]["via-file"] = tcp_router(json!(["tcp-7003"]), "strict@file");
        let out = translate_with(
            json!({ "tls": option("VersionTLS13"), "tcp": tcp("tcp-7001", "strict") }),
            http,
            &opts(),
        );
        let min_tls13 = |port: u16| {
            out.l4_state.tcp_ports[&port].routes[0]
                .tls_options
                .as_ref()
                .unwrap()
                .min_tls13
        };
        assert!(min_tls13(7001));
        assert!(!min_tls13(7002));
        assert!(min_tls13(7003));
    }

    #[test]
    fn contradictory_tls_options_on_one_host_still_fail_closed() {
        let router = |opt: &str| {
            json!({
                "rule": "Host(`a.example.com`)",
                "service": "app",
                "entryPoints": ["websecure"],
                "tls": { "options": opt }
            })
        };
        let out = translate(json!({
            "tls": { "options": {
                "one": { "minVersion": "VersionTLS13" },
                "two": { "sniStrict": true }
            } },
            "http": {
                "routers": { "a": router("one"), "b": router("two"), "c": router("one") },
                "services": { "app": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:1" }] } } }
            }
        }));
        let [entry] = &out.host_tls_entries[..] else {
            panic!("one host expected");
        };
        assert!(entry.options.fail_closed);
        assert_eq!(entry.options.default_client_auth, Some((vec![], true)));
    }

    #[test]
    fn invalid_tls_options_are_logged_once_and_shortened() {
        let long = "x".repeat(10_000);
        let names: Vec<String> = (0..1000).map(|i| format!("{long}{i}")).collect();
        let routers: serde_json::Map<String, Value> = (0..50)
            .map(|i| {
                (
                    format!("r{i}"),
                    tcp_router(json!([format!("tcp-{}", 7000 + i)]), "bad"),
                )
            })
            .collect();
        let http = json!({
            "tls": { "options": { "bad": {
                "minVersion": long,
                "maxVersion": long,
                "cipherSuites": names,
                "curvePreferences": names,
                "clientAuth": { "clientAuthType": long }
            } } },
            "tcp": {
                "routers": routers,
                "services": { "db": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
            }
        });
        let logs = captured_logs(|| {
            let out = translate(http);
            assert_eq!(out.l4_state.tcp_ports.len(), 50);
            for set in out.l4_state.tcp_ports.values() {
                assert!(matches!(
                    set.routes[0].tls_auth,
                    TcpRouteTlsAuth::FailClosed
                ));
            }
        });
        assert!(logs.contains("no supported suites"), "{logs}");
        assert!(logs.contains("no supported groups"));
        assert!(logs.contains("unrecognized mTLS clientAuthType"));
        assert!(logs.len() < 16 * 1024, "logged {} bytes", logs.len());
    }

    #[test]
    fn repeated_entry_points_bind_a_tcp_router_once() {
        let mut opts = opts();
        opts.tcp_entrypoints.insert("db".into(), 7001);
        let mut entry_points = vec!["tcp-7001"; 1000];
        entry_points.extend(["db", "tcp-7002"]);
        let plain = |entry_points: Value, tls: Value| {
            json!({
                "rule": "HostSNI(`db.example.com`)",
                "service": "db",
                "entryPoints": entry_points,
                "tls": tls
            })
        };
        let out = translate_with(
            json!({}),
            json!({ "tcp": {
                "routers": {
                    "plain": plain(json!(entry_points), Value::Null),
                    "pass": plain(json!(vec!["websecure"; 1000]), json!({ "passthrough": true })),
                    "ignored": plain(json!(vec!["websecure"; 1000]), Value::Null)
                },
                "services": { "db": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
            } }),
            &opts,
        );
        let routes = |port: u16| &out.l4_state.tcp_ports[&port].routes;
        assert_eq!(routes(7001).len(), 1);
        assert_eq!(routes(7001)[0].entrypoint, "tcp-7001");
        assert_eq!(routes(7002).len(), 1);
        assert_eq!(out.https_tcp_passthrough.len(), 1);
        assert_eq!(
            out.api_snapshot.tcp_routers["ignored@http"].error.len(),
            1,
            "one error per router, not per repeated entry point"
        );
    }

    #[test]
    fn repeated_entry_points_report_and_bind_a_udp_router_once() {
        let mut opts = opts();
        opts.udp_entrypoints.insert("wg".into(), 7001);
        let udp = |entry_points: Value| {
            json!({ "udp": {
                "routers": { "r": { "service": "s", "entryPoints": entry_points } },
                "services": { "s": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
            } })
        };
        let mut repeated = vec!["udp-7001"; 1000];
        repeated.push("wg");
        let out = translate_with(json!({}), udp(json!(repeated)), &opts);
        assert_eq!(
            out.l4_state.udp_ports[&7001].entrypoint.as_deref(),
            Some("wg"),
            "the last name keeps labelling the port"
        );

        let logs = captured_logs(|| {
            let out = translate_with(udp(json!(["udp-7001"])), udp(json!(repeated)), &opts);
            assert_eq!(
                out.l4_state.udp_ports[&7001].router_name.as_deref(),
                Some("r@file")
            );
            assert_eq!(out.api_snapshot.udp_routers["r@http"].error.len(), 1);
        });
        assert_eq!(logs.matches("overwrite @file UDP port").count(), 1);
    }

    #[test]
    fn unresolvable_entry_points_log_one_line_per_router() {
        let names: Vec<String> = (0..1000).map(|i| format!("nope{i}")).collect();
        let service =
            json!({ "s": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } });
        let logs = captured_logs(|| {
            translate(json!({
                "tcp": {
                    "routers": { "t": { "rule": "HostSNI(`*`)", "service": "s", "entryPoints": names } },
                    "services": service
                },
                "udp": {
                    "routers": { "u": { "service": "s", "entryPoints": names } },
                    "services": service
                }
            }));
        });
        assert_eq!(logs.matches("ignoring entry points").count(), 2, "{logs}");
        assert_eq!(logs.matches("count=1000").count(), 2);
        assert!(logs.len() < 4096);
    }

    #[test]
    fn tcp_allow_lists_are_shared_between_routers_and_fail_closed_when_invalid() {
        let router = |port: u16, mws: Value| {
            json!({
                "rule": "HostSNI(`*`)",
                "service": "db",
                "entryPoints": [format!("tcp-{port}")],
                "middlewares": mws
            })
        };
        let long = "x".repeat(100_000);
        let mut out = None;
        let logs = captured_logs(|| {
            out = Some(translate(json!({ "tcp": {
                "middlewares": {
                    "allow": { "ipAllowList": { "sourceRange": ["10.0.0.0/8", "::ffff:192.0.2.1"] } },
                    "limit": { "inFlightConn": { "amount": 3 } },
                    "bad": { "ipAllowList": { "sourceRange": [long] } },
                    "odd": { long: {} }
                },
                "routers": {
                    "a": router(7001, json!(["allow", "allow@http", "limit"])),
                    "b": router(7002, json!(["allow", "limit"])),
                    "c": router(7003, json!([["bad"; 100], ["gone"; 100]].concat())),
                    "d": router(7004, json!(vec!["odd"; 100])),
                    "e": router(7005, json!((0..20).map(|i| format!("gone{i}")).collect::<Vec<_>>()))
                },
                "services": { "db": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
            } })));
        });
        let out = out.unwrap();
        let mws = |port: u16| &out.l4_state.tcp_ports[&port].routes[0].middlewares;
        let nets = |mw: &CompiledTcpMiddleware| match mw {
            CompiledTcpMiddleware::IpAllowList(nets) => Arc::clone(nets),
            other => panic!("unexpected {other:?}"),
        };
        let first = nets(&mws(7001)[0]);
        let expected = ["10.0.0.0/8", "192.0.2.1/32"].map(|net| net.parse::<IpNet>().unwrap());
        assert_eq!(*first, expected.into_iter().collect());
        assert!(Arc::ptr_eq(&first, &nets(&mws(7002)[0])));
        assert_eq!(mws(7001).len(), 2, "a repeated list is checked once");
        assert!(matches!(
            (&mws(7001)[1], &mws(7002)[1]),
            (CompiledTcpMiddleware::InFlightConn(a), CompiledTcpMiddleware::InFlightConn(b))
                if Arc::ptr_eq(a, b)
        ));
        for port in [7003, 7004, 7005] {
            assert!(mws(port)
                .iter()
                .all(|m| *m == CompiledTcpMiddleware::RejectAll));
        }
        let logged = |middleware: &str, kind: &str| {
            let fields = format!("middleware={middleware} kind=\"{kind}\"");
            logs.matches(&fields).count()
        };
        assert_eq!(logged("bad", "ipAllowList"), 1, "{logs}");
        assert_eq!(logged("gone", "middleware"), 1, "{logs}");
        assert_eq!(logged("odd", "middleware"), 1, "{logs}");
        assert_eq!(logs.matches("invalid TCP middleware").count(), 3 + 8);
        assert_eq!(logs.matches("not_shown=12").count(), 1);
        assert!(logs.len() < 8192);
    }

    #[test]
    fn tcp_middleware_lists_are_limited_and_shared_by_all_ports() {
        let router = |ports: std::ops::Range<u16>, count: usize| {
            json!({
                "rule": "HostSNI(`*`)",
                "service": "db",
                "entryPoints": ports.map(|p| format!("tcp-{p}")).collect::<Vec<_>>(),
                "middlewares": vec!["both"; count]
            })
        };
        let out = translate(json!({ "tcp": {
            "middlewares": { "both": {
                "ipAllowList": { "sourceRange": ["127.0.0.1"] },
                "ipWhiteList": { "sourceRange": ["127.0.0.0/8"] },
                "inFlightConn": { "amount": 2000 }
            } },
            "routers": { "max": router(7001..7011, 1024), "over": router(7011..7021, 1025) },
            "services": { "db": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
        } }));
        let mws = |port: u16| &out.l4_state.tcp_ports[&port].routes[0].middlewares;
        let is_limit =
            |m: &&CompiledTcpMiddleware| matches!(m, CompiledTcpMiddleware::InFlightConn(_));
        assert_eq!(
            mws(7001).iter().filter(is_limit).count(),
            1024,
            "each use counts"
        );
        assert_eq!(mws(7001).len(), 1024 + 2, "each allow list is checked once");
        assert!(Arc::ptr_eq(mws(7001), mws(7010)));
        assert!(out.api_snapshot.tcp_routers["max@http"].error.is_empty());
        for port in 7011..7021 {
            assert_eq!(**mws(port), [CompiledTcpMiddleware::RejectAll]);
        }
        assert_eq!(out.api_snapshot.tcp_routers["over@http"].error.len(), 1);
    }

    #[test]
    fn in_flight_counts_belong_to_a_middleware_and_what_it_counts() {
        let kept = KeptState::default();
        let limiters = |header: &str, name: &str, amount: usize| {
            let cfg = serde_json::from_value(json!({
                "http": {
                    "middlewares": { name: { "inFlightReq": {
                        "amount": amount, "sourceCriterion": { "requestHeaderName": header }
                    } } },
                    "routers": { "r": {
                        "rule": "Host(`a.example.com`)", "service": "s", "middlewares": [name]
                    } },
                    "services": { "s": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:1" }] } } }
                },
                "tcp": {
                    "middlewares": { name: { "inFlightConn": { "amount": amount } } },
                    "routers": { "r": {
                        "rule": "HostSNI(`*`)", "service": "s", "middlewares": [name],
                        "entryPoints": ["tcp-7001"]
                    } },
                    "services": { "s": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
                }
            }))
            .unwrap();
            let empty = TraefikDynamicConfig::default();
            let opts = opts();
            let out = translate_pangolin_configs_with_state(&empty, &cfg, &opts, None, None, &kept);
            let http = out.pangolin_extras.iter().flatten();
            let http = http.flat_map(|extras| extras.in_flight_reqs.first().cloned());
            let http = http.last().unwrap();
            let tcp = out.l4_state.tcp_ports[&7001].routes[0].middlewares[0].clone();
            (http, tcp)
        };
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let headers = http::HeaderMap::new();
        let http = |l: &CompiledInFlightReq| l.try_acquire(ip, ip, false, &headers, None);
        let tcp = |l: &CompiledTcpMiddleware| enforce_tcp_middlewares(std::slice::from_ref(l), ip);

        let live = limiters("x-a", "limit", 1);
        let held = (http(&live.0).unwrap(), tcp(&live.1).unwrap());
        let other = limiters("x-a", "other", 1);
        assert!(http(&other.0).is_some() && tcp(&other.1).is_some());
        assert!(
            live.1 != other.1,
            "the route has to take over the other limiter"
        );
        // Another key is counted anew, and this configuration is given up again.
        assert!(http(&limiters("x-b", "limit", 1).0).is_some());
        let next = limiters("x-a", "limit", 2);
        let second = (http(&next.0).unwrap(), tcp(&next.1).unwrap());
        assert!(http(&next.0).is_none() && tcp(&next.1).is_none());
        assert_eq!(limiters("x-a", "limit", 2).1, next.1);

        // The middleware is removed and comes back while something is still open.
        drop((live, next, second));
        let back = limiters("x-a", "limit", 1);
        assert!(http(&back.0).is_none() && tcp(&back.1).is_none());
        drop(held);
        assert!(http(&back.0).is_some() && tcp(&back.1).is_some());

        drop((back, other));
        limiters("x-a", "last", 1);
        kept.retain_for(&TraefikDynamicConfig::default());
        assert!(kept.http_in_flight.0.lock().is_empty());
        assert!(kept.tcp_in_flight.0.lock().is_empty());
    }

    #[test]
    fn in_flight_counts_of_both_providers_are_separate() {
        let config = |port: u16| {
            json!({
                "http": {
                    "middlewares": { "limit": { "inFlightReq": { "amount": 1 } } },
                    "routers": { "r": {
                        "rule": format!("Host(`h{port}.example.com`)"), "service": "s",
                        "middlewares": ["limit"]
                    } },
                    "services": { "s": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:1" }] } } }
                },
                "tcp": {
                    "middlewares": { "limit": { "inFlightConn": { "amount": 1 } } },
                    "routers": { "r": {
                        "rule": "HostSNI(`*`)", "service": "s", "middlewares": ["limit"],
                        "entryPoints": [format!("tcp-{port}")]
                    } },
                    "services": { "s": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
                }
            })
        };
        let out = translate_with(config(7001), config(7002), &opts());
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let tcp = |port: u16| {
            let middlewares = &out.l4_state.tcp_ports[&port].routes[0].middlewares;
            enforce_tcp_middlewares(middlewares, ip)
        };
        let _held = tcp(7001).unwrap();
        assert!(tcp(7001).is_none() && tcp(7002).is_some());
        let mut http: Vec<_> = out
            .pangolin_extras
            .iter()
            .flatten()
            .map(|extras| &extras.in_flight_reqs[0])
            .collect();
        http.dedup_by(|a, b| Arc::ptr_eq(a, b));
        assert_eq!(http.len(), 2);
        let headers = http::HeaderMap::new();
        let held = http
            .iter()
            .map(|l| l.try_acquire(ip, ip, false, &headers, None));
        assert!(held.collect::<Vec<_>>().iter().all(Option::is_some));
    }

    #[test]
    fn l4_servers_rules_and_weights_are_shared_by_routers_and_ports() {
        let services = json!({
            "one": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } },
            "two": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:2" }] } },
            "both": { "weighted": { "services": [
                { "name": "one", "weight": 3 }, { "name": "two" }
            ] } }
        });
        let router = |ports: [&str; 2], service: &str| json!({ "rule": "HostSNI(`a.example.com`)", "service": service, "entryPoints": ports });
        let cfg = json!({
            "tcp": {
                "routers": {
                    "a": router(["tcp-7001", "tcp-7002"], "both"),
                    "b": router(["tcp-7003", "tcp-7004"], "both"),
                    "c": router(["tcp-7005", "tcp-7006"], "one")
                },
                "services": services
            },
            "udp": {
                "routers": {
                    "a": router(["udp-7001", "udp-7002"], "both"),
                    "b": router(["udp-7003", "udp-7004"], "both")
                },
                "services": services
            }
        });
        let out = translate(cfg.clone());
        let tcp = |port: u16| &out.l4_state.tcp_ports[&port].routes[0];
        let udp = |port: u16| &out.l4_state.udp_ports[&port];
        fn same<T: ?Sized>(a: &Option<Arc<T>>, b: &Option<Arc<T>>) -> bool {
            Arc::ptr_eq(a.as_ref().unwrap(), b.as_ref().unwrap())
        }
        assert_eq!(*tcp(7001).servers, ["127.0.0.1:1", "127.0.0.1:2"]);
        for port in 7002..7005 {
            assert!(Arc::ptr_eq(&tcp(7001).servers, &tcp(port).servers));
            assert!(same(&tcp(7001).weights, &tcp(port).weights));
            assert!(Arc::ptr_eq(&udp(7001).servers, &udp(port).servers));
            assert!(same(&udp(7001).weights, &udp(port).weights));
        }
        assert!(Arc::ptr_eq(&tcp(7001).rule, &tcp(7002).rule));
        assert!(Arc::ptr_eq(&tcp(7005).servers, &tcp(7006).servers));
        assert_eq!(*tcp(7005).servers, ["127.0.0.1:1"]);
        assert!(out.l4_state == translate(cfg).l4_state);
    }

    #[test]
    fn sharing_l4_services_does_not_lift_the_limit_for_later_routers() {
        // One reference to `wide` fits into a router's budget, two do not.
        let wide = vec![json!({ "address": "127.0.0.1:1" }); 30_000];
        let router = |port: u16| {
            json!({
                "rule": "HostSNI(`*`)", "service": "twice", "entryPoints": [format!("tcp-{port}")]
            })
        };
        let out = translate(json!({ "tcp": {
            "routers": { "a": router(7001), "b": router(7002), "c": router(7003) },
            "services": {
                "wide": { "loadBalancer": { "servers": wide } },
                "twice": { "weighted": { "services": [{ "name": "wide" }, { "name": "wide" }] } }
            }
        } }));
        assert!(out.l4_state.tcp_ports.is_empty());
        for name in ["a@http", "b@http", "c@http"] {
            let errors = &out.api_snapshot.tcp_routers[name].error;
            assert!(errors[0].contains("too much configuration"), "{errors:?}");
        }
    }

    fn http_routers(middlewares: &[&str], names: &[&str]) -> Value {
        names
            .iter()
            .map(|name| {
                let router = json!({
                    "rule": format!("Host(`{name}.example.com`)"),
                    "service": "app",
                    "entryPoints": ["web"],
                    "middlewares": middlewares
                });
                (name.to_string(), router)
            })
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    fn app_service() -> Value {
        json!({ "app": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:1" }] } } })
    }

    fn compile_gateway(tr: TranslatedPangolin) -> crate::proxy::l7::GatewayState {
        crate::proxy::l7::GatewayState::from_pangolin(
            &tr.gateway_config,
            tr.pangolin_extras,
            tr.route_specs,
            None,
            None,
            None,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn http_middlewares_are_shared_but_per_router_state_is_not() {
        let names = [
            "ip", "basic", "digest", "forward", "errors", "redirect", "path", "headers", "limit",
            "compress", "breaker", "inflight", "secure", "grpcweb",
        ];
        let tr = translate(json!({ "http": {
            "middlewares": {
                "ip": { "ipAllowList": { "sourceRange": ["127.0.0.0/8"] } },
                "basic": { "basicAuth": { "users": ["u:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="] } },
                "digest": { "digestAuth": { "users": ["u:r:0123456789abcdef0123456789abcdef"] } },
                "forward": { "forwardAuth": { "address": "http://127.0.0.1:1/" } },
                "errors": { "errors": { "status": ["500"], "service": "app", "query": "/e" } },
                "redirect": { "redirectRegex": { "regex": "^nope$", "replacement": "x" } },
                "path": { "stripPrefixRegex": { "regex": ["/v[0-9]+"] } },
                "headers": { "headers": {
                    "customRequestHeaders": { "X-Req": "1", "X-Drop": "" },
                    "customResponseHeaders": { "X-Resp": "1", "Server": "" },
                    "accessControlAllowOriginList": ["https://a.example.com"]
                } },
                "limit": { "rateLimit": {
                    "average": 10,
                    "sourceCriterion": { "ipStrategy": { "excludedIPs": ["10.0.0.0/8"] } }
                } },
                "compress": { "compress": { "excludedContentTypes": ["text/csv"] } },
                "breaker": { "circuitBreaker": { "expression": "NetworkErrorRatio() > 0.5" } },
                "inflight": { "inFlightReq": { "amount": 2 } },
                "secure": { "headers": { "allowedHosts": ["a.example.com"] } },
                "grpcweb": { "grpcWeb": { "allowOrigins": ["https://a.example.com"] } }
            },
            "routers": http_routers(&names, &["a", "b"]),
            "services": app_service()
        } }));
        assert!(tr.gateway_config.endpoints[0].static_status.is_none());
        let state = compile_gateway(tr);
        let [a, b] = &state.config.endpoints[..] else {
            panic!("two endpoints expected");
        };
        let (pa, pb) = (a.pangolin.as_ref().unwrap(), b.pangolin.as_ref().unwrap());

        assert!(Arc::ptr_eq(&pa.ip_allow_lists[0], &pb.ip_allow_lists[0]));
        assert!(Arc::ptr_eq(&pa.basic_auths[0], &pb.basic_auths[0]));
        assert!(Arc::ptr_eq(
            &pa.redirect_regexes[0],
            &pb.redirect_regexes[0]
        ));
        assert!(Arc::ptr_eq(&pa.path_ops[0], &pb.path_ops[0]));
        assert!(Arc::ptr_eq(&pa.secure_headers[0], &pb.secure_headers[0]));
        assert!(Arc::ptr_eq(
            pa.grpc_web_cors.as_ref().unwrap(),
            pb.grpc_web_cors.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            a.cors.as_ref().unwrap(),
            b.cors.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &a.compression.as_ref().unwrap().excluded_content_types,
            &b.compression.as_ref().unwrap().excluded_content_types
        ));
        assert!(Arc::ptr_eq(
            &a.set_response_headers,
            &b.set_response_headers
        ));
        assert!(Arc::ptr_eq(
            &a.remove_response_headers,
            &b.remove_response_headers
        ));
        assert!(Arc::ptr_eq(
            &a.backends[0].extra_headers,
            &b.backends[0].extra_headers
        ));
        assert!(Arc::ptr_eq(
            &a.backends[0].remove_request_headers,
            &b.backends[0].remove_request_headers
        ));
        let excluded = |p: &CompiledPangolinEndpoint| match &p.rate_limit_ip_strategy {
            Some(CompiledIpStrategy::ExcludedIps(nets)) => Arc::clone(nets),
            other => panic!("unexpected {other:?}"),
        };
        assert!(Arc::ptr_eq(&excluded(pa), &excluded(pb)));
        assert!(
            Arc::ptr_eq(&pa.in_flight_reqs[0], &pb.in_flight_reqs[0]),
            "inFlightReq counts all routers together"
        );
        assert_eq!(&*a.set_response_headers, [("x-resp", "1")].map(header));
        assert_eq!(&*a.backends[0].extra_headers, [("x-req", "1")].map(header));

        assert!(!Arc::ptr_eq(&pa.digest_auths[0], &pb.digest_auths[0]));
        assert!(!Arc::ptr_eq(&pa.forward_auths[0], &pb.forward_auths[0]));
        assert!(!Arc::ptr_eq(&pa.errors[0], &pb.errors[0]));
        assert!(!Arc::ptr_eq(
            a.backends[0].circuit_breaker.as_ref().unwrap(),
            b.backends[0].circuit_breaker.as_ref().unwrap()
        ));
        let limiter = |ep: &crate::config::compiled::CompiledEndpoint| match &ep.rate_limit {
            Some(crate::middleware::rate_limit::EffectiveRateLimiter::Local(l)) => Arc::clone(l),
            _ => panic!("local limiter expected"),
        };
        assert!(!Arc::ptr_eq(&limiter(a), &limiter(b)));
    }

    #[tokio::test]
    async fn redis_and_local_rate_limits_stay_separate_per_router() {
        use crate::middleware::rate_limit::EffectiveRateLimiter;
        let redis = json!({ "endpoints": ["127.0.0.1:1"] });
        let mut routers = http_routers(&["redis"], &["a", "b"]);
        routers["c"] = http_routers(&["local"], &["c"])["c"].clone();
        let state = compile_gateway(translate(json!({ "http": {
            "middlewares": {
                "redis": { "rateLimit": { "average": 10, "redis": redis } },
                "local": { "rateLimit": { "average": 10 } }
            },
            "routers": routers,
            "services": app_service()
        } })));
        let limits: Vec<_> = state
            .config
            .endpoints
            .iter()
            .map(|e| &e.rate_limit)
            .collect();
        let [Some(EffectiveRateLimiter::Cluster(a)), Some(EffectiveRateLimiter::Cluster(b)), Some(EffectiveRateLimiter::Local(_))] =
            limits[..]
        else {
            panic!("only the middleware with redis settings uses Redis");
        };
        assert!(!Arc::ptr_eq(a, b) && !Arc::ptr_eq(a.local(), b.local()));
    }

    #[test]
    fn compress_without_a_usable_encoding_disables_compression() {
        let compressed = |encodings: Value| {
            let mut tr = translate(json!({ "http": {
                "middlewares": { "c": { "compress": { "encodings": encodings } } },
                "routers": http_routers(&["c"], &["r"]),
                "services": app_service()
            } }));
            tr.gateway_config.server.compression = Some(CompressionConfig {
                enabled: true,
                ..Default::default()
            });
            compile_gateway(tr).config.endpoints[0]
                .compression
                .is_some()
        };
        assert!(compressed(json!(["zstd", "gzip"])));
        assert!(!compressed(json!(["zstd"])), "the default does not apply");
    }

    #[test]
    fn repeated_middlewares_run_once_per_request_unless_each_use_matters() {
        let tr = translate(json!({ "http": {
            "middlewares": {
                "all": {
                    "ipAllowList": { "sourceRange": ["127.0.0.0/8"] },
                    "ipWhiteList": { "sourceRange": ["127.0.0.0/16"] },
                    "redirectRegex": { "regex": "^nope$", "replacement": "x" },
                    "errors": { "status": ["500"], "service": "app", "query": "/e" },
                    "basicAuth": { "users": ["u:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="] },
                    "headers": { "allowedHosts": ["r.example.com"] },
                    "addPrefix": { "prefix": "/a" },
                    "digestAuth": { "users": ["u:r:0123456789abcdef0123456789abcdef"] },
                    "forwardAuth": { "address": "http://127.0.0.1:1/" }
                },
                "chain": { "chain": { "middlewares": ["all", "all@http"] } }
            },
            "routers": http_routers(&["all", "chain", "all", "chain"], &["r"]),
            "services": app_service()
        } }));
        assert_eq!(tr.gateway_config.endpoints[0].static_status, None);
        let pg = tr.pangolin_extras[0].as_ref().unwrap();
        assert_eq!(pg.ip_allow_lists.len(), 2, "two different lists");
        assert_eq!(pg.redirect_regexes.len(), 1);
        assert_eq!(pg.errors.len(), 1);
        assert_eq!(pg.basic_auths.len(), 1);
        assert_eq!(pg.secure_headers.len(), 1);

        assert_eq!(pg.path_ops.len(), 6, "each use adds the prefix");
        assert_eq!(pg.digest_auths.len(), 6);
        assert_eq!(pg.forward_auths.len(), 6);
    }

    #[test]
    fn repeated_basic_auth_is_kept_after_the_authorization_header_changes() {
        let basic = |extra: Value| {
            let mut settings = json!({ "users": ["u:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="] });
            settings
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!({ "basicAuth": settings })
        };
        let count = |refs: &[&str]| {
            let tr = translate(json!({ "http": {
                "middlewares": {
                    "keep": basic(json!({ "headerField": "X-User" })),
                    "remove": basic(json!({ "removeHeader": true })),
                    "replace": basic(json!({ "headerField": "Authorization" }))
                },
                "routers": http_routers(refs, &["r"]),
                "services": app_service()
            } }));
            tr.pangolin_extras[0].as_ref().unwrap().basic_auths.len()
        };
        assert_eq!(count(&["keep", "keep", "keep"]), 1);
        assert_eq!(count(&["keep", "keep", "remove"]), 2);
        assert_eq!(
            count(&["keep", "remove", "keep"]),
            3,
            "the last use answers 401"
        );
        assert_eq!(count(&["keep", "remove", "keep", "keep"]), 3);
        assert_eq!(count(&["remove", "remove"]), 2);
        assert_eq!(count(&["replace", "replace"]), 2);
    }

    #[test]
    fn list_entries_that_every_use_walks_are_limited_per_router() {
        let names = |prefix: &str, count: usize| -> Vec<String> {
            (0..count).map(|i| format!("{prefix}{i}")).collect()
        };
        let auth = |list: &str, count: usize| {
            let mut settings = json!({ "address": "http://127.0.0.1:1/" });
            settings[list] = json!(names("x-", count));
            json!({ "forwardAuth": settings })
        };
        let status = |refs: &[&str]| {
            let tr = translate(json!({ "http": {
                "middlewares": {
                    "strip": { "stripPrefix": { "prefixes": names("/p", 512) } },
                    "regex": { "stripPrefixRegex": { "regex": names("/r", 512) } },
                    "both": {
                        "stripPrefix": { "prefixes": names("/p", 512) },
                        "stripPrefixRegex": { "regex": names("/r", 513) }
                    },
                    "one": { "stripPrefix": { "prefixes": ["/one"] } },
                    "add": { "addPrefix": { "prefix": "/a" } },
                    // Rejected for its length, before the invalid patterns are compiled.
                    "huge": { "stripPrefixRegex": { "regex": vec!["("; 1025] } },
                    "chain": { "chain": { "middlewares": ["one", "one"] } },
                    "response": auth("authResponseHeaders", 512),
                    "request": auth("authRequestHeaders", 512),
                    "cookies": auth("addAuthCookiesToResponse", 1),
                    "plain": auth("authResponseHeaders", 0)
                },
                "routers": http_routers(refs, &["r"]),
                "services": app_service()
            } }));
            tr.gateway_config.endpoints[0].static_status
        };
        assert_eq!(status(&["strip", "add", "regex", "add"]), None);
        assert_eq!(status(&["strip", "strip"]), None);
        assert_eq!(status(&["strip", "regex", "one"]), Some(500));
        assert_eq!(status(&["both"]), Some(500));
        assert_eq!(status(&["one"; 1024]), None);
        assert_eq!(status(&["chain"; 512]), None);
        assert_eq!(
            status(&[&["strip"][..], &["chain"; 257]].concat()),
            Some(500)
        );

        assert_eq!(status(&["response", "request", "plain"]), None);
        assert_eq!(status(&["response", "request", "cookies"]), Some(500));
        assert_eq!(status(&["response"; 3]), Some(500));

        let logs = captured_logs(|| assert_eq!(status(&["huge"; 1000]), Some(500)));
        assert_eq!(logs.matches("invalid middleware;").count(), 1, "{logs}");
        assert!(logs.contains("more than 1024 entries in total"), "{logs}");
    }

    #[test]
    fn repeated_rewrites_cannot_grow_the_path_without_limit() {
        use crate::regex_engine::RegexLimit::OutputTooLong;
        let rewritten = |mw: Value, count: usize| {
            let tr = translate(json!({ "http": {
                "middlewares": { "m": mw },
                "routers": http_routers(&vec!["m"; count], &["r"]),
                "services": app_service()
            } }));
            let pg = tr.pangolin_extras[0].as_ref().unwrap();
            pg.apply_path_ops("/ab").map(|path| path.unwrap().len())
        };
        let double = json!({ "replacePathRegex": { "regex": "^(.*)$", "replacement": "$1$1" } });
        assert_eq!(rewritten(double.clone(), 14), Ok(3 << 14));
        // Without the limit this is 3 * 2^20 bytes, and 1024 uses exhaust the memory.
        assert_eq!(rewritten(double, 20), Err(OutputTooLong));
        let long = json!({ "addPrefix": { "prefix": format!("/{}", "p".repeat(16_000)) } });
        assert_eq!(rewritten(long.clone(), 4), Ok(4 * 16_001 + 3));
        assert_eq!(rewritten(long, 5), Err(OutputTooLong));
    }

    #[test]
    fn overlong_regex_rewrites_are_errors_with_and_without_encoded_slashes() {
        use crate::regex_engine::RegexLimit::OutputTooLong;
        let tr = translate(json!({ "http": {
            "middlewares": { "m": { "replacePathRegex": {
                "regex": "_", "replacement": "/private/"
            } } },
            "routers": http_routers(&["m"], &["r"]),
            "services": app_service()
        } }));
        let pg = tr.pangolin_extras[0].as_ref().unwrap();
        for encoded in [false, true] {
            let rewrite = |path: &str| pg.apply_path_ops_with_options(path, encoded);
            assert_eq!(rewrite("/a%2Fb"), Ok(None));
            assert_eq!(rewrite("/a%2F_"), Ok(Some("/a%2F/private/".into())));
            let long = format!("/a%2F{}", "_".repeat(8000));
            assert_eq!(rewrite(&long), Err(OutputTooLong));
        }
    }

    #[test]
    fn the_work_of_all_regexes_of_a_router_is_limited_together() {
        use crate::regex_engine::RegexLimit::TooMuchWork;
        for mw in [
            json!({ "replacePathRegex": { "regex": "(.*)!(.*)", "replacement": "$2" } }),
            json!({ "stripPrefixRegex": { "regex": ["[^!]*!"] } }),
        ] {
            let tr = translate(json!({ "http": {
                "middlewares": { "m": mw },
                "routers": http_routers(&["m"; 200], &["r"]),
                "services": app_service()
            } }));
            let pg = tr.pangolin_extras[0].as_ref().unwrap();
            for encoded in [false, true] {
                let rewrite = |path: &str| pg.apply_path_ops_with_options(path, encoded);
                assert_eq!(rewrite("/a%2Fb/c"), Ok(None));
                let long = format!("/a%2F{}", "a".repeat(60_000));
                assert_eq!(rewrite(&long), Err(TooMuchWork));
            }
        }
    }

    #[test]
    fn the_last_use_of_a_repeated_headers_middleware_decides() {
        let headers = |secs: u32| {
            json!({ "headers": {
                "stsSeconds": secs,
                "sslProxyHeaders": { "X-Forwarded-Proto": "https" },
                "customResponseHeaders": { "X-Resp": secs.to_string() }
            } })
        };
        let tr = translate(json!({ "http": {
            "middlewares": { "one": headers(1), "two": headers(2) },
            "routers": http_routers(&["one", "two", "one"], &["r"]),
            "services": app_service()
        } }));
        let set = &tr.gateway_config.endpoints[0]
            .precompiled
            .headers
            .as_ref()
            .unwrap()
            .set_response;
        assert_eq!(&**set, [("x-resp", "1")].map(header));
        // The headers of later entries replace those of earlier ones.
        let request = http::HeaderMap::from_iter([header(("x-forwarded-proto", "https"))]);
        let sent: Vec<_> = tr.pangolin_extras[0]
            .as_ref()
            .unwrap()
            .secure_headers
            .iter()
            .map(|s| s.ssl_only_headers_for(&request, false, true)[0].1.clone())
            .collect();
        assert_eq!(sent, ["max-age=2", "max-age=1"]);
    }

    #[test]
    fn repeated_headers_middlewares_keep_cors_allowed_hosts_and_removals() {
        let headers = |origin: &str, hosts: [&str; 2], set: &str, remove: &str| {
            json!({ "headers": {
                "accessControlAllowOriginList": [origin],
                "allowedHosts": hosts,
                "customRequestHeaders": { set: "v", remove: "" },
                "customResponseHeaders": { set: "v", remove: "" }
            } })
        };
        let mut routers = http_routers(&["one", "two", "one"], &["a"]);
        routers["b"] = http_routers(&["one"], &["b"])["b"].clone();
        let tr = translate(json!({ "http": {
            "middlewares": {
                "one": headers("https://one.example.com", ["one", "both"], "x-one", "x-two"),
                "two": headers("https://two.example.com", ["two", "both"], "x-two", "x-one")
            },
            "routers": routers,
            "services": app_service()
        } }));
        let [aba, one] = [0, 1].map(|i| &tr.gateway_config.endpoints[i].precompiled);
        assert!(Arc::ptr_eq(
            aba.cors.as_ref().unwrap(),
            one.cors.as_ref().unwrap()
        ));
        for parts in [aba, one] {
            let headers = parts.headers.as_ref().unwrap();
            assert_eq!(&*headers.set_request, [("x-one", "v")].map(header));
            assert_eq!(&*headers.set_response, [("x-one", "v")].map(header));
            assert_eq!(&*headers.remove_request, ["x-two"]);
            assert_eq!(&*headers.remove_response, ["x-two"]);
        }
        let allowed = |host: &str| {
            let checks = &tr.pangolin_extras[0].as_ref().unwrap().secure_headers;
            assert_eq!(checks.len(), 2);
            let request = http::HeaderMap::new();
            checks
                .iter()
                .all(|c| c.host_allowed(Some(host), &request, false))
        };
        assert!(allowed("both"));
        assert!(!allowed("one") && !allowed("two"), "both lists apply");
    }

    #[test]
    fn middlewares_shared_with_the_entry_point_chain_run_once() {
        let mut opts = opts();
        opts.web_middlewares = vec!["common@file".into()];
        let headers = |value: &str| json!({ "customResponseHeaders": { "X-Resp": value } });
        let mut routers = http_routers(&["common", "other", "chain"], &["r"]);
        routers["only"] = http_routers(&["other", "chain"], &["only"])["only"].clone();
        let tr = translate_with(
            json!({ "http": {
                "middlewares": {
                    "common": {
                        "ipAllowList": { "sourceRange": ["127.0.0.0/8"] },
                        "headers": headers("common"),
                        "addPrefix": { "prefix": "/a" }
                    },
                    "other": { "headers": headers("other") },
                    "chain": { "chain": { "middlewares": ["common"] } }
                },
                "routers": routers,
                "services": app_service()
            } }),
            json!({}),
            &opts,
        );
        assert_eq!(tr.gateway_config.endpoints.len(), 2);
        for (ep, pg) in tr.gateway_config.endpoints.iter().zip(&tr.pangolin_extras) {
            assert_eq!(ep.static_status, None);
            let pg = pg.as_ref().unwrap();
            assert_eq!(pg.ip_allow_lists.len(), 1);
            assert_eq!(pg.path_ops.len(), 2, "each use adds the prefix");
            let set = &ep.precompiled.headers.as_ref().unwrap().set_response;
            assert_eq!(&**set, [("x-resp", "common")].map(header));
        }
    }

    fn header(
        (name, value): (&'static str, &'static str),
    ) -> (http::HeaderName, http::HeaderValue) {
        (
            http::HeaderName::from_static(name),
            http::HeaderValue::from_static(value),
        )
    }

    #[test]
    fn header_middlewares_merge_in_order_and_keep_hsts_on_https() {
        let mut routers = http_routers(&["one", "two"], &["both"]);
        routers["both"]["entryPoints"] = json!(["web", "websecure"]);
        routers["reversed"] = http_routers(&["two", "one"], &["r"])["r"].clone();
        let tr = translate(json!({ "http": {
            "middlewares": {
                "one": { "headers": {
                    "stsSeconds": 60,
                    "customRequestHeaders": { "Host": "up.example.com", "X-A": "1", "X-B": "" },
                    "customResponseHeaders": { "X-Resp": "one" }
                } },
                "two": { "headers": {
                    "customRequestHeaders": { "x-a": "", "x-b": "2" },
                    "customResponseHeaders": { "x-resp": "two" }
                } }
            },
            "routers": routers,
            "services": app_service()
        } }));
        let endpoint = |suffix: &str| {
            tr.gateway_config
                .endpoints
                .iter()
                .find(|e| e.path.ends_with(suffix))
                .unwrap()
        };
        let headers = |suffix: &str| endpoint(suffix).precompiled.headers.as_ref().unwrap();
        let hsts = |suffix: &str| {
            headers(suffix)
                .set_response
                .iter()
                .any(|(n, _)| n == "strict-transport-security")
        };
        assert!(hsts("both@http__https"));
        assert!(!hsts("both@http__http") && !hsts("reversed@http"));

        let both = headers("both@http__http");
        assert_eq!(&*both.set_request, [("x-b", "2")].map(header));
        assert_eq!(&*both.remove_request, ["x-a"]);
        assert_eq!(&*both.set_response, [("x-resp", "two")].map(header));
        let reversed = headers("reversed@http");
        assert_eq!(&*reversed.set_request, [("x-a", "1")].map(header));
        assert_eq!(&*reversed.remove_request, ["x-b"]);
        assert_eq!(&*reversed.set_response, [("x-resp", "one")].map(header));
        assert_eq!(
            endpoint("reversed@http").backends[0].host_header.as_deref(),
            Some("up.example.com")
        );
    }

    #[test]
    fn same_middleware_name_in_both_providers_is_not_mixed_up() {
        let part = |status: u16| {
            json!({ "http": {
                "middlewares": { "ip": { "ipAllowList": {
                    "sourceRange": ["192.0.2.0/24"], "rejectStatusCode": status
                } } },
                "routers": http_routers(&["ip"], &["r"]),
                "services": app_service()
            } })
        };
        let tr = translate_with(part(404), part(403), &opts());
        let local = std::net::IpAddr::from([127, 0, 0, 1]);
        let status = |i: usize| {
            tr.pangolin_extras[i].as_ref().unwrap().ip_allow_lists[0]
                .check(local, local, false, &http::HeaderMap::new())
                .unwrap_err()
                .as_u16()
        };
        assert_eq!(tr.route_specs[0].0, "r@file");
        assert_eq!((status(0), status(1)), (404, 403));
    }

    #[test]
    fn invalid_shared_middlewares_log_a_bounded_amount_per_router() {
        let long = "x".repeat(100_000);
        let bad_regex = format!("({long}");
        let middlewares = json!({
            "redirect": { "redirectRegex": { "regex": bad_regex, "replacement": "" } },
            "strip": { "stripPrefixRegex": { "regex": [bad_regex] } },
            "path": { "replacePathRegex": { "regex": bad_regex, "replacement": "" } },
            "breaker": { "circuitBreaker": { "expression": long } },
            "ip": { "ipAllowList": { "sourceRange": [long] } },
            "errors": { "errors": { "status": ["500"], "service": long } },
            "limit": { "rateLimit": { "average": 1, "period": long } },
            "compress": { "compress": { "defaultEncoding": long } },
            "retry": { "retry": { "attempts": 2, "initialInterval": long } },
            "scheme": { "redirectScheme": { "scheme": long } },
            "cors": { "headers": { "accessControlAllowOriginListRegex": [bad_regex] } },
            "inflight": { "inFlightReq": {
                "amount": 1, "sourceCriterion": { "requestHeaderName": format!("{long} ") + "x" }
            } },
            "unknown": { long.as_str(): {} },
            "plugin": { "plugin": { long.as_str(): {} } }
        });
        let names: Vec<String> = middlewares.as_object().unwrap().keys().cloned().collect();
        for name in &names {
            let routers = |count: usize| {
                let names: Vec<String> = (0..count).map(|i| format!("r{i}")).collect();
                let names: Vec<&str> = names.iter().map(String::as_str).collect();
                http_routers(&vec![name.as_str(); 100], &names)
            };
            let logged = |count: usize| {
                let http = json!({ "http": {
                    "middlewares": { name.as_str(): middlewares[name.as_str()] },
                    "routers": routers(count),
                    "services": app_service()
                } });
                captured_logs(|| {
                    let out = translate(http);
                    for ep in &out.gateway_config.endpoints {
                        assert_eq!(ep.static_status, Some(500), "{name} must fail closed");
                    }
                })
                .len()
            };
            let (one, eleven) = (logged(1), logged(11));
            let per_router = (eleven - one) / 10;
            assert!(per_router > 0, "{name}: every router must be reported");
            assert!(
                per_router < 8 * 1024,
                "{name}: {per_router} bytes per router"
            );
        }
    }

    #[test]
    fn invalid_shared_services_log_a_bounded_amount_per_router() {
        let long = "x".repeat(100_000);
        let many: Vec<Value> = (0..200)
            .map(|i| json!({ "name": format!("{long}{i}"), "percent": 10 }))
            .collect();
        let urls: Vec<Value> = (0..200)
            .map(
                |i| json!({ "url": format!("ftp://user:hunter2@{i}/p?key=query-secret&x={long}") }),
            )
            .collect();
        let bad_headers: serde_json::Map<String, Value> = (0..200)
            .map(|i| (format!("bad header {i}{long}"), json!("v")))
            .collect();
        let ok = json!([{ "url": "http://127.0.0.1:1" }]);
        let services = json!({
            "urls": { "loadBalancer": { "servers": urls } },
            "weighted": { "weighted": { "services": many } },
            "mirroring": { "mirroring": { "service": "app", "mirrors": many } },
            "primary": { "mirroring": { "service": long } },
            "failover": { "failover": { "service": long, "fallback": long } },
            "transport": { "loadBalancer": { "servers": ok, "serversTransport": long } },
            "health": { "loadBalancer": {
                "servers": ok,
                "healthCheck": { "path": "/", "interval": long, "headers": bad_headers }
            } },
            "sticky": { "loadBalancer": { "servers": ok, "sticky": { "cookie": {
                "sameSite": long, "path": long, "domain": long
            } } } }
        });
        for name in services.as_object().unwrap().keys() {
            let mut http = json!({
                "services": { name.as_str(): services[name.as_str()] },
                "routers": http_routers(&[], &["r0", "r1", "r2", "r3", "r4"])
            });
            http["services"]["app"] = app_service()["app"].clone();
            for router in http["routers"].as_object_mut().unwrap().values_mut() {
                router["service"] = json!(name);
            }
            let logs = captured_logs(|| {
                translate(json!({ "http": http }));
            });
            assert!(!logs.is_empty(), "{name}");
            assert!(!logs.contains("hunter2") && !logs.contains("query-secret"));
            assert!(logs.len() < 128 * 1024, "{name}: {} bytes", logs.len());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transport_files_are_read_once_per_reload_and_changes_are_picked_up() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("axle_shared_transport_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let write_identity = || {
            let id =
                rcgen::generate_simple_self_signed(vec!["up.example.com".to_string()]).unwrap();
            std::fs::write(path("cert.pem"), id.cert.pem()).unwrap();
            std::fs::write(path("key.pem"), id.signing_key.serialize_pem()).unwrap();
            std::fs::write(path("ca.pem"), id.cert.pem()).unwrap();
            // Every read of a key with loose permissions is logged, which makes reads countable.
            let loose = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(path("key.pem"), loose).unwrap();
        };
        write_identity();

        let names: Vec<String> = (0..20).map(|i| format!("r{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        // Every router has its own `errors` middleware, all served through the same transport.
        let mut routers = http_routers(&[], &names);
        let mut errors = json!({});
        for name in &names {
            routers[*name]["middlewares"] = json!([name]);
            errors[*name] =
                json!({ "errors": { "status": ["500"], "service": "app", "query": "/e" } });
        }
        let file = json!({ "http": {
            "serversTransports": { "mtls": {
                "rootCAs": [path("ca.pem"), self_signed_pem("inline.example.com")],
                "certificates": [{ "certFile": path("cert.pem"), "keyFile": path("key.pem") }]
            } },
            "middlewares": errors,
            "routers": routers,
            "services": { "app": { "loadBalancer": {
                "serversTransport": "mtls",
                "servers": [{ "url": "https://127.0.0.1:1" }]
            } } }
        } });
        let reload = |prev: Option<&crate::proxy::l7::GatewayState>| {
            let tr = translate_with(file.clone(), json!({}), &opts());
            assert_eq!(tr.gateway_config.endpoints.len(), 20);
            crate::proxy::l7::GatewayState::from_pangolin(
                &tr.gateway_config,
                tr.pangolin_extras,
                tr.route_specs,
                prev,
                None,
                None,
            )
            .unwrap()
        };
        let client = |state: &crate::proxy::l7::GatewayState, i: usize| {
            Arc::clone(
                state.config.endpoints[i].backends[0]
                    .client
                    .as_ref()
                    .unwrap(),
            )
        };

        let mut first = None;
        let logs = captured_logs(|| first = Some(reload(None)));
        let first = first.unwrap();
        let reads = logs.matches("overly permissive").count();
        assert!(
            (1..=4).contains(&reads),
            "one read each to validate, for the backend's two clients and for the errors client, got {reads}"
        );
        assert!(Arc::ptr_eq(&client(&first, 0), &client(&first, 19)));

        let unchanged = reload(Some(&first));
        assert!(Arc::ptr_eq(&client(&first, 0), &client(&unchanged, 0)));
        write_identity();
        let changed = reload(Some(&unchanged));
        assert!(!Arc::ptr_eq(&client(&unchanged, 0), &client(&changed, 0)));

        std::fs::remove_file(path("ca.pem")).unwrap();
        let broken = translate_with(file.clone(), json!({}), &opts());
        for ep in &broken.gateway_config.endpoints {
            assert_eq!(ep.static_status, Some(500), "the errors service is broken");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn tcp_transport_files_are_read_once_per_reload_and_changes_are_picked_up() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("axle_shared_tcp_transport_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let write_identity = || {
            let id =
                rcgen::generate_simple_self_signed(vec!["up.example.com".to_string()]).unwrap();
            std::fs::write(path("cert.pem"), id.cert.pem()).unwrap();
            std::fs::write(path("key.pem"), id.signing_key.serialize_pem()).unwrap();
            let loose = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(path("key.pem"), loose).unwrap();
        };
        write_identity();

        let router = |port: u16, service: &str| {
            json!({
                "rule": "HostSNI(`*`)",
                "service": service,
                "entryPoints": [format!("tcp-{port}")]
            })
        };
        let service = |transport: Value| {
            json!({ "loadBalancer": {
                "serversTransport": transport,
                "servers": [{ "address": "127.0.0.1:1", "tls": true }]
            } })
        };
        let mut routers: serde_json::Map<String, Value> = (0..20)
            .map(|i| (format!("r{i}"), router(7000 + i, "mtls")))
            .collect();
        routers.insert("d1".into(), router(7100, "default"));
        routers.insert("d2".into(), router(7101, "default"));
        let file = json!({ "tcp": {
            "serversTransports": { "mtls": { "tls": {
                "rootCAs": [path("cert.pem")],
                "certificates": [{ "certFile": path("cert.pem"), "keyFile": path("key.pem") }]
            } } },
            "routers": routers,
            "services": { "mtls": service(json!("mtls")), "default": service(Value::Null) }
        } });
        let reload = || {
            translate_with(file.clone(), json!({}), &opts())
                .l4_state
                .tcp_ports
        };

        let mut first = None;
        let logs = captured_logs(|| first = Some(reload()));
        let first = first.unwrap();
        let reads = logs.matches("overly permissive").count();
        assert!(
            (1..=2).contains(&reads),
            "one read each for the fingerprint and the TLS client, got {reads}"
        );
        let transport = |port: u16| first[&port].routes[0].transport.as_ref().unwrap();
        assert!(Arc::ptr_eq(transport(7000), transport(7019)));
        assert!(Arc::ptr_eq(transport(7100), transport(7101)));

        assert!(first == reload(), "unchanged files");
        write_identity();
        let changed = reload();
        assert!(first[&7000] != changed[&7000]);
        assert!(first[&7100] == changed[&7100]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_root_cas_are_charged_once_and_not_to_each_router() {
        let pem = self_signed_pem("ca.example.com");
        let names: Vec<String> = (0..400).map(|i| format!("r{i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let statuses = |count: usize| {
            let out = translate(json!({ "http": {
                "serversTransports": { "t": { "rootCAs": vec![&pem; count] } },
                "routers": http_routers(&[], &names),
                "services": { "app": { "loadBalancer": {
                    "serversTransport": "t",
                    "servers": [{ "url": "https://127.0.0.1:1" }]
                } } }
            } }));
            let endpoints = out.gateway_config.endpoints;
            let shared = |i: usize| endpoints[i].backends.first()?.tls.as_ref()?.ca_pems.first();
            if let (Some(a), Some(b)) = (shared(0), shared(399)) {
                assert!(std::ptr::eq(a, b), "copies share the certificates");
            }
            endpoints
                .iter()
                .map(|e| e.static_status)
                .collect::<Vec<_>>()
        };
        // Together the routers could not afford a copy each.
        assert_eq!(statuses(2000), vec![None; 400]);
        assert_eq!(statuses(40_000), vec![Some(503); 400]);
    }

    #[tokio::test]
    async fn mismatched_client_certificate_only_affects_its_users() {
        let dir =
            std::env::temp_dir().join(format!("axle_mismatched_identity_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let identity =
            || rcgen::generate_simple_self_signed(vec!["up.example.com".to_string()]).unwrap();
        let (id, other) = (identity(), identity());
        std::fs::write(path("cert.pem"), id.cert.pem()).unwrap();
        std::fs::write(path("key.pem"), other.signing_key.serialize_pem()).unwrap();

        let certificates = json!([{ "certFile": path("cert.pem"), "keyFile": path("key.pem") }]);
        let mut routers = http_routers(&[], &["mtls", "plain", "http", "h2c", "health"]);
        for name in ["mtls", "http", "h2c", "health"] {
            routers[name]["service"] = json!(name);
        }
        routers["errors"] = http_routers(&["errors"], &["errors"])["errors"].clone();
        let tcp_router = |port: u16, service: &str| {
            json!({
                "rule": "HostSNI(`*`)",
                "service": service,
                "entryPoints": [format!("tcp-{port}")]
            })
        };
        let mut services = app_service();
        let service = |url: &str, health: Value| {
            json!({ "loadBalancer": {
                "serversTransport": "mtls", "servers": [{ "url": url }], "healthCheck": health
            } })
        };
        services["mtls"] = service("https://127.0.0.1:1", Value::Null);
        services["http"] = service("http://127.0.0.1:1", json!({ "path": "/" }));
        services["h2c"] = service("h2c://127.0.0.1:1", Value::Null);
        services["health"] = service(
            "http://127.0.0.1:1",
            json!({ "path": "/", "scheme": "https" }),
        );
        let file = json!({
            "http": {
                "serversTransports": { "mtls": { "certificates": certificates } },
                "middlewares": { "errors": { "errors": {
                    "status": ["500"], "service": "mtls", "query": "/"
                } } },
                "routers": routers,
                "services": services
            },
            "tcp": {
                "serversTransports": { "mtls": { "tls": { "certificates": certificates } } },
                "routers": { "mtls": tcp_router(7001, "mtls"), "plain": tcp_router(7002, "plain") },
                "services": {
                    "mtls": { "loadBalancer": {
                        "serversTransport": "mtls",
                        "servers": [{ "address": "127.0.0.1:1", "tls": true }]
                    } },
                    "plain": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } }
                }
            }
        });
        let reload = || {
            let tr = translate_with(file.clone(), json!({}), &opts());
            let accepts = |port: u16| {
                let set = &tr.l4_state.tcp_ports[&port];
                !set.routes
                    .iter()
                    .any(|r| *r.middlewares == [CompiledTcpMiddleware::RejectAll])
            };
            let tcp = [accepts(7001), accepts(7002)];
            let names: Vec<_> = tr.route_specs.iter().map(|r| r.0.clone()).collect();
            let state = compile_gateway(tr);
            let status = |name: &str| {
                let i = names.iter().position(|n| n == name).unwrap();
                state.config.endpoints[i].static_status.map(|s| s.as_u16())
            };
            let http = ["mtls", "health", "errors", "http", "h2c", "plain"]
                .map(|name| status(&format!("{name}@file")));
            (http, tcp)
        };
        assert_eq!(
            reload(),
            (
                [Some(503), Some(503), Some(500), None, None, None],
                [false, true]
            )
        );
        std::fs::write(path("key.pem"), id.signing_key.serialize_pem()).unwrap();
        assert_eq!(reload(), ([None; 6], [true, true]));
        std::fs::remove_file(path("key.pem")).unwrap();
        let unreadable = [Some(503), Some(503), Some(500), Some(503), Some(503), None];
        assert_eq!(reload(), (unreadable, [false, true]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_last_usable_client_certificate_is_kept_while_its_files_are_replaced() {
        let dir = std::env::temp_dir().join(format!("axle_kept_identity_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let write = |cert: &str, key: &str| {
            std::fs::write(path("cert.pem"), cert).unwrap();
            std::fs::write(path("key.pem"), key).unwrap();
        };
        let identity = || {
            let id = rcgen::generate_simple_self_signed(vec!["up.example.com".to_string()]);
            let id = id.unwrap();
            (id.cert.pem(), id.signing_key.serialize_pem())
        };
        let (old, new) = (identity(), identity());
        write(&old.0, &old.1);
        std::fs::write(path("ca.pem"), &old.0).unwrap();

        let config = |cert: &str| {
            let transport = json!({
                "rootCAs": [path("ca.pem")],
                "certificates": [{ "certFile": path(cert), "keyFile": path("key.pem") }]
            });
            let mut routers = http_routers(&[], &["mtls"]);
            routers["errors"] = http_routers(&["errors"], &["errors"])["errors"].clone();
            json!({
                "http": {
                    "serversTransports": { "mtls": transport },
                    "middlewares": { "errors": { "errors": {
                        "status": ["500"], "service": "app", "query": "/"
                    } } },
                    "routers": routers,
                    "services": { "app": { "loadBalancer": {
                        "serversTransport": "mtls",
                        "servers": [{ "url": "https://127.0.0.1:1" }],
                        "healthCheck": { "path": "/" }
                    } } }
                },
                "tcp": {
                    "serversTransports": { "mtls": { "tls": transport } },
                    "routers": { "mtls": {
                        "rule": "HostSNI(`*`)", "service": "mtls", "entryPoints": ["tcp-7001"]
                    } },
                    "services": { "mtls": { "loadBalancer": {
                        "serversTransport": "mtls",
                        "servers": [{ "address": "127.0.0.1:1", "tls": true }]
                    } } }
                }
            })
        };
        let kept = KeptState::default();
        // Digests of what the HTTP and TCP services use, `None` if they fail.
        let reload = |config: Value| {
            let file = serde_json::from_value(config).unwrap();
            let (http, opts) = (TraefikDynamicConfig::default(), opts());
            let tr = translate_pangolin_configs_with_state(&file, &http, &opts, None, None, &kept);
            let route = &tr.l4_state.tcp_ports[&7001].routes[0];
            let tcp = route.transport.as_ref().map(|t| t.fingerprint.clone());
            let http = tr.gateway_config.endpoints[0]
                .backends
                .first()
                .map(|backend| {
                    let tls = backend.tls.as_ref().unwrap();
                    *tls.client_identity.as_ref().unwrap().digest()
                });
            // Building the clients, also of `errors` and the health check, reads no key any more.
            let state = compile_gateway(tr);
            let ok = |i: usize| state.config.endpoints[i].static_status.is_none();
            assert_eq!((ok(0), ok(1)), (http.is_some(), http.is_some()));
            (http, tcp)
        };
        let first = reload(config("cert.pem"));
        assert!(first.0.is_some() && first.1.is_some());

        let logs = captured_logs(|| {
            write(&new.0, &old.1);
            assert_eq!(reload(config("cert.pem")), first, "do not belong together");
            assert_eq!(reload(config("cert.pem")), first);
        });
        assert_eq!(logs.matches("cannot load an upstream client").count(), 1);
        assert!(!logs.contains("PRIVATE KEY"));
        write("-----BEGIN CERT", &new.1);
        assert_eq!(reload(config("cert.pem")), first, "still being written");
        std::fs::remove_file(path("key.pem")).unwrap();
        assert_eq!(reload(config("cert.pem")), first, "missing");

        // Another CA is not covered by this.
        std::fs::rename(path("ca.pem"), path("ca.bak")).unwrap();
        assert_eq!(reload(config("cert.pem")), (None, None));
        std::fs::rename(path("ca.bak"), path("ca.pem")).unwrap();
        // The certificate was not in use in between, but still belongs to the configuration.
        assert_eq!(reload(config("cert.pem")), first);

        assert_eq!(reload(config("other.pem")), (None, None), "other paths");
        assert_eq!(reload(config("cert.pem")), first, "that was given up");
        kept.retain_for(&serde_json::from_value(config("other.pem")).unwrap());
        assert_eq!(reload(config("cert.pem")), (None, None), "forgotten since");
        write(&new.0, &new.1);
        let second = reload(config("cert.pem"));
        assert!(second.0.is_some() && second.0 != first.0 && second.1 != first.1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tcp_routers_with_unloadable_files_keep_their_place_and_reject() {
        let dir = std::env::temp_dir().join(format!("axle_unloadable_tcp_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let ca = self_signed_pem("ca.example.com");
        std::fs::write(path("ca.pem"), &ca).unwrap();
        std::fs::write(path("broken.pem"), "no certificate").unwrap();

        let router = |service: &str, tls: Value| {
            json!({
                "rule": "HostSNI(`a.example.com`)",
                "service": service,
                "entryPoints": ["tcp-7001", "websecure"],
                "priority": 1000,
                "tls": tls
            })
        };
        // Returns the names of the routes on the port in order, `!` marking those that reject.
        let routes = |tls: Value, router_tls: Value| {
            let file = json!({ "tcp": {
                "serversTransports": { "t": { "tls": tls } },
                "routers": { "r": router("s", router_tls) },
                "services": { "s": { "loadBalancer": {
                    "serversTransport": "t",
                    "servers": [{ "address": "127.0.0.1:1", "tls": true }]
                } } }
            } });
            let http = json!({ "tcp": {
                "routers": { "other": {
                    "rule": "HostSNI(`a.example.com`)", "service": "o", "entryPoints": ["tcp-7001"]
                } },
                "services": { "o": { "loadBalancer": {
                    "servers": [{ "address": "127.0.0.1:2" }]
                } } }
            } });
            let out = translate_with(file, http, &opts());
            assert!(out.https_tcp_passthrough.is_empty());
            let failed = out.api_snapshot.tcp_routers["r@file"]
                .error
                .iter()
                .any(|e| {
                    e.contains("invalid TCP serversTransport") || e.contains("cannot be combined")
                });
            let names: Vec<String> = out.l4_state.tcp_ports[&7001]
                .routes
                .iter()
                .map(|r| {
                    let rejects = *r.middlewares == [CompiledTcpMiddleware::RejectAll];
                    format!("{}{}", if rejects { "!" } else { "" }, r.router_name)
                })
                .collect();
            (names.join(" "), failed)
        };
        let kept = |rejecting: &str| (format!("{rejecting}r@file other@http"), true);
        let gone = ("other@http".to_string(), true);
        let cas = |entries: Value| routes(json!({ "rootCAs": entries }), Value::Null);
        assert_eq!(
            cas(json!([path("ca.pem")])),
            ("r@file other@http".into(), false)
        );
        for file in ["missing.pem", "broken.pem"] {
            assert_eq!(cas(json!([path("ca.pem"), path(file)])), kept("!"));
        }
        let identity = |cert: &str, key: &str| {
            let certs = json!([{ "certFile": cert, "keyFile": key }]);
            routes(json!({ "certificates": certs }), json!({}))
        };
        assert_eq!(identity(&path("ca.pem"), &path("missing.pem")), kept("!"));
        assert_eq!(identity(&path("ca.pem"), &path("ca.pem")), kept("!"));

        // Settings that no file can fix.
        assert_eq!(cas(json!([ca.replace('M', "!")])), gone);
        assert_eq!(cas(json!([ca.replace('M', "!"), path("ca.pem")])), gone);
        assert_eq!(identity(&ca, &path("missing.pem")), gone);
        assert_eq!(identity("", &path("missing.pem")), gone);
        let passthrough = json!({ "passthrough": true });
        let missing = json!({ "rootCAs": [path("missing.pem")] });
        assert_eq!(routes(missing, passthrough), gone);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn errors_services_from_the_poll_do_not_use_up_the_file_budget() {
        // Reading `costly` takes most of one router's budget, and twenty of them more than a total.
        let costly = json!({ "weighted": { "services": [
            { "name": "x".repeat(15_000_000), "weight": 0 },
            { "name": "app" }
        ] } });
        let names: Vec<String> = (0..20).map(|i| format!("m{i}")).collect();
        let mut routers = json!({});
        let mut errors = json!({});
        for name in &names {
            routers[name] = http_routers(&[name], &["r"])["r"].clone();
            errors[name] = json!({ "errors": {
                "status": ["500"], "service": "costly@http", "query": "/"
            } });
        }
        let file = json!({
            "http": { "routers": routers, "middlewares": errors, "services": app_service() },
            "tcp": {
                "routers": { "db": {
                    "rule": "HostSNI(`*`)", "service": "db", "entryPoints": ["tcp-7001"]
                } },
                "services": { "db": { "loadBalancer": {
                    "servers": vec![json!({ "address": "127.0.0.1:1" }); 60_000]
                } } }
            }
        });
        let mut services = app_service();
        services["costly"] = costly;
        let out = translate_with(file, json!({ "http": { "services": services } }), &opts());
        let failed = |e: &&EndpointConfig| e.static_status == Some(500);
        assert_eq!(
            out.gateway_config.endpoints.iter().filter(failed).count(),
            3,
            "the @http total pays for 17 of them"
        );
        assert!(out.l4_state.tcp_ports.contains_key(&7001));
    }

    #[test]
    fn oversized_or_unusable_tls_lists_are_rejected_or_dropped() {
        let translate_option = |option: Value| {
            let out = translate(json!({
                "tls": { "options": { "o": option } },
                "http": {
                    "routers": { "r": {
                        "rule": "Host(`a.example.com`) || Host(`b.example.com`)",
                        "service": "app",
                        "entryPoints": ["websecure"],
                        "tls": { "options": "o" }
                    } },
                    "services": app_service()
                },
                "tcp": {
                    "routers": { "t": tcp_router(json!(["tcp-7001"]), "o") },
                    "services": { "db": { "loadBalancer": { "servers": [{ "address": "127.0.0.1:1" }] } } }
                }
            }));
            assert_eq!(out.host_tls_entries.len(), 2);
            let options = Arc::clone(&out.host_tls_entries[0].options);
            assert!(Arc::ptr_eq(&options, &out.host_tls_entries[1].options));
            let tcp_rejects = matches!(
                out.l4_state.tcp_ports[&7001].routes[0].tls_auth,
                TcpRouteTlsAuth::FailClosed
            );
            assert_eq!(options.fail_closed, tcp_rejects);
            options
        };
        let alpn = |names: Vec<String>| translate_option(json!({ "alpnProtocols": names }));
        let distinct = |count: usize| (0..count).map(|i| format!("p{i}")).collect::<Vec<_>>();

        for rejected in [
            vec!["h2".into(), "x".repeat(8 << 20)],
            vec!["h2".into(), "x".repeat(256)],
            distinct(17),
        ] {
            let options = alpn(rejected);
            assert!(options.fail_closed && options.alpn_protocols.is_empty());
        }
        let options = alpn(vec!["x".repeat(255), "h2".into()]);
        assert!(!options.fail_closed);
        assert_eq!(options.alpn_protocols.len(), 2);
        assert!(!alpn(distinct(16)).fail_closed);

        // Empty names never reach rustls and repeats change nothing, so neither is an error.
        let mut repeated = vec![" h2 ".to_string(); 1000];
        repeated.extend([String::new(), "http/1.1".into()]);
        let options = alpn(repeated);
        assert!(!options.fail_closed);
        assert_eq!(options.alpn_protocols, ["h2", "http/1.1"]);

        let long = "x".repeat(1 << 20);
        let options = translate_option(json!({
            "cipherSuites": [long, "TLS_AES_128_GCM_SHA256", "tls_aes_128_gcm_sha256"],
            "curvePreferences": ["X25519", long, "CurveP256", "X25519"]
        }));
        assert!(!options.fail_closed);
        assert_eq!(options.cipher_suites, ["TLS_AES_128_GCM_SHA256"]);
        assert_eq!(options.curve_preferences, ["X25519", "CurveP256"]);
    }

    #[test]
    fn broken_client_ca_bundles_log_a_shortened_error() {
        let line = format!("-----BEGIN CERTIFICATE{}", "x".repeat(1 << 20));
        let entries = [PerHostTlsEntry {
            host: "a.example.com".into(),
            options: Arc::new(TlsServerOptions {
                default_client_auth: Some((vec![line], true)),
                ..Default::default()
            }),
        }];
        let logs = captured_logs(|| {
            crate::tls::PerHostTlsConfig::build_with_per_host_options(
                Arc::new(crate::tls::SniCertResolver::empty()),
                &entries,
                &TlsServerOptions::default(),
            );
        });
        assert!(logs.contains("mTLS CA bundle invalid"), "{logs}");
        assert!(logs.len() < 2048, "logged {} bytes", logs.len());
    }

    #[test]
    fn each_distinct_middleware_problem_is_logged_until_the_limit_is_reported() {
        let missing: Vec<String> = (0..20).map(|i| format!("missing{i}")).collect();
        let mut refs = vec!["missing0"; 100];
        refs.extend(missing.iter().map(String::as_str));
        let logged = |refs: &[&str]| {
            captured_logs(|| {
                translate(json!({ "http": {
                    "routers": http_routers(refs, &["r"]),
                    "services": app_service()
                } }));
            })
        };
        let logs = logged(&refs);
        assert_eq!(logs.matches("invalid middleware;").count(), 8, "{logs}");
        for i in 0..8 {
            assert!(logs.contains(&format!("middleware=missing{i} ")), "{logs}");
        }
        assert_eq!(logs.matches("not_shown=12").count(), 1, "{logs}");

        let logs = logged(&refs[..108]);
        assert_eq!(logs.matches("invalid middleware;").count(), 8, "{logs}");
        assert!(!logs.contains("not_shown"), "nothing was hidden: {logs}");
    }

    #[test]
    fn too_many_header_entries_fail_closed() {
        let headers = |prefix: &str, count: usize| {
            let entries: serde_json::Map<String, Value> = (0..count)
                .map(|i| {
                    (
                        format!("X-{prefix}-{i}"),
                        json!(if i % 2 == 0 { "v" } else { "" }),
                    )
                })
                .collect();
            let request: serde_json::Map<_, _> =
                entries.clone().into_iter().skip(count / 2).collect();
            let response: serde_json::Map<_, _> = entries.into_iter().take(count / 2).collect();
            json!({ "headers": {
                "customRequestHeaders": request,
                "customResponseHeaders": response
            } })
        };
        let status = |refs: &[&str]| {
            let out = translate(json!({ "http": {
                "middlewares": {
                    "max": headers("m", 1024),
                    "over": headers("o", 1025),
                    "one": headers("a", 1),
                    "half": headers("m", 512)
                },
                "routers": http_routers(refs, &["r"]),
                "services": app_service()
            } }));
            out.gateway_config.endpoints[0].static_status
        };
        assert_eq!(status(&["max"]), None);
        assert_eq!(status(&["max", "max"]), None, "the same names count once");
        assert_eq!(status(&["over"]), Some(500));
        assert_eq!(status(&["max", "one"]), Some(500));
        assert_eq!(status(&["half", "one"]), None);
    }

    #[test]
    fn overlong_values_copied_per_router_are_treated_as_invalid() {
        let long_host = format!("{}.example.com", "a".repeat(260));
        let translate_host = |host: &str| {
            translate(json!({ "http": {
                "middlewares": { "h": { "headers": { "customRequestHeaders": { "Host": host } } } },
                "routers": http_routers(&["h"], &["r"]),
                "services": app_service()
            } }))
            .gateway_config
            .endpoints
            .remove(0)
            .backends
            .remove(0)
        };
        let backend = translate_host("up.example.com:8443");
        assert_eq!(backend.host_header.as_deref(), Some("up.example.com:8443"));
        let overlong = translate_host(&long_host);
        let invalid = translate_host("not a host");
        for backend in [&overlong, &invalid] {
            assert_eq!(backend.host_header, None);
            assert!(backend.preserve_host);
        }

        let limited = |name: &str| {
            translate(json!({ "http": {
                "middlewares": { "l": { "rateLimit": {
                    "average": 1, "sourceCriterion": { "requestHeaderName": name }
                } } },
                "routers": http_routers(&["l"], &["r"]),
                "services": app_service()
            } }))
            .gateway_config
            .endpoints[0]
                .static_status
        };
        assert_eq!(limited(&"x".repeat(256)), None);
        assert_eq!(limited(&"x".repeat(257)), Some(500));
        assert_eq!(limited("not a name"), Some(500));

        let health = |settings: Value| {
            translate(json!({ "http": {
                "routers": http_routers(&[], &["r"]),
                "services": { "app": { "loadBalancer": {
                    "servers": [{ "url": "http://127.0.0.1:1" }],
                    "healthCheck": settings
                } } }
            } }))
            .gateway_config
            .endpoints
            .remove(0)
            .backends
            .remove(0)
            .health_check
        };
        let headers: serde_json::Map<String, Value> = (0..10_000)
            .map(|i| (format!("x-{i:05}"), json!("v")))
            .chain([("host".to_string(), json!(long_host))])
            .collect();
        let hc =
            health(json!({ "path": "/ok", "hostname": long_host, "headers": headers })).unwrap();
        assert_eq!(hc.hostname, None);
        assert_eq!(hc.headers.len(), 8 * 1024 / (7 + 1 + 32));
        assert!(!hc.headers.contains_key("host"));
        let method = |len: usize| {
            health(json!({ "path": "/", "method": "M".repeat(len) }))
                .unwrap()
                .method
        };
        assert_eq!(method(32), Some("M".repeat(32)));
        assert_eq!(method(33), None);
        let path = |len: usize| health(json!({ "path": format!("/{}", "p".repeat(len - 1)) }));
        assert!(path(2048).is_some());
        assert!(path(2049).is_none());
    }

    #[test]
    fn unloadable_client_ca_files_of_tcp_routes_do_not_flood_the_log() {
        let auth = TcpRouteTlsAuth::ClientAuth {
            ca_entries: Arc::new(["/nonexistent/axle-ca.pem".to_string()]),
            require: true,
            verifier: Arc::default(),
        };
        let logs = captured_logs(|| {
            for number in 0..100 {
                let tls = crate::tls::TlsGeneration {
                    number,
                    ..Default::default()
                };
                crate::tls::build_raw_tcp_tls_acceptor(
                    Arc::new(crate::tls::SniCertResolver::empty()),
                    &auth,
                    &TlsServerOptions::default(),
                    &CaVerifierCell::default(),
                    &tls,
                );
            }
        });
        assert_eq!(logs.matches("mTLS CA bundle invalid").count(), 1, "{logs}");
    }

    #[test]
    fn invalid_health_check_headers_log_one_line() {
        let headers: serde_json::Map<String, Value> = (0..100)
            .map(|i| (format!("bad header {i:03}"), json!("v")))
            .chain([
                ("connection".to_string(), json!("close")),
                ("x-value".to_string(), json!("a\nb")),
                ("host".to_string(), json!("not a host")),
                ("x-good".to_string(), json!("v")),
            ])
            .collect();
        let logs = captured_logs(|| {
            let mut out = translate(json!({ "http": {
                "routers": http_routers(&[], &["r"]),
                "services": { "app": { "loadBalancer": {
                    "servers": [{ "url": "http://127.0.0.1:1" }],
                    "healthCheck": { "path": "/", "headers": headers }
                } } }
            } }));
            let backend = out.gateway_config.endpoints.remove(0).backends.remove(0);
            let sent = backend.health_check.unwrap().headers;
            assert_eq!(sent.keys().collect::<Vec<_>>(), ["x-good"]);
        });
        assert_eq!(logs.matches("healthCheck.headers").count(), 1, "{logs}");
        assert!(logs.contains("count=103 header=bad header 000"), "{logs}");
    }
}
