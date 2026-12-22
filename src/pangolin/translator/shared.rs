//! Parts compiled once per translation and shared by every router that references them, so that
//! their cost follows the size of the configuration rather than the number of routers.

use super::*;
use crate::pangolin::traefik_types::TraefikTcpIpAllowList;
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
    pub(super) tcp_ip_allow_lists: Memo<TraefikTcpIpAllowList, Compiled<Arc<[IpNet]>>>,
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

    /// Equality of two values owned by this registry's memos.
    pub(super) fn same<T: PartialEq + ?Sized>(&self, a: &Arc<T>, b: &Arc<T>) -> bool {
        self.equal.borrow_mut().eq(a, b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// Run `f` and return everything it logged at the default level.
    fn captured_logs(f: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Sink(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let logs = sink.0.lock().clone();
        String::from_utf8(logs).unwrap()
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
                    "c": router(7003, json!(vec!["bad"; 100])),
                    "d": router(7004, json!(vec!["odd"; 100]))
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
        assert_eq!(
            first.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            ["10.0.0.0/8", "192.0.2.1/32"]
        );
        assert!(Arc::ptr_eq(&first, &nets(&mws(7001)[1])));
        assert!(Arc::ptr_eq(&first, &nets(&mws(7002)[0])));
        assert!(matches!(
            (&mws(7001)[2], &mws(7002)[1]),
            (CompiledTcpMiddleware::InFlightConn(a), CompiledTcpMiddleware::InFlightConn(b))
                if Arc::ptr_eq(a, b)
        ));
        for port in [7003, 7004] {
            assert!(mws(port)
                .iter()
                .all(|m| *m == CompiledTcpMiddleware::RejectAll));
        }
        assert_eq!(logs.matches("invalid TCP middleware").count(), 2, "{logs}");
        assert_eq!(logs.matches("count=100").count(), 2);
        assert!(logs.len() < 4096);
    }

    fn app_service() -> Value {
        json!({ "app": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:1" }] } } })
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
    fn unloadable_client_ca_files_of_tcp_routes_do_not_flood_the_log() {
        let auth = TcpRouteTlsAuth::ClientAuth {
            ca_entries: Arc::new(["/nonexistent/axle-ca.pem".to_string()]),
            require: true,
            verifier: Arc::default(),
        };
        let logs = captured_logs(|| {
            // Every generation reads the file again, however recent the last attempt.
            for tls_gen in 0..100 {
                let (_, retry_at) = crate::tls::build_raw_tcp_tls_acceptor(
                    Arc::new(crate::tls::SniCertResolver::empty()),
                    &auth,
                    &TlsServerOptions::default(),
                    &CaVerifierCell::default(),
                    tls_gen,
                );
                assert!(retry_at.is_some());
            }
        });
        assert_eq!(logs.matches("mTLS CA bundle invalid").count(), 1, "{logs}");
    }
}
