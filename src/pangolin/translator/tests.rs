use super::http_middlewares::parse_circuit_breaker_config;
use super::*;

#[test]
fn isolates_file_vs_http_badger_namespaces_preventing_auth_bypass_and_lockout() {
    // Real Pangolin `dynamic_config.yml` defines `http.middlewares.badger` with
    // `disableForwardAuth: true` for dashboard routes!
    let file_yaml = r#"
http:
  middlewares:
    badger:
      plugin:
        badger:
          disableForwardAuth: true
  routers:
    next-router:
      rule: "Host(`dash.example.com`)"
      service: next-service
      entryPoints: [websecure]
      middlewares: [badger]
      tls: {}
  services:
    next-service:
      loadBalancer:
        servers:
          - url: "http://pangolin:3002"
"#;
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(file_yaml).unwrap();

    // Polled `/api/v1/traefik-config` references `badger` (forward auth enabled) without
    // redefining `http.middlewares.badger`!
    let http_json = r#"{
            "http": {
                "routers": {
                    "app-router": {
                        "entryPoints": ["websecure"],
                        "middlewares": ["badger"],
                        "service": "app-service",
                        "rule": "Host(`app.example.com`)",
                        "tls": {}
                    }
                },
                "services": {
                    "app-service": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://100.89.128.2:8080" }]
                        }
                    }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();

    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://pangolin:3001/api/v1".into(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: BTreeMap::new(),
        udp_entrypoints: BTreeMap::new(),
        default_rule_syntax: Default::default(),
    };

    let out = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);
    let dash_idx = out
        .route_specs
        .iter()
        .position(|(n, _, _, _)| n == "next-router@file")
        .unwrap();
    let app_idx = out
        .route_specs
        .iter()
        .position(|(n, _, _, _)| n == "app-router@http")
        .unwrap();

    let dash_badger = out.pangolin_extras[dash_idx]
        .as_ref()
        .unwrap()
        .badgers
        .first()
        .unwrap();
    let app_badger = out.pangolin_extras[app_idx]
        .as_ref()
        .unwrap()
        .badgers
        .first()
        .unwrap();

    assert!(
        dash_badger.is_forward_auth_disabled(),
        "dashboard badger@file MUST keep disableForwardAuth: true"
    );
    assert!(
        !app_badger.is_forward_auth_disabled(),
        "resource badger@http MUST enforce forward auth and NEVER inherit badger@file"
    );
}

#[test]
fn preserves_ordered_path_ops_across_strip_add_and_regex() {
    let ep = CompiledPangolinEndpoint {
        path_ops: vec![
            CompiledPathOp::StripPrefix(vec!["/v1".into(), "/v2".into()]).into(),
            CompiledPathOp::AddPrefix("/internal".into()).into(),
            CompiledPathOp::ReplacePathRegex {
                regex: SimpleRegex::new(r"^/internal/users/(.*)$").unwrap(),
                replacement: "/u/$1".into(),
            }
            .into(),
        ],
        ..Default::default()
    };
    assert_eq!(ep.apply_path_ops("/v2/users/42").as_deref(), Some("/u/42"));
    assert_eq!(ep.apply_path_ops("/v1").as_deref(), Some("/internal/"));
    // Segment-aware: /v10 must not strip /v1
    assert_eq!(
        ep.apply_path_ops("/v10/other").as_deref(),
        Some("/internal/v10/other")
    );

    // stripPrefixRegex and replacePath in ordered path_ops
    let ep2 = CompiledPangolinEndpoint {
        path_ops: vec![
            CompiledPathOp::StripPrefixRegex(vec![
                SimpleRegex::new(r"^(?:/api/v[0-9]+/[a-z]+)").unwrap()
            ])
            .into(),
            CompiledPathOp::AddPrefix("/svc".into()).into(),
        ],
        ..Default::default()
    };
    assert_eq!(
        ep2.apply_path_ops("/api/v2/tenant/items").as_deref(),
        Some("/svc/items")
    );

    let ep3 = CompiledPangolinEndpoint {
        path_ops: vec![CompiledPathOp::ReplacePath("/fixed/target".into()).into()],
        ..Default::default()
    };
    assert_eq!(
        ep3.apply_path_ops("/anything/here").as_deref(),
        Some("/fixed/target")
    );
}

#[test]
fn parses_circuit_breaker_expressions_and_rejects_remote_users_file() {
    let cb1 = parse_circuit_breaker_config(&TraefikCircuitBreaker {
        expression: "NetworkErrorRatio() > 0.30".into(),
        check_period: Some("100ms".into()),
        fallback_duration: Some("15s".into()),
        recovery_duration: Some("10s".into()),
        response_code: Some(429),
    })
    .unwrap();
    assert_eq!(cb1.max_errors, 3);
    assert_eq!(cb1.timeout, std::time::Duration::from_secs(15));
    assert_eq!(cb1.response_code, Some(429));

    let cb2 = parse_circuit_breaker_config(&TraefikCircuitBreaker {
        expression: "ResponseCodeRatio(500, 600, 0, 600) > 0.25".into(),
        fallback_duration: Some("5s".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(cb2.max_errors, 3);
    assert_eq!(cb2.timeout, std::time::Duration::from_secs(5));

    assert!(parse_circuit_breaker_config(&TraefikCircuitBreaker {
        expression: "UnknownMetric() > 0.5".into(),
        ..Default::default()
    })
    .is_err());

    // Malformed recoveryDuration must fail closed even when fallbackDuration is also set
    assert!(parse_circuit_breaker_config(&TraefikCircuitBreaker {
        expression: "NetworkErrorRatio() > 0.3".into(),
        fallback_duration: Some("10s".into()),
        recovery_duration: Some("not-a-duration".into()),
        ..Default::default()
    })
    .is_err());

    // Remote @http basicAuth.usersFile MUST fail closed (static_status == Some(500))
    let http_json = r#"{
            "http": {
                "middlewares": {
                    "remote-ba": {
                        "basicAuth": { "usersFile": "/etc/passwd" }
                    },
                    "remote-da": {
                        "digestAuth": { "usersFile": "/etc/passwd" }
                    }
                },
                "routers": {
                    "r-ba": { "rule": "Host(`ba.example.com`)", "service": "s1", "middlewares": ["remote-ba"] },
                    "r-da": { "rule": "Host(`da.example.com`)", "service": "s1", "middlewares": ["remote-da"] }
                },
                "services": {
                    "s1": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:9001" }] } }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://127.0.0.1:3001/api/v1".into(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &opts);
    assert_eq!(out.gateway_config.endpoints.len(), 2);
    for ep in &out.gateway_config.endpoints {
        assert_eq!(
            ep.static_status,
            Some(500),
            "remote @http usersFile must fail closed with 500"
        );
    }

    // Remote @http buffering MUST NOT raise maxRequestBodyBytes or maxResponseBodyBytes
    // above server.max_body_bytes.
    let http_buf_json = r#"{
            "http": {
                "middlewares": {
                    "huge-buf": {
                        "buffering": {
                            "maxRequestBodyBytes": 999999999,
                            "maxResponseBodyBytes": 999999999
                        }
                    }
                },
                "routers": {
                    "r-buf": { "rule": "Host(`buf.example.com`)", "service": "s1", "middlewares": ["huge-buf"] }
                },
                "services": {
                    "s1": { "loadBalancer": { "servers": [{ "url": "http://127.0.0.1:9001" }] } }
                }
            }
        }"#;
    let http_buf_cfg: TraefikDynamicConfig = serde_json::from_str(http_buf_json).unwrap();
    let mut bounded_opts = opts.clone();
    bounded_opts.server.max_body_bytes = 4096;
    let out_buf = translate_pangolin_configs(
        &TraefikDynamicConfig::default(),
        &http_buf_cfg,
        &bounded_opts,
    );
    assert_eq!(
        out_buf.gateway_config.endpoints[0].max_body_bytes,
        Some(4096)
    );
    assert_eq!(
        out_buf.pangolin_extras[0]
            .as_ref()
            .unwrap()
            .max_response_body_bytes,
        Some(4096)
    );
}

fn test_opts() -> TranslatorOptions {
    TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: Vec::new(),
        websecure_middlewares: Vec::new(),
        api_base_url: "http://pangolin:3001/api/v1".into(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: true,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    }
}

#[test]
fn h2c_normalization_and_mixed_scheme_fail_closed() {
    let http_json = r#"{
            "http": {
                "routers": {
                    "grpc-ok": {
                        "entryPoints": ["web"],
                        "rule": "Host(`grpc.example.com`)",
                        "service": "grpc-svc"
                    },
                    "mixed-bad": {
                        "entryPoints": ["web"],
                        "rule": "Host(`mixed.example.com`)",
                        "service": "mixed-svc"
                    },
                    "h2c-disabled-bad": {
                        "entryPoints": ["web"],
                        "rule": "Host(`conflict.example.com`)",
                        "service": "conflict-svc"
                    }
                },
                "serversTransports": {
                    "no-h2": { "disableHTTP2": true }
                },
                "services": {
                    "grpc-svc": {
                        "loadBalancer": {
                            "servers": [{ "url": "H2C://127.0.0.1:50051" }]
                        }
                    },
                    "mixed-svc": {
                        "loadBalancer": {
                            "servers": [
                                { "url": "h2c://127.0.0.1:50051" },
                                { "url": "http://127.0.0.1:8080" }
                            ]
                        }
                    },
                    "conflict-svc": {
                        "loadBalancer": {
                            "serversTransport": "no-h2",
                            "servers": [{ "url": "h2c://127.0.0.1:50051" }]
                        }
                    }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

    let idx = |name: &str| {
        out.route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap()
    };
    let ep_ok = &out.gateway_config.endpoints[idx("grpc-ok@http")];
    assert_eq!(ep_ok.static_status, None);
    assert_eq!(ep_ok.backends.len(), 1);
    assert!(ep_ok.backends[0].http2_only);
    assert_eq!(ep_ok.backends[0].hosts[0].url(), "http://127.0.0.1:50051");

    let ep_mixed = &out.gateway_config.endpoints[idx("mixed-bad@http")];
    assert_eq!(ep_mixed.static_status, Some(503));
    assert!(ep_mixed.backends.is_empty());

    let ep_conflict = &out.gateway_config.endpoints[idx("h2c-disabled-bad@http")];
    assert_eq!(ep_conflict.static_status, Some(503));
    assert!(ep_conflict.backends.is_empty());
}

#[test]
fn remote_http_transport_rejects_local_file_root_cas_and_certificates() {
    let http_json = r#"{
            "http": {
                "serversTransports": {
                    "bad-ca-file": { "rootCAs": ["/etc/ssl/certs/ca.pem"] },
                    "bad-mtls": {
                        "certificates": [{ "certFile": "/etc/client.crt", "keyFile": "/etc/client.key" }]
                    },
                    "bad-inline": { "rootCAs": ["-----BEGIN CERTIFICATE-----\nnot-valid-base64\n-----END CERTIFICATE-----"] }
                },
                "routers": {
                    "r-ca": { "entryPoints": ["web"], "rule": "Host(`a.example.com`)", "service": "s-ca" },
                    "r-mtls": { "entryPoints": ["web"], "rule": "Host(`b.example.com`)", "service": "s-mtls" },
                    "r-inline": { "entryPoints": ["web"], "rule": "Host(`c.example.com`)", "service": "s-inline" }
                },
                "services": {
                    "s-ca": { "loadBalancer": { "serversTransport": "bad-ca-file", "servers": [{ "url": "https://127.0.0.1:8443" }] } },
                    "s-mtls": { "loadBalancer": { "serversTransport": "bad-mtls", "servers": [{ "url": "https://127.0.0.1:8443" }] } },
                    "s-inline": { "loadBalancer": { "serversTransport": "bad-inline", "servers": [{ "url": "https://127.0.0.1:8443" }] } }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

    for name in ["r-ca@http", "r-mtls@http", "r-inline@http"] {
        let idx = out
            .route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap();
        assert_eq!(
            out.gateway_config.endpoints[idx].static_status,
            Some(503),
            "{name} must fail closed with 503"
        );
        assert!(out.gateway_config.endpoints[idx].backends.is_empty());
    }
}

#[test]
fn sticky_cookie_attributes_and_injection_sanitization() {
    let http_json = r#"{
            "http": {
                "routers": {
                    "r-good": { "entryPoints": ["web"], "rule": "Host(`good.example.com`)", "service": "s-good" },
                    "r-inject": { "entryPoints": ["web"], "rule": "Host(`inj.example.com`)", "service": "s-inject" }
                },
                "services": {
                    "s-good": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:1" }, { "url": "http://127.0.0.1:2" }],
                            "sticky": {
                                "cookie": {
                                    "name": "affinity",
                                    "secure": false,
                                    "httpOnly": true,
                                    "sameSite": "NONE",
                                    "maxAge": 3600,
                                    "path": "/app",
                                    "domain": "sticky.example.com"
                                }
                            }
                        }
                    },
                    "s-inject": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:1" }, { "url": "http://127.0.0.1:2" }],
                            "sticky": {
                                "cookie": {
                                    "name": "bad;name",
                                    "sameSite": "strict",
                                    "path": "/app; Evil=1\r\nX-Inject: yes",
                                    "domain": "evil.com; HttpOnly=false"
                                }
                            }
                        }
                    }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

    let good_idx = out
        .route_specs
        .iter()
        .position(|(n, _, _, _)| n == "r-good@http")
        .unwrap();
    let good_sc = out.pangolin_extras[good_idx]
        .as_ref()
        .unwrap()
        .sticky_cookie
        .as_ref()
        .unwrap();
    let good_hdr = good_sc
        .build_set_cookie_for_index(0)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(good_hdr.starts_with("affinity="));
    assert!(good_hdr.contains("; Path=/app"));
    assert!(good_hdr.contains("; Domain=sticky.example.com"));
    assert!(good_hdr.contains("; Max-Age=3600"));
    assert!(good_hdr.contains("; HttpOnly"));
    assert!(
        good_hdr.contains("; Secure"),
        "SameSite=None must auto-enable Secure: {good_hdr}"
    );
    assert!(good_hdr.contains("; SameSite=None"));

    let inj_idx = out
        .route_specs
        .iter()
        .position(|(n, _, _, _)| n == "r-inject@http")
        .unwrap();
    let inj_sc = out.pangolin_extras[inj_idx]
        .as_ref()
        .unwrap()
        .sticky_cookie
        .as_ref()
        .unwrap();
    let inj_hdr = inj_sc
        .build_set_cookie_for_index(0)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(inj_hdr.starts_with("p_sticky="));
    assert!(inj_hdr.contains("; Path=/"));
    assert!(!inj_hdr.contains("Evil"));
    assert!(!inj_hdr.contains("Domain="));
    assert!(inj_hdr.contains("; SameSite=Strict"));
}

#[test]
fn weighted_and_failover_cycle_guards_and_exact_weights() {
    let http_json = r#"{
            "http": {
                "routers": {
                    "r-weighted": { "entryPoints": ["web"], "rule": "Host(`w.example.com`)", "service": "w-svc" },
                    "r-w-cycle": { "entryPoints": ["web"], "rule": "Host(`wc.example.com`)", "service": "wc-a" },
                    "r-f-cycle": { "entryPoints": ["web"], "rule": "Host(`fc.example.com`)", "service": "fc-a" }
                },
                "services": {
                    "child-a": {
                        "loadBalancer": {
                            "servers": [
                                { "url": "http://127.0.0.1:1001" },
                                { "url": "http://127.0.0.1:1002" }
                            ]
                        }
                    },
                    "child-b": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:1003" }]
                        }
                    },
                    "child-zero": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:1004" }]
                        }
                    },
                    "w-svc": {
                        "weighted": {
                            "services": [
                                { "name": "child-a", "weight": 3 },
                                { "name": "child-b", "weight": 1 },
                                { "name": "child-zero", "weight": 0 }
                            ]
                        }
                    },
                    "wc-a": { "weighted": { "services": [{ "name": "wc-b", "weight": 1 }] } },
                    "wc-b": { "weighted": { "services": [{ "name": "wc-a", "weight": 1 }] } },
                    "fc-a": { "failover": { "service": "fc-b", "fallback": "child-b" } },
                    "fc-b": { "failover": { "service": "fc-a", "fallback": "child-b" } }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

    let idx = |name: &str| {
        out.route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap()
    };
    let ep_w = &out.gateway_config.endpoints[idx("r-weighted@http")];
    assert_eq!(ep_w.static_status, None);
    let hosts = &ep_w.backends[0].hosts;
    assert_eq!(hosts.len(), 3, "zero-weight child must be excluded");
    // child-a has 2 servers and total weight 3 -> each gets weight 3; child-b has 1 server and weight 1 -> gets weight 2!
    // Total child-a = 6, child-b = 2 => exact 3:1 ratio!
    let w_a1 = hosts
        .iter()
        .find(|h| h.url() == "http://127.0.0.1:1001")
        .unwrap()
        .weight();
    let w_a2 = hosts
        .iter()
        .find(|h| h.url() == "http://127.0.0.1:1002")
        .unwrap()
        .weight();
    let w_b1 = hosts
        .iter()
        .find(|h| h.url() == "http://127.0.0.1:1003")
        .unwrap()
        .weight();
    assert_eq!(w_a1, w_a2);
    assert_eq!(w_a1 + w_a2, w_b1 * 3);

    assert_eq!(
        out.gateway_config.endpoints[idx("r-w-cycle@http")].static_status,
        Some(503)
    );
    assert_eq!(
        out.gateway_config.endpoints[idx("r-f-cycle@http")].static_status,
        Some(503)
    );
}

#[test]
fn preserve_path_keeps_valid_base_path_and_strips_when_false() {
    let http_json = r#"{
            "http": {
                "routers": {
                    "r-keep": { "entryPoints": ["web"], "rule": "Host(`keep.example.com`)", "service": "s-keep" },
                    "r-strip": { "entryPoints": ["web"], "rule": "Host(`strip.example.com`)", "service": "s-strip" },
                    "r-trav": { "entryPoints": ["web"], "rule": "Host(`trav.example.com`)", "service": "s-trav" }
                },
                "services": {
                    "s-keep": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080/base/v1/", "preservePath": true }]
                        }
                    },
                    "s-strip": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080/base/v1" }]
                        }
                    },
                    "s-trav": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080/base/../secret", "preservePath": true }]
                        }
                    }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

    let idx = |name: &str| {
        out.route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap()
    };
    assert_eq!(
        out.gateway_config.endpoints[idx("r-keep@http")].backends[0].hosts[0].url(),
        "http://127.0.0.1:8080/base/v1"
    );
    assert_eq!(
        out.gateway_config.endpoints[idx("r-strip@http")].backends[0].hosts[0].url(),
        "http://127.0.0.1:8080"
    );
    assert_eq!(
        out.gateway_config.endpoints[idx("r-trav@http")].static_status,
        Some(503)
    );
}

#[test]
fn weighted_rejects_incompatible_child_tls_and_disable_http2() {
    let http_json = r#"{
            "http": {
                "serversTransports": {
                    "t-strict": { "insecureSkipVerify": false, "serverName": "a.internal" },
                    "t-insecure": { "insecureSkipVerify": true },
                    "t-h1": { "disableHTTP2": true }
                },
                "routers": {
                    "r-mixed-tls": { "entryPoints": ["web"], "rule": "Host(`mtls.example.com`)", "service": "w-mixed-tls" },
                    "r-mixed-h1": { "entryPoints": ["web"], "rule": "Host(`mh1.example.com`)", "service": "w-mixed-h1" },
                    "r-mixed-host": { "entryPoints": ["web"], "rule": "Host(`mhost.example.com`)", "service": "w-mixed-host" }
                },
                "services": {
                    "s-strict": {
                        "loadBalancer": {
                            "serversTransport": "t-strict",
                            "servers": [{ "url": "https://127.0.0.1:8443" }]
                        }
                    },
                    "s-insecure": {
                        "loadBalancer": {
                            "serversTransport": "t-insecure",
                            "servers": [{ "url": "https://127.0.0.1:8444" }]
                        }
                    },
                    "s-h1": {
                        "loadBalancer": {
                            "serversTransport": "t-h1",
                            "servers": [{ "url": "http://127.0.0.1:8081" }]
                        }
                    },
                    "s-auto": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8082" }]
                        }
                    },
                    "s-no-pass-host": {
                        "loadBalancer": {
                            "passHostHeader": false,
                            "servers": [{ "url": "http://127.0.0.1:8083" }]
                        }
                    },
                    "w-mixed-tls": {
                        "weighted": {
                            "services": [
                                { "name": "s-strict", "weight": 1 },
                                { "name": "s-insecure", "weight": 1 }
                            ]
                        }
                    },
                    "w-mixed-h1": {
                        "weighted": {
                            "services": [
                                { "name": "s-h1", "weight": 1 },
                                { "name": "s-auto", "weight": 1 }
                            ]
                        }
                    },
                    "w-mixed-host": {
                        "weighted": {
                            "services": [
                                { "name": "s-auto", "weight": 1 },
                                { "name": "s-no-pass-host", "weight": 1 }
                            ]
                        }
                    }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

    for name in ["r-mixed-tls@http", "r-mixed-h1@http", "r-mixed-host@http"] {
        let idx = out
            .route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap();
        assert_eq!(
            out.gateway_config.endpoints[idx].static_status,
            Some(503),
            "{name} must fail closed with 503 on incompatible child policies"
        );
        assert!(out.gateway_config.endpoints[idx].backends.is_empty());
    }
}

#[test]
fn health_check_headers_deduplicates_validates_host_and_preserves_https_probe_tls() {
    let http_json = r#"{
            "http": {
                "serversTransports": {
                    "hc-tls": {
                        "insecureSkipVerify": false,
                        "serverName": "probe.internal"
                    }
                },
                "routers": {
                    "r-hc": { "entryPoints": ["web"], "rule": "Host(`hc.example.com`)", "service": "s-hc" },
                    "r-bad-host": { "entryPoints": ["web"], "rule": "Host(`bh.example.com`)", "service": "s-bad-host" }
                },
                "services": {
                    "s-hc": {
                        "loadBalancer": {
                            "serversTransport": "hc-tls",
                            "servers": [{ "url": "http://127.0.0.1:8080" }],
                            "healthCheck": {
                                "path": "/health",
                                "scheme": "https",
                                "port": 8443,
                                "headers": {
                                    "Host": "first.example.com",
                                    "host": "second.example.com",
                                    "X-Check": "ok"
                                }
                            }
                        }
                    },
                    "s-bad-host": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080" }],
                            "healthCheck": {
                                "path": "/health",
                                "headers": {
                                    "Host": "bad host/with/path"
                                }
                            }
                        }
                    }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &http_cfg, &test_opts());

    let idx = |name: &str| {
        out.route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap()
    };

    let b_hc = &out.gateway_config.endpoints[idx("r-hc@http")].backends[0];
    let hc = b_hc.health_check.as_ref().unwrap();
    // Case-insensitive Host keys must be normalized/deduplicated into a single "host" entry
    let host_entries: Vec<_> = hc
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .collect();
    assert_eq!(host_entries.len(), 1);
    assert_eq!(host_entries[0].0, "host");
    assert_eq!(hc.headers.get("x-check").map(String::as_str), Some("ok"));
    // http:// backend with https healthCheck.scheme must retain serversTransport TLS config
    let tls = b_hc
        .tls
        .as_ref()
        .expect("HTTPS healthCheck must preserve backend TLS config");
    assert_eq!(tls.server_name.as_deref(), Some("probe.internal"));
    assert!(!tls.insecure_skip_verify);

    let b_bad = &out.gateway_config.endpoints[idx("r-bad-host@http")].backends[0];
    let hc_bad = b_bad.health_check.as_ref().unwrap();
    assert!(
        !hc_bad
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("host")),
        "invalid Host value in healthCheck.headers must be rejected"
    );
}

#[test]
fn unmatched_entrypoints_fail_closed_redirect_default_port_and_chained_rate_limit() {
    let file_yaml = r#"
tls:
  options:
    bad-curves:
      curvePreferences:
        - "NotARealCurve"
http:
  middlewares:
    file-strict-rl:
      rateLimit:
        average: 10
        burst: 20
        period: "1s"
    file-default-burst-rl:
      rateLimit:
        average: 10
        period: "1s"
    redir-443:
      redirectScheme:
        scheme: "https"
        port: "443"
        permanent: true
"#;
    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(file_yaml).unwrap();
    let http_json = r#"{
            "http": {
                "middlewares": {
                    "remote-loose-rl": {
                        "rateLimit": { "average": 10000, "burst": 20000, "period": "1s" }
                    },
                    "remote-huge-burst-rl": {
                        "rateLimit": { "average": 10, "burst": 1000000, "period": "1s" }
                    },
                    "remote-hijack-rl": {
                        "rateLimit": {
                            "average": 9,
                            "burst": 1000000,
                            "period": "1s",
                            "sourceCriterion": { "requestHeaderName": "X-Bypass" }
                        }
                    },
                    "overflow-rl": {
                        "rateLimit": { "average": 1e308, "period": "1ns" }
                    }
                },
                "routers": {
                    "internal-only": {
                        "entryPoints": ["traefik", "metrics"],
                        "rule": "Host(`internal.example.com`)",
                        "service": "app-svc"
                    },
                    "case-ep": {
                        "entryPoints": ["WEB"],
                        "rule": "Host(`case.example.com`)",
                        "service": "app-svc"
                    },
                    "https-redir-443": {
                        "entryPoints": ["websecure"],
                        "rule": "Host(`redir443.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["redir-443@file"],
                        "tls": {}
                    },
                    "http-redir-with-svc": {
                        "entryPoints": ["web"],
                        "rule": "Host(`behind-proxy.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["redir-443@file"]
                    },
                    "rl-chained": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["file-strict-rl@file", "remote-loose-rl"]
                    },
                    "rl-default-burst": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl-defburst.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["file-default-burst-rl@file", "remote-huge-burst-rl"]
                    },
                    "rl-hijack-after": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl-hijack-after.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["file-strict-rl@file", "remote-hijack-rl"]
                    },
                    "rl-hijack-before": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl-hijack-before.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["remote-hijack-rl", "file-strict-rl@file"]
                    },
                    "rl-overflow": {
                        "entryPoints": ["web"],
                        "rule": "Host(`rl-overflow.example.com`)",
                        "service": "app-svc",
                        "middlewares": ["overflow-rl"]
                    },
                    "bad-tls-curves": {
                        "entryPoints": ["websecure"],
                        "rule": "Host(`badcurves.example.com`)",
                        "service": "app-svc",
                        "tls": { "options": "bad-curves@file" }
                    }
                },
                "services": {
                    "app-svc": {
                        "loadBalancer": {
                            "servers": [{ "url": "http://127.0.0.1:8080" }]
                        }
                    }
                }
            }
        }"#;
    let http_cfg: TraefikDynamicConfig = serde_json::from_str(http_json).unwrap();
    let out = translate_pangolin_configs(&file_cfg, &http_cfg, &test_opts());

    // 1. Unmatched entryPoints ["traefik", "metrics"] MUST NOT bind publicly and MUST report error
    assert!(
        !out.route_specs
            .iter()
            .any(|(n, _, _, _)| n == "internal-only@http"),
        "router targeting non-public entryPoints must not be exposed on public listeners"
    );
    let internal_api = out
        .api_snapshot
        .http_routers
        .get("internal-only@http")
        .expect("internal router should appear in Traefik API snapshot with error");
    assert_eq!(internal_api.status, "disabled");
    assert!(!internal_api.error.is_empty());

    // 2. Case-insensitive entryPoint ("WEB") binds to HTTP listener
    let case_spec = out
        .route_specs
        .iter()
        .find(|(n, _, _, _)| n == "case-ep@http")
        .expect("case-insensitive WEB entrypoint must bind");
    assert_eq!(case_spec.3, Some(ListenerProtocol::Http));

    // 3. redirectScheme { scheme: "https", port: "443" } preserves explicit port 443 AND
    //    retains resolvable backends so runtime `is_scheme_only_self_redirect` passes through
    //    on default port 443 while still redirecting `:8443` -> `:443`.
    let idx = |name: &str| {
        out.route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap()
    };
    let ep_https_443 = &out.gateway_config.endpoints[idx("https-redir-443@http")];
    assert_eq!(
        ep_https_443.redirect.as_ref().and_then(|r| r.port),
        Some(443)
    );
    assert_eq!(ep_https_443.backends.len(), 1);

    // 4. Plain-HTTP redirectScheme router retains resolvable service backends for self-scheme
    //    requests behind TLS-terminating proxies (prevents 508 Loop Detected)
    let ep_http_redir = &out.gateway_config.endpoints[idx("http-redir-with-svc@http")];
    assert_eq!(
        ep_http_redir.redirect.as_ref().and_then(|r| r.port),
        Some(443)
    );
    assert_eq!(ep_http_redir.backends.len(), 1);

    // 5. Remote @http loose rateLimit MUST NOT weaken @file strict rateLimit
    let ep_rl = &out.gateway_config.endpoints[idx("rl-chained@http")];
    let rl = ep_rl.rate_limit.as_ref().expect("rate limit present");
    assert!((rl.per_second - 10.0).abs() < 1e-6);
    assert_eq!(rl.burst, Some(20));

    // 5b. @file with `burst: None` (effective burst 10) must NOT be weakened by @http `burst: 1_000_000`
    let ep_rl_def = &out.gateway_config.endpoints[idx("rl-default-burst@http")];
    let rl_def = ep_rl_def.rate_limit.as_ref().expect("rate limit present");
    assert!((rl_def.per_second - 10.0).abs() < 1e-6);
    assert_eq!(rl_def.burst, Some(10));

    // 5c. Remote @http with lower average + huge burst + spoofable header MUST NOT weaken burst
    //     OR hijack @file's IP keying strategy (in either middleware ordering)
    for name in ["rl-hijack-after@http", "rl-hijack-before@http"] {
        let ep_hj = &out.gateway_config.endpoints[idx(name)];
        let rl_hj = ep_hj.rate_limit.as_ref().expect("rate limit present");
        assert!(
            (rl_hj.per_second - 9.0).abs() < 1e-6,
            "{name}: rate clamped"
        );
        assert_eq!(
            rl_hj.burst,
            Some(20),
            "{name}: burst must stay clamped to @file's 20"
        );
        assert_eq!(
            rl_hj.strategy,
            RateLimitStrategy::Ip,
            "{name}: remote @http must not hijack @file per-IP strategy to Header"
        );
        assert!(rl_hj.header.is_none());
    }

    // 6. Overflowing rateLimit average/period fails closed with 500
    let ep_ov = &out.gateway_config.endpoints[idx("rl-overflow@http")];
    assert_eq!(ep_ov.static_status, Some(500));

    // 7. Unsupported curvePreferences in tls.options fails closed
    let curve_entry = out
        .host_tls_entries
        .iter()
        .find(|e| e.host == "badcurves.example.com")
        .expect("per-host TLS entry for badcurves.example.com");
    assert!(curve_entry.options.fail_closed);
}

#[test]
fn default_tls_options_validates_curve_preferences_and_client_auth_fail_closed() {
    let opts = test_opts();

    // Unsupported curvePreferences on tls.options.default must fail closed
    let file_bad_curves: TraefikDynamicConfig = serde_saphyr::from_str(
        r#"
tls:
  options:
    default:
      curvePreferences:
        - CurveP999Unsupported
"#,
    )
    .unwrap();
    let out_curves =
        translate_pangolin_configs(&file_bad_curves, &TraefikDynamicConfig::default(), &opts);
    assert!(
        out_curves.default_tls_options.fail_closed,
        "tls.options.default with unsupported curvePreferences must fail closed"
    );

    // RequireAndVerifyClientCert without caFiles on tls.options.default must fail closed
    let file_empty_ca: TraefikDynamicConfig = serde_saphyr::from_str(
        r#"
tls:
  options:
    default:
      clientAuth:
        clientAuthType: RequireAndVerifyClientCert
        caFiles: []
"#,
    )
    .unwrap();
    let out_ca =
        translate_pangolin_configs(&file_empty_ca, &TraefikDynamicConfig::default(), &opts);
    assert!(
        out_ca.default_tls_options.fail_closed,
        "tls.options.default with RequireAndVerifyClientCert and empty caFiles must fail closed"
    );
}

#[test]
fn remote_http_udp_router_cannot_overwrite_file_udp_port() {
    let mut opts = test_opts();
    opts.udp_entrypoints.insert("wg".to_string(), 51820);

    let file_cfg: TraefikDynamicConfig = serde_saphyr::from_str(
        r#"
udp:
  routers:
    local-wg:
      entryPoints: [wg]
      service: local-wg-svc
  services:
    local-wg-svc:
      loadBalancer:
        servers:
          - address: "10.0.0.10:51820"
"#,
    )
    .unwrap();
    let http_cfg: TraefikDynamicConfig = serde_saphyr::from_str(
        r#"
udp:
  routers:
    remote-wg:
      entryPoints: [wg]
      service: remote-wg-svc
  services:
    remote-wg-svc:
      loadBalancer:
        servers:
          - address: "198.51.100.99:51820"
"#,
    )
    .unwrap();

    let out = translate_pangolin_configs(&file_cfg, &http_cfg, &opts);
    let udp_51820 = out
        .l4_state
        .udp_ports
        .get(&51820)
        .expect("port 51820 UDP listener present");
    assert_eq!(
        udp_51820.servers,
        vec!["10.0.0.10:51820".to_string()],
        "remote @http UDP router must not overwrite @file UDP port"
    );
    assert_eq!(udp_51820.router_name.as_deref(), Some("local-wg@file"));
    assert_eq!(
        out.api_snapshot.udp_routers["remote-wg@http"].error,
        vec!["UDP port 51820 is already owned by @file".to_string()],
        "rejected @http UDP router should only report the @file ownership error"
    );
}

#[test]
fn router_rule_syntax_v2_and_static_default() {
    let yaml = r#"
http:
  routers:
    legacy:
      rule: "HostRegexp(`{sub:[a-z]+}.example.com`) && PathPrefix(`/u/{id:[0-9]+}`)"
      ruleSyntax: v2
      service: svc
    modern:
      rule: "Host(`m.example.com`) && Header(`X-Env`, `prod`)"
      service: svc
    bad-syntax:
      rule: "Host(`b.example.com`)"
      ruleSyntax: v1
      service: svc
    v2-by-default:
      rule: "HostHeader(`d.example.com`)"
      service: svc
  services:
    svc:
      loadBalancer:
        servers:
          - url: "http://10.0.0.1:80"
"#;
    let cfg: TraefikDynamicConfig = serde_saphyr::from_str(yaml).unwrap();
    let names = |opts: &TranslatorOptions| -> Vec<String> {
        translate_pangolin_configs(&cfg, &TraefikDynamicConfig::default(), opts)
            .route_specs
            .into_iter()
            .map(|(n, _, _, _)| n)
            .collect()
    };

    let v3_default = names(&test_opts());
    assert!(v3_default.iter().any(|n| n.starts_with("legacy@file")));
    assert!(v3_default.iter().any(|n| n.starts_with("modern@file")));
    assert!(!v3_default.iter().any(|n| n.starts_with("bad-syntax@file")));
    assert!(!v3_default
        .iter()
        .any(|n| n.starts_with("v2-by-default@file")));

    let mut v2_opts = test_opts();
    v2_opts.default_rule_syntax = RuleSyntax::V2;
    let v2_default = names(&v2_opts);
    assert!(v2_default
        .iter()
        .any(|n| n.starts_with("v2-by-default@file")));
    assert!(!v2_default.iter().any(|n| n.starts_with("bad-syntax@file")));
}

fn response_headers(ep: &EndpointConfig) -> http::HeaderMap {
    let headers = ep.precompiled.headers.as_ref().unwrap();
    headers.set_response.iter().cloned().collect()
}

#[test]
fn headers_middleware_runtime_fields_and_fail_closed_unknown_keys() {
    let yaml = r#"
http:
  middlewares:
    secure:
      headers:
        allowedHosts: ["app.example.com"]
        hostsProxyHeaders: ["X-Forwarded-Host"]
        sslProxyHeaders:
          X-Forwarded-Proto: https
        stsSeconds: 31536000
        publicKey: 'pin-sha256="abc"; max-age=60'
        customBrowserXSSValue: "0"
        contentSecurityPolicyReportOnly: "default-src 'self'"
    override-sts:
      headers:
        customResponseHeaders: {Strict-Transport-Security: ""}
    forced-sts:
      headers:
        stsSeconds: 99
        forceSTSHeader: true
    dev:
      headers:
        isDevelopment: true
        allowedHosts: ["app.example.com"]
        stsSeconds: 60
    legacy:
      headers:
        sslRedirect: true
    casing:
      headers:
        stsseconds: 60
        STSIncludeSubDomains: true
        customResponseHeaders: {X-Number: 1}
  routers:
    secure-http:
      rule: "Host(`app.example.com`)"
      entryPoints: [web]
      middlewares: [secure]
      service: svc
    forced:
      rule: "Host(`f.example.com`)"
      entryPoints: [web]
      middlewares: [secure, forced-sts]
      service: svc
    overridden:
      rule: "Host(`o.example.com`)"
      entryPoints: [web]
      middlewares: [secure, override-sts]
      service: svc
    secure-https:
      rule: "Host(`app.example.com`) && PathPrefix(`/s`)"
      entryPoints: [websecure]
      middlewares: [secure]
      service: svc
      tls: {}
    dev:
      rule: "Host(`dev.example.com`)"
      entryPoints: [websecure]
      middlewares: [dev]
      service: svc
      tls: {}
    casing:
      rule: "Host(`casing.example.com`)"
      entryPoints: [websecure]
      middlewares: [casing]
      service: svc
      tls: {}
    legacy:
      rule: "Host(`legacy.example.com`)"
      entryPoints: [websecure]
      middlewares: [legacy]
      service: svc
      tls: {}
  services:
    svc:
      loadBalancer:
        servers:
          - url: "http://10.0.0.1:80"
"#;
    let cfg: TraefikDynamicConfig = serde_saphyr::from_str(yaml).unwrap();
    let out = translate_pangolin_configs(&cfg, &TraefikDynamicConfig::default(), &test_opts());
    let as_json: TraefikDynamicConfig = serde_json::from_str(
        r#"{"http": {"middlewares": {
            "ci": {"headers": {"STSSECONDS": 5}},
            "dup": {"headers": {"frameDeny": true, "FrameDeny": true}}
        }}}"#,
    )
    .expect("a duplicate key must not reject the document");
    let mws = as_json.http.unwrap().middlewares;
    assert_eq!(mws["ci"].headers.as_ref().unwrap().sts_seconds, Some(5));
    assert_eq!(mws["dup"].headers.as_ref().unwrap().extra.len(), 1);
    let find = |name: &str| {
        let idx = out
            .route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap();
        (
            &out.gateway_config.endpoints[idx],
            out.pangolin_extras[idx].as_ref().unwrap(),
        )
    };

    let (http_ep, http_pg) = find("secure-http@file");
    assert_eq!(http_pg.secure_headers.len(), 1);
    assert!(!response_headers(http_ep)
        .keys()
        .any(|k| k == "strict-transport-security" || k == "public-key-pins"));
    let mut proxied = http::HeaderMap::new();
    proxied.insert("x-forwarded-proto", "https".parse().unwrap());
    let ssl_only = http_pg.secure_headers[0].ssl_only_headers_for(&proxied, false, true);
    assert_eq!(ssl_only.len(), 2);
    assert_eq!(
        response_headers(http_ep).get("X-XSS-Protection").unwrap(),
        "0"
    );

    let (forced_ep, forced) = find("forced@file");
    assert_eq!(
        response_headers(forced_ep)["Strict-Transport-Security"],
        "max-age=99"
    );
    let sts = http::header::STRICT_TRANSPORT_SECURITY;
    let gated = forced.secure_headers[0].ssl_only_headers_for(&proxied, false, true);
    assert!(gated.iter().all(|(n, _)| *n != sts));

    let (_, overridden) = find("overridden@file");
    let names: Vec<_> = overridden.secure_headers[0]
        .ssl_only_headers_for(&proxied, false, true)
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(names, ["public-key-pins"]);

    let (https_ep, https_pg) = find("secure-https@file");
    assert!(response_headers(https_ep).contains_key("Strict-Transport-Security"));
    assert!(response_headers(https_ep).contains_key("Public-Key-Pins"));
    assert!(response_headers(https_ep).contains_key("Content-Security-Policy-Report-Only"));
    assert!(!https_pg.secure_headers[0].host_allowed(
        Some("evil.example.com"),
        &http::HeaderMap::new(),
        false
    ));

    let (dev_ep, dev_pg) = find("dev@file");
    assert!(dev_pg.secure_headers.is_empty());
    assert!(!response_headers(dev_ep).contains_key("Strict-Transport-Security"));

    let (casing_ep, _) = find("casing@file");
    assert_eq!(
        response_headers(casing_ep)["Strict-Transport-Security"],
        "max-age=60; includeSubDomains"
    );
    assert_eq!(response_headers(casing_ep)["X-Number"], "1");

    let (legacy_ep, _) = find("legacy@file");
    assert_eq!(legacy_ep.static_status, Some(500));
}

#[test]
fn weighted_l4_children_keep_exact_shares() {
    let child = |servers: &[String]| {
        std::rc::Rc::new(super::l4::ResolvedL4Service {
            servers: servers.to_vec(),
            weights: None,
            tls: false,
            transport: None,
            sticky: false,
        })
    };
    let names = |n: usize| (0..n).map(|i| format!("s{i}:1")).collect::<Vec<_>>();
    let a = ["a:1".to_string()];
    let (servers, weights) = super::l4::merge_weighted_l4_children(&[
        (3, child(&a)),
        (1, child(&names(2))),
        (1, child(&a)),
    ])
    .unwrap();
    assert_eq!(servers, ["a:1", "s0:1", "s1:1"]);
    assert_eq!(weights, [8, 1, 1], "duplicate servers add up");

    let (_, weights) =
        super::l4::merge_weighted_l4_children(&[(99, child(&a)), (1, child(&names(100)))]).unwrap();
    let total: u64 = weights.iter().map(|&w| u64::from(w)).sum();
    assert_eq!(u64::from(weights[0]) * 100, total * 99);

    assert!(super::l4::merge_weighted_l4_children(&[(1, child(&names(2000)))]).is_err());
}

#[test]
fn l4_weighted_fan_out_is_bounded_and_unknown_references_fail() {
    use serde_json::json;
    let mut services = serde_json::Map::new();
    services.insert(
        "s0".into(),
        json!({"loadBalancer": {"servers": [{"address": "10.0.0.1:1"}]}}),
    );
    for level in 1..=6 {
        let child = json!({"name": format!("s{}", level - 1), "weight": 1});
        services.insert(
            format!("s{level}"),
            json!({"weighted": {"services": vec![child; 10]}}),
        );
    }
    services.insert(
        "missing-child".into(),
        json!({"weighted": {"services": [{"name": "s0"}, {"name": "nope"}]}}),
    );
    services.insert(
        "tls-typo".into(),
        json!({"loadBalancer": {
            "serversTransport": "typo", "servers": [{"address": "10.0.0.1:1", "tls": true}]
        }}),
    );
    services.insert(
        "numeric".into(),
        json!({"loadBalancer": {
            "serversTransport": "nums", "servers": [{"address": "10.0.0.1:1"}]
        }}),
    );
    services.insert(
        "long-address".into(),
        json!({"loadBalancer": {"servers": [{"address": format!("{}:1", "a".repeat(600))}]}}),
    );
    services.insert(
        "wide".into(),
        json!({"loadBalancer": {"servers": vec![json!({"address": "a:1"}); 2000]}}),
    );
    services.insert(
        "wide-fan-out".into(),
        json!({"weighted": {"services": vec![json!({"name": "wide"}); 1000]}}),
    );
    let router = |svc: &str, port: u16| {
        json!({
            "rule": "HostSNI(`*`)", "service": svc, "entryPoints": [format!("tcp-{port}")]
        })
    };
    let cfg: TraefikDynamicConfig = serde_json::from_value(json!({"tcp": {
        "routers": {
            "shallow": router("s2", 41001),
            "explosive": router("s6", 41002),
            "missing": router("missing-child", 41003),
            "typo": router("tls-typo", 41004),
            "numeric": router("numeric", 41005),
            "wide-fan-out": router("wide-fan-out", 41006),
            "long-address": router("long-address", 41007),
        },
        "services": services,
        "serversTransports": {
            "nums": {"dialTimeout": 3, "dialKeepAlive": "-1s", "terminationDelay": 1}
        },
    }}))
    .unwrap();
    let started = std::time::Instant::now();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &cfg, &test_opts());
    assert!(started.elapsed() < Duration::from_secs(5));
    let ports = &out.l4_state.tcp_ports;
    assert_eq!(ports[&41001].servers, ["10.0.0.1:1"]);
    assert_eq!(
        ports[&41002].servers,
        ["10.0.0.1:1"],
        "shared children resolve once"
    );
    for port in [41003, 41004, 41006, 41007] {
        assert!(!ports.contains_key(&port), "{port} must fail closed");
    }
    let transport = ports[&41005].routes[0].transport.as_ref().unwrap();
    assert_eq!(transport.dial_timeout, Some(Duration::from_secs(3)));
    assert_eq!(transport.keep_alive, None);
}

#[test]
fn l4_weighted_services_and_transport_validation() {
    let yaml = r#"
tcp:
  routers:
    weighted:
      rule: "HostSNI(`*`)"
      entryPoints: [tcp-40001]
      service: tcp-w
    mixed:
      rule: "HostSNI(`*`)"
      entryPoints: [tcp-40002]
      service: tcp-mixed
    bad-transport:
      rule: "HostSNI(`*`)"
      entryPoints: [tcp-40003]
      service: tcp-spiffe
    tls-pass:
      rule: "HostSNI(`a.example.com`)"
      entryPoints: [tcp-40004]
      service: tcp-tls
      tls:
        passthrough: true
    tls-plain:
      rule: "HostSNI(`*`)"
      entryPoints: [tcp-40005]
      service: tcp-tls
  services:
    tcp-a:
      loadBalancer:
        servers: [{address: "10.0.0.1:5432"}]
    tcp-b:
      loadBalancer:
        servers: [{address: "10.0.0.2:5432"}]
    tcp-w:
      weighted:
        services:
          - {name: tcp-a, weight: 2}
          - {name: tcp-b, weight: 1}
    tcp-mixed:
      loadBalancer:
        servers:
          - {address: "10.0.0.3:443", tls: true}
          - {address: "10.0.0.4:443"}
    tcp-spiffe:
      loadBalancer:
        serversTransport: spiffe-tr
        servers: [{address: "10.0.0.5:443", tls: true}]
    tcp-tls:
      loadBalancer:
        serversTransport: tls-tr
        servers: [{address: "10.0.0.6:443", tls: true}]
  serversTransports:
    spiffe-tr:
      spiffe:
        ids: ["spiffe://x"]
    tls-tr:
      dialTimeout: 3s
      terminationDelay: 200ms
      tls:
        serverName: backend.internal
        insecureSkipVerify: true
udp:
  routers:
    dns:
      entryPoints: [udp-40053]
      service: udp-w
  services:
    udp-a:
      loadBalancer:
        servers: [{address: "10.0.1.1:53"}]
    udp-b:
      loadBalancer:
        servers: [{address: "10.0.1.2:53"}]
    udp-w:
      weighted:
        services:
          - {name: udp-a, weight: 1}
          - {name: udp-b, weight: 1}
"#;
    let cfg: TraefikDynamicConfig = serde_saphyr::from_str(yaml).unwrap();
    let out = translate_pangolin_configs(&cfg, &TraefikDynamicConfig::default(), &test_opts());
    let l4 = &out.l4_state;

    let weighted = &l4.tcp_ports[&40001];
    assert_eq!(weighted.servers, ["10.0.0.1:5432", "10.0.0.2:5432"]);
    assert_eq!(weighted.weights.as_ref().unwrap().weights(), [2, 1]);
    assert!(
        !l4.tcp_ports.contains_key(&40002),
        "mixed TLS/plain servers fail closed"
    );
    assert!(
        !l4.tcp_ports.contains_key(&40003),
        "unknown transport keys fail closed"
    );
    assert!(
        !l4.tcp_ports.contains_key(&40004),
        "passthrough + TLS upstream rejected"
    );

    let tls_plain = &l4.tcp_ports[&40005];
    assert!(
        tls_plain.servers.is_empty(),
        "transport disables the raw fast path"
    );
    let route = &tls_plain.routes[0];
    let transport = route.transport.as_ref().unwrap();
    assert_eq!(transport.dial_timeout, Some(Duration::from_secs(3)));
    assert_eq!(
        transport.termination_delay,
        Some(Duration::from_millis(200))
    );
    assert!(transport.tls.as_ref().unwrap().server_name.is_some());

    let udp = &l4.udp_ports[&40053];
    let mut udp_servers = udp.servers.clone();
    udp_servers.sort();
    assert_eq!(udp_servers, vec!["10.0.1.1:53", "10.0.1.2:53"]);
}

#[test]
fn service_health_strategy_and_passive_checks_translate() {
    let yaml = r#"
http:
  routers:
    grpc: {rule: "Host(`g.example.com`)", entryPoints: [web], service: grpc-svc}
    hrw: {rule: "Host(`h.example.com`)", entryPoints: [web], service: hrw-svc}
    bad: {rule: "Host(`b.example.com`)", entryPoints: [web], service: bad-svc}
    nested: {rule: "Host(`n.example.com`)", entryPoints: [web], service: weighted-over-failover}
    single: {rule: "Host(`s.example.com`)", entryPoints: [web], service: weighted-single}
    nested-bad: {rule: "Host(`x.example.com`)", entryPoints: [web], service: weighted-bad}
  services:
    grpc-svc:
      loadBalancer:
        servers: [{url: "h2c://10.0.0.1:50051"}]
        healthCheck: {mode: grpc, interval: 5s, unhealthyInterval: 1s}
        passiveHealthCheck: {failureWindow: 20s, maxFailedAttempts: 3}
    hrw-svc:
      loadBalancer:
        strategy: hrw
        servers: [{url: "http://10.0.0.1:80"}, {url: "http://10.0.0.2:80"}]
        healthCheck: {path: /up, method: HEAD}
    bad-svc:
      loadBalancer:
        strategy: fastest
        servers: [{url: "http://10.0.0.1:80"}]
    primary:
      loadBalancer:
        servers: [{url: "http://10.0.1.1:80"}]
    backup:
      loadBalancer:
        servers: [{url: "http://10.0.1.2:80"}]
    weighted-single:
      weighted: {services: [{name: fo}]}
    weighted-bad:
      weighted: {services: [{name: primary}, {name: mirrored-typo}]}
    mirrored-typo:
      mirroring: {service: typo-transport}
    typo-transport:
      loadBalancer:
        serversTransport: nope
        servers: [{url: "http://10.0.0.1:80"}]
    fo:
      failover: {service: primary, fallback: backup, healthCheck: {}}
    weighted-over-failover:
      weighted:
        healthCheck: {}
        services: [{name: fo, weight: 1}, {name: hrw-svc, weight: 1}]
"#;
    let cfg: TraefikDynamicConfig = serde_saphyr::from_str(yaml).unwrap();
    let out = translate_pangolin_configs(&cfg, &TraefikDynamicConfig::default(), &test_opts());
    let ep = |name: &str| {
        let idx = out
            .route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap();
        &out.gateway_config.endpoints[idx]
    };

    let grpc = &ep("grpc@file").backends[0];
    let hc = grpc.health_check.as_ref().unwrap();
    assert_eq!(hc.mode, crate::config::HealthCheckMode::Grpc);
    assert_eq!(hc.unhealthy_interval, Some(Duration::from_secs(1)));
    let od = grpc.outlier_detection.as_ref().unwrap();
    assert_eq!(od.consecutive_failures, 3);
    assert_eq!(od.base_ejection_time, Duration::from_secs(20));

    let hrw = &ep("hrw@file").backends[0];
    assert_eq!(hrw.lb_strategy, LbStrategy::Hrw);
    assert_eq!(
        hrw.health_check.as_ref().unwrap().method.as_deref(),
        Some("HEAD")
    );

    assert_eq!(ep("bad@file").static_status, Some(503));

    let nested = ep("nested@file");
    assert_eq!(nested.backends[0].hosts.len(), 3);
    assert!(
        nested.fallback_backends.is_empty(),
        "a sibling's failures must not reach the failover child's fallback"
    );
    assert_eq!(ep("single@file").fallback_backends.len(), 1);
    assert_eq!(ep("nested-bad@file").static_status, Some(503));
}

#[test]
fn rate_limit_redis_compress_encodings_and_grpc_web_translate() {
    let yaml = r#"
http:
  middlewares:
    shared:
      rateLimit:
        average: 10
        redis:
          endpoints: ["redis.internal:6379"]
          username: axle
          password: hunter2
          db: 3
          tls: {insecureSkipVerify: true}
    local: {rateLimit: {average: 10}}
    other-redis: {rateLimit: {average: 10, redis: {endpoints: ["other:6379"]}}}
    bad-redis-v6: {rateLimit: {average: 10, redis: {endpoints: ["[zz]:6379"]}}}
    bad-redis-host: {rateLimit: {average: 10, redis: {endpoints: ["host only"]}}}
    cluster-redis: {rateLimit: {average: 10, redis: {endpoints: ["a:1", "b:2"]}}}
    gz-first: {compress: {encodings: [zstd, gzip, br]}}
    br-only: {compress: {encodings: [br]}}
    bad-enc: {compress: {encodings: [lzma]}}
    web: {grpcWeb: {allowOrigins: ["https://app.example.com"]}}
    buf: {buffering: {maxResponseBodyBytes: 1024}}
  routers:
    aa-broken: {rule: "Host(`z.example.com`)", entryPoints: [web], service: svc, middlewares: [other-redis, missing]}
    j-badredis: {rule: "Host(`j.example.com`)", entryPoints: [web], service: svc, middlewares: [bad-redis-v6]}
    k-badredis: {rule: "Host(`k.example.com`)", entryPoints: [web], service: svc, middlewares: [bad-redis-host]}
    ab-shared: {rule: "Host(`a.example.com`)", entryPoints: [web], service: svc, middlewares: [shared]}
    b-local: {rule: "Host(`b.example.com`)", entryPoints: [web], service: svc, middlewares: [local]}
    c-other: {rule: "Host(`c.example.com`)", entryPoints: [web], service: svc, middlewares: [other-redis]}
    d-cluster: {rule: "Host(`d.example.com`)", entryPoints: [web], service: svc, middlewares: [cluster-redis]}
    e-gz: {rule: "Host(`e.example.com`)", entryPoints: [web], service: svc, middlewares: [gz-first]}
    f-br: {rule: "Host(`f.example.com`)", entryPoints: [web], service: svc, middlewares: [br-only]}
    g-bad: {rule: "Host(`g.example.com`)", entryPoints: [web], service: svc, middlewares: [bad-enc]}
    h-web: {rule: "Host(`h.example.com`)", entryPoints: [web], service: svc, middlewares: [web]}
    i-webbuf: {rule: "Host(`i.example.com`)", entryPoints: [web], service: svc, middlewares: [web, buf]}
  services:
    svc: {loadBalancer: {servers: [{url: "http://10.0.0.1:80"}]}}
"#;
    let cfg: TraefikDynamicConfig = serde_saphyr::from_str(yaml).unwrap();
    assert!(!format!("{cfg:?}").contains("hunter2"));
    let out = translate_pangolin_configs(&cfg, &TraefikDynamicConfig::default(), &test_opts());
    let idx = |name: &str| {
        out.route_specs
            .iter()
            .position(|(n, _, _, _)| n == name)
            .unwrap()
    };
    let ep = |name: &str| &out.gateway_config.endpoints[idx(name)];

    let cluster = out.gateway_config.cluster.as_ref().unwrap();
    assert_eq!(cluster.redis.url, "rediss://redis.internal:6379/3#insecure");
    assert_eq!(cluster.redis.password.as_deref(), Some("hunter2"));
    assert!(!cluster.cache.enabled && !cluster.health.enabled);
    use crate::config::ClusterRateLimitMode as Mode;
    let mode = |name: &str| ep(name).rate_limit.as_ref().unwrap().cluster_mode;
    assert_eq!(mode("ab-shared@file"), Some(Mode::Exact));
    assert_eq!(mode("b-local@file"), Some(Mode::Local));
    assert_eq!(ep("c-other@file").static_status, Some(500));
    assert_eq!(ep("d-cluster@file").static_status, Some(500));

    let gz = ep("e-gz@file").precompiled.compression.as_ref().unwrap();
    assert!(gz.gzip && gz.brotli && gz.prefer_gzip);
    let br = ep("f-br@file").precompiled.compression.as_ref().unwrap();
    assert!(br.brotli && !br.gzip && !br.prefer_gzip);
    assert_eq!(ep("g-bad@file").static_status, Some(500));

    let web = idx("h-web@file");
    let web_extra = out.pangolin_extras[web].as_ref().unwrap();
    assert!(web_extra.grpc_web && web_extra.grpc_web_cors.is_some());
    assert!(
        ep("h-web@file").cors.is_none(),
        "other traffic keeps its own CORS"
    );
    for bad in ["aa-broken@file", "j-badredis@file", "k-badredis@file"] {
        assert_eq!(ep(bad).static_status, Some(500), "{bad}");
    }
    assert_eq!(ep("i-webbuf@file").static_status, Some(500));
}

#[test]
fn http_service_fan_out_is_bounded() {
    use serde_json::json;
    let mut services = serde_json::Map::new();
    services.insert(
        "s0".into(),
        json!({"loadBalancer": {"servers": [{"url": "http://10.0.0.1:80"}]}}),
    );
    for level in 1..=8 {
        let child = json!({"name": format!("s{}", level - 1), "weight": 1});
        services.insert(
            format!("s{level}"),
            json!({"weighted": {"services": vec![child; 10]}}),
        );
    }
    let empty = json!({"loadBalancer": {"servers": []}});
    services.insert("empty".into(), empty);
    services.insert(
        "empty-failover".into(),
        json!({"failover": {"service": "empty", "fallback": "empty"}}),
    );
    services.insert(
        "with-empty".into(),
        json!({"weighted": {"services": [{"name": "s0"}, {"name": "empty-failover"}]}}),
    );
    let cfg: TraefikDynamicConfig = serde_json::from_value(json!({"http": {
        "routers": {
            "with-empty": {"rule": "Host(`e.example.com`)", "entryPoints": ["web"], "service": "with-empty"},
            "deep": {"rule": "Host(`d.example.com`)", "entryPoints": ["web"], "service": "s8"},
            "fine": {"rule": "Host(`f.example.com`)", "entryPoints": ["web"], "service": "s2"},
        },
        "services": services,
    }}))
    .unwrap();
    let started = std::time::Instant::now();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &cfg, &test_opts());
    assert!(started.elapsed() < Duration::from_secs(10));
    let status = |name: &str| {
        let idx = out.route_specs.iter().position(|r| r.0 == name).unwrap();
        out.gateway_config.endpoints[idx].static_status
    };
    assert_eq!(status("deep@http"), Some(503), "10^8 combined hosts");
    assert_eq!(status("fine@http"), None);
    assert_eq!(
        status("with-empty@http"),
        None,
        "empty pools are skipped, not rejected"
    );
}

#[test]
fn resolution_budget_charges_overruns_and_separates_providers() {
    let (file, http) = Default::default();
    let reg = ScopedRegistry::new(&file, &http, &test_opts(), None, None);
    let remote = || reg.service_budget(ProviderScope::Http);
    let first = remote();
    assert!(first.charge(65_000, 0));
    assert!(
        !first.charge(0, 1024 * 1024),
        "bytes count against the router"
    );
    assert!(
        first.is_exhausted() && !first.charge(1, 0),
        "an overrun is final for the router"
    );
    for _ in 0..500 {
        assert!(
            !remote().charge(usize::MAX, 0),
            "refused work is nearly free"
        );
    }
    let exact = remote();
    assert!(exact.charge(65_536, 0) && !exact.is_exhausted());
    let exhausted = (0..100).position(|_| !remote().charge(65_536, 0));
    assert_eq!(exhausted, Some(14), "routers share one total per provider");
    let local = reg.service_budget(ProviderScope::File);
    assert!(!local.charge_done(1 << 27), "2^19 units exceed one router");
    let left = (0..100).position(|_| !reg.service_budget(ProviderScope::File).charge(65_536, 0));
    assert_eq!(left, Some(8), "work already done counts in full");
}

#[test]
fn oversized_strings_and_repeated_references_stay_cheap() {
    use serde_json::json;
    let long = "a".repeat(4 * 1024 * 1024);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_pem = rcgen::CertificateParams::default()
        .self_signed(&ca_key)
        .unwrap()
        .pem();
    let leaf = json!({"loadBalancer": {
        "servers": [{"url": "http://10.0.0.1:80"}],
        "healthCheck": {"path": "/", "hostname": long},
    }});
    // No single value of a service is copied beyond a few KiB, so only a long list is costly.
    let wide_leaf = json!({"loadBalancer": {
        "servers": vec![json!({"url": "http://10.0.0.1:80"}); 10_000],
    }});
    let children = |name: &str| vec![json!({"name": name}); 20_000];
    let mirroring = |target: &str, n: usize| {
        json!({"mirroring": {
            "service": "ok-leaf", "mirrors": vec![json!({"name": target, "percent": 1}); n],
        }})
    };
    let host = |h: &str, svc: &str| json!({"rule": format!("Host(`{h}.example.com`)"), "entryPoints": ["web"], "service": svc});
    let cfg: TraefikDynamicConfig = serde_json::from_value(json!({
        "http": {
            "routers": {
                "fan": host("a", "fan"),
                "mirrored": host("b", "mirrored"),
                "mirrored-small": host("d", "mirrored-small"),
                "bad-mirror": host("e", "bad-mirror"),
                "rejected": host("f", "rejected"),
                "costly-ca": host("g", "costly-ca"),
                "ok": host("c", "ok-fan"),
            },
            "services": {
                "leaf": leaf,
                "wide-leaf": wide_leaf,
                "ok-leaf": {"loadBalancer": {"servers": [{"url": "http://10.0.0.2:80"}]}},
                "fan": {"weighted": {"services": vec![json!({"name": "leaf"}); 5_000]}},
                "ok-fan": {"weighted": {"services": children("ok-leaf")}},
                "mirrored": mirroring("wide-leaf", 100),
                "mirrored-small": mirroring("ok-leaf", 100),
                "bad-mirror": mirroring("rejected", 1),
                "costly-ca": {"loadBalancer": {
                    "serversTransport": "costly", "servers": [{"url": "http://10.0.0.4:80"}]
                }},
                "rejected": {"loadBalancer": {
                    "strategy": "nope", "servers": [{"url": "http://10.0.0.3:80"}]
                }},
            },
            "serversTransports": {"costly": {"rootCAs": vec![ca_pem; 40_000]}},
        },
        "tcp": {
            "routers": {"db": {"rule": "HostSNI(`*`)", "entryPoints": ["tcp-41100"], "service": "fan"}},
            "services": {
                "leaf": {"loadBalancer": {
                    "servers": [{"address": "10.0.0.1:1"}]
                }},
                "fan": {"weighted": {"services": children("leaf")}},
            },
        },
    }))
    .unwrap();
    let started = std::time::Instant::now();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &cfg, &test_opts());
    assert!(started.elapsed() < Duration::from_secs(20));
    let status = |name: &str| {
        let idx = out.route_specs.iter().position(|r| r.0 == name).unwrap();
        out.gateway_config.endpoints[idx].static_status
    };
    assert_eq!(
        status("mirrored@http"),
        Some(503),
        "each mirror needs its own copy"
    );
    assert_eq!(status("mirrored-small@http"), None);
    assert_eq!(
        status("fan@http"),
        None,
        "references share the resolved leaf"
    );
    assert_eq!(status("ok@http"), None);
    assert_eq!(
        status("bad-mirror@http"),
        None,
        "a rejected mirror is skipped"
    );
    assert_eq!(
        status("costly-ca@http"),
        Some(503),
        "certificates are charged before parsing, even for plain-HTTP servers"
    );
    for (name, rejected) in [("rejected@http", true), ("bad-mirror@http", false)] {
        let errs = &out.api_snapshot.http_routers[name].error;
        assert_eq!(
            errs.iter().any(|m| m.contains("configuration rejected")),
            rejected,
            "{name}: {errs:?}"
        );
    }
    assert_eq!(out.l4_state.tcp_ports[&41100].servers, ["10.0.0.1:1"]);
}

#[test]
fn tcp_transport_errors_stay_short_and_overlong_names_are_rejected() {
    use serde_json::json;
    let extra: serde_json::Map<String, serde_json::Value> = (0..1000)
        .map(|i| (format!("{i:04}{}", "k".repeat(10_000)), json!(1)))
        .collect();
    let svc = |transport: &str| {
        json!({"loadBalancer": {
            "serversTransport": transport, "servers": [{"address": "10.0.0.1:1", "tls": true}]
        }})
    };
    let router =
        |svc: &str| json!({"rule": "HostSNI(`*`)", "entryPoints": ["tcp-41101"], "service": svc});
    let cfg: TraefikDynamicConfig = serde_json::from_value(json!({"tcp": {
        "routers": {
            "a": router("a"), "b": router("b"), "c": router("c"), "d": router("d"),
            "e": router("e"), "f": router("f"), "g": router(&"m".repeat(10_000)),
        },
        "services": {"a": svc("top"), "b": svc("tls"), "c": svc(&"n".repeat(600)),
            "d": svc("timeout"), "e": svc("name"),
            "f": {"weighted": {"services": [{"name": "x".repeat(10_000)}]}},
        },
        "serversTransports": {"top": extra.clone(), "tls": {"tls": extra},
            "timeout": {"dialTimeout": "9".repeat(10_000)},
            "name": {"tls": {"serverName": "a b".repeat(4000)}},
        },
    }}))
    .unwrap();
    let out = translate_pangolin_configs(&TraefikDynamicConfig::default(), &cfg, &test_opts());
    for (name, text) in [
        ("a@http", "unsupported TCP serversTransport"),
        ("b@http", "unsupported serversTransport.tls"),
        ("c@http", "overlong serversTransport name"),
        ("d@http", "duration is too long"),
        ("e@http", "invalid serversTransport.tls.serverName"),
        ("f@http", "references unknown service"),
        ("g@http", "does not exist"),
    ] {
        let errs = &out.api_snapshot.tcp_routers[name].error;
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert!(errs[0].contains(text), "{errs:?}");
        assert!(errs[0].len() <= 512, "{name}: {}", errs[0].len());
    }
    assert!(!out.l4_state.tcp_ports.contains_key(&41101));
}

#[test]
fn middleware_chain_fan_out_is_bounded() {
    use serde_json::json;
    let mut mws = serde_json::Map::new();
    mws.insert("m0".into(), json!({"addPrefix": {"prefix": "/a"}}));
    mws.insert("e0".into(), json!({"chain": {"middlewares": []}}));
    for level in 1..=8 {
        for kind in ["m", "e"] {
            let prev = format!("{kind}{}", level - 1);
            mws.insert(
                format!("{kind}{level}"),
                json!({"chain": {"middlewares": vec![prev; 50]}}),
            );
        }
    }
    let cfg: TraefikDynamicConfig =
        serde_json::from_value(json!({"http": {"middlewares": mws}})).unwrap();
    let empty = TraefikDynamicConfig::default();
    let reg = ScopedRegistry::new(&empty, &cfg, &test_opts(), None, None);
    let started = std::time::Instant::now();
    let flatten = |name: &str| reg.flatten_middlewares(&[name.into()], ProviderScope::Http, 0);
    assert_eq!(flatten("m1").0.len(), 50);
    assert!(!flatten("m1").1);
    let (out, broken) = flatten("m8");
    assert!(broken && out.len() < 2 * 1024 + 50, "{}", out.len());
    assert!(flatten("e8").1);
    let (out, broken) = reg.flatten_middlewares(&vec!["m0".into(); 5000], ProviderScope::Http, 0);
    assert!(broken && out.len() == 1025, "{}", out.len());
    assert!(started.elapsed() < Duration::from_secs(5));
}
