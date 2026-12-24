mod cluster_and_reload_tests {
    use super::super::*;

    #[test]
    fn cluster_health_pool_id_uses_host_identity_only() {
        let hosts_a = vec!["http://10.0.0.1:8080".into(), "http://10.0.0.2:8080".into()];
        let hosts_b = vec!["http://10.0.0.1:8080".into(), "http://10.0.0.3:8080".into()];

        let id_no_disc_1 = cluster_health_pool_id(&[], "GET", "/v1/data", 0, &hosts_a, None);
        let id_no_disc_2 = cluster_health_pool_id(&[], "GET", "/v1/data", 0, &hosts_a, None);
        assert_eq!(
            id_no_disc_1, id_no_disc_2,
            "identical host identity must produce identical cluster pool id"
        );

        let id_diff_hosts = cluster_health_pool_id(&[], "GET", "/v1/data", 0, &hosts_b, None);
        assert_ne!(
            id_no_disc_1, id_diff_hosts,
            "pools with different hosts must produce different cluster pool ids"
        );

        let ep_hosts_a = vec!["api.example.com".to_string()];
        let ep_hosts_b = vec!["admin.example.com".to_string()];
        assert_ne!(
            cluster_health_pool_id(&ep_hosts_a, "GET", "/v1/data", 0, &hosts_a, None),
            cluster_health_pool_id(&ep_hosts_b, "GET", "/v1/data", 0, &hosts_a, None),
            "same method/path on different endpoint hosts must get distinct cluster pool ids"
        );

        // Two full BackendConfigs with the same hosts but different health_check / outlier settings
        // must yield the same cluster pool id (while their SIGHUP HealthPoolFingerprint differs).
        let cfg_hc = GatewayConfig::from_yaml_str(
            r#"
version: 1
name: id-test-hc
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://10.0.0.1:8080", "http://10.0.0.2:8080"]
        url_pattern: "/data"
        health_check:
          path: "/health"
          interval: "5s"
          timeout: "1s"
          healthy_threshold: 2
          unhealthy_threshold: 3
"#,
        )
        .expect("cfg_hc");
        let cfg_od = GatewayConfig::from_yaml_str(
            r#"
version: 1
name: id-test-od
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://10.0.0.1:8080", "http://10.0.0.2:8080"]
        url_pattern: "/data"
        outlier_detection:
          consecutive_failures: 1000
          base_ejection_time: "10s"
          max_ejection_time: "30s"
"#,
        )
        .expect("cfg_od");
        let backend_hc = &cfg_hc.endpoints[0].backends[0];
        let backend_od = &cfg_od.endpoints[0].backends[0];

        let weights_a = vec![1u32; hosts_a.len()];
        assert_ne!(
            HealthPoolFingerprint::from_backend(&hosts_a, &weights_a, backend_hc),
            HealthPoolFingerprint::from_backend(&hosts_a, &weights_a, backend_od),
            "SIGHUP HealthPoolFingerprint must still distinguish health_check vs outlier_detection"
        );
        assert_eq!(
            cluster_health_pool_id(
                &[],
                "GET",
                "/v1/data",
                0,
                &hosts_a,
                backend_hc.discovery.as_ref()
            ),
            cluster_health_pool_id(
                &[],
                "GET",
                "/v1/data",
                0,
                &hosts_a,
                backend_od.discovery.as_ref()
            ),
            "pools with same hosts but different health_check settings must get the same cluster id"
        );

        // Different discovery configs must produce different cluster pool ids.
        let disc1 = DiscoveryConfig {
            dns: "svc-a.internal".into(),
            port: 8080,
            scheme: "http".into(),
            refresh_interval: Duration::from_secs(10),
        };
        let disc2 = DiscoveryConfig {
            dns: "svc-b.internal".into(),
            port: 8080,
            scheme: "http".into(),
            refresh_interval: Duration::from_secs(10),
        };
        assert_ne!(
            cluster_health_pool_id(&[], "GET", "/v1/data", 0, &[], Some(&disc1)),
            cluster_health_pool_id(&[], "GET", "/v1/data", 0, &[], Some(&disc2)),
            "pools with different discovery configs must get different cluster ids"
        );
    }

    #[test]
    fn compile_with_carryover_reattaches_and_detaches_cluster_sinks() {
        use crate::config::{
            ClusterConfig, ClusterHealthConfig, ClusterRedisConfig, ClusterToggle,
        };

        let redis_cfg = || ClusterRedisConfig {
            url: "redis://127.0.0.1:6379".to_string(),
            ..Default::default()
        };

        let cfg = GatewayConfig::from_yaml_str(
            r#"
version: 1
name: reload-sink-test
endpoints:
  - path: "/v1/data"
    method: "GET"
    backends:
      - hosts: ["http://10.0.0.1:8080", "http://10.0.0.2:8080"]
        url_pattern: "/data"
        outlier_detection:
          consecutive_failures: 2
          base_ejection_time: "5s"
          max_ejection_time: "30s"
        circuit_breaker:
          max_errors: 3
          timeout: "5s"
"#,
        )
        .expect("cfg");

        let metrics = Arc::new(Metrics::new());
        let cluster_on = ClusterHandle::start(
            &ClusterConfig {
                enabled: true,
                redis: redis_cfg(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("cluster_on");

        let (compiled1, _) =
            CompiledGateway::compile_with_carryover(&cfg, &metrics, None, Some(&cluster_on))
                .expect("compile 1");
        let b1 = &compiled1.endpoints[0].backends[0];
        let pool1 = b1.health_pool.as_ref().expect("pool1");
        let cb1 = b1.circuit_breaker.as_ref().expect("cb1");
        assert!(
            !pool1.has_cluster_sink(),
            "prepare phase must not attach pool sink before activation"
        );
        assert!(
            !cb1.has_cluster_sink(),
            "prepare phase must not attach breaker sink before activation"
        );
        compiled1.activate_cluster(Some(&cluster_on));
        assert!(pool1.has_cluster_sink());
        assert!(cb1.has_cluster_sink());

        // Reload with health & circuit_breaker toggles disabled: reuses pool/cb and detaches sinks only on activate.
        let cluster_toggles_off = ClusterHandle::start(
            &ClusterConfig {
                enabled: true,
                redis: redis_cfg(),
                health: ClusterHealthConfig {
                    enabled: false,
                    ..Default::default()
                },
                circuit_breaker: ClusterToggle { enabled: false },
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("cluster_toggles_off");

        let (compiled2, _) = CompiledGateway::compile_with_carryover(
            &cfg,
            &metrics,
            Some(&compiled1.reload_state),
            Some(&cluster_toggles_off),
        )
        .expect("compile 2");
        let b2 = &compiled2.endpoints[0].backends[0];
        let pool2 = b2.health_pool.as_ref().expect("pool2");
        let cb2 = b2.circuit_breaker.as_ref().expect("cb2");
        assert!(Arc::ptr_eq(pool1, pool2), "health pool must be reused");
        assert!(Arc::ptr_eq(cb1, cb2), "circuit breaker must be reused");
        assert!(
            pool2.has_cluster_sink() && cb2.has_cluster_sink(),
            "prepare phase must not detach live sinks before activation"
        );
        compiled2.activate_cluster(Some(&cluster_toggles_off));
        assert!(
            !pool2.has_cluster_sink(),
            "reused pool must detach sink when cluster.health.enabled is false"
        );
        assert!(
            !cb2.has_cluster_sink(),
            "reused breaker must detach sink when cluster.circuit_breaker.enabled is false"
        );

        // Reload with cluster re-enabled on a fresh handle: reuses pool/cb and re-attaches sinks on activate.
        let cluster_on_2 = ClusterHandle::start(
            &ClusterConfig {
                enabled: true,
                redis: redis_cfg(),
                ..Default::default()
            },
            Arc::clone(&metrics),
        )
        .expect("cluster_on_2");
        let (compiled3, _) = CompiledGateway::compile_with_carryover(
            &cfg,
            &metrics,
            Some(&compiled2.reload_state),
            Some(&cluster_on_2),
        )
        .expect("compile 3");
        let b3 = &compiled3.endpoints[0].backends[0];
        let pool3 = b3.health_pool.as_ref().expect("pool3");
        let cb3 = b3.circuit_breaker.as_ref().expect("cb3");
        assert!(Arc::ptr_eq(pool1, pool3));
        assert!(Arc::ptr_eq(cb1, cb3));
        compiled3.activate_cluster(Some(&cluster_on_2));
        assert!(pool3.has_cluster_sink());
        assert!(cb3.has_cluster_sink());

        // Reload with cluster removed (None): reuses pool/cb and detaches sinks on activate.
        let (compiled4, _) = CompiledGateway::compile_with_carryover(
            &cfg,
            &metrics,
            Some(&compiled3.reload_state),
            None,
        )
        .expect("compile 4");
        let b4 = &compiled4.endpoints[0].backends[0];
        let pool4 = b4.health_pool.as_ref().expect("pool4");
        let cb4 = b4.circuit_breaker.as_ref().expect("cb4");
        assert!(Arc::ptr_eq(pool1, pool4));
        assert!(Arc::ptr_eq(cb1, cb4));
        assert!(
            pool4.has_cluster_sink() && cb4.has_cluster_sink(),
            "prepare phase must not detach live sinks before activation"
        );
        compiled4.activate_cluster(None);
        assert!(!pool4.has_cluster_sink());
        assert!(!cb4.has_cluster_sink());
    }
}

#[cfg(test)]
mod retry_budget_tests {
    use super::super::*;

    #[test]
    fn retry_budget_ratio_advances_floor_not_additive() {
        let rb = RetryBudget::from_config(&RetryBudgetConfig {
            ratio: 0.2,
            min_retries_per_sec: 10,
        });
        // 50 primary requests deposit 50 * 200 = 10_000 millitokens (= 10 retries).
        // Because ratio withdrawals also advance the 10/s GCRA floor, effective cap is max(10, 10) = 10, not 20.
        for _ in 0..50 {
            rb.record_request();
        }
        let mut allowed = 0;
        for _ in 0..25 {
            if rb.try_acquire_retry() {
                allowed += 1;
            }
        }
        assert_eq!(
            allowed, 10,
            "expected max(ratio*N, min_retries_per_sec) = 10, got {allowed}"
        );
    }
}

#[cfg(test)]
mod hot_path_opt_tests {
    use super::super::*;
    use std::fmt::Write as _;

    #[test]
    fn small_str_inline_boundary_utf8_and_heap_spill() {
        let mut s = SmallStr::<8>::new();
        s.push_str("1234567");
        s.push_char('8');
        assert!(matches!(s, SmallStr::Inline { len: 8, .. }));
        assert_eq!(s.as_str(), "12345678");

        // Next byte spills cleanly to Heap without dropping prefix
        s.push_char('9');
        assert!(matches!(s, SmallStr::Heap(_)));
        assert_eq!(s.as_str(), "123456789");

        // Multi-byte UTF-8 crossing inline boundary
        let mut u = SmallStr::<5>::new();
        u.push_str("abc");
        u.push_char('é'); // 2 bytes -> fits exactly at 5
        assert!(matches!(u, SmallStr::Inline { len: 5, .. }));
        assert_eq!(u.as_str(), "abcé");
        u.push_char('€'); // 3 bytes -> spills to Heap
        assert!(matches!(u, SmallStr::Heap(_)));
        assert_eq!(u.as_str(), "abcé€");

        // fmt::Write spill + into_uri (inline & heap)
        let mut w = SmallStr::<4>::new();
        write!(w, ":{}", 8443u16).unwrap();
        assert!(matches!(w, SmallStr::Heap(_)));
        assert_eq!(w.as_str(), ":8443");

        let mut u_inline = SmallStr::<64>::new();
        u_inline.push_str("http://127.0.0.1:8080/ok");
        assert!(matches!(u_inline, SmallStr::Inline { .. }));
        assert_eq!(u_inline.into_uri().unwrap(), "http://127.0.0.1:8080/ok");

        let mut u_heap = SmallStr::<16>::new();
        u_heap.push_str("http://127.0.0.1:8080/spilled");
        assert!(matches!(u_heap, SmallStr::Heap(_)));
        assert_eq!(u_heap.into_uri().unwrap(), "http://127.0.0.1:8080/spilled");
    }

    #[test]
    fn compiled_backend_fast_uri_assembly_and_ssrf_guard() {
        let yaml = r#"
endpoints:
  - path: /api
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:8080/", "https://[::1]:8443/"]
        strip_prefix: /api
        add_prefix: /v2
  - path: /raw
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:8080"]
  - path: /static
    method: GET
    backends:
      - hosts: ["http://127.0.0.1:8080"]
        url_pattern: "/items?fixed=1"
  - path: /users/{id}
    method: GET
    backends:
      - hosts: ["http://127.0.0.1:8080"]
        url_pattern: "/u/{id}"
  - path: /basepath
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:8080/sub"]
  - path: /pooled
    path_type: prefix
    method: ANY
    backends:
      - hosts: ["http://127.0.0.1:8080"]
        lb_strategy: least_connections
"#;
        let cfg: GatewayConfig = serde_saphyr::from_str(yaml).unwrap();
        let metrics = Metrics::new();
        let compiled = CompiledGateway::compile(&cfg, &metrics).unwrap();

        // 0: prefix rewrite with trailing-slash trimmed hosts (inline SmallStr -> Uri)
        let b_rewrite = &compiled.endpoints[0].backends[0];
        let (u0, _, _) = b_rewrite
            .resolve_uri_with_slot(0, 0, "/api/orders", &[], Some("a=1"), None)
            .unwrap();
        assert_eq!(u0, "http://127.0.0.1:8080/v2/orders?a=1");
        let (u1, _, _) = b_rewrite
            .resolve_uri_with_slot(1, 0, "/api", &[], None, None)
            .unwrap();
        assert_eq!(u1, "https://[::1]:8443/v2");

        // 1: raw passthrough + SSRF guard rejecting non-'/' authority injection
        let b_raw = &compiled.endpoints[1].backends[0];
        let (u_raw, _, _) = b_raw
            .resolve_uri_with_slot(0, 0, "/raw/item", &[], None, None)
            .unwrap();
        assert_eq!(u_raw, "http://127.0.0.1:8080/raw/item");
        assert!(
            b_raw
                .resolve_uri_with_slot(0, 0, "@evil.com/pwn", &[], None, None)
                .is_err(),
            "non-slash path must be rejected instead of allowing authority injection"
        );

        // 2: static_uris with existing '?' + extra_query and empty Some("")
        let b_static = &compiled.endpoints[2].backends[0];
        let (u_s0, _, _) = b_static
            .resolve_uri_with_slot(0, 0, "/static", &[], Some(""), None)
            .unwrap();
        assert_eq!(u_s0, "http://127.0.0.1:8080/items?fixed=1");
        let (u_s1, _, _) = b_static
            .resolve_uri_with_slot(0, 0, "/static", &[], Some("page=2"), None)
            .unwrap();
        assert_eq!(u_s1, "http://127.0.0.1:8080/items?fixed=1&page=2");

        // 3: template params + >256B spill (zero-copy Uri::try_from(String))
        let b_tpl = &compiled.endpoints[3].backends[0];
        let long_id = "x".repeat(300);
        let (u_long, _, _) = b_tpl
            .resolve_uri_with_slot(0, 0, "/users/x", &[("id", long_id.as_str())], None, None)
            .unwrap();
        assert_eq!(
            u_long.to_string(),
            format!("http://127.0.0.1:8080/u/{long_id}")
        );

        // 4: host with base path preserves /sub
        let b_base = &compiled.endpoints[4].backends[0];
        let (u_base, _, _) = b_base
            .resolve_uri_with_slot(0, 0, "/basepath/ok", &[], None, None)
            .unwrap();
        assert_eq!(u_base, "http://127.0.0.1:8080/sub/basepath/ok");

        // 5: health_pool uses stack-buffered URI assembly + ignores empty Some("") query
        let b_pool = &compiled.endpoints[5].backends[0];
        let (u_pool, slot, guard) = b_pool
            .resolve_uri_with_slot(0, 0, "/pooled/x", &[], Some(""), None)
            .unwrap();
        assert_eq!(u_pool, "http://127.0.0.1:8080/pooled/x");
        assert!(slot.is_some());
        assert!(guard.is_some());
    }

    #[test]
    fn redirect_location_rejects_non_ascii_and_handles_spill_and_replace_prefix() {
        let cfg = RedirectConfig {
            status_code: 301,
            scheme: Some("https".into()),
            hostname: None,
            port: None,
            path: None,
            replace_prefix: Some("/v2/".into()),
        };
        let redir = CompiledRedirect::compile(&cfg, "/v1/").unwrap();
        assert_eq!(
            redir
                .build_location("http", Some("example.com"), "/v1", None)
                .unwrap(),
            "https://example.com/v2/"
        );
        assert_eq!(
            redir
                .build_location("http", Some("example.com"), "/v1/items", Some("a=1"))
                .unwrap(),
            "https://example.com/v2/items?a=1"
        );
        // RFC 3986 / RFC 9110: raw non-ASCII bytes in path or query MUST be rejected
        assert!(redir
            .build_location("http", Some("example.com"), "/v1/café", None)
            .is_none());
        assert!(redir
            .build_location("http", Some("example.com"), "/v1/ok", Some("q=é"))
            .is_none());

        // >256B Location spill
        let long_path = format!("/v1/{}", "a".repeat(300));
        let loc = redir
            .build_location("http", Some("example.com"), &long_path, None)
            .unwrap();
        assert_eq!(
            loc.to_str().unwrap(),
            format!("https://example.com/v2/{}", "a".repeat(300))
        );

        // replace_prefix all slashes normalizes to "/"
        let slash_redir = CompiledRedirect::compile(
            &RedirectConfig {
                status_code: 302,
                scheme: None,
                hostname: Some("new.example.com".into()),
                port: Some(8443),
                path: None,
                replace_prefix: Some("///".into()),
            },
            "/old",
        )
        .unwrap();
        assert_eq!(
            slash_redir
                .build_location("https", None, "/old", None)
                .unwrap(),
            "https://new.example.com:8443/"
        );
        assert_eq!(
            slash_redir
                .build_location("https", None, "/old/sub", None)
                .unwrap(),
            "https://new.example.com:8443/sub"
        );

        // CompiledHttpsRedirect rejects non-ASCII and handles >256B spill
        let https_redir = CompiledHttpsRedirect::compile(&HttpsRedirectConfig {
            enabled: true,
            status_code: 308,
            port: Some(8443),
            exclude_paths: vec![],
        })
        .unwrap();
        assert!(https_redir
            .build_location("example.com", "/café", None)
            .is_none());
        assert!(https_redir
            .build_location("example.com", "/ok", Some("q=é"))
            .is_none());
        assert_eq!(
            https_redir
                .build_location("example.com:8080", &long_path, None)
                .unwrap()
                .to_str()
                .unwrap(),
            format!("https://example.com:8443{long_path}")
        );
    }

    #[test]
    fn validate_request_path_and_needs_path_validation_edge_cases() {
        for ok in [
            "/",
            "/api/v1/users",
            "/...",
            "/.well-known/acme-challenge/abc",
            "/%2",
            "/café/ok",
        ] {
            assert!(validate_request_path(ok).is_ok(), "expected ok for {ok}");
        }
        for bad in [
            "",
            "relative",
            "//",
            "/a//b",
            "/.",
            "/..",
            "/./a",
            "/a/../b",
            "/..;x",
            "/.;x",
            "/%2e",
            "/%2E%2e",
            "/%2e%2e%3bx",
            "/a/%2f/b",
            "/a\\b",
            "/a\0b",
        ] {
            assert!(
                validate_request_path(bad).is_err(),
                "expected err for {bad}"
            );
        }

        let yaml = r#"
endpoints:
  - path: /exact-safe
    path_type: exact
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
  - path: /exact//unsafe
    path_type: exact
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
  - path: /prefix
    path_type: prefix
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
  - path: /tpl/{id}
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
"#;
        let cfg: GatewayConfig = serde_saphyr::from_str(yaml).unwrap();
        let metrics = Metrics::new();
        let compiled = CompiledGateway::compile(&cfg, &metrics).unwrap();
        assert!(!compiled.endpoints[0].needs_path_validation);
        assert!(compiled.endpoints[1].needs_path_validation);
        assert!(compiled.endpoints[2].needs_path_validation);
        assert!(!compiled.endpoints[3].needs_path_validation);
    }

    #[test]
    fn compiled_gateway_any_access_log_tracks_per_endpoint_override() {
        let yaml_off = r#"
server:
  access_log: false
endpoints:
  - path: /a
    method: GET
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
"#;
        let cfg_off: GatewayConfig = serde_saphyr::from_str(yaml_off).unwrap();
        let metrics = Metrics::new();
        let compiled_off = CompiledGateway::compile(&cfg_off, &metrics).unwrap();
        assert!(!compiled_off.any_access_log);

        let yaml_ep = r#"
server:
  access_log: false
endpoints:
  - path: /a
    method: GET
    access_log: true
    backends: [{ hosts: ["http://127.0.0.1:8080"] }]
"#;
        let cfg_ep: GatewayConfig = serde_saphyr::from_str(yaml_ep).unwrap();
        let compiled_ep = CompiledGateway::compile(&cfg_ep, &metrics).unwrap();
        assert!(compiled_ep.any_access_log);
    }

    #[test]
    fn url_template_percent_encodes_non_ascii_utf8_params() {
        let mut p = String::new();
        append_encoded_path_param(&mut p, "café");
        assert_eq!(p, "caf%C3%A9");

        let mut q = String::new();
        append_encoded_query_param(&mut q, "café&x=1");
        assert_eq!(q, "caf%C3%A9%26x%3D1");
    }

    #[test]
    fn url_template_replace_prefix_matches_gateway_api_semantics() {
        // 1. PathPrefix "/" with ReplacePrefixMatch "/v2": "/" -> "/v2", "/foo" -> "/v2/foo"
        let root_tpl = CompiledUrlTemplate::compile_with_rewrites_and_replace_prefix(
            None,
            None,
            None,
            Some(("/", "/v2")),
        );
        assert_eq!(
            root_tpl.render_with_path("http://up", "/", &[], None),
            "http://up/v2"
        );
        assert_eq!(
            root_tpl.render_with_path("http://up", "/foo", &[], Some("a=1")),
            "http://up/v2/foo?a=1"
        );

        // 2. PathPrefix "/v1" with ReplacePrefixMatch "/v2/": "/v1" -> "/v2/", "/v1/bar" -> "/v2/bar"
        let trail_tpl = CompiledUrlTemplate::compile_with_rewrites_and_replace_prefix(
            None,
            None,
            None,
            Some(("/v1", "/v2/")),
        );
        assert_eq!(
            trail_tpl.render_with_path("http://up", "/v1", &[], None),
            "http://up/v2/"
        );
        assert_eq!(
            trail_tpl.render_with_path("http://up", "/v1/bar", &[], None),
            "http://up/v2/bar"
        );
        // Non-matching or non-segment-boundary paths must be left untouched.
        assert_eq!(
            trail_tpl.render_with_path("http://up", "/v10", &[], None),
            "http://up/v10"
        );
        assert_eq!(
            trail_tpl.render_with_path("http://up", "/other", &[], None),
            "http://up/other"
        );

        // 3. PathPrefix "/v1/" (trailing slash) with ReplacePrefixMatch "/v2":
        //    "/v1/" -> "/v2", "/v1/bar" -> "/v2/bar"
        let match_trail_tpl = CompiledUrlTemplate::compile_with_rewrites_and_replace_prefix(
            None,
            None,
            None,
            Some(("/v1/", "/v2")),
        );
        assert_eq!(
            match_trail_tpl.render_with_path("http://up", "/v1/", &[], None),
            "http://up/v2"
        );
        assert_eq!(
            match_trail_tpl.render_with_path("http://up", "/v1/bar", &[], None),
            "http://up/v2/bar"
        );
    }

    #[test]
    fn compiled_redirect_normalizes_default_ports_for_self_redirect_check() {
        let https_443 = CompiledRedirect::compile(
            &RedirectConfig {
                scheme: Some("https".into()),
                hostname: None,
                port: Some(443),
                path: None,
                replace_prefix: None,
                status_code: 301,
            },
            "/",
        )
        .unwrap();
        // Default port 443 on HTTPS is a self-redirect no-op, while :8443 -> :443 MUST redirect.
        assert!(https_443.is_scheme_only_self_redirect("https", Some("example.com")));
        assert!(https_443.is_scheme_only_self_redirect("https", Some("example.com:443")));
        assert!(!https_443.is_scheme_only_self_redirect("https", Some("example.com:8443")));
        assert!(!https_443.is_scheme_only_self_redirect("http", Some("example.com")));
        assert_eq!(
            https_443
                .build_location("https", Some("example.com:8443"), "/old", None)
                .unwrap(),
            "https://example.com/old"
        );

        // Gateway API RequestRedirect { scheme: "https", port: 443, path: "/new" } from :8443
        // MUST drop :8443 and redirect to default port 443.
        let https_443_path = CompiledRedirect::compile(
            &RedirectConfig {
                scheme: Some("https".into()),
                hostname: None,
                port: Some(443),
                path: Some("/new".into()),
                replace_prefix: None,
                status_code: 301,
            },
            "/",
        )
        .unwrap();
        assert_eq!(
            https_443_path
                .build_location("https", Some("example.com:8443"), "/old", None)
                .unwrap(),
            "https://example.com/new"
        );

        let http_80 = CompiledRedirect::compile(
            &RedirectConfig {
                scheme: Some("http".into()),
                hostname: None,
                port: Some(80),
                path: None,
                replace_prefix: None,
                status_code: 302,
            },
            "/",
        )
        .unwrap();
        assert!(http_80.is_scheme_only_self_redirect("http", Some("example.com")));
        assert!(!http_80.is_scheme_only_self_redirect("http", Some("example.com:8080")));
        assert!(!http_80.is_scheme_only_self_redirect("https", Some("example.com")));

        // Explicit non-default port 8443 redirects from 443, and is self-redirect no-op on :8443.
        let https_8443 = CompiledRedirect::compile(
            &RedirectConfig {
                scheme: Some("https".into()),
                hostname: None,
                port: Some(8443),
                path: None,
                replace_prefix: None,
                status_code: 301,
            },
            "/",
        )
        .unwrap();
        assert!(!https_8443.is_scheme_only_self_redirect("https", Some("example.com")));
        assert!(https_8443.is_scheme_only_self_redirect("https", Some("example.com:8443")));
    }

    #[test]
    fn endpoint_cache_fingerprint_includes_protocol_predicates_fallbacks_and_http1_only() {
        use crate::config::{HeaderMatch, HostEntry, QueryParamMatch, ServerConfig};

        let server_cfg = ServerConfig::default();
        let budget = crate::middleware::cache::GlobalCacheBudget::new(1024);
        let defaults = GlobalDefaults {
            server: &server_cfg,
            timeout: Duration::from_secs(3),
            max_body_bytes: 1024,
            cache_max_bytes: 1024,
            cache_stale_while_revalidate: None,
            global_cache_budget: &budget,
            cache_budget_reused: true,
            access_log: false,
            compression: None,
            compression_cfg: None,
            cors: None,
            rate_limit: None,
            auth: None,
            auth_cfg: None,
            input_headers: &[],
            input_query_strings: &[],
            request_headers: &HashMap::new(),
            remove_request_headers: &[],
            response_headers: &HashMap::new(),
            set_response_headers: &HashMap::new(),
            remove_response_headers: &[],
            cluster: None,
        };
        let ep_base = EndpointConfig {
            path: "/items".into(),
            method: "GET".into(),
            backends: vec![BackendConfig {
                hosts: vec![HostEntry::Url("http://127.0.0.1:8080".into())].into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let fp = |ep: &EndpointConfig| {
            EndpointCacheFingerprint::from_effective(
                &[],
                "GET",
                ep,
                Duration::from_secs(30),
                Duration::ZERO,
                1024,
                &defaults,
            )
        };
        let base_fp = fp(&ep_base);

        let mut ep_proto = ep_base.clone();
        ep_proto.listener_protocol = Some(ListenerProtocol::Https);
        assert_ne!(fp(&ep_proto), base_fp);

        let mut ep_hdr = ep_base.clone();
        ep_hdr.match_headers.push(HeaderMatch {
            name: "X-Tier".into(),
            value: "pro".into(),
        });
        assert_ne!(fp(&ep_hdr), base_fp);

        let mut ep_query = ep_base.clone();
        ep_query.match_query_params.push(QueryParamMatch {
            name: "v".into(),
            value: "2".into(),
        });
        assert_ne!(fp(&ep_query), base_fp);

        let mut ep_fb = ep_base.clone();
        ep_fb.fallback_backends.push(BackendConfig {
            hosts: vec![HostEntry::Url("http://127.0.0.1:8081".into())].into(),
            ..Default::default()
        });
        assert_ne!(fp(&ep_fb), base_fp);

        let mut ep_h1 = ep_base.clone();
        ep_h1.backends[0].http1_only = true;
        assert_ne!(fp(&ep_h1), base_fp);

        let mut ep_extra_resp = ep_base.clone();
        ep_extra_resp
            .extra_response_headers
            .push(("Set-Cookie".into(), "a=1".into()));
        assert_ne!(fp(&ep_extra_resp), base_fp);

        // Compression filter fields must affect EndpointCacheFingerprint
        let mut ep_comp_excl = ep_base.clone();
        ep_comp_excl.compression = Some(CompressionConfig {
            excluded_content_types: vec!["text/event-stream".into()],
            ..Default::default()
        });
        let comp_excl_fp = fp(&ep_comp_excl);
        assert_ne!(comp_excl_fp, base_fp);

        let mut ep_comp_incl = ep_base.clone();
        ep_comp_incl.compression = Some(CompressionConfig {
            included_content_types: vec!["application/json".into()],
            ..Default::default()
        });
        assert_ne!(fp(&ep_comp_incl), comp_excl_fp);

        let mut ep_comp_enc = ep_base.clone();
        ep_comp_enc.compression = Some(CompressionConfig {
            default_encoding: Some("gzip".into()),
            ..Default::default()
        });
        assert_ne!(fp(&ep_comp_enc), base_fp);

        // CircuitBreakerFingerprint must detect response_code changes
        let backend_cfg = &ep_base.backends[0];
        let hosts = vec!["http://127.0.0.1:8080".to_string()];
        let cb_default = CircuitBreakerConfig {
            max_errors: 5,
            timeout: Duration::from_secs(30),
            response_code: None,
        };
        let cb_502 = CircuitBreakerConfig {
            response_code: Some(502),
            ..cb_default.clone()
        };
        assert_ne!(
            CircuitBreakerFingerprint::from_backend(&hosts, backend_cfg, &cb_default),
            CircuitBreakerFingerprint::from_backend(&hosts, backend_cfg, &cb_502)
        );
    }
}

mod cluster_mode_tests {
    use super::super::*;

    #[test]
    fn local_cluster_mode_keeps_limiter_per_node() {
        use crate::config::{
            ClusterConfig, ClusterRateLimitMode, ClusterRedisConfig, RateLimitConfig,
        };
        let handle = ClusterHandle::prepare(
            &ClusterConfig {
                enabled: true,
                redis: ClusterRedisConfig {
                    url: "redis://127.0.0.1:6379".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::new(Metrics::new()),
        )
        .unwrap();
        let limiter = |mode| {
            let cfg = RateLimitConfig {
                per_second: 1.0,
                cluster_mode: mode,
                ..Default::default()
            };
            let local = Arc::new(RateLimiter::from_config(&cfg));
            wrap_rate_limit(local, Some(&handle), &[], "GET", Some("/"), &cfg)
        };
        assert!(matches!(limiter(None), EffectiveRateLimiter::Cluster(_)));
        assert!(matches!(
            limiter(Some(ClusterRateLimitMode::Local)),
            EffectiveRateLimiter::Local(_)
        ));
    }
}

mod shared_tls_tests {
    use super::super::*;

    #[test]
    fn tls_files_are_stamped_once_per_compilation() {
        let path =
            std::env::temp_dir().join(format!("axle_file_stamps_{}.pem", std::process::id()));
        let tls = BackendTlsConfig {
            ca_files: vec![path.to_str().unwrap().into()],
            ..Default::default()
        };
        let key = |stamps: &mut FileStamps| {
            let server = ServerConfig::default();
            CustomTlsClientKey::new(&server, &tls, UpstreamProtocolMode::Auto, stamps)
        };
        std::fs::write(&path, "old").unwrap();
        let mut stamps = FileStamps::default();
        let old = key(&mut stamps);
        std::fs::write(&path, "new").unwrap();
        assert!(key(&mut stamps) == old, "one read per compilation");
        assert!(
            key(&mut FileStamps::default()) != old,
            "the next compilation must notice the change"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn inline_ca_bundles_are_shared_and_compared_by_content() {
        let parse = |pems: &str| -> BackendTlsConfig {
            serde_json::from_str(&format!(r#"{{ "ca_pems": {pems} }}"#)).unwrap()
        };
        let tls = parse(r#"["a", "b"]"#);
        assert!(std::ptr::eq(&*tls.ca_pems, &*tls.clone().ca_pems));
        assert_eq!(tls, parse(r#"["a", "b"]"#));
        assert_ne!(tls, parse(r#"["ab"]"#));
        assert_eq!(BackendTlsConfig::default(), parse("[]"));
        assert_eq!(
            serde_json::to_value(&tls).unwrap()["ca_pems"],
            serde_json::json!(["a", "b"])
        );
    }
}

#[test]
fn endpoints_with_one_upstream_list_share_its_compiled_form() {
    use crate::config::compiled::CompiledGateway;
    use crate::config::GatewayConfig;
    use crate::metrics::Metrics;
    use std::sync::Arc;

    let mut cfg = GatewayConfig::from_yaml_str(
        r#"
endpoints:
  - path: /a
    backends:
      - hosts: ["http://127.0.0.1:9001", "http://127.0.0.1:9002"]
"#,
    )
    .unwrap();
    let mut second = cfg.endpoints[0].clone();
    second.path = "/b".into();
    let mut distinct = second.clone();
    distinct.path = "/c".into();
    distinct.backends[0].hosts = distinct.backends[0].hosts.iter().cloned().collect();
    cfg.endpoints.extend([second, distinct]);

    let compiled = CompiledGateway::compile(&cfg, &Metrics::new()).unwrap();
    let list = |i: usize| &compiled.endpoints[i].backends[0].hosts;
    assert!(Arc::ptr_eq(list(0), list(1)));
    assert!(!Arc::ptr_eq(list(0), list(2)));
    assert_eq!(list(0), list(2));
}
