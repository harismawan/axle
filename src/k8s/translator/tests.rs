use super::filters::{parse_header_matches, parse_http_route_filters, parse_query_param_matches};
use super::gateway::{intersect_hostnames, intersect_single_host, HostIntersection};
use super::*;
use crate::k8s::types::*;

fn body(patch: &StatusPatch) -> serde_json::Value {
    serde_json::from_str(&patch.body).unwrap()
}

#[test]
fn reference_grant_enforces_cross_namespace_isolation() {
    let mut snap = KubeSnapshot::default();
    assert!(is_ref_permitted(
        &snap,
        RefFrom {
            group: "gateway.networking.k8s.io",
            kind: "HTTPRoute",
            namespace: "app"
        },
        RefTo {
            group: "",
            kind: "Service",
            namespace: "app",
            name: "api"
        }
    ));
    assert!(!is_ref_permitted(
        &snap,
        RefFrom {
            group: "gateway.networking.k8s.io",
            kind: "HTTPRoute",
            namespace: "web"
        },
        RefTo {
            group: "",
            kind: "Service",
            namespace: "backend",
            name: "api"
        }
    ));
    snap.reference_grants.insert(
        ResourceKey::new("backend", "allow-web"),
        ReferenceGrant {
            metadata: ObjectMeta {
                name: Some("allow-web".into()),
                namespace: Some("backend".into()),
                ..Default::default()
            },
            spec: ReferenceGrantSpec {
                from: vec![ReferenceGrantFrom {
                    group: "gateway.networking.k8s.io".into(),
                    kind: "HTTPRoute".into(),
                    namespace: "web".into(),
                }],
                to: vec![ReferenceGrantTo {
                    group: "core".into(),
                    kind: "Service".into(),
                    name: Some("api".into()),
                }],
            },
        }
        .into(),
    );
    assert!(is_ref_permitted(
        &snap,
        RefFrom {
            group: "gateway.networking.k8s.io",
            kind: "HTTPRoute",
            namespace: "web"
        },
        RefTo {
            group: "",
            kind: "Service",
            namespace: "backend",
            name: "api"
        }
    ));
    assert!(!is_ref_permitted(
        &snap,
        RefFrom {
            group: "gateway.networking.k8s.io",
            kind: "HTTPRoute",
            namespace: "web"
        },
        RefTo {
            group: "",
            kind: "Service",
            namespace: "backend",
            name: "other-svc"
        }
    ));
}

#[test]
fn hostname_intersection_handles_exact_wildcards_and_rejects_all_invalid() {
    assert_eq!(
        intersect_single_host("*.example.com", "api.example.com").as_deref(),
        Some("api.example.com")
    );
    assert_eq!(
        intersect_single_host("api.example.com", "*.example.com").as_deref(),
        Some("api.example.com")
    );
    assert_eq!(
        intersect_single_host("*.example.com", "*.eu.example.com").as_deref(),
        Some("*.eu.example.com")
    );
    assert_eq!(intersect_single_host("*.example.com", "example.com"), None);
    // All-invalid hostnames on route must NOT become Unscoped wildcard!
    assert!(matches!(
        intersect_hostnames(None, &["http://evil.com/path".into()]),
        HostIntersection::None
    ));
}

#[test]
fn security_hardening_rejects_ssrf_rewrite_bad_redirect_and_poison_headers() {
    // SSRF via @169.254.169.254 in URLRewrite must be rejected
    assert!(parse_http_route_filters(&[HttpRouteFilter {
        filter_type: "URLRewrite".into(),
        url_rewrite: Some(Box::new(HttpUrlRewriteFilter {
            hostname: None,
            path: Some(HttpPathModifier {
                modifier_type: "ReplaceFullPath".into(),
                replace_full_path: Some("@169.254.169.254/latest/meta-data/".into()),
                replace_prefix_match: None,
            }),
        })),
        ..Default::default()
    }])
    .is_err());

    // javascript: scheme in RequestRedirect must be rejected
    assert!(parse_http_route_filters(&[HttpRouteFilter {
        filter_type: "RequestRedirect".into(),
        request_redirect: Some(Box::new(HttpRequestRedirectFilter {
            scheme: Some("javascript".into()),
            ..Default::default()
        })),
        ..Default::default()
    }])
    .is_err());

    // CRLF / forbidden Host in RequestHeaderModifier must be rejected
    assert!(parse_http_route_filters(&[HttpRouteFilter {
        filter_type: "RequestHeaderModifier".into(),
        request_header_modifier: Some(Box::new(HttpHeaderFilter {
            set: vec![HttpHeader {
                name: "X-Test".into(),
                value: "bad\r\nInjected: 1".into(),
            }],
            ..Default::default()
        })),
        ..Default::default()
    }])
    .is_err());
    assert!(parse_http_route_filters(&[HttpRouteFilter {
        filter_type: "RequestHeaderModifier".into(),
        request_header_modifier: Some(Box::new(HttpHeaderFilter {
            set: vec![HttpHeader {
                name: "Host".into(),
                value: "evil.com".into(),
            }],
            ..Default::default()
        })),
        ..Default::default()
    }])
    .is_err());

    // Unknown filter (ExtensionRef) fails closed
    assert!(parse_http_route_filters(&[HttpRouteFilter {
        filter_type: "ExtensionRef".into(),
        ..Default::default()
    }])
    .is_err());

    // Combining URLRewrite + RequestRedirect rejected
    assert!(parse_http_route_filters(&[
        HttpRouteFilter {
            filter_type: "URLRewrite".into(),
            url_rewrite: Some(Box::new(HttpUrlRewriteFilter::default())),
            ..Default::default()
        },
        HttpRouteFilter {
            filter_type: "RequestRedirect".into(),
            request_redirect: Some(Box::new(HttpRequestRedirectFilter::default())),
            ..Default::default()
        }
    ])
    .is_err());

    // RequestMirror validation: valid percent/fraction pass, out-of-range/incompatible fail
    let ok_mirror = parse_http_route_filters(&[HttpRouteFilter {
        filter_type: "RequestMirror".into(),
        request_mirror: Some(Box::new(HttpRequestMirrorFilter {
            backend_ref: BackendObjectReference {
                name: "shadow-svc".into(),
                port: Some(80),
                ..Default::default()
            },
            percent: Some(25),
            fraction: None,
        })),
        ..Default::default()
    }])
    .unwrap();
    assert_eq!(ok_mirror.mirror.unwrap().1, 25.0);

    assert!(parse_http_route_filters(&[HttpRouteFilter {
        filter_type: "RequestMirror".into(),
        request_mirror: Some(Box::new(HttpRequestMirrorFilter {
            backend_ref: BackendObjectReference {
                name: "shadow-svc".into(),
                ..Default::default()
            },
            percent: Some(150),
            fraction: None,
        })),
        ..Default::default()
    }])
    .is_err());

    assert!(parse_http_route_filters(&[HttpRouteFilter {
        filter_type: "RequestMirror".into(),
        request_mirror: Some(Box::new(HttpRequestMirrorFilter {
            backend_ref: BackendObjectReference {
                name: "shadow-svc".into(),
                ..Default::default()
            },
            percent: None,
            fraction: Some(Fraction {
                numerator: 1,
                denominator: Some(0),
            }),
        })),
        ..Default::default()
    }])
    .is_err());

    // RegularExpression header/query matchers still fail closed
    assert!(parse_header_matches(&[HttpHeaderMatch {
        match_type: Some("RegularExpression".into()),
        name: "X-Env".into(),
        value: "can.*".into(),
    }])
    .is_err());
    assert!(parse_query_param_matches(&[HttpQueryParamMatch {
        match_type: Some("RegularExpression".into()),
        name: "v".into(),
        value: "v[0-9]+".into(),
    }])
    .is_err());
}

#[test]
fn grpc_route_translation_enforces_exact_prefix_http2_and_ref_grant() {
    let mut snap = KubeSnapshot::default();
    snap.gateway_classes.insert(
        ResourceKey::new("", "axle"),
        GatewayClass {
            metadata: ObjectMeta {
                name: Some("axle".into()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: "axle.io/gateway-controller".into(),
            },
        }
        .into(),
    );
    snap.gateways.insert(
        ResourceKey::new("infra", "gw"),
        Gateway {
            metadata: ObjectMeta {
                name: Some("gw".into()),
                namespace: Some("infra".into()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "axle".into(),
                listeners: vec![GatewayListener {
                    name: "http".into(),
                    hostname: Some("grpc.example.com".into()),
                    port: 8080,
                    protocol: "HTTP".into(),
                    tls: None,
                    allowed_routes: Some(AllowedRoutes {
                        namespaces: Some(RouteNamespaces {
                            from: Some("All".into()),
                        }),
                        ..Default::default()
                    }),
                }],
            },
        }
        .into(),
    );
    snap.services.insert(
        ResourceKey::new("app", "grpc-svc"),
        Service {
            metadata: ObjectMeta {
                name: Some("grpc-svc".into()),
                namespace: Some("app".into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                cluster_ip: Some("10.96.0.50".into()),
                ports: vec![ServicePort {
                    name: Some("grpc".into()),
                    port: 50051,
                    ..Default::default()
                }],
                ..Default::default()
            }),
        }
        .into(),
    );
    snap.grpc_routes.insert(
        ResourceKey::new("app", "users-grpc"),
        GrpcRoute {
            metadata: ObjectMeta {
                name: Some("users-grpc".into()),
                namespace: Some("app".into()),
                generation: Some(2),
                ..Default::default()
            },
            spec: GrpcRouteSpec {
                parent_refs: vec![ParentReference {
                    name: "gw".into(),
                    namespace: Some("infra".into()),
                    ..Default::default()
                }],
                hostnames: vec!["grpc.example.com".into()],
                rules: vec![GrpcRouteRule {
                    matches: vec![
                        GrpcRouteMatch {
                            method: Some(GrpcMethodMatch {
                                match_type: Some("Exact".into()),
                                service: Some("pkg.Users".into()),
                                method: Some("GetUser".into()),
                            }),
                            headers: vec![HttpHeaderMatch {
                                match_type: Some("Exact".into()),
                                name: "x-tenant".into(),
                                value: "acme".into(),
                            }],
                        },
                        GrpcRouteMatch {
                            method: Some(GrpcMethodMatch {
                                match_type: Some("Exact".into()),
                                service: Some("pkg.Orders".into()),
                                method: None,
                            }),
                            headers: Vec::new(),
                        },
                    ],
                    filters: Vec::new(),
                    backend_refs: vec![HttpBackendRef {
                        name: "grpc-svc".into(),
                        port: Some(50051),
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        }
        .into(),
    );
    // Invalid method-only match without service must be rejected atomically (fail-closed)
    snap.grpc_routes.insert(
        ResourceKey::new("app", "invalid-grpc"),
        GrpcRoute {
            metadata: ObjectMeta {
                name: Some("invalid-grpc".into()),
                namespace: Some("app".into()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GrpcRouteSpec {
                parent_refs: vec![ParentReference {
                    name: "gw".into(),
                    namespace: Some("infra".into()),
                    ..Default::default()
                }],
                hostnames: vec!["grpc.example.com".into()],
                rules: vec![GrpcRouteRule {
                    matches: vec![GrpcRouteMatch {
                        method: Some(GrpcMethodMatch {
                            match_type: Some("Exact".into()),
                            service: None,
                            method: Some("Health".into()),
                        }),
                        headers: Vec::new(),
                    }],
                    filters: Vec::new(),
                    backend_refs: vec![HttpBackendRef {
                        name: "grpc-svc".into(),
                        port: Some(50051),
                        ..Default::default()
                    }],
                }],
            },
            status: None,
        }
        .into(),
    );

    let ctrl = KubeControllerConfig {
        mode: KubeMode::Gateway,
        ..Default::default()
    };
    let out = translate_snapshot(&snap, &ctrl);

    assert_eq!(out.config.endpoints.len(), 2);
    let ep0 = &out.config.endpoints[0];
    assert_eq!(ep0.method, "POST");
    assert_eq!(ep0.path_type, PathType::Exact);
    assert_eq!(ep0.path, "/pkg.Users/GetUser");
    assert_eq!(ep0.match_headers.len(), 1);
    assert!(ep0.backends[0].http2_only);

    let ep1 = &out.config.endpoints[1];
    assert_eq!(ep1.method, "POST");
    assert_eq!(ep1.path_type, PathType::Prefix);
    assert_eq!(ep1.path, "/pkg.Orders");
    assert!(ep1.backends[0].http2_only);

    // Invalid route sets Accepted: False (UnsupportedValue) and does not emit endpoints
    assert!(out.status_patches.iter().any(|p| {
        p.status_path
            == "/apis/gateway.networking.k8s.io/v1/namespaces/app/grpcroutes/invalid-grpc/status"
            && body(p)["status"]["parents"][0]["conditions"]
                .as_array()
                .is_some_and(|cs| {
                    cs.iter()
                        .any(|c| c["type"] == "Accepted" && c["status"] == "False")
                })
    }));
}

#[test]
fn ingress_max_body_bytes_annotation_and_server_defaults() {
    let mut snap = KubeSnapshot::default();
    snap.services.insert(
        ResourceKey::new("app", "svc"),
        Service {
            metadata: ObjectMeta {
                name: Some("svc".into()),
                namespace: Some("app".into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                cluster_ip: Some("10.96.0.10".into()),
                ports: vec![ServicePort {
                    name: Some("http".into()),
                    port: 80,
                    target_port: Some(IntOrString::Int(8080)),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        }
        .into(),
    );
    let mut slice_labels = BTreeMap::new();
    slice_labels.insert("kubernetes.io/service-name".into(), "svc".into());
    snap.endpoint_slices.insert(
        ResourceKey::new("app", "svc-slice"),
        EndpointSlice {
            metadata: ObjectMeta {
                name: Some("svc-slice".into()),
                namespace: Some("app".into()),
                labels: slice_labels,
                ..Default::default()
            },
            address_type: "IPv4".into(),
            endpoints: vec![EndpointSliceEndpoint {
                addresses: vec!["10.244.0.10".into()],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    serving: Some(true),
                    terminating: Some(false),
                }),
            }],
            ports: vec![EndpointSlicePort {
                name: Some("http".into()),
                port: Some(8080),
                protocol: Some("TCP".into()),
                app_protocol: None,
            }],
        }
        .into(),
    );

    let make_ing = |name: &str, host: &str, max_body: Option<&str>, timeout: Option<&str>| {
        let mut annotations = BTreeMap::new();
        if let Some(v) = max_body {
            annotations.insert("axle.io/max-body-bytes".to_string(), v.to_string());
        }
        if let Some(t) = timeout {
            annotations.insert("axle.io/timeout".to_string(), t.to_string());
        }
        Ingress {
            metadata: ObjectMeta {
                name: Some(name.into()),
                namespace: Some("app".into()),
                annotations,
                ..Default::default()
            },
            spec: Some(IngressSpec {
                ingress_class_name: Some("axle".into()),
                rules: vec![IngressRule {
                    host: Some(host.into()),
                    http: Some(HttpIngressRuleValue {
                        paths: vec![HttpIngressPath {
                            path: Some("/".into()),
                            path_type: "Prefix".into(),
                            backend: IngressBackend {
                                service: Some(IngressServiceBackend {
                                    name: "svc".into(),
                                    port: Some(ServiceBackendPort {
                                        number: Some(80),
                                        name: None,
                                    }),
                                }),
                            },
                        }],
                    }),
                }],
                ..Default::default()
            }),
        }
    };

    snap.ingresses.insert(
        ResourceKey::new("app", "a-large"),
        make_ing("a-large", "photos.example.com", Some("512m"), Some("5m")).into(),
    );
    snap.ingresses.insert(
        ResourceKey::new("app", "b-zero"),
        make_ing("b-zero", "zero.example.com", Some("0"), Some("0s")).into(),
    );
    snap.ingresses.insert(
        ResourceKey::new("app", "c-bad"),
        make_ing(
            "c-bad",
            "bad.example.com",
            Some("not-a-size"),
            Some("1000y"),
        )
        .into(),
    );

    let mut ctrl = KubeControllerConfig {
        mode: KubeMode::Ingress,
        ..Default::default()
    };
    ctrl.server.timeout = Duration::from_secs(60);
    ctrl.server.connect_timeout = Some(Duration::from_secs(5));
    ctrl.server.max_body_bytes = 10 * 1024 * 1024;
    ctrl.server.idle_timeout = Duration::from_secs(3600);
    ctrl.server.write_timeout = Duration::from_secs(120);

    let out = translate_snapshot(&snap, &ctrl);
    assert_eq!(out.config.server.timeout, Duration::from_secs(60));
    assert_eq!(
        out.config.server.connect_timeout,
        Some(Duration::from_secs(5))
    );
    assert_eq!(out.config.server.max_body_bytes, 10 * 1024 * 1024);
    assert_eq!(out.config.server.idle_timeout, Duration::from_secs(3600));
    assert_eq!(out.config.server.write_timeout, Duration::from_secs(120));

    assert_eq!(out.config.endpoints.len(), 3);
    let by_host = |h: &str| {
        out.config
            .endpoints
            .iter()
            .find(|ep| ep.hosts.iter().any(|eh| eh == h))
            .expect("endpoint must exist")
    };
    assert_eq!(
        by_host("photos.example.com").max_body_bytes,
        Some(512 * 1024 * 1024)
    );
    assert_eq!(
        by_host("photos.example.com").timeout,
        Some(Duration::from_secs(300))
    );
    assert_eq!(by_host("zero.example.com").max_body_bytes, None);
    assert_eq!(by_host("zero.example.com").timeout, None);
    assert_eq!(by_host("bad.example.com").max_body_bytes, None);
    assert_eq!(by_host("bad.example.com").timeout, None);

    // Must compile cleanly into a valid GatewayState (invalid annotations must never fail reload)
    let state = crate::proxy::l7::GatewayState::from_config(&out.config)
        .expect("translated config must compile");
    assert_eq!(state.config.endpoints.len(), 3);

    #[cfg(target_pointer_width = "64")]
    {
        let mut snap64 = KubeSnapshot {
            services: snap.services,
            endpoint_slices: snap.endpoint_slices,
            ..Default::default()
        };
        snap64.ingresses.insert(
            ResourceKey::new("app", "huge"),
            make_ing("huge", "huge.example.com", Some("10g"), None).into(),
        );
        let out64 = translate_snapshot(&snap64, &ctrl);
        assert_eq!(
            out64.config.endpoints[0].max_body_bytes,
            Some(10 * 1024 * 1024 * 1024)
        );
    }
}

#[test]
fn gateway_api_replace_prefix_multivalue_set_cookie_duplicate_filters_and_detached_cleanup() {
    let mut snap = KubeSnapshot::default();
    snap.gateway_classes.insert(
        ResourceKey::new("", "axle"),
        GatewayClass {
            metadata: ObjectMeta {
                name: Some("axle".into()),
                ..Default::default()
            },
            spec: GatewayClassSpec {
                controller_name: "axle.io/gateway-controller".into(),
            },
        }
        .into(),
    );
    snap.gateways.insert(
        ResourceKey::new("app", "gw"),
        Gateway {
            metadata: ObjectMeta {
                name: Some("gw".into()),
                namespace: Some("app".into()),
                generation: Some(1),
                ..Default::default()
            },
            spec: GatewaySpec {
                gateway_class_name: "axle".into(),
                listeners: vec![GatewayListener {
                    name: "http".into(),
                    hostname: None,
                    port: 80,
                    protocol: "HTTP".into(),
                    tls: None,
                    allowed_routes: None,
                }],
            },
        }
        .into(),
    );
    snap.services.insert(
        ResourceKey::new("app", "backend"),
        Service {
            metadata: ObjectMeta {
                name: Some("backend".into()),
                namespace: Some("app".into()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                cluster_ip: Some("10.96.0.10".into()),
                service_type: None,
                ports: vec![ServicePort {
                    name: Some("http".into()),
                    port: 8080,
                    target_port: None,
                    protocol: Some("TCP".into()),
                    app_protocol: None,
                }],
            }),
        }
        .into(),
    );

    // Route 1: ReplacePrefixMatch `/` -> `/v2` and `/v1` -> `/v2/`, plus two Set-Cookie `add` entries
    let route_ok: HttpRoute = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "ok-route", "namespace": "app", "generation": 1 },
        "spec": {
            "parentRefs": [{ "name": "gw" }],
            "hostnames": ["app.example.com"],
            "rules": [
                {
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
                    "filters": [
                        { "type": "URLRewrite", "urlRewrite": { "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/v2" } } },
                        { "type": "ResponseHeaderModifier", "responseHeaderModifier": { "add": [
                            { "name": "Set-Cookie", "value": "a=1; Path=/" },
                            { "name": "Set-Cookie", "value": "b=2; Path=/" }
                        ] } }
                    ],
                    "backendRefs": [{ "name": "backend", "port": 8080 }]
                },
                {
                    "matches": [{ "path": { "type": "PathPrefix", "value": "/v1" } }],
                    "filters": [
                        { "type": "URLRewrite", "urlRewrite": { "path": { "type": "ReplacePrefixMatch", "replacePrefixMatch": "/v2/" } } }
                    ],
                    "backendRefs": [{ "name": "backend", "port": 8080 }]
                }
            ]
        }
    }))
    .unwrap();
    snap.http_routes
        .insert(ResourceKey::new("app", "ok-route"), route_ok.into());

    // Route 2: Duplicate ResponseHeaderModifier filters -> must reject as IncompatibleFilters
    let route_dup: HttpRoute = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "dup-filter", "namespace": "app", "generation": 1 },
        "spec": {
            "parentRefs": [{ "name": "gw" }],
            "hostnames": ["dup.example.com"],
            "rules": [{
                "matches": [{ "path": { "type": "PathPrefix", "value": "/" } }],
                "filters": [
                    { "type": "ResponseHeaderModifier", "responseHeaderModifier": { "set": [{ "name": "X-A", "value": "1" }] } },
                    { "type": "ResponseHeaderModifier", "responseHeaderModifier": { "set": [{ "name": "X-B", "value": "2" }] } }
                ],
                "backendRefs": [{ "name": "backend", "port": 8080 }]
            }]
        }
    }))
    .unwrap();
    snap.http_routes
        .insert(ResourceKey::new("app", "dup-filter"), route_dup.into());

    // Route 3: Detached HTTPRoute (no longer references our Gateway, but has stale axle parent status)
    let route_detached: HttpRoute = serde_json::from_value(serde_json::json!({
        "metadata": { "name": "detached-route", "namespace": "app", "generation": 2 },
        "spec": {
            "parentRefs": [{ "name": "other-gw" }],
            "rules": []
        },
        "status": {
            "parents": [
                { "controllerName": "axle.io/gateway-controller", "parentRef": { "name": "gw" }, "conditions": [] },
                { "controllerName": "other.io/controller", "parentRef": { "name": "other-gw" }, "conditions": [] }
            ]
        }
    }))
    .unwrap();
    snap.http_routes.insert(
        ResourceKey::new("app", "detached-route"),
        route_detached.into(),
    );

    let ctrl = KubeControllerConfig {
        mode: KubeMode::Gateway,
        ..Default::default()
    };
    let out = translate_snapshot(&snap, &ctrl);

    // 1. ReplacePrefixMatch & distinct Set-Cookie headers
    let root_ep = out
        .config
        .endpoints
        .iter()
        .find(|e| e.hosts == ["app.example.com"] && e.path == "/")
        .expect("root endpoint");
    assert_eq!(
        root_ep.backends[0].replace_prefix,
        Some(("/".to_string(), "/v2".to_string()))
    );
    assert_eq!(
        root_ep.shared.as_ref().unwrap().add_response_headers,
        vec![
            ("set-cookie".to_string(), "a=1; Path=/".to_string()),
            ("set-cookie".to_string(), "b=2; Path=/".to_string()),
        ]
    );
    let v1_ep = out
        .config
        .endpoints
        .iter()
        .find(|e| e.hosts == ["app.example.com"] && e.path == "/v1")
        .expect("v1 endpoint");
    assert_eq!(
        v1_ep.backends[0].replace_prefix,
        Some(("/v1".to_string(), "/v2/".to_string()))
    );

    // Compile and verify rendered upstream URLs & multiple Set-Cookie headers
    let state = crate::proxy::l7::GatewayState::from_config(&out.config).unwrap();
    let compiled_root = state
        .config
        .endpoints
        .iter()
        .find(|e| e.path == "/")
        .unwrap();
    let mut resp_hdrs = http::HeaderMap::new();
    compiled_root.apply_response_headers(&mut resp_hdrs);
    let cookies: Vec<&str> = resp_hdrs
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);

    // 2. Duplicate filter route must be rejected with IncompatibleFilters and install no endpoints
    assert!(!out
        .config
        .endpoints
        .iter()
        .any(|e| e.hosts.iter().any(|h| h == "dup.example.com")));
    let dup_patch = out
        .status_patches
        .iter()
        .find(|p| p.status_path.contains("/dup-filter/status"))
        .expect("status patch for dup-filter");
    assert_eq!(
        body(dup_patch)["status"]["parents"][0]["conditions"][0]["reason"],
        "IncompatibleFilters"
    );

    // 3. Detached route must emit a status patch stripping Axle's stale parent while preserving other controller
    let detached_patch = out
        .status_patches
        .iter()
        .find(|p| p.status_path.contains("/detached-route/status"))
        .expect("status patch clearing stale parent on detached-route");
    let body = body(detached_patch);
    let parents = body["status"]["parents"].as_array().unwrap();
    assert_eq!(parents.len(), 1);
    assert_eq!(parents[0]["controllerName"], "other.io/controller");
}
