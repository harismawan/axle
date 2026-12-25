use super::filters::{parse_header_matches, parse_http_route_filters, parse_query_param_matches};
use super::gateway::{intersect_hostnames, intersect_single_host, HostIntersection};
use super::isolation_tests::{listener, object, parent, rules, Cluster, Outcome};
use super::*;
use crate::config::compiled::{CompiledEndpoint, SplitPart};
use crate::k8s::types::*;
use serde_json::{json, Value};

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
    assert_eq!(ok_mirror.mirrors[0].1, 25.0);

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
                            ..Default::default()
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

impl Cluster {
    /// A Service `name` in the namespace `infra` with this many pods, and other fields for its port.
    fn pods(mut self, name: &str, count: usize, port: Value) -> Self {
        self.services.push(name.into());
        let index = self.services.len();
        let mut ports = json!({ "port": 80 });
        let port = port.as_object().unwrap().clone();
        ports.as_object_mut().unwrap().extend(port);
        let (key, service) = object(json!({
            "metadata": { "name": name, "namespace": "infra" },
            "spec": { "ports": [ports] }
        }));
        self.snap.services.insert(key, service);
        let address = |i| format!("10.{index}.{}.{}", i / 250, 1 + i % 250);
        let endpoint = |i| json!({ "addresses": [address(i)] });
        let (key, slice) = object(json!({
            "metadata": {
                "name": name, "namespace": "infra",
                "labels": { "kubernetes.io/service-name": name }
            },
            "endpoints": (0..count).map(endpoint).collect::<Vec<_>>(),
            "ports": [{ "name": ports["name"], "port": 8080 }]
        }));
        self.snap.endpoint_slices.insert(key, slice);
        self
    }

    /// An HTTPRoute `r` for `r.org` with these rules, next to a Gateway in the same namespace.
    fn rules(mut self, rules: Value) -> Self {
        let (key, route) = object(json!({
            "metadata": { "name": "r", "namespace": "infra" },
            "spec": { "parentRefs": [parent("infra")], "hostnames": ["r.org"], "rules": rules }
        }));
        self.snap.http_routes.insert(key, route);
        self.gateway("infra", 1, json!([listener("web", "HTTP", "", "Same")]))
    }
}

impl Outcome<'_> {
    fn endpoint<'s>(
        &'s self,
        method: &str,
        host: &str,
        path: &'s str,
    ) -> Option<&'s CompiledEndpoint> {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let router = &self.state.router;
        let found = router.find_for_protocol(false, Some(host), &method, path)?;
        Some(found.endpoint)
    }

    /// How many of so many requests to `http://r.org/` reach each Service, or are answered with a status,
    /// and the addresses that they reach.
    fn shares(&self, requests: usize) -> (BTreeMap<String, usize>, BTreeMap<String, usize>) {
        let endpoint = self.endpoint("GET", "r.org", "/").unwrap();
        let (mut shares, mut addresses) = (BTreeMap::new(), BTreeMap::new());
        for _ in 0..requests {
            let backend = match (&endpoint.split, endpoint.backends.first()) {
                (Some(split), None) => match split.next() {
                    SplitPart::Backend(backend) => backend,
                    SplitPart::Status(status) => {
                        *shares.entry(status.as_str().to_string()).or_default() += 1;
                        continue;
                    }
                },
                (None, Some(backend)) => backend,
                _ => panic!("one or the other"),
            };
            let start = backend.next_host_index();
            let uri = backend.resolve_uri_with_slot(start, 0, "/", &[], None, None);
            let address = uri.unwrap().0.host().unwrap().to_string();
            let index: usize = address.split('.').nth(1).unwrap().parse().unwrap();
            let service = self.cluster.services[index - 1].clone();
            *shares.entry(service).or_default() += 1;
            *addresses.entry(address).or_default() += 1;
        }
        (shares, addresses)
    }

    fn route_condition(&self, name: &str) -> Option<&Value> {
        let status = self.status("infra/httproutes/r");
        let conditions = status["parents"][0]["conditions"].as_array().unwrap();
        conditions.iter().find(|c| c["type"] == name)
    }
}

fn shares_of<const N: usize>(expected: [(&str, usize); N]) -> BTreeMap<String, usize> {
    expected.map(|(name, count)| (name.into(), count)).into()
}

fn to(name: &str, weight: usize) -> Value {
    json!({ "name": name, "port": 80, "weight": weight })
}

#[test]
fn backends_that_cannot_be_used_keep_their_share_as_errors() {
    let split = |refs: Value| {
        let cluster = Cluster::new()
            .pods("stable", 3, json!({}))
            .pods("canary", 1, json!({}))
            .pods("empty", 0, json!({}))
            .rules(json!([{ "backendRefs": refs }]));
        let out = cluster.translate();
        let resolved = out.route_condition("ResolvedRefs").unwrap()["reason"].clone();
        (out.shares(1000).0, resolved)
    };
    let (shares, reason) = split(json!([to("gone", 99), to("canary", 1)]));
    assert_eq!(shares, shares_of([("500", 990), ("canary", 10)]));
    assert_eq!(reason, "BackendNotFound");

    let (shares, reason) = split(json!([to("stable", 1), to("empty", 3)]));
    assert_eq!(shares, shares_of([("stable", 250), ("503", 750)]));
    assert_eq!(reason, "ResolvedRefs");

    let refs = json!([to("gone", 1), to("empty", 1), to("canary", 2)]);
    let expected = shares_of([("500", 250), ("503", 250), ("canary", 500)]);
    assert_eq!(split(refs).0, expected);

    // Without a weight there is no share, but the reference is wrong nevertheless.
    let (shares, reason) = split(json!([to("gone", 0), to("canary", 1), to("stable", 0)]));
    assert_eq!(shares, shares_of([("canary", 1000)]));
    assert_eq!(reason, "BackendNotFound");
}

#[test]
fn weights_count_for_services_whatever_number_of_pods_they_have() {
    let cluster = |a: (usize, usize), b: (usize, usize)| {
        Cluster::new()
            .pods("a", a.1, json!({}))
            .pods("b", b.1, json!({}))
            .rules(json!([{ "backendRefs": [to("a", a.0), to("b", b.0)] }]))
    };
    let split = |a, b, requests| {
        let cluster = cluster(a, b);
        let (shares, addresses) = cluster.translate().shares(requests);
        let counts = addresses.iter().filter(|(ip, _)| ip.starts_with("10.2."));
        let counts: Vec<usize> = counts.map(|(_, count)| *count).collect();
        let (least, most) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
        assert!(most - least <= 1, "pods of b get {counts:?}");
        (shares["a"], shares["b"])
    };
    assert_eq!(split((90_000, 1), (10_000, 1), 1000), (900, 100));
    assert_eq!(split((900, 1), (100, 20), 1000), (900, 100));
    assert_eq!(split((1, 1), (1, 900), 4000), (2000, 2000));
    let (a, b) = split((1_000_000, 700), (1, 3), 3_000_003);
    assert_eq!((a, b), (3_000_000, 3));
    // Without a small common measure it is right on average.
    let (a, b) = split((999_983, 2), (333_331, 2), 1_333_314);
    assert_eq!((a, b), (999_983, 333_331));
}

#[test]
fn backends_of_one_rule_can_differ_in_their_protocols() {
    let cluster = Cluster::new()
        .pods("h1", 1, json!({}))
        .pods("h2", 1, json!({ "appProtocol": "kubernetes.io/h2c" }))
        .rules(json!([{ "backendRefs": [to("h1", 1), to("h2", 1)] }]));
    let out = cluster.translate();
    assert_eq!(out.shares(10).0, shares_of([("h1", 5), ("h2", 5)]));
    assert_eq!(out.route_accepted("infra", "r").0, "True");
    let endpoint = out.endpoint("GET", "r.org", "/").unwrap();
    let split = endpoint.split.as_ref().unwrap();
    let protocols: Vec<bool> = (0..2)
        .map(|_| match split.next() {
            SplitPart::Backend(backend) => backend.http2_only,
            SplitPart::Status(_) => panic!("both are available"),
        })
        .collect();
    assert_eq!(protocols, [false, true]);
}

#[test]
fn a_rule_that_cannot_be_used_leaves_the_others_alone() {
    let path = |path: &str| json!([{ "path": { "type": "PathPrefix", "value": path } }]);
    let exact = json!([{ "path": { "type": "Exact", "value": "/exact" } }]);
    let to_app = json!([to("app", 1)]);
    let external = json!([{ "type": "ExtensionRef" }]);
    let replace = json!({ "type": "ReplacePrefixMatch", "replacePrefixMatch": "/x" });
    let replace = json!([{ "type": "URLRewrite", "urlRewrite": { "path": replace } }]);
    let good = json!({ "matches": path("/"), "backendRefs": to_app });
    let bad = json!({ "matches": path("/admin"), "filters": external, "backendRefs": to_app });
    let incompatible = json!({ "matches": exact, "filters": replace, "backendRefs": to_app });
    let cluster = |rules: Value| Cluster::new().pods("app", 1, json!({})).rules(rules);

    let partial = cluster(json!([good, bad, incompatible]));
    let out = partial.translate();
    let status = |path: &str| {
        let endpoint = out.endpoint("GET", "r.org", path).unwrap();
        endpoint.static_status.map(|status| status.as_u16())
    };
    assert_eq!(status("/"), None);
    // Never the rule for all paths, as the filter could be what protects this one.
    assert_eq!(status("/admin/x"), Some(500));
    assert_eq!(status("/exact"), Some(500));
    assert_eq!(out.route_accepted("infra", "r").0, "True");
    let condition = out.route_condition("PartiallyInvalid").unwrap();
    assert_eq!(condition["status"], "True");
    let message = condition["message"].as_str().unwrap();
    assert!(message.starts_with("Dropped Rule(s) 2, 3 "), "{message}");
    assert!(out.has_issue("HTTPRoute infra/r", "rule 2 answers with a 500"));

    let invalid = cluster(json!([bad]));
    let out = invalid.translate();
    let expected = ("False".to_string(), "UnsupportedValue".to_string());
    assert_eq!(out.route_accepted("infra", "r"), expected);
    assert!(out.route_condition("PartiallyInvalid").is_none());
    assert!(out.endpoint("GET", "r.org", "/admin").is_none());
}

#[test]
fn a_rule_can_have_several_mirrors() {
    let mirror = |name: &str, percent: i32| {
        json!({
            "type": "RequestMirror",
            "requestMirror": { "backendRef": { "name": name, "port": 80 }, "percent": percent }
        })
    };
    let cluster = Cluster::new()
        .pods("app", 1, json!({}))
        .pods("m1", 1, json!({}))
        .pods("m2", 1, json!({}))
        .rules(json!([{
            "filters": [mirror("m1", 100), mirror("m2", 50)],
            "backendRefs": [to("app", 1)]
        }]));
    let out = cluster.translate();
    let endpoint = out.endpoint("GET", "r.org", "/").unwrap();
    let mirrors = endpoint.mirror.iter().chain(&endpoint.extra_mirrors);
    let hosts: Vec<&str> = mirrors.map(|m| m.backend.hosts[0].as_str()).collect();
    assert_eq!(hosts, ["http://10.2.0.1:8080", "http://10.3.0.1:8080"]);
    let sampled = (0..10).filter(|_| endpoint.extra_mirrors[0].should_mirror());
    assert_eq!(sampled.count(), 5);
}

#[test]
fn only_the_first_match_for_a_header_or_parameter_counts() {
    let header = |name: &str, value: &str| HttpHeaderMatch {
        match_type: None,
        name: name.into(),
        value: value.into(),
    };
    let headers = [header("X-Env", "a"), header("x-env", "b"), header("y", "c")];
    let parsed = parse_header_matches(&headers).unwrap();
    let parsed: Vec<_> = parsed.iter().map(|h| (&*h.name, &*h.value)).collect();
    assert_eq!(parsed, [("X-Env", "a"), ("y", "c")]);
    let param = |value: &str| HttpQueryParamMatch {
        match_type: None,
        name: "v".into(),
        value: value.into(),
    };
    let parsed = parse_query_param_matches(&[param("1"), param("2")]).unwrap();
    assert_eq!((parsed.len(), &*parsed[0].value), (1, "1"));
}

#[test]
fn an_empty_prefix_replacement_removes_the_prefix() {
    let path = json!({ "type": "ReplacePrefixMatch", "replacePrefixMatch": "" });
    let matches = json!([{ "path": { "type": "PathPrefix", "value": "/foo" } }]);
    let rewrite = json!({ "type": "URLRewrite", "urlRewrite": { "path": path } });
    let redirect = json!({ "type": "RequestRedirect", "requestRedirect": { "path": path } });
    let cluster = |filter: Value| {
        let rule = json!({
            "matches": matches, "filters": [filter], "backendRefs": [to("a", 1), to("b", 1)]
        });
        Cluster::new()
            .pods("a", 1, json!({}))
            .pods("b", 1, json!({}))
            .rules(json!([rule]))
    };
    // From the table in the documentation of the field.
    let table = [("/foo/bar", "/bar"), ("/foo/", "/"), ("/foo", "/")];
    let rewriting = cluster(rewrite);
    let out = rewriting.translate();
    let endpoint = out.endpoint("GET", "r.org", "/foo").unwrap();
    for (from, to) in table.into_iter().chain(table) {
        let SplitPart::Backend(backend) = endpoint.split.as_ref().unwrap().next() else {
            panic!("both are available");
        };
        let uri = backend.resolve_uri_with_slot(0, 0, from, &[], None, None);
        assert_eq!(uri.unwrap().0.path(), to, "{from}");
    }
    let redirecting = cluster(redirect);
    let out = redirecting.translate();
    let endpoint = out.endpoint("GET", "r.org", "/foo").unwrap();
    for (from, to) in table {
        let redirect = endpoint.redirect.as_ref().unwrap();
        let location = redirect.build_location("http", Some("r.org"), from, None);
        assert_eq!(location.unwrap(), format!("http://r.org{to}"), "{from}");
    }
}

#[test]
fn a_timeout_of_zero_is_none() {
    let timeouts = |timeouts: Value| {
        let rule = json!({ "backendRefs": [to("a", 1)], "timeouts": timeouts });
        let cluster = Cluster::new().pods("a", 1, json!({})).rules(json!([rule]));
        let out = cluster.translate();
        let endpoint = out.endpoint("GET", "r.org", "/").unwrap();
        (endpoint.timeout, endpoint.backends[0].timeout)
    };
    let (default, none) = (
        Duration::from_secs(3),
        crate::config::duration::MAX_SAFE_DURATION,
    );
    let second = Duration::from_secs(1);
    assert_eq!(timeouts(json!({})), (default, default));
    assert_eq!(timeouts(json!({ "request": "0s" })), (none, none));
    assert_eq!(timeouts(json!({ "backendRequest": "0s" })), (none, none));
    assert_eq!(
        timeouts(json!({ "request": "0s", "backendRequest": "1s" })),
        (none, second)
    );
    assert_eq!(
        timeouts(json!({ "backendRequest": "1s" })),
        (default, second)
    );
}

/// An Ingress `team/x` for `a.org` and as default backend for all hosts, with annotations.
fn annotated(annotations: Value) -> Cluster {
    let mut spec = json!({ "rules": rules(&[("a.org", "/")]) });
    spec["defaultBackend"] = super::isolation_tests::backend();
    let mut cluster = Cluster::new()
        .services(&["team"])
        .ingress("team", "x", spec);
    let ingress = cluster.snap.ingresses.values_mut().next().unwrap();
    let ingress = Arc::make_mut(ingress);
    ingress.metadata.annotations = serde_json::from_value(annotations).unwrap();
    cluster.ctrl.default_backend_ingress = Some(ResourceKey::new("team", "x"));
    cluster
}

#[test]
fn annotations_that_cannot_be_read_are_reported_and_leave_nothing_unprotected() {
    const INGRESS: &str = "Ingress team/x";
    for (key, value) in [
        ("axle.io/rate-limit-rps", "10r/s"),
        ("axle.io/rate-limit-rps", "0"),
        ("axle.io/rate-limit-rps", "inf"),
        ("axle.io/rate-limit-burst", "10"),
        ("axle.io/rate-limit-strategy", "jwt"),
        ("axle.io/backend-protocol", "htps"),
        ("axle.io/backend-protocol", ""),
    ] {
        let cluster = annotated(json!({ key: value }));
        let out = cluster.translate();
        let endpoint = out.endpoint("GET", "a.org", "/").unwrap();
        assert_eq!(endpoint.static_status.unwrap(), 503, "{key}: {value}");
        let default = out.state.config.default_backend.as_ref().unwrap();
        assert_eq!(default.static_status.unwrap(), 503, "{key}: {value}");
        assert!(out.has_issue(INGRESS, key), "{key}: {value}");
    }
    for (key, value) in [
        ("axle.io/retries", "many"),
        ("axle.io/preserve-host", "off"),
        ("axle.io/strip-prefix", "api"),
        ("axle.io/add-prefix", "api"),
    ] {
        let cluster = annotated(json!({ key: value }));
        let out = cluster.translate();
        let endpoint = out.endpoint("GET", "a.org", "/").unwrap();
        assert_eq!(endpoint.static_status, None, "{key}: {value}");
        assert!(
            out.has_issue(INGRESS, &format!("{key} is not used")),
            "{key}"
        );
    }
}

#[test]
fn backend_protocols_have_their_known_names() {
    for (value, scheme, http2_only) in [
        ("HTTP", "http", false),
        ("ws", "http", false),
        ("https", "https", false),
        ("wss", "https", false),
        ("kubernetes.io/wss", "https", false),
        ("h2c", "http", true),
        ("grpc", "http", true),
        ("GRPCS", "https", true),
    ] {
        let cluster = annotated(json!({ "axle.io/backend-protocol": value }));
        let out = cluster.translate();
        let backend = &out.endpoint("GET", "a.org", "/").unwrap().backends[0];
        assert_eq!(
            backend.hosts[0].split_once(':').unwrap().0,
            scheme,
            "{value}"
        );
        assert_eq!(backend.http2_only, http2_only, "{value}");
    }
}

#[test]
fn the_default_backend_for_all_hosts_has_the_settings_of_its_ingress() {
    let cluster = annotated(json!({
        "axle.io/rate-limit-rps": "1",
        "axle.io/rate-limit-burst": "1",
        "axle.io/cors-allow-origins": "https://a.org",
        "axle.io/timeout": "7s",
        "axle.io/max-body-bytes": "10"
    }));
    let out = cluster.translate();
    let default = out
        .state
        .router
        .default_backend_for(false, Some("other.org"));
    let default = default.unwrap();
    assert_eq!(default.timeout, Duration::from_secs(7));
    assert_eq!(default.max_body_bytes, 10);
    assert!(default.cors.is_some());
    let limiter = default.rate_limit.as_ref().unwrap().local();
    let client = IpAddr::from([192, 0, 2, 1]);
    assert!(limiter.check(client) && !limiter.check(client));
}

#[test]
fn a_wildcard_of_an_ingress_stands_for_one_label() {
    let cluster = Cluster::new()
        .services(&["team", "other", "infra"])
        .gateway("infra", 1, json!([listener("web", "HTTP", "", "All")]))
        .secret("team", "cert", &["*.foo.org", "a.b.foo.org"])
        .ingress(
            "team",
            "x",
            json!({
                "tls": [{ "hosts": ["*.foo.org"], "secretName": "cert" }],
                "rules": rules(&[("*.foo.org", "/"), ("*.bar.org", "/x"), ("*.empty.org", "/")])
            }),
        )
        // For the names that are left, and those of all other domains.
        .ingress(
            "other",
            "y",
            json!({ "rules": rules(&[("*.org", "/"), ("", "/")]) }),
        )
        // Next to an Ingress in the same namespace, whose path is older.
        .route("team", "r", parent("infra"), &["*.bar.org"], "/x");
    let mut cluster = cluster;
    let key = ResourceKey::new("team", "x");
    let ingress = Arc::make_mut(cluster.snap.ingresses.get_mut(&key).unwrap());
    ingress.metadata.creation_timestamp = Some(super::isolation_tests::time(10));
    ingress.spec.as_mut().unwrap().rules[2].http = None;
    let out = cluster.translate();
    for (host, path, expected) in [
        ("a.foo.org", "/", "team"),
        ("a.b.foo.org", "/", "other"),
        ("foo.org", "/", "other"),
        ("a.empty.org", "/", "404"),
        ("a.b.empty.org", "/", "other"),
        ("a.bar.org", "/x", "team"),
        ("a.bar.org", "/", "404"),
        // The route has more labels, and the names under its wildcard.
        ("a.b.bar.org", "/x", "team"),
        ("a.b.bar.org", "/", "404"),
    ] {
        assert_eq!(out.target("http", host, path), expected, "{host}{path}");
    }
    let endpoint = out.endpoint("GET", "a.bar.org", "/x").unwrap();
    assert!(endpoint.matching.one_label_wildcards, "the older one");
    let endpoint = out.endpoint("GET", "a.b.bar.org", "/x").unwrap();
    assert!(!endpoint.matching.one_label_wildcards);
}

#[test]
fn routes_match_no_other_methods_than_they_name() {
    let of = |method: &str, path: &str| {
        json!({
            "method": method, "path": { "type": "PathPrefix", "value": path }
        })
    };
    let any = json!({ "path": { "type": "PathPrefix", "value": "/any" } });
    let cluster = Cluster::new()
        .pods("get", 1, json!({}))
        .pods("any", 1, json!({}))
        .rules(json!([
            { "matches": [of("GET", "/any/get"), of("GET", "/get")], "backendRefs": [to("get", 1)] },
            { "matches": [any], "backendRefs": [to("any", 1)] }
        ]));
    let out = cluster.translate();
    let service = |method: &str, path: &str| {
        let endpoint = out.endpoint(method, "r.org", path)?;
        let address = &endpoint.backends[0].hosts[0];
        Some(if address.contains("10.1.") {
            "get"
        } else {
            "any"
        })
    };
    assert_eq!(service("GET", "/any/get"), Some("get"));
    assert_eq!(service("HEAD", "/any/get"), Some("any"));
    assert_eq!(service("HEAD", "/get"), None);
    // A request that nothing matches gets a 404 instead of a 405.
    let router = &out.state.router;
    let allowed = router.allowed_methods_for_path(Some("r.org"), "/get");
    assert!(allowed.is_empty(), "{allowed:?}");
}
