use super::filters::{parse_header_matches, parse_http_route_filters, parse_query_param_matches};
use super::gateway::{intersect_hostnames, intersect_single_host, HostIntersection};
use super::isolation_tests::{
    find_condition, listener, object, parent, rules, time, Cluster, Outcome,
};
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
                tls: None,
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
                tls: None,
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
        .find(|e| e.path == "/" && e.static_status.is_none())
        .unwrap();
    let mut resp_hdrs = http::HeaderMap::new();
    compiled_root.apply_response_headers(&mut resp_hdrs);
    let cookies: Vec<&str> = resp_hdrs
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);

    // 2. Duplicate filter route must be rejected with IncompatibleFilters and only answer with errors
    let mut endpoints = out.config.endpoints.iter();
    let dup_ep = endpoints.find(|e| e.hosts == ["dup.example.com"]).unwrap();
    assert_eq!(dup_ep.static_status, Some(500));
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
    let exact = json!([
        { "path": { "type": "PathPrefix", "value": "/prefix" } },
        { "path": { "type": "Exact", "value": "/exact" } }
    ]);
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
    // Of all matches of the rule, as its status tells.
    assert_eq!(status("/prefix"), Some(500));
    assert_eq!(out.route_accepted("infra", "r").0, "True");
    let condition = out.route_condition("PartiallyInvalid").unwrap();
    assert_eq!(condition["status"], "True");
    let message = condition["message"].as_str().unwrap();
    assert!(message.starts_with("Dropped Rule(s) 2, 3 "), "{message}");
    assert!(out.has_issue("HTTPRoute infra/r", "rule 2 answers with a 500"));

    // Without any rule left, the route is not accepted. Requests for it do not go on to other routes.
    let mut invalid = cluster(json!([bad]));
    let (key, other) = object::<HttpRoute>(json!({
        "metadata": { "name": "other", "namespace": "infra", "creationTimestamp": time(1) },
        "spec": {
            "parentRefs": [parent("infra")], "hostnames": ["r.org"], "rules": [good]
        }
    }));
    invalid.snap.http_routes.insert(key, other);
    let out = invalid.translate();
    let expected = ("False".to_string(), "UnsupportedValue".to_string());
    assert_eq!(out.route_accepted("infra", "r"), expected);
    assert!(out.route_condition("PartiallyInvalid").is_none());
    let status = |path: &str| {
        let endpoint = out.endpoint("GET", "r.org", path).unwrap();
        endpoint.static_status.map(|status| status.as_u16())
    };
    assert_eq!(status("/admin/x"), Some(500));
    assert_eq!(status("/x"), None);
    let listeners = &out.status("infra/gateways/gw")["listeners"];
    assert_eq!(listeners[0]["attachedRoutes"], 1);

    // It also keeps its hostname, which a wildcard would answer for otherwise.
    let alone = cluster(json!([bad])).ingress(
        "infra",
        "wild",
        json!({ "rules": rules(&[("*.org", "/")]) }),
    );
    let out = alone.translate();
    assert_eq!(out.target("http", "r.org", "/admin"), "500");
    assert_eq!(out.target("http", "r.org", "/"), "404");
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
            "timeouts": { "request": "0s", "backendRequest": "0s" },
            "backendRefs": [to("app", 1)]
        }]));
    let out = cluster.translate();
    let endpoint = out.endpoint("GET", "r.org", "/").unwrap();
    let mirrors = endpoint.mirror.iter().chain(&endpoint.extra_mirrors);
    let hosts: Vec<&str> = mirrors.map(|m| m.backend.hosts[0].as_str()).collect();
    assert_eq!(hosts, ["http://10.2.0.1:8080", "http://10.3.0.1:8080"]);
    let sampled = (0..10).filter(|_| endpoint.extra_mirrors[0].should_mirror());
    assert_eq!(sampled.count(), 5);
    // Without a timeout for the rule, those for mirrors end nevertheless.
    assert!(endpoint.backends[0].timeout > Duration::from_secs(3600));
    let mut mirrors = endpoint.mirror.iter().chain(&endpoint.extra_mirrors);
    assert!(mirrors.all(|m| m.backend.timeout == Duration::from_secs(30)));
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
        ("axle.io/rate-limit-rps", "-1"),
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
fn a_rate_limit_of_zero_is_none() {
    let cluster = annotated(json!({
        "axle.io/rate-limit-rps": "0", "axle.io/rate-limit-burst": "5"
    }));
    let out = cluster.translate();
    let endpoint = &out.out.config.endpoints[0];
    assert!(endpoint.static_status.is_none() && endpoint.rate_limit.is_none());
    assert!(out.out.issues.is_empty());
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

#[test]
fn a_match_that_is_refused_is_logged_with_its_reason() {
    let spec = |matching: Value| {
        let rule = json!({ "matches": [matching], "backendRefs": [to("a", 1)] });
        json!({ "spec": { "parentRefs": [parent("infra")], "rules": [rule] } })
    };
    let grpc = |method: Value| ("GRPCRoute", spec(json!({ "method": method })));
    let http = |matching: Value| ("HTTPRoute", spec(matching));
    let regex = json!([{ "type": "RegularExpression", "name": "v", "value": "hunter2" }]);
    let invalid = json!([{ "name": "v", "value": "hunter2\n" }]);
    for ((kind, route), reason) in [
        (http(json!({ "method": "A B" })), "invalid method \"A B\""),
        (
            http(json!({ "headers": regex })),
            "unsupported header match: its type is not Exact",
        ),
        (
            http(json!({ "queryParams": invalid })),
            "unsupported query parameter match: its name or value is invalid",
        ),
        (
            grpc(json!({ "service": "a/b" })),
            "invalid gRPC service or method name \"a/b\"",
        ),
        (
            grpc(json!({ "service": "a.B", "method": "x y" })),
            "invalid gRPC service or method name \"x y\"",
        ),
        (
            grpc(json!({ "method": "Get" })),
            "a gRPC method match needs a service",
        ),
        (
            grpc(json!({ "type": "RegularExpression", "service": "a" })),
            "unsupported method match type \"RegularExpression\"",
        ),
    ] {
        let cluster = Cluster::new().pods("a", 1, json!({})).gateway(
            "infra",
            1,
            json!([listener("web", "HTTP", "r.org", "Same")]),
        );
        let (cluster, plural) = match kind {
            "GRPCRoute" => (
                cluster.with(|s| &mut s.grpc_routes, "r", route),
                "grpcroutes",
            ),
            _ => (
                cluster.with(|s| &mut s.http_routes, "r", route),
                "httproutes",
            ),
        };
        let out = cluster.translate();
        let issues: Vec<_> = out
            .out
            .issues
            .iter()
            .map(|i| (&*i.object, &*i.reason))
            .collect();
        assert_eq!(issues, [(&*format!("{kind} infra/r"), reason)]);
        let status = out.status(&format!("infra/{plural}/r"));
        let accepted =
            super::isolation_tests::find_condition(&status["parents"][0]["conditions"], "Accepted");
        assert_eq!(accepted, condition_of("False", "UnsupportedValue"));
        assert!(out.out.config.endpoints.is_empty());
    }
}

/// A certificate in PEM.
fn ca_pem(name: &str) -> String {
    crate::tls::ensure_crypto_provider();
    let ca = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    ca.cert.pem()
}

impl Cluster {
    /// An object of any kind in the namespace `infra`.
    fn with<T: KubeObject>(
        mut self,
        select: impl Fn(&mut KubeSnapshot) -> &mut BTreeMap<ResourceKey, Arc<T>>,
        name: &str,
        mut value: Value,
    ) -> Self {
        value["metadata"]["name"] = json!(name);
        value["metadata"]["namespace"] = json!("infra");
        let (key, object) = object(value);
        select(&mut self.snap).insert(key, object);
        self
    }

    fn config_map(self, name: &str, ca: &str) -> Self {
        let value = json!({ "data": { "ca.crt": ca } });
        self.with(|s| &mut s.config_maps, name, value)
    }

    /// A policy for `targetRefs` with a port each, or none, created at this second.
    fn policy(self, name: &str, age: u32, targets: &[(&str, &str)], validation: Value) -> Self {
        let target = |(service, port): &(&str, &str)| {
            let mut target = json!({ "group": "", "kind": "Service", "name": service });
            if !port.is_empty() {
                target["sectionName"] = json!(port);
            }
            target
        };
        let targets: Vec<Value> = targets.iter().map(target).collect();
        let value = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "metadata": { "creationTimestamp": super::isolation_tests::time(age), "generation": 3 },
            "spec": { "targetRefs": targets, "validation": validation }
        });
        self.with(|s| &mut s.backend_tls_policies, name, value)
    }
}

/// Validation by the ConfigMap `ca`, for this hostname.
fn by_ca(hostname: &str) -> Value {
    let reference = json!({ "group": "", "kind": "ConfigMap", "name": "ca" });
    json!({ "hostname": hostname, "caCertificateRefs": [reference] })
}

impl Outcome<'_> {
    /// The scheme, and the server name of the only backend for a path of `r.org`, or its status.
    fn backend_tls(&self, path: &str) -> String {
        let configs = &self.out.config.endpoints;
        let endpoint = configs.iter().find(|ep| ep.path == path).unwrap();
        if let Some(status) = endpoint.static_status {
            return status.to_string();
        }
        let backend = &endpoint.backends[0];
        let scheme = backend.hosts[0].url().split_once(':').unwrap().0;
        match &backend.tls {
            Some(tls) => {
                assert!(!tls.insecure_skip_verify);
                let ca = if tls.roots.is_some() { "own" } else { "public" };
                format!(
                    "{scheme} {} by {ca} CA",
                    tls.server_name.as_deref().unwrap()
                )
            }
            None => scheme.to_string(),
        }
    }

    /// Status and reason of `Accepted` and `ResolvedRefs` in the only entry of a policy for `infra/gw`.
    fn policy(&self, name: &str) -> [(String, String); 2] {
        let status = self.status(&format!("infra/backendtlspolicies/{name}"));
        let ancestors = status["ancestors"].as_array().unwrap();
        assert_eq!(ancestors.len(), 1, "{ancestors:?}");
        assert_eq!(ancestors[0]["ancestorRef"]["name"], "gw");
        assert_eq!(ancestors[0]["ancestorRef"]["namespace"], "infra");
        assert_eq!(ancestors[0]["controllerName"], "axle.io/gateway-controller");
        let conditions = &ancestors[0]["conditions"];
        assert_eq!(conditions[0]["observedGeneration"], 3);
        ["Accepted", "ResolvedRefs"]
            .map(|kind| super::isolation_tests::find_condition(conditions, kind))
    }
}

fn condition_of(status: &str, reason: &str) -> (String, String) {
    (status.into(), reason.into())
}

/// A rule for each Service, at a path with its name.
fn rule_for_each(services: &[&str]) -> Value {
    let rule = |name: &&str| {
        let path = json!({ "type": "PathPrefix", "value": format!("/{name}") });
        json!({ "matches": [{ "path": path }], "backendRefs": [to(name, 1)] })
    };
    services.iter().map(rule).collect()
}

#[test]
fn a_policy_decides_how_its_service_is_verified() {
    let cluster = Cluster::new()
        .pods("a", 1, json!({ "name": "web" }))
        .pods(
            "b",
            1,
            json!({ "name": "web", "appProtocol": "kubernetes.io/h2c" }),
        )
        .pods("c", 1, json!({ "appProtocol": "https" }))
        .pods("d", 1, json!({}))
        .config_map("ca", &ca_pem("ca"))
        .policy("a", 1, &[("a", "web"), ("b", "")], by_ca("a.internal"))
        .policy(
            "c",
            1,
            &[("c", "")],
            json!({ "hostname": "c.org", "wellKnownCACertificates": "System" }),
        )
        .policy("unused", 1, &[("other", "")], by_ca("x.org"))
        .rules(rule_for_each(&["a", "b", "c", "d"]));
    let out = cluster.translate();
    assert_eq!(out.backend_tls("/a"), "https a.internal by own CA");
    assert_eq!(out.backend_tls("/b"), "https a.internal by own CA");
    let configs = &out.out.config.endpoints;
    let b = configs.iter().find(|ep| ep.path == "/b").unwrap();
    assert!(
        b.backends[0].http2_only,
        "the protocol is still that of the Service"
    );
    assert_eq!(out.backend_tls("/c"), "https c.org by public CA");
    assert_eq!(out.backend_tls("/d"), "http");
    for name in ["a", "c"] {
        let expected = ["Accepted", "ResolvedRefs"].map(|reason| condition_of("True", reason));
        assert_eq!(out.policy(name), expected);
    }
    // It has no Gateway to report a status for.
    let mut patches = out.out.status_patches.iter();
    assert!(!patches.any(|patch| patch.status_path.contains("/unused/")));
    assert!(out.has_issue(
        "BackendTLSPolicy infra/unused",
        "Service other does not exist"
    ));
}

#[test]
fn https_without_a_policy_is_reported_and_stays_verified() {
    let cluster = Cluster::new()
        .pods("a", 1, json!({ "appProtocol": "https" }))
        .rules(rule_for_each(&["a"]));
    let out = cluster.translate();
    // The client for all other backends, which verifies the address with public CAs.
    assert_eq!(out.backend_tls("/a"), "https");
    assert!(out.has_issue("Service infra/a", "neither a BackendTLSPolicy"));
}

#[test]
fn of_policies_for_the_same_target_the_oldest_counts() {
    let both = |first: u32, second: u32| {
        Cluster::new()
            .pods("a", 1, json!({ "name": "web" }))
            .pods("b", 1, json!({ "name": "web" }))
            .config_map("ca", &ca_pem("ca"))
            .policy("p1", first, &[("a", "")], by_ca("one.org"))
            .policy("p2", second, &[("a", "")], by_ca("two.org"))
            .policy("wide", 1, &[("b", "")], by_ca("wide.org"))
            .policy("port", 2, &[("b", "web")], by_ca("port.org"))
            .rules(rule_for_each(&["a", "b"]))
    };
    let accepted = || condition_of("True", "Accepted");
    let conflicted = || condition_of("False", "Conflicted");
    for (first, second, winner, loser, name) in [
        (1, 2, "p1", "p2", "one.org"),
        (2, 1, "p2", "p1", "two.org"),
        (1, 1, "p1", "p2", "one.org"),
    ] {
        let cluster = both(first, second);
        let out = cluster.translate();
        assert_eq!(out.backend_tls("/a"), format!("https {name} by own CA"));
        assert_eq!(out.policy(winner)[0], accepted());
        assert_eq!(out.policy(loser)[0], conflicted());
        // One for a port comes before one for the whole Service, which is no conflict.
        assert_eq!(out.backend_tls("/b"), "https port.org by own CA");
        assert_eq!(out.policy("wide")[0], accepted());
        assert_eq!(out.policy("port")[0], accepted());
    }
}

#[test]
fn a_service_with_a_policy_that_cannot_be_used_is_not_reached_at_all() {
    let reference = |kind: &str, name: &str| json!({ "group": "", "kind": kind, "name": name });
    let refs = |refs: Value| json!({ "hostname": "a.org", "caCertificateRefs": refs });
    let no_ca = || condition_of("False", "NoValidCACertificate");
    let invalid = || condition_of("False", "Invalid");
    let bad_ref = || condition_of("False", "InvalidCACertificateRef");
    let resolved = || condition_of("True", "ResolvedRefs");
    let mut san = by_ca("a.org");
    san["subjectAltNames"] = json!([{ "type": "Hostname", "hostname": "b.org" }]);
    let mut both = by_ca("a.org");
    both["wellKnownCACertificates"] = json!("System");
    for (validation, accepted, refs_resolved) in [
        (
            refs(json!([reference("ConfigMap", "gone")])),
            no_ca(),
            bad_ref(),
        ),
        (
            refs(json!([reference("ConfigMap", "empty")])),
            no_ca(),
            bad_ref(),
        ),
        (
            refs(json!([reference("ConfigMap", "text")])),
            no_ca(),
            bad_ref(),
        ),
        (
            refs(json!([reference("Secret", "gone")])),
            no_ca(),
            bad_ref(),
        ),
        (
            refs(json!([reference("Service", "a")])),
            no_ca(),
            condition_of("False", "InvalidKind"),
        ),
        (refs(json!([])), invalid(), resolved()),
        (
            json!({ "hostname": "a.org", "wellKnownCACertificates": "x/y" }),
            invalid(),
            resolved(),
        ),
        (both, invalid(), resolved()),
        (san, invalid(), resolved()),
        (by_ca("*.org"), invalid(), resolved()),
        (by_ca("10.0.0.1"), invalid(), resolved()),
        (by_ca(""), invalid(), resolved()),
    ] {
        let cluster = Cluster::new()
            .pods("a", 1, json!({}))
            .config_map("ca", &ca_pem("ca"))
            .config_map("empty", "")
            .config_map(
                "text",
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            )
            .policy("p", 1, &[("a", "")], validation.clone())
            // Which would be fine, but is not the one that counts.
            .policy("q", 2, &[("a", "")], by_ca("a.org"))
            .rules(rule_for_each(&["a"]));
        let out = cluster.translate();
        assert_eq!(out.backend_tls("/a"), "500", "{validation}");
        assert_eq!(out.policy("p"), [accepted, refs_resolved], "{validation}");
        assert_eq!(out.policy("q")[0], condition_of("False", "Conflicted"));
        assert_eq!(out.route_accepted("infra", "r").0, "True");
    }

    // One of several CAs is enough, but it is told that another one is not used.
    let validation = refs(json!([
        reference("ConfigMap", "gone"),
        reference("ConfigMap", "ca")
    ]));
    let cluster = Cluster::new()
        .pods("a", 1, json!({}))
        .config_map("ca", &ca_pem("ca"))
        .policy("p", 1, &[("a", "")], validation)
        .rules(rule_for_each(&["a"]));
    let out = cluster.translate();
    assert_eq!(out.backend_tls("/a"), "https a.org by own CA");
    assert_eq!(
        out.policy("p"),
        [condition_of("True", "Accepted"), bad_ref()]
    );
}

#[test]
fn a_policy_for_a_port_that_does_not_exist_keeps_the_others_from_plaintext() {
    let cluster = |policies: &[(&str, &str)]| {
        let mut cluster = Cluster::new()
            .pods("a", 1, json!({ "name": "web" }))
            .pods("b", 1, json!({ "name": "web" }))
            .config_map("ca", &ca_pem("ca"))
            .rules(rule_for_each(&["a", "b"]));
        for (name, port) in policies {
            cluster = cluster.policy(name, 1, &[("a", port)], by_ca("a.org"));
        }
        cluster
    };
    // The port could have been renamed.
    let renamed = cluster(&[("p", "tls")]);
    let out = renamed.translate();
    assert_eq!(out.backend_tls("/a"), "500");
    assert_eq!(out.backend_tls("/b"), "http");
    assert_eq!(out.policy("p")[0], condition_of("False", "TargetNotFound"));
    assert!(out.has_issue(
        "Service infra/a",
        "names its port tls, which does not exist"
    ));

    // A port with a policy of its own is known.
    let own = cluster(&[("p", "tls"), ("q", "web")]);
    let out = own.translate();
    assert_eq!(out.backend_tls("/a"), "https a.org by own CA");
}

#[test]
fn policies_that_are_not_known_keep_the_services_of_their_namespace_from_plaintext() {
    let cluster = || {
        Cluster::new()
            .pods("a", 1, json!({}))
            .pods("b", 1, json!({}))
            .config_map("ca", &ca_pem("ca"))
            .policy("p", 1, &[("a", "")], by_ca("a.org"))
            .rules(rule_for_each(&["a", "b"]))
    };
    // One did not fit into the memory of the namespace.
    let mut refused = cluster();
    let namespaces = BTreeSet::from(["infra".to_string()]);
    refused
        .snap
        .incomplete
        .insert("backendtlspolicies", namespaces);
    // One has too many targets, so none of them is kept.
    let many: Vec<(&str, &str)> = vec![("b", ""); 17];
    let too_large = cluster().policy("q", 2, &many, by_ca("b.org"));
    for cluster in [refused, too_large] {
        let out = cluster.translate();
        assert_eq!(out.backend_tls("/a"), "https a.org by own CA");
        assert_eq!(out.backend_tls("/b"), "500");
        assert!(out.has_issue("Service infra/b", "beyond a limit"));
    }
}

#[test]
fn status_of_other_controllers_is_kept_and_an_old_one_removed() {
    let other = json!({ "ancestorRef": { "name": "x" }, "controllerName": "other.io/c" });
    let own =
        json!({ "ancestorRef": { "name": "gw" }, "controllerName": "axle.io/gateway-controller" });
    let cluster = |targets: &[(&str, &str)], ancestors: Value| {
        let mut cluster = Cluster::new()
            .pods("a", 1, json!({}))
            .config_map("ca", &ca_pem("ca"))
            .policy("p", 1, targets, by_ca("a.org"))
            .rules(rule_for_each(&["a"]));
        let policy = cluster
            .snap
            .backend_tls_policies
            .values_mut()
            .next()
            .unwrap();
        let policy = Arc::make_mut(policy);
        policy.status = serde_json::from_value(json!({ "ancestors": ancestors })).unwrap();
        policy.api_version = Some("gateway.networking.k8s.io/v1alpha3".into());
        cluster
    };
    let used = cluster(&[("a", "")], json!([other, own]));
    let out = used.translate();
    let status = out.status("infra/backendtlspolicies/p");
    let ancestors = status["ancestors"].as_array().unwrap();
    assert_eq!((ancestors.len(), &ancestors[0]), (2, &other));
    assert_eq!(ancestors[1]["conditions"][0]["status"], "True");
    let patches = &out.out.status_patches;
    let patch = patches
        .iter()
        .find(|p| p.status_path.contains("backendtls"))
        .unwrap();
    assert!(patch
        .status_path
        .starts_with("/apis/gateway.networking.k8s.io/v1alpha3/"));

    let unused = cluster(&[("b", "")], json!([other, own]));
    let out = unused.translate();
    assert_eq!(
        out.status("infra/backendtlspolicies/p")["ancestors"],
        json!([other])
    );

    let many = cluster(&[("a", "")], json!(vec![other; 16]));
    let out = many.translate();
    let status = out.status("infra/backendtlspolicies/p");
    assert_eq!(status["ancestors"].as_array().unwrap().len(), 16);
    assert!(out.has_issue("BackendTLSPolicy infra/p", "no room for its status"));
}

#[test]
fn an_ingress_can_tell_how_its_backends_are_verified() {
    use base64::Engine as _;
    let ca = base64::engine::general_purpose::STANDARD.encode(ca_pem("ca"));
    let backend = |annotations: Value| {
        let mut cluster = annotated(annotations);
        for (name, data) in [("ca", json!({ "ca.crt": ca })), ("none", json!({}))] {
            let (key, secret) = object(json!({
                "metadata": { "name": name, "namespace": "team" }, "data": data
            }));
            cluster.snap.secrets.insert(key, secret);
        }
        let out = cluster.translate();
        let text = out.backend_tls("/");
        let is_refused = out.has_issue("Ingress team/x", "so its paths answer with a 503");
        assert_eq!(is_refused, text == "503");
        text
    };
    let (secret, name) = ("axle.io/backend-ca-secret", "axle.io/backend-server-name");
    assert_eq!(
        backend(json!({ secret: "ca", name: "a.org" })),
        "https a.org by own CA"
    );
    assert_eq!(
        backend(json!({ secret: "ca" })),
        "https app.team.svc by own CA"
    );
    assert_eq!(
        backend(json!({ name: "a.org" })),
        "https a.org by public CA"
    );
    let protocol = "axle.io/backend-protocol";
    assert_eq!(
        backend(json!({ protocol: "grpcs", name: "a.org" })),
        "https a.org by public CA"
    );
    for refused in [
        json!({ secret: "gone" }),
        json!({ secret: "none" }),
        // Never one of another namespace.
        json!({ secret: "infra/ca" }),
        json!({ secret: "" }),
        json!({ secret: "ca", name: "*.org" }),
        json!({ secret: "ca", name: "10.0.0.1" }),
        json!({ secret: "ca", protocol: "http" }),
    ] {
        assert_eq!(backend(refused.clone()), "503", "{refused}");
    }
}

/// Validation of clients by these ConfigMaps in the namespace of the Gateway.
fn clients_by(names: &[&str]) -> Value {
    let reference = |name: &&str| json!({ "group": "", "kind": "ConfigMap", "name": name });
    json!({ "caCertificateRefs": names.iter().map(reference).collect::<Vec<_>>() })
}

/// A Gateway in `infra` with these listeners and settings for clients, and ConfigMaps `ca` and `ca2`.
fn verifying(listeners: Value, frontend: Value) -> Cluster {
    let mut cluster = Cluster::new()
        .services(&["infra", "team"])
        .secret("infra", "cert", &["*.a.org", "a.org"])
        .config_map("ca", &ca_pem("ca"))
        .config_map("ca2", &ca_pem("ca2"))
        .gateway("infra", 1, listeners);
    cluster.ctrl.gateway_https_ports = vec![443, 8443];
    let gateway = cluster.snap.gateways.values_mut().next().unwrap();
    let tls = json!({ "frontend": frontend });
    Arc::make_mut(gateway).spec.tls = serde_json::from_value(tls).unwrap();
    cluster
}

impl Outcome<'_> {
    /// The CA that verifies clients of a hostname, as the TLS handshake finds it.
    fn clients(&self, host: &str) -> String {
        use crate::net::tls::{HostClients, PerHostTlsConfig, SniCertResolver};
        let table = |policies: &ClientPolicies| {
            let resolver = Arc::new(SniCertResolver::empty());
            PerHostTlsConfig::for_patterns(resolver, policies).unwrap()
        };
        let used = table(&self.out.client_policies).policy_hash_for_host(Some(host));
        let hash = |default: HostClients| {
            let hosts = BTreeMap::new();
            table(&ClientPolicies { default, hosts }).default_policy_hash()
        };
        if used == hash(HostClients::Any) {
            return "any".into();
        }
        if used == hash(HostClients::Refused) {
            return "none".into();
        }
        for name in ["ca", "ca2"] {
            let config_map = &self.cluster.snap.config_maps[&ResourceKey::new("infra", name)];
            for is_required in [true, false] {
                let roots = config_map.ca().unwrap().clone();
                let validation = crate::net::tls::ClientValidation { roots, is_required };
                if used == hash(HostClients::Verified(validation)) {
                    let suffix = if is_required { "" } else { " or any" };
                    return format!("{name}{suffix}");
                }
            }
        }
        panic!("unknown policy");
    }
}

#[test]
fn clients_are_verified_as_the_listener_for_their_hostname_demands() {
    let mut other_port = listener("port", "HTTPS", "port.a.org", "Same");
    other_port["port"] = json!(8443);
    let mut own = listener("own", "HTTPS", "own.a.org", "Same");
    own["tls"]["frontendValidation"] = clients_by(&["ca2"]);
    let listeners = json!([
        listener("wild", "HTTPS", "*.a.org", "All"),
        other_port,
        own,
        listener("http", "HTTP", "plain.a.org", "All"),
        listener("web", "HTTP", "", "All")
    ]);
    let frontend = json!({
        "default": { "validation": clients_by(&["ca"]) },
        "perPort": [{ "port": 8443, "tls": {} }]
    });
    let cluster = verifying(listeners, frontend)
        .route(
            "team",
            "r",
            parent("infra"),
            &["x.a.org", "y.x.a.org", "plain.a.org"],
            "/",
        )
        // Whoever has a narrower name by an Ingress in the namespace of the Gateway is still behind it.
        .ingress("infra", "i", json!({ "rules": rules(&[("i.a.org", "/")]) }))
        .ingress("team", "i", json!({ "rules": rules(&[("b.org", "/")]) }));
    let out = cluster.translate();
    for (host, clients) in [
        ("x.a.org", "ca"),
        ("y.x.a.org", "ca"),
        ("new.x.a.org", "ca"),
        ("i.a.org", "ca"),
        // Only a listener for HTTP has this name, so the wider one answers.
        ("plain.a.org", "ca"),
        ("port.a.org", "any"),
        ("own.a.org", "ca2"),
        ("a.org", "any"),
        ("b.org", "any"),
        ("other.net", "any"),
    ] {
        assert_eq!(out.clients(host), clients, "{host}");
    }
    assert_eq!(out.target("https", "x.a.org", "/"), "team");
    assert_eq!(out.listener("infra", "wild", "Programmed").0, "True");
}

#[test]
fn listeners_without_hostname_verify_clients_of_all_their_routes() {
    let frontend = json!({ "default": { "validation": clients_by(&["ca"]) } });
    let listeners = json!([listener("tls", "HTTPS", "", "All")]);
    let cluster = verifying(listeners, frontend)
        .route("team", "named", parent("infra"), &["x.org", "*.y.org"], "/")
        .route("infra", "all", parent("infra"), &[], "/")
        .ingress("team", "i", json!({ "rules": rules(&[("i.org", "/")]) }));
    let out = cluster.translate();
    for host in ["x.org", "a.y.org", "a.b.y.org", "other.net"] {
        assert_eq!(out.clients(host), "ca", "{host}");
    }
    assert_eq!(out.clients("i.org"), "any");
}

#[test]
fn a_route_beside_an_older_ingress_does_not_escape_verification() {
    let frontend = json!({ "default": { "validation": clients_by(&["ca"]) } });
    let listeners = json!([
        listener("tls", "HTTPS", "", "All"),
        listener("web", "HTTP", "", "All")
    ]);
    let cluster = verifying(listeners, frontend)
        .ingress(
            "team",
            "i",
            json!({ "rules": rules(&[("x.org", "/ingress")]) }),
        )
        .created("team", "i", 10)
        .route("team", "r", parent("infra"), &["x.org"], "/route");
    let out = cluster.translate();
    assert_eq!(out.clients("x.org"), "any");
    assert_eq!(out.target("https", "x.org", "/ingress"), "team");
    assert_eq!(out.target("https", "x.org", "/route"), "404");
    assert_eq!(out.target("http", "x.org", "/route"), "team");
    let lost = "not used for x.org over HTTPS: it belongs to an older Ingress, whose clients";
    assert!(out.has_issue("HTTPRoute team/r", lost));
}

#[test]
fn a_listener_that_cannot_verify_clients_serves_nobody_and_keeps_its_hostname() {
    let reference = |kind: &str, name: &str, ns: &str| json!({ "caCertificateRefs": [{ "group": "", "kind": kind, "name": name, "namespace": ns }] });
    let mut mode = clients_by(&["ca"]);
    mode["mode"] = json!("Sometimes");
    for (validation, accepted, resolved) in [
        (
            clients_by(&["gone"]),
            "NoValidCACertificate",
            "InvalidCACertificateRef",
        ),
        (
            clients_by(&[]),
            "NoValidCACertificate",
            "InvalidCACertificateRef",
        ),
        (
            reference("Service", "infra", ""),
            "NoValidCACertificate",
            "InvalidCACertificateKind",
        ),
        (
            reference("Secret", "cert", ""),
            "NoValidCACertificate",
            "InvalidCACertificateRef",
        ),
        (
            reference("ConfigMap", "ca", "team"),
            "NoValidCACertificate",
            "RefNotPermitted",
        ),
        (mode, "UnsupportedValue", ""),
    ] {
        let listeners = json!([
            listener("wild", "HTTPS", "*.a.org", "All"),
            listener("bad", "HTTPS", "x.a.org", "All"),
            listener("web", "HTTP", "x.a.org", "All")
        ]);
        let mut cluster = verifying(listeners, json!({}))
            .route("infra", "r", parent("infra"), &["x.a.org", "y.a.org"], "/")
            .ingress(
                "infra",
                "i",
                json!({ "rules": rules(&[("x.a.org", "/ingress")]) }),
            );
        let gateway = cluster.snap.gateways.values_mut().next().unwrap();
        let bad = &mut Arc::make_mut(gateway).spec.listeners[1];
        let own = serde_json::from_value(validation.clone()).unwrap();
        bad.tls.as_mut().unwrap().frontend_validation = Some(own);
        let out = cluster.translate();
        let expected = ("False".to_string(), accepted.to_string());
        assert_eq!(
            out.listener("infra", "bad", "Accepted"),
            expected,
            "{validation}"
        );
        assert_eq!(out.listener("infra", "bad", "Programmed").0, "False");
        if !resolved.is_empty() {
            let expected = ("False".to_string(), resolved.to_string());
            assert_eq!(out.listener("infra", "bad", "ResolvedRefs"), expected);
        }
        assert!(!out.out.issues.is_empty());
        // Otherwise the wider listener would serve it to everybody.
        assert_eq!(out.clients("x.a.org"), "none");
        assert_eq!(out.target("https", "x.a.org", "/"), "404");
        assert_eq!(out.clients("y.a.org"), "any");
        assert_eq!(out.target("https", "y.a.org", "/"), "infra");
        // Plain HTTP has no client certificates.
        assert_eq!(out.target("http", "x.a.org", "/"), "infra");
        assert_eq!(out.listener("infra", "web", "Programmed").0, "True");
    }
}

#[test]
fn hostnames_that_need_verified_clients_are_never_left_to_a_wider_listener() {
    /// How the listener is lost, and the status reason, unless its Gateway has no listeners in its status.
    type Loss = (&'static str, Option<&'static str>, fn(&mut Cluster));
    fn strict(cluster: &mut Cluster) -> &mut Gateway {
        let key = ResourceKey::new("infra", "strict");
        Arc::make_mut(cluster.snap.gateways.get_mut(&key).unwrap())
    }
    let losses: [Loss; 9] = [
        ("routes", Some("RouteLimitExceeded"), |c| {
            c.ctrl.max_namespace_routes = 4;
        }),
        ("bytes", Some("RouteLimitExceeded"), |c| {
            c.ctrl.max_namespace_bytes = 12 * 1024;
        }),
        ("port", Some("PortUnavailable"), |c| {
            strict(c).spec.listeners[0].port = 9999;
        }),
        ("certificate", Some("Accepted"), |c| {
            let tls = strict(c).spec.listeners[0].tls.as_mut().unwrap();
            tls.certificate_refs[0].name = "gone".into();
        }),
        ("mode", Some("UnsupportedValue"), |c| {
            let tls = strict(c).spec.listeners[0].tls.as_mut().unwrap();
            tls.mode = Some("Passthrough".into());
        }),
        ("many listeners", None, |c| {
            let gateway = strict(c);
            let other = |i| GatewayListener {
                name: format!("l{i}"),
                protocol: "HTTP".into(),
                port: 80,
                hostname: Some(format!("l{i}.net")),
                ..Default::default()
            };
            gateway.spec.listeners.extend((0..64).map(other));
            gateway.bound();
            assert_eq!(gateway.spec.listeners.len(), 1);
        }),
        ("no room", None, |c| {
            strict(c).empty("does not fit into --max-namespace-bytes of its namespace");
        }),
        // Then nothing is known about the hostnames that need it.
        ("unreadable", None, |c| {
            strict(c).spec = GatewaySpec::default();
            strict(c).empty(UNREADABLE);
        }),
        ("unknown", None, |c| {
            let key = ResourceKey::new("infra", "strict");
            c.snap.gateways.remove(&key);
            let namespaces = BTreeSet::from(["infra".to_string()]);
            c.snap.incomplete.insert("gateways", namespaces);
        }),
    ];
    for (name, reason, lose) in losses {
        let frontend = json!({ "default": {} });
        let mut cluster = verifying(
            json!([
                listener("wild", "HTTPS", "*.a.org", "All"),
                listener("web", "HTTP", "*.a.org", "All"),
                listener("b", "HTTP", "b.net", "All"),
                listener("c", "HTTP", "c.net", "All")
            ]),
            frontend,
        );
        let (key, gateway) = object(json!({
            "metadata": { "name": "strict", "namespace": "infra", "creationTimestamp": time(2) },
            "spec": {
                "gatewayClassName": "axle",
                "listeners": [listener("admin", "HTTPS", "admin.a.org", "All")],
                "tls": { "frontend": { "default": { "validation": clients_by(&["ca"]) } } }
            }
        }));
        cluster.snap.gateways.insert(key, gateway);
        let hosts = ["admin.a.org", "y.a.org"];
        let mut cluster = cluster.route("team", "r", parent("infra"), &hosts, "/");
        let route = cluster.snap.http_routes.values_mut().next().unwrap();
        let mut other = route.spec.parent_refs[0].clone();
        other.name = "strict".into();
        Arc::make_mut(route).spec.parent_refs.push(other);

        let out = cluster.translate();
        assert_eq!(out.clients("admin.a.org"), "ca", "{name}");
        assert_eq!(out.target("https", "admin.a.org", "/"), "team");

        lose(&mut cluster);
        let out = cluster.translate();
        let clients = if name == "certificate" { "ca" } else { "none" };
        assert_eq!(out.clients("admin.a.org"), clients, "{name}");
        assert_eq!(out.target("https", "admin.a.org", "/"), "404", "{name}");
        let is_known = !matches!(name, "unreadable" | "unknown");
        let expected = if is_known {
            ("any", "team")
        } else {
            ("none", "404")
        };
        let y = "y.a.org";
        let found = (out.clients(y), out.target("https", y, "/"));
        assert_eq!((found.0.as_str(), found.1.as_str()), expected, "{name}");
        assert!(!out.out.issues.is_empty(), "{name}");
        let Some(reason) = reason else {
            continue;
        };
        let status = out.status("infra/gateways/strict");
        let conditions = &status["listeners"][0]["conditions"];
        assert_eq!(find_condition(conditions, "Accepted").1, reason, "{name}");
        assert_eq!(find_condition(conditions, "Programmed").0, "False");
    }
}

#[test]
fn a_listener_that_a_limit_refuses_keeps_its_hostname_from_later_ones() {
    let mut strict = listener("strict", "HTTPS", "x.a.org", "All");
    strict["tls"]["frontendValidation"] = clients_by(&["ca"]);
    let mut open = listener("open", "HTTPS", "x.a.org", "All");
    open["port"] = json!(8443);
    let route = |cluster: Cluster| cluster.route("team", "r", parent("infra"), &[], "/");
    let clients = |cluster: &Cluster| {
        let out = cluster.translate();
        (out.clients("x.a.org"), out.target("https", "x.a.org", "/"))
    };
    let of = |clients: &str, target: &str| (clients.to_string(), target.to_string());
    // The settings do not fit, which are only needed to verify clients.
    let limited = |listeners: Value| {
        let mut cluster = route(verifying(listeners, json!({})));
        cluster.ctrl.max_namespace_bytes = 12 * 1024;
        cluster
    };
    let first = limited(json!([strict, open]));
    assert_eq!(clients(&first), of("none", "404"));
    let out = first.translate();
    let accepted = |name| out.listener("infra", name, "Accepted").1;
    assert_eq!(accepted("strict"), "RouteLimitExceeded");
    assert_eq!(accepted("open"), "HostnameConflict");
    // As without the limit, where the first one decides.
    let second = limited(json!([open, strict]));
    assert_eq!(clients(&second), of("any", "team"));

    // The same with Gateways, of which the older one does not fit. One on another port never had it.
    for (age, port, expected) in [
        (1, 443, of("none", "404")),
        (3, 443, of("any", "team")),
        (1, 9999, of("any", "team")),
    ] {
        let mut strict = strict.clone();
        strict["port"] = json!(port);
        let mut cluster = route(verifying(json!([open]), json!({})));
        let gateway = cluster.snap.gateways.values_mut().next().unwrap();
        Arc::make_mut(gateway).metadata.creation_timestamp = Some(time(2));
        let (key, mut gateway) = object::<Gateway>(json!({
            "metadata": { "name": "strict", "namespace": "infra", "creationTimestamp": time(age) },
            "spec": { "gatewayClassName": "axle", "listeners": [strict] }
        }));
        Arc::make_mut(&mut gateway).empty("does not fit");
        cluster.snap.gateways.insert(key, gateway);
        assert_eq!(clients(&cluster), expected);
    }
}

#[test]
fn a_gateway_beyond_a_limit_still_tells_who_may_use_its_hostnames() {
    let mut wide = clients_by(&["ca"]);
    wide["caCertificateRefs"] = json!(vec![wide["caCertificateRefs"][0].clone(); 17]);
    let frontend = json!({ "default": { "validation": wide } });
    let result = |from: &str, selector: Value| {
        let mut strict = listener("strict", "HTTPS", "x.a.org", from);
        strict["allowedRoutes"]["namespaces"]["selector"] = selector;
        let mut cluster = verifying(json!([]), frontend.clone())
            .namespace("team", json!({ "team": "blue" }))
            .route("team", "r", parent("infra"), &["x.a.org"], "/");
        let gateway = cluster.snap.gateways.values_mut().next().unwrap();
        let gateway = Arc::make_mut(gateway);
        gateway.metadata.name = Some("strict".into());
        gateway.spec.listeners = vec![serde_json::from_value(strict).unwrap()];
        gateway.bound();
        assert!(gateway.metadata.over_limit.is_some());
        let gateway = cluster.snap.gateways.pop_first().unwrap().1;
        let key = ResourceKey::from_meta(&gateway.metadata);
        cluster.snap.gateways.insert(key, gateway);
        let web = json!([listener("web", "HTTP", "*.a.org", "All")]);
        let cluster = cluster.gateway("infra", 5, web);
        let out = cluster.translate();
        let is_told = out.has_issue("HTTPRoute team/r", "takes no routes");
        assert_eq!(out.target("https", "x.a.org", "/"), "404");
        (out.target("http", "x.a.org", "/"), is_told)
    };
    let blue = json!({ "matchLabels": { "team": "blue" } });
    let not_in = |count: usize| {
        let values: Vec<String> = (0..count).map(|i| format!("v{i}")).collect();
        json!({ "matchExpressions": [{ "key": "team", "operator": "NotIn", "values": values }] })
    };
    assert_eq!(result("All", Value::Null), ("team".into(), false));
    assert_eq!(result("Selector", blue), ("team".into(), false));
    assert_eq!(result("Same", Value::Null), ("404".into(), false));
    assert_eq!(result("Selector", not_in(10)), ("team".into(), false));
    for count in [20, 1001] {
        assert_eq!(result("Selector", not_in(count)), ("404".into(), true));
    }
}

#[test]
fn a_listener_that_cannot_be_used_does_not_take_its_hostname_from_one_that_can() {
    let mut closed = listener("closed", "HTTPS", "x.a.org", "All");
    closed["port"] = json!(9999);
    let listeners = json!([closed, listener("open", "HTTPS", "x.a.org", "All")]);
    let tls = json!({ "validation": clients_by(&["ca"]) });
    let frontend = json!({ "perPort": [{ "port": 9999, "tls": tls }] });
    let cluster = verifying(listeners, frontend).route("team", "r", parent("infra"), &[], "/");
    let out = cluster.translate();
    assert_eq!(out.clients("x.a.org"), "any");
    assert_eq!(out.target("https", "x.a.org", "/"), "team");
    let expected = ("False".to_string(), "PortUnavailable".to_string());
    assert_eq!(out.listener("infra", "closed", "Accepted"), expected);
}

#[test]
fn references_to_other_namespaces_need_a_grant() {
    let grant = json!({ "spec": {
        "from": [{ "group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": "infra" }],
        "to": [{ "group": "", "kind": "ConfigMap", "name": "theirs" }]
    } });
    let references = json!({ "caCertificateRefs": [
        { "group": "", "kind": "ConfigMap", "name": "theirs", "namespace": "team" },
        { "group": "", "kind": "ConfigMap", "name": "other", "namespace": "team" }
    ] });
    let listeners = json!([listener("tls", "HTTPS", "x.a.org", "All")]);
    let frontend = json!({ "default": { "validation": references } });
    let mut cluster = verifying(listeners, frontend);
    let (key, granted) = object::<ReferenceGrant>({
        let mut grant = grant;
        grant["metadata"] = json!({ "name": "g", "namespace": "team" });
        grant
    });
    cluster.snap.reference_grants.insert(key, granted);
    // The same CA as `ca`, to recognize it.
    let ca = Arc::clone(&cluster.snap.config_maps[&ResourceKey::new("infra", "ca")]);
    for name in ["theirs", "other"] {
        let key = ResourceKey::new("team", name);
        cluster.snap.config_maps.insert(key, Arc::clone(&ca));
    }
    let out = cluster.translate();
    // One that can be used is enough, but the status tells of the other one.
    assert_eq!(out.clients("x.a.org"), "ca");
    let expected = ("False".to_string(), "RefNotPermitted".to_string());
    assert_eq!(out.listener("infra", "tls", "ResolvedRefs"), expected);
    assert_eq!(out.listener("infra", "tls", "Programmed").0, "True");
}

#[test]
fn listeners_for_one_hostname_cannot_demand_different_things_of_clients() {
    let mut other = listener("other", "HTTPS", "x.a.org", "All");
    other["port"] = json!(8443);
    let listeners = json!([listener("first", "HTTPS", "x.a.org", "All"), other]);
    let of_port = |port: u16| {
        let tls = json!({ "validation": clients_by(&["ca"]) });
        json!({ "default": {}, "perPort": [{ "port": port, "tls": tls }] })
    };
    for (port, clients) in [(443, "ca"), (8443, "any")] {
        let cluster = verifying(listeners.clone(), of_port(port)).route(
            "infra",
            "r",
            parent("infra"),
            &[],
            "/",
        );
        let out = cluster.translate();
        assert_eq!(out.listener("infra", "first", "Programmed").0, "True");
        let expected = ("False".to_string(), "HostnameConflict".to_string());
        assert_eq!(out.listener("infra", "other", "Accepted"), expected);
        assert_eq!(out.clients("x.a.org"), clients);
    }
    // With the same demands both are used.
    let frontend = json!({ "default": { "validation": clients_by(&["ca"]) } });
    let cluster = verifying(listeners, frontend);
    let out = cluster.translate();
    assert_eq!(out.listener("infra", "other", "Programmed").0, "True");
}

#[test]
fn an_insecure_fallback_is_told_in_the_status() {
    let mut validation = clients_by(&["ca"]);
    validation["mode"] = json!("AllowInsecureFallback");
    let listeners = json!([listener("tls", "HTTPS", "x.a.org", "All")]);
    let condition = |frontend: Value| {
        let cluster = verifying(listeners.clone(), frontend);
        let out = cluster.translate();
        let conditions = &out.status("infra/gateways/gw")["conditions"];
        let mut conditions = conditions.as_array().unwrap().iter();
        let found = conditions.find(|c| c["type"] == "InsecureFrontendValidationMode");
        (out.clients("x.a.org"), found.map(|c| c["reason"].clone()))
    };
    let (clients, reason) = condition(json!({ "default": { "validation": validation } }));
    assert_eq!(
        (clients.as_str(), reason.unwrap()),
        ("ca or any", json!("ConfigurationChanged"))
    );
    let (clients, reason) = condition(json!({ "default": { "validation": clients_by(&["ca"]) } }));
    assert_eq!((clients.as_str(), reason), ("ca", None));
}

#[test]
fn config_maps_that_may_not_be_read_are_named_as_the_cause() {
    let frontend = json!({ "default": { "validation": clients_by(&["ca"]) } });
    let mut cluster = verifying(
        json!([listener("tls", "HTTPS", "x.a.org", "All")]),
        frontend,
    );
    cluster.snap.config_maps.clear();
    cluster.snap.unreadable.insert("configmaps");
    let out = cluster.translate();
    let object = "Gateway infra/gw listener tls";
    assert!(out.has_issue(object, "no permission to list and watch ConfigMaps"));
    assert_eq!(out.listener("infra", "tls", "Accepted").0, "False");
}

/// How many hold the list of the CA `ca`.
fn holders(cluster: &Cluster) -> usize {
    let ca = &cluster.snap.config_maps[&ResourceKey::new("infra", "ca")];
    Arc::strong_count(ca.ca().unwrap().store())
}

/// What a request keeps after its configuration was replaced.
fn waiting(cluster: &Cluster, host: &str, path: &str) -> crate::proxy::l7::OwnRoute {
    use crate::proxy::l7::RequestState;
    let config = cluster.translate().out.config;
    let mut state = crate::proxy::l7::GatewayState::from_config(&config).unwrap();
    state.separate_routes();
    let uri = http::Uri::try_from(path).unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert("host", host.parse().unwrap());
    crate::proxy::l7::OwnRoute::new(Arc::new(state), false, &Method::GET, &uri, &headers)
}

#[test]
fn a_waiting_request_keeps_no_clients_that_it_does_not_use() {
    use crate::proxy::l7::RequestState;
    let replace = json!({ "type": "ReplacePrefixMatch", "replacePrefixMatch": "/x" });
    let rewrite = json!({ "type": "URLRewrite", "urlRewrite": { "path": replace } });
    let mirror = json!({
        "type": "RequestMirror", "requestMirror": { "backendRef": { "name": "a", "port": 80 } }
    });
    let path = |path: &str| json!([{ "path": { "type": "PathPrefix", "value": path } }]);
    let cluster = Cluster::new()
        .pods("a", 1, json!({}))
        .pods("b", 1, json!({}))
        .config_map("ca", &ca_pem("ca"))
        .policy("p", 1, &[("a", ""), ("b", "")], by_ca("a.org"))
        .rules(json!([
            { "matches": path("/split"), "filters": [rewrite], "backendRefs": [to("a", 1), to("b", 1)] },
            { "matches": path("/mirror"), "filters": [mirror], "backendRefs": [] },
            { "matches": path("/one"), "backendRefs": [to("a", 1)] }
        ]));
    let before = holders(&cluster);
    let request = waiting(&cluster, "r.org", "/split");
    assert_eq!(holders(&cluster), before);
    let endpoint = |request: &crate::proxy::l7::OwnRoute, path| {
        let router = request.router();
        let found = router.find_for_protocol(false, Some("r.org"), &Method::GET, path);
        Arc::clone(found.unwrap().endpoint)
    };
    let split = endpoint(&request, "/split");
    let SplitPart::Backend(backend) = split.split.as_ref().unwrap().next() else {
        panic!("both are available");
    };
    // Never the client for all backends in its place.
    assert!(backend.client_of_config(false).is_err());

    let _mirrored = waiting(&cluster, "r.org", "/mirror");
    assert_eq!(holders(&cluster), before);
    // The one for its only backend.
    let request = waiting(&cluster, "r.org", "/one");
    assert!(holders(&cluster) > before);
    let endpoint = endpoint(&request, "/one");
    assert!(endpoint.backends[0].client.is_some());
}

#[test]
fn upstreams_of_a_split_share_its_rewrites() {
    let long = format!("/{}", "x".repeat(1000));
    let templates = |services: usize| {
        let names: Vec<String> = (0..services).map(|i| format!("s{i}")).collect();
        let mut cluster = Cluster::new();
        for name in &names {
            cluster = cluster.pods(name, 1, json!({}));
        }
        let replace = json!({ "type": "ReplacePrefixMatch", "replacePrefixMatch": long });
        let cluster = cluster.rules(json!([{
            "matches": [{ "path": { "type": "PathPrefix", "value": long } }],
            "filters": [{ "type": "URLRewrite", "urlRewrite": { "path": replace } }],
            "backendRefs": names.iter().map(|name| to(name, 1)).collect::<Vec<_>>()
        }]));
        let out = cluster.translate();
        let endpoint = out.endpoint("GET", "r.org", &long).unwrap();
        let split = endpoint.split.as_ref().unwrap();
        let templates: HashSet<_> = (0..services)
            .map(|_| match split.next() {
                SplitPart::Backend(backend) => backend.url_template.shared_id(),
                SplitPart::Status(_) => panic!("all are available"),
            })
            .collect();
        templates.len()
    };
    assert_eq!(templates(16), 1);
}

#[test]
fn a_waiting_request_does_not_keep_the_cas_for_clients() {
    let frontend = json!({ "default": { "validation": clients_by(&["ca"]) } });
    let listeners = json!([listener("tls", "HTTPS", "x.a.org", "All")]);
    let cluster = verifying(listeners, frontend);
    let before = holders(&cluster);
    let policies = cluster.translate().out.client_policies;
    let resolver = Arc::new(crate::net::tls::SniCertResolver::empty());
    let table = crate::net::tls::PerHostTlsConfig::for_patterns(resolver, &policies).unwrap();
    drop(policies);
    let table = Arc::new(table);
    assert!(holders(&cluster) > before);

    let config = translate_snapshot(&KubeSnapshot::default(), &cluster.ctrl).config;
    let mut state = crate::proxy::l7::GatewayState::from_config(&config).unwrap();
    state.per_host_tls = Some(crate::proxy::l7::HostTlsTable::Own(table));
    let kept = state.per_host_tls.as_ref().unwrap().without_keeping_it();
    let has_policy = |ph: &crate::net::tls::PerHostTlsConfig| {
        ph.verify_host_policy(Some("other.org"), Some("x.a.org"), 0)
    };
    assert_eq!(kept.ask(false, has_policy), Some(false));
    assert_eq!(kept.ask(false, |_| true), Some(true));
    drop(state);
    assert_eq!(holders(&cluster), before);
    // Nobody is let in by the policies of a state that is gone.
    assert_eq!(kept.ask(false, |_| true), Some(false));
}

#[test]
fn a_backend_cannot_have_more_cas_than_waiting_requests_may_keep() {
    let names: Vec<String> = (0..16).map(|i| format!("ca{i}")).collect();
    let references = |count: usize| {
        let name = |name: &String| json!({ "group": "", "kind": "ConfigMap", "name": name });
        let references: Vec<Value> = names.iter().take(count).map(name).collect();
        json!({ "hostname": "a.org", "caCertificateRefs": references })
    };
    let result = |count| {
        let mut cluster = Cluster::new().pods("a", 1, json!({}));
        for (i, name) in names.iter().enumerate() {
            let bundle: String = (0..40).map(|j| ca_pem(&format!("ca {i} {j}"))).collect();
            cluster = cluster.config_map(name, &bundle);
        }
        let cluster = cluster
            .policy("p", 1, &[("a", "")], references(count))
            .rules(rule_for_each(&["a"]));
        let out = cluster.translate();
        (out.backend_tls("/a"), out.policy("p")[0].1.clone())
    };
    assert_eq!(
        result(1),
        ("https a.org by own CA".into(), "Accepted".into())
    );
    assert_eq!(result(16), ("500".into(), "NoValidCACertificate".into()));
}
