use super::*;

#[tokio::test]
async fn pangolin_tls_alpn01_live_handshake_serves_validation_cert_and_blocks_http() {
    use axle::acme::crypto::generate_tls_alpn01_cert;
    use sha2::{Digest as _, Sha256};
    use x509_cert::der::oid::ObjectIdentifier;
    use x509_cert::der::Decode as _;

    let backend_addr = spawn_mock_http(|_req| async {
        Response::builder()
            .status(200)
            .body(full_body("normal-https-ok"))
            .unwrap()
    })
    .await;

    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_alpn01_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let site_ck = rcgen::generate_simple_self_signed(vec!["alpn.example.com".into()]).unwrap();
    let cert_path = tmp_dir.join("site.crt");
    let key_path = tmp_dir.join("site.key");
    std::fs::write(&cert_path, site_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, site_ck.signing_key.serialize_pem()).unwrap();

    let pangolin_cfg = serde_json::json!({
        "http": {
            "routers": {
                "alpn-r": {
                    "rule": "Host(`alpn.example.com`)",
                    "service": "alpn-s",
                    "entryPoints": ["websecure"],
                    "tls": {}
                }
            },
            "services": {
                "alpn-s": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{backend_addr}") }]
                    }
                }
            }
        }
    });
    let p_addr = spawn_mock_http(move |_req| {
        let body = serde_json::to_vec(&pangolin_cfg).unwrap();
        async move {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full_body(body))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{p_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{p_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        allow_encoded_slash: false,
        access_log_file: None,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig::default(),
        tls_enabled: true,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: true,
            storage_dir: tmp_dir.clone(),
            static_cert_path: Some(cert_path),
            static_key_path: Some(key_path),
            ..Default::default()
        },
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };

    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconciled");

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let st = Arc::clone(&handles.state_holder);
    let th = Arc::clone(&handles.tls_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener_and_tls_holder(tls_listener, st, th, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    assert!(!handles.challenge_store.has_tls_alpn_challenges());

    let key_auth = "validtoken0123456789abcdef.accountthumbprint99";
    let val_cert = generate_tls_alpn01_cert("alpn.example.com", key_auth).unwrap();
    {
        let _guard = handles
            .challenge_store
            .insert_tls_alpn_guarded("alpn.example.com", val_cert);
        assert!(handles.challenge_store.has_tls_alpn_challenges());

        // 1. acme-tls/1 ALPN handshake returns the validation cert with critical id-pe-acmeIdentifier
        let alpn_conn = make_tls_connector(rustls::ALL_VERSIONS, vec![b"acme-tls/1".to_vec()]);
        let tcp = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
        let sni = rustls::pki_types::ServerName::try_from("alpn.example.com").unwrap();
        let mut tls = alpn_conn
            .connect(sni, tcp)
            .await
            .expect("acme-tls/1 handshake");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"acme-tls/1"[..]));

        let leaf = &tls.get_ref().1.peer_certificates().unwrap()[0];
        let parsed = x509_cert::Certificate::from_der(leaf.as_ref()).unwrap();
        let acme_oid = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.31");
        let ext = parsed
            .tbs_certificate()
            .extensions()
            .unwrap()
            .iter()
            .find(|e| e.extn_id == acme_oid)
            .expect("id-pe-acmeIdentifier present on wire");
        assert!(ext.critical);
        let expected_digest = Sha256::digest(key_auth.as_bytes());
        assert_eq!(&ext.extn_value.as_bytes()[2..], expected_digest.as_slice());

        // Attempting HTTP over acme-tls/1 MUST get closed/EOF (never route HTTP!)
        let _ = tls
            .write_all(b"GET / HTTP/1.1\r\nHost: alpn.example.com\r\n\r\n")
            .await;
        let mut resp_buf = Vec::new();
        let _ = tls.read_to_end(&mut resp_buf).await;
        assert!(
            resp_buf.is_empty(),
            "acme-tls/1 MUST never serve HTTP responses, got: {}",
            String::from_utf8_lossy(&resp_buf)
        );

        // 2. Normal HTTPS traffic works concurrently while TLS-ALPN-01 challenge is active
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve("alpn.example.com", tls_addr)
            .build()
            .unwrap();
        let r = client
            .get(format!("https://alpn.example.com:{}/", tls_addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.text().await.unwrap(), "normal-https-ok");
    }

    // 3. After RAII guard drop, TLS-ALPN-01 challenge is cleaned up automatically
    assert!(!handles.challenge_store.has_tls_alpn_challenges());
    assert!(handles
        .challenge_store
        .get_tls_alpn("alpn.example.com")
        .is_none());

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_acme_v2_mock_server_eab_tls_alpn01_multi_resolver_and_export() {
    use axle::acme::challenge::AcmeChallengeStore;
    use axle::acme::client::{AcmeChallengeType, AcmeClient, AcmeIssueOptions};
    use axle::acme::crypto::{AcmeEabConfig, P256Key};
    use axle::acme::manager::{AcmeManager, DesiredCertOrder};
    use axle::acme::storage::AcmeStorage;
    use axle::proxy::l7::client::build_upstream_client;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
    use base64::Engine as _;

    let raw_hmac = b"mock-acme-eab-secret-key-0123456";
    let eab_cfg =
        AcmeEabConfig::from_base64url("test-eab-kid".to_string(), &BASE64_URL.encode(raw_hmac))
            .unwrap();

    let eab_verified = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let alpn_seen_during_trigger = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let challenge_store = Arc::new(AcmeChallengeStore::new());

    // Pre-generate leaf cert signed by rcgen for mock ACME /cert download
    let issued_ck =
        rcgen::generate_simple_self_signed(vec!["alpn-acme.example.com".into()]).unwrap();
    let issued_cert_pem = issued_ck.cert.pem();

    let eab_flag = Arc::clone(&eab_verified);
    let alpn_flag = Arc::clone(&alpn_seen_during_trigger);
    let store_for_mock = Arc::clone(&challenge_store);
    let mock_addr_holder: Arc<parking_lot::Mutex<Option<SocketAddr>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let mock_addr_ref = Arc::clone(&mock_addr_holder);

    let acme_addr = spawn_mock_http(move |req| {
        let eab_flag = Arc::clone(&eab_flag);
        let alpn_flag = Arc::clone(&alpn_flag);
        let store = Arc::clone(&store_for_mock);
        let base = format!("http://{}", mock_addr_ref.lock().unwrap());
        let cert_pem = issued_cert_pem.clone();
        async move {
            let path = req.uri().path().to_string();
            let method = req.method().clone();
            let body_bytes = http_body_util::BodyExt::collect(req.into_body())
                .await
                .unwrap()
                .to_bytes();

            if method == http::Method::HEAD && path == "/new-nonce" {
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-1234567890")
                    .body(full_body(""))
                    .unwrap();
            }
            if path == "/directory" {
                let dir = serde_json::json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                });
                return Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(full_body(serde_json::to_vec(&dir).unwrap()))
                    .unwrap();
            }
            if path == "/new-account" {
                let jws: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
                let payload_b64 = jws["payload"].as_str().unwrap();
                let payload: serde_json::Value =
                    serde_json::from_slice(&BASE64_URL.decode(payload_b64).unwrap()).unwrap();
                if let Some(eab) = payload.get("externalAccountBinding") {
                    let prot_b64 = eab["protected"].as_str().unwrap();
                    let pl_b64 = eab["payload"].as_str().unwrap();
                    let sig_b64 = eab["signature"].as_str().unwrap();
                    let prot: serde_json::Value =
                        serde_json::from_slice(&BASE64_URL.decode(prot_b64).unwrap()).unwrap();
                    if prot["alg"] == "HS256"
                        && prot["kid"] == "test-eab-kid"
                        && prot["url"] == format!("{base}/new-account")
                    {
                        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, raw_hmac);
                        let signing_input = format!("{prot_b64}.{pl_b64}");
                        let sig = BASE64_URL.decode(sig_b64).unwrap();
                        if aws_lc_rs::hmac::verify(&key, signing_input.as_bytes(), &sig).is_ok() {
                            eab_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                }
                return Response::builder()
                    .status(201)
                    .header("replay-nonce", "nonce-acct-2")
                    .header("location", format!("{base}/acct/77"))
                    .header("content-type", "application/json")
                    .body(full_body(r#"{"status":"valid"}"#))
                    .unwrap();
            }
            if path == "/new-order" {
                let ord = serde_json::json!({
                    "status": "pending",
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1"),
                });
                return Response::builder()
                    .status(201)
                    .header("replay-nonce", "nonce-ord-3")
                    .header("location", format!("{base}/order/1"))
                    .header("content-type", "application/json")
                    .body(full_body(serde_json::to_vec(&ord).unwrap()))
                    .unwrap();
            }
            if path == "/authz/1" {
                let triggered = alpn_flag.load(std::sync::atomic::Ordering::SeqCst);
                let authz = serde_json::json!({
                    "status": if triggered { "valid" } else { "pending" },
                    "identifier": { "type": "dns", "value": "alpn-acme.example.com" },
                    "challenges": [
                        {
                            "type": "tls-alpn-01",
                            "url": format!("{base}/chal/alpn"),
                            "token": "alpnToken0123456789abcdef",
                            "status": if triggered { "valid" } else { "pending" }
                        }
                    ]
                });
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-authz-4")
                    .header("content-type", "application/json")
                    .body(full_body(serde_json::to_vec(&authz).unwrap()))
                    .unwrap();
            }
            if path == "/chal/alpn" {
                // Verify the TLS-ALPN-01 cert is actively installed in AcmeChallengeStore right now!
                if store.get_tls_alpn("alpn-acme.example.com").is_some() {
                    alpn_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-chal-5")
                    .header("content-type", "application/json")
                    .body(full_body(r#"{"status":"valid"}"#))
                    .unwrap();
            }
            if path == "/finalize/1" || path == "/order/1" {
                let ord = serde_json::json!({
                    "status": "valid",
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1"),
                    "certificate": format!("{base}/cert/1"),
                });
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-fin-6")
                    .header("content-type", "application/json")
                    .body(full_body(serde_json::to_vec(&ord).unwrap()))
                    .unwrap();
            }
            if path == "/cert/1" {
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-cert-7")
                    .header("content-type", "application/pem-certificate-chain")
                    .body(full_body(cert_pem))
                    .unwrap();
            }
            Response::builder()
                .status(404)
                .body(full_body("not found"))
                .unwrap()
        }
    })
    .await;
    *mock_addr_holder.lock() = Some(acme_addr);

    let http = build_upstream_client(&ServerConfig::default());
    let acct_key = P256Key::generate().unwrap();
    let dir_url = format!("http://{acme_addr}/directory");
    let client = AcmeClient::init_with_eab(
        http.clone(),
        &dir_url,
        "eab@example.com",
        acct_key,
        None,
        Some(&eab_cfg),
    )
    .await
    .expect("ACME init with EAB");
    assert!(
        eab_verified.load(std::sync::atomic::Ordering::SeqCst),
        "mock ACME server must have verified valid EAB HS256 JWS"
    );
    assert!(client.account_kid().ends_with("/acct/77"));

    // Issue certificate using TLS-ALPN-01 challenge
    let (cert_pem, key_pem) = client
        .issue_certificate_with_options(
            &["alpn-acme.example.com".to_string()],
            &challenge_store,
            None,
            AcmeIssueOptions {
                challenge_type: AcmeChallengeType::TlsAlpn01,
                http_listener_enabled: false,
                dns_propagation_delay: Duration::ZERO,
            },
        )
        .await
        .expect("TLS-ALPN-01 issuance");
    assert!(
        alpn_seen_during_trigger.load(std::sync::atomic::Ordering::SeqCst),
        "TLS-ALPN-01 cert must have been active in store during ACME challenge trigger"
    );
    assert!(
        !challenge_store.has_tls_alpn_challenges(),
        "TLS-ALPN-01 RAII guard must clean up cert after issuance"
    );
    assert!(!cert_pem.is_empty() && !key_pem.is_empty());

    // Verify multi-resolver routing + acme.json export via AcmeManager
    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_export_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let export_path = tmp_dir.join("traefik-acme.json");

    // Pre-populate storage with a valid cert so initial load exports acme.json immediately
    let pre_storage = AcmeStorage::new(tmp_dir.clone()).unwrap();
    pre_storage
        .save_cert(
            "alpn-acme.example.com",
            issued_ck.cert.pem().as_bytes(),
            issued_ck.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();

    let mut resolvers = std::collections::HashMap::new();
    resolvers.insert("letsencrypt".to_string(), AcmeChallengeType::Http01);
    resolvers.insert("letsencrypt-dns".to_string(), AcmeChallengeType::Dns01);
    resolvers.insert("letsencrypt-alpn".to_string(), AcmeChallengeType::TlsAlpn01);

    let tls_holder = Arc::new(arc_swap::ArcSwap::from_pointee(None));
    let mgr = AcmeManager::new(
        AcmeManagerConfig {
            tls_enabled: true,
            enabled: true,
            email: "eab@example.com".to_string(),
            directory_url: dir_url,
            storage_dir: tmp_dir.clone(),
            export_traefik_acme: Some(export_path.clone()),
            default_challenge: AcmeChallengeType::Auto,
            resolver_challenges: resolvers,
            eab: Some(eab_cfg),
            ..Default::default()
        },
        Arc::clone(&challenge_store),
        tls_holder,
    )
    .unwrap();

    // Multi-resolver challenge routing assertions
    assert_eq!(
        mgr.challenge_for_resolver(Some("letsencrypt")),
        AcmeChallengeType::Http01
    );
    assert_eq!(
        mgr.challenge_for_resolver(Some("letsencrypt-dns")),
        AcmeChallengeType::Dns01
    );
    assert_eq!(
        mgr.challenge_for_resolver(Some("LETSENCRYPT-ALPN")),
        AcmeChallengeType::TlsAlpn01
    );
    assert_eq!(
        mgr.challenge_for_resolver(Some("unknown-resolver")),
        AcmeChallengeType::Auto
    );
    assert_eq!(mgr.challenge_for_resolver(None), AcmeChallengeType::Auto);

    // Exported acme.json exists with 0600 permissions and valid Traefik schema
    assert!(export_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&export_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let exported: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&export_path).unwrap()).unwrap();
    assert_eq!(
        exported["letsencrypt"]["Account"]["Email"],
        "eab@example.com"
    );
    assert_eq!(
        exported["letsencrypt"]["Certificates"][0]["domain"]["main"],
        "alpn-acme.example.com"
    );

    // Order with explicit resolver builds cleanly
    let _order = DesiredCertOrder {
        main: "alpn-acme.example.com".into(),
        sans: vec![],
        resolver: Some("letsencrypt-alpn".into()),
    };

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_dns01_native_providers_mock_servers() {
    use axle::acme::dns::Dns01Provider;
    use axle::proxy::l7::client::build_upstream_client;

    let recorded: Arc<parking_lot::Mutex<Vec<(String, String, String)>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    let rec = Arc::clone(&recorded);

    let mock_addr = spawn_mock_http(move |req| {
        let rec = Arc::clone(&rec);
        async move {
            let method = req.method().as_str().to_string();
            let path_q = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_default();
            let auth = req
                .headers()
                .get("authorization")
                .or_else(|| req.headers().get("auth-api-token"))
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = http_body_util::BodyExt::collect(req.into_body())
                .await
                .unwrap()
                .to_bytes();
            let body_s = String::from_utf8_lossy(&body).to_string();
            rec.lock().push((method.clone(), path_q.clone(), body_s.clone()));

            // Cloudflare
            if path_q.starts_with("/cf/zones?name=example.com") {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"success":true,"result":[{"id":"cf-z1"}]}"#))
                    .unwrap();
            }
            if path_q == "/cf/zones/cf-z1/dns_records" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"success":true,"result":{"id":"cf-r1"}}"#))
                    .unwrap();
            }
            if path_q == "/cf/zones/cf-z1/dns_records/cf-r1" && method == "DELETE" {
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }

            // DigitalOcean
            if path_q == "/do/domains/example.com" && method == "GET" {
                assert_eq!(auth, "Bearer do-tok");
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }
            if path_q == "/do/domains/example.com/records" && method == "POST" {
                return Response::builder()
                    .status(201)
                    .body(full_body(r#"{"domain_record":{"id":9001}}"#))
                    .unwrap();
            }
            if path_q == "/do/domains/example.com/records/9001" && method == "DELETE" {
                return Response::builder().status(204).body(full_body("")).unwrap();
            }

            // Porkbun
            if path_q == "/pb/dns/retrieve/example.com" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"status":"SUCCESS","records":[]}"#))
                    .unwrap();
            }
            if path_q == "/pb/dns/create/example.com" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"status":"SUCCESS","id":"pb-42"}"#))
                    .unwrap();
            }
            if path_q == "/pb/dns/delete/example.com/pb-42" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"status":"SUCCESS"}"#))
                    .unwrap();
            }

            // Hetzner
            if path_q.starts_with("/hz/zones?name=example.com") && method == "GET" {
                assert_eq!(auth, "hz-tok");
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"zones":[{"id":"hz-z1","name":"example.com"}]}"#))
                    .unwrap();
            }
            if path_q == "/hz/records" && method == "POST" {
                return Response::builder()
                    .status(200)
                    .body(full_body(r#"{"record":{"id":"hz-r1"}}"#))
                    .unwrap();
            }
            if path_q == "/hz/records/hz-r1" && method == "DELETE" {
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }

            // DuckDNS
            if path_q.starts_with("/duck/update?") {
                return Response::builder().status(200).body(full_body("OK")).unwrap();
            }

            // deSEC (PUT upsert resilient to stale records, with 404->POST fallback)
            if path_q == "/desec/domains/example.com/" && method == "GET" {
                assert_eq!(auth, "Token ds-tok");
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }
            if path_q == "/desec/domains/example.com/rrsets/_acme-challenge.app/TXT/"
                && method == "PUT"
            {
                assert_eq!(auth, "Token ds-tok");
                return Response::builder().status(200).body(full_body("{}")).unwrap();
            }
            if path_q == "/desec/domains/example.com/rrsets/_acme-challenge.app/TXT/"
                && method == "DELETE"
            {
                return Response::builder().status(204).body(full_body("")).unwrap();
            }

            // AWS Route53
            if path_q.starts_with("/r53/2013-04-01/hostedzonesbyname?dnsname=example.com") {
                assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA123/"));
                return Response::builder()
                    .status(200)
                    .body(full_body(
                        "<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/ZROUTE53</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>",
                    ))
                    .unwrap();
            }
            if path_q == "/r53/2013-04-01/hostedzone/ZROUTE53/rrset" && method == "POST" {
                assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA123/"));
                return Response::builder()
                    .status(200)
                    .body(full_body("<ChangeResourceRecordSetsResponse/>"))
                    .unwrap();
            }

            // HTTP Webhook
            if path_q == "/webhook" && method == "POST" {
                assert_eq!(auth, "Bearer wh-tok");
                return Response::builder().status(200).body(full_body("ok")).unwrap();
            }

            Response::builder()
                .status(404)
                .body(full_body("miss"))
                .unwrap()
        }
    })
    .await;

    let http = build_upstream_client(&ServerConfig::default());
    let base = format!("http://{mock_addr}");

    let providers: Vec<(Dns01Provider, &str)> = vec![
        (
            Dns01Provider::Cloudflare {
                api_token: "cf-tok".into(),
                api_base: Some(format!("{base}/cf")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::DigitalOcean {
                api_token: "do-tok".into(),
                api_base: Some(format!("{base}/do")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::Porkbun {
                api_key: "pb-k".into(),
                secret_api_key: "pb-s".into(),
                api_base: Some(format!("{base}/pb")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::Hetzner {
                api_key: "hz-tok".into(),
                api_base: Some(format!("{base}/hz")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::DuckDns {
                token: "duck-tok".into(),
                api_base: Some(format!("{base}/duck")),
            },
            "mybox.duckdns.org",
        ),
        (
            Dns01Provider::DeSec {
                token: "ds-tok".into(),
                api_base: Some(format!("{base}/desec")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::Route53 {
                access_key_id: "AKIA123".into(),
                secret_access_key: "SECRET456".into(),
                session_token: Some("SESS789".into()),
                api_base: Some(format!("{base}/r53")),
            },
            "app.example.com",
        ),
        (
            Dns01Provider::Webhook {
                url: format!("{base}/webhook"),
                token: Some("wh-tok".into()),
            },
            "app.example.com",
        ),
    ];

    for (provider, domain) in providers {
        let handle = provider
            .present(&http, domain, "txt-challenge-value-123")
            .await
            .unwrap_or_else(|e| panic!("provider {} present failed: {e}", provider.name()));
        provider.cleanup(&http, handle).await;
    }

    let log = recorded.lock();
    // Verify Route53 sent both UPSERT and DELETE XML
    assert!(log.iter().any(|(m, p, b)| {
        m == "POST"
            && p == "/r53/2013-04-01/hostedzone/ZROUTE53/rrset"
            && b.contains("<Action>UPSERT</Action>")
    }));
    assert!(log.iter().any(|(m, p, b)| {
        m == "POST"
            && p == "/r53/2013-04-01/hostedzone/ZROUTE53/rrset"
            && b.contains("<Action>DELETE</Action>")
    }));
    // Verify Webhook sent both present and cleanup JSON
    assert!(log.iter().any(|(m, p, b)| {
        m == "POST"
            && p == "/webhook"
            && b.contains("\"action\":\"present\"")
            && b.contains("_acme-challenge.app.example.com")
    }));
    assert!(log.iter().any(|(m, p, b)| {
        m == "POST" && p == "/webhook" && b.contains("\"action\":\"cleanup\"")
    }));
    // Verify DuckDNS sent clear=true on cleanup
    assert!(log
        .iter()
        .any(|(m, p, _)| m == "GET" && p.starts_with("/duck/update?") && p.contains("clear=true")));
}

#[tokio::test]
async fn pangolin_tls_certificates_stores_hot_reload_and_rejects_remote_http_paths() {
    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_certs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let cert_a = rcgen::generate_simple_self_signed(vec!["cert.example.com".into()]).unwrap();
    let def_cert = rcgen::generate_simple_self_signed(vec!["fallback.example.com".into()]).unwrap();

    let cert_path = tmp_dir.join("site.crt");
    let key_path = tmp_dir.join("site.key");
    let def_cert_path = tmp_dir.join("default.crt");
    let def_key_path = tmp_dir.join("default.key");
    std::fs::write(&cert_path, cert_a.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_a.signing_key.serialize_pem()).unwrap();
    std::fs::write(&def_cert_path, def_cert.cert.pem()).unwrap();
    std::fs::write(&def_key_path, def_cert.signing_key.serialize_pem()).unwrap();

    let dyn_cfg_path = tmp_dir.join("dynamic_config.yml");
    let dyn_yaml = format!(
        r#"
tls:
  certificates:
    - certFile: "{}"
      keyFile: "{}"
      stores:
        - default
  stores:
    default:
      defaultCertificate:
        certFile: "{}"
        keyFile: "{}"
      defaultGeneratedCert:
        resolver: letsencrypt-dns
        domain:
          main: "gen.example.com"
          sans:
            - "*.gen.example.com"
"#,
        cert_path.display(),
        key_path.display(),
        def_cert_path.display(),
        def_key_path.display(),
    );
    std::fs::write(&dyn_cfg_path, dyn_yaml).unwrap();

    // Remote @http tries to inject local certFile/keyFile paths -> MUST be ignored!
    let evil_http_cfg = serde_json::json!({
        "tls": {
            "certificates": [
                { "certFile": "/etc/passwd", "keyFile": "/etc/shadow" }
            ],
            "stores": {
                "default": {
                    "defaultCertificate": {
                        "certFile": "/dev/zero",
                        "keyFile": "/dev/zero"
                    }
                }
            }
        }
    });
    let p_addr = spawn_mock_http(move |_req| {
        let body = serde_json::to_vec(&evil_http_cfg).unwrap();
        async move {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full_body(body))
                .unwrap()
        }
    })
    .await;

    // Unit-check translator directly: @http certs rejected, @file certs & defaultGeneratedCert kept
    let file_parsed: axle::pangolin::traefik_types::TraefikDynamicConfig =
        serde_saphyr::from_str(&std::fs::read_to_string(&dyn_cfg_path).unwrap()).unwrap();
    let http_parsed: axle::pangolin::traefik_types::TraefikDynamicConfig = serde_json::from_value(
        serde_json::json!({
            "tls": {
                "certificates": [{ "certFile": "/etc/passwd", "keyFile": "/etc/shadow" }],
                "stores": { "default": { "defaultCertificate": { "certFile": "/dev/zero", "keyFile": "/dev/zero" } } }
            }
        }),
    )
    .unwrap();
    let translated = axle::pangolin::translator::translate_pangolin_configs(
        &file_parsed,
        &http_parsed,
        &axle::pangolin::translator::TranslatorOptions {
            server: ServerConfig::default(),
            http_entrypoint: "web".into(),
            https_entrypoint: "websecure".into(),
            web_middlewares: vec![],
            websecure_middlewares: vec![],
            api_base_url: String::new(),
            insecure_skip_verify: true,
            trust_ips: vec![],
            disable_default_cf_ips: false,
            allow_raw_resources: false,
            tcp_entrypoints: Default::default(),
            udp_entrypoints: Default::default(),
            default_rule_syntax: Default::default(),
        },
    );
    assert_eq!(translated.file_tls_certs.len(), 2);
    assert!(translated
        .file_tls_certs
        .iter()
        .all(|c| !c.cert_file.contains("/etc/") && !c.cert_file.contains("/dev/")));
    assert!(translated.cert_orders.iter().any(|o| {
        o.main == "gen.example.com"
            && o.sans == vec!["*.gen.example.com".to_string()]
            && o.resolver.as_deref() == Some("letsencrypt-dns")
    }));

    // Live controller + hot-reload test when site.crt / site.key rotates on disk!
    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{p_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(200),
        config_token: None,
        api_base_url: format!("http://{p_addr}/api/v1"),
        dynamic_config_path: Some(dyn_cfg_path),
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        allow_encoded_slash: false,
        access_log_file: None,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig::default(),
        tls_enabled: true,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: true,
            storage_dir: tmp_dir.clone(),
            ..Default::default()
        },
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };
    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("initial reconcile");

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let st = Arc::clone(&handles.state_holder);
    let th = Arc::clone(&handles.tls_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener_and_tls_holder(tls_listener, st, th, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    let fetch_leaf_der = |host: &'static str| {
        let connector = make_tls_connector(rustls::ALL_VERSIONS, vec![b"http/1.1".to_vec()]);
        async move {
            let tcp = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from(host).unwrap();
            let tls = connector.connect(sni, tcp).await.unwrap();
            tls.get_ref().1.peer_certificates().unwrap()[0]
                .as_ref()
                .to_vec()
        }
    };

    // 1. Serves cert_a for cert.example.com and def_cert for unknown SNI
    assert_eq!(
        fetch_leaf_der("cert.example.com").await,
        cert_a.cert.der().as_ref()
    );
    assert_eq!(
        fetch_leaf_der("unknown.example.com").await,
        def_cert.cert.der().as_ref()
    );

    // 2. Rotate cert.example.com on disk (dynamic_config.yml untouched!) -> auto hot-reloads!
    let cert_b = rcgen::generate_simple_self_signed(vec!["cert.example.com".into()]).unwrap();
    assert_ne!(cert_a.cert.der().as_ref(), cert_b.cert.der().as_ref());
    std::fs::write(&cert_path, cert_b.cert.pem()).unwrap();
    std::fs::write(&key_path, cert_b.signing_key.serialize_pem()).unwrap();

    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("cert rotation triggered reconciliation");

    assert_eq!(
        fetch_leaf_der("cert.example.com").await,
        cert_b.cert.der().as_ref(),
        "rotated @file tls.certificates cert must hot-reload automatically"
    );

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_per_router_named_tls_options_versions_sni_strict_and_mtls() {
    let backend_addr = spawn_mock_http(|_req| async {
        Response::builder()
            .status(200)
            .body(full_body("ok"))
            .unwrap()
    })
    .await;

    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_tlsopts_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let multi_ck = rcgen::generate_simple_self_signed(vec![
        "tls13.example.com".into(),
        "tls12.example.com".into(),
        "mtls.example.com".into(),
    ])
    .unwrap();
    let cert_path = tmp_dir.join("multi.crt");
    let key_path = tmp_dir.join("multi.key");
    std::fs::write(&cert_path, multi_ck.cert.pem()).unwrap();
    std::fs::write(&key_path, multi_ck.signing_key.serialize_pem()).unwrap();

    let ca_ck = rcgen::generate_simple_self_signed(vec!["client-ca.local".into()]).unwrap();
    let ca_pem = ca_ck.cert.pem();

    let pangolin_cfg = serde_json::json!({
        "http": {
            "routers": {
                "r-tls13": {
                    "rule": "Host(`tls13.example.com`)",
                    "service": "s",
                    "entryPoints": ["websecure"],
                    "tls": { "options": "strict13" }
                },
                "r-tls12": {
                    "rule": "Host(`tls12.example.com`)",
                    "service": "s",
                    "entryPoints": ["websecure"],
                    "tls": { "options": "legacy12" }
                },
                "r-mtls": {
                    "rule": "Host(`mtls.example.com`)",
                    "service": "s",
                    "entryPoints": ["websecure"],
                    "tls": { "options": "require-mtls" }
                }
            },
            "services": {
                "s": {
                    "loadBalancer": {
                        "servers": [{ "url": format!("http://{backend_addr}") }]
                    }
                }
            }
        },
        "tls": {
            "options": {
                "default": {
                    "sniStrict": true
                },
                "strict13": {
                    "minVersion": "VersionTLS13",
                    "sniStrict": true
                },
                "legacy12": {
                    "maxVersion": "VersionTLS12",
                    "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]
                },
                "require-mtls": {
                    "clientAuth": {
                        "caFiles": [ca_pem],
                        "clientAuthType": "RequireAndVerifyClientCert"
                    }
                }
            }
        }
    });
    let p_addr = spawn_mock_http(move |_req| {
        let body = serde_json::to_vec(&pangolin_cfg).unwrap();
        async move {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full_body(body))
                .unwrap()
        }
    })
    .await;

    let (stop_tx, stop_rx) = watch::channel(false);
    let ctrl_cfg = PangolinControllerConfig {
        endpoint: format!("http://{p_addr}/api/v1/traefik-config"),
        poll_interval: Duration::from_millis(100),
        config_token: None,
        api_base_url: format!("http://{p_addr}/api/v1"),
        dynamic_config_path: None,
        dashboard_domain: None,
        dashboard_next_url: "http://127.0.0.1:3002".into(),
        dashboard_api_url: "http://127.0.0.1:3000".into(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        allow_encoded_slash: false,
        access_log_file: None,
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        l4_bind_ip: "127.0.0.1".parse().unwrap(),
        server: ServerConfig::default(),
        tls_enabled: true,
        tracing: Default::default(),
        acme: AcmeManagerConfig {
            enabled: false,
            tls_enabled: true,
            storage_dir: tmp_dir.clone(),
            static_cert_path: Some(cert_path),
            static_key_path: Some(key_path),
            ..Default::default()
        },
        ping_on_web: false,
        traefik_api: false,
        traefik_api_listen: None,
        traefik_metrics: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
        access_log_options: Default::default(),
        metrics_export: Default::default(),
    };
    let handles = spawn_pangolin_reconciler(ctrl_cfg, stop_rx.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handles.reconciled.notified())
        .await
        .expect("reconciled");

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let st = Arc::clone(&handles.state_holder);
    let th = Arc::clone(&handles.tls_holder);
    let mut srv_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = serve_with_listener_and_tls_holder(tls_listener, st, th, async move {
            let _ = srv_stop.changed().await;
        })
        .await;
    });

    let tls12_only = make_tls_connector(&[&rustls::version::TLS12], vec![b"http/1.1".to_vec()]);
    let tls13_only = make_tls_connector(&[&rustls::version::TLS13], vec![b"http/1.1".to_vec()]);

    // 1. tls13.example.com: TLS 1.2 rejected, TLS 1.3 accepted
    let s1 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls12_only
            .connect(
                rustls::pki_types::ServerName::try_from("tls13.example.com").unwrap(),
                s1
            )
            .await
            .is_err(),
        "tls13.example.com with minVersion=VersionTLS13 must reject TLS 1.2"
    );
    let s2 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls13_only
            .connect(
                rustls::pki_types::ServerName::try_from("tls13.example.com").unwrap(),
                s2
            )
            .await
            .is_ok(),
        "tls13.example.com must accept TLS 1.3"
    );

    // 2. tls12.example.com: TLS 1.3-only rejected, TLS 1.2 accepted
    let s3 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls13_only
            .connect(
                rustls::pki_types::ServerName::try_from("tls12.example.com").unwrap(),
                s3
            )
            .await
            .is_err(),
        "tls12.example.com with maxVersion=VersionTLS12 must reject TLS 1.3-only client"
    );
    let s4 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls12_only
            .connect(
                rustls::pki_types::ServerName::try_from("tls12.example.com").unwrap(),
                s4
            )
            .await
            .is_ok(),
        "tls12.example.com must accept TLS 1.2"
    );

    // 3. mtls.example.com without client cert rejected
    let s5 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    let res_mtls = tls13_only
        .connect(
            rustls::pki_types::ServerName::try_from("mtls.example.com").unwrap(),
            s5,
        )
        .await;
    // TLS 1.3 sends CertificateRequest during handshake; client with no cert completes or gets alert on read
    if let Ok(mut stream) = res_mtls {
        let _ = stream
            .write_all(b"GET / HTTP/1.1\r\nHost: mtls.example.com\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let read_res = stream.read_to_end(&mut buf).await;
        assert!(
            read_res.is_err() || buf.is_empty(),
            "mtls.example.com without client cert must reject connection, got: {}",
            String::from_utf8_lossy(&buf)
        );
    }

    // 4. sniStrict: true on default rejects unknown SNI instead of falling back to default cert
    let s6 = tokio::net::TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        tls13_only
            .connect(
                rustls::pki_types::ServerName::try_from("unknown-sni.example.com").unwrap(),
                s6
            )
            .await
            .is_err(),
        "sniStrict: true must reject unknown SNI instead of serving default cert"
    );

    let _ = stop_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn pangolin_phase4_blocker_and_polish_regressions() {
    use axle::acme::challenge::AcmeChallengeStore;
    use axle::acme::client::{AcmeChallengeType, AcmeClient, AcmeIssueOptions};
    use axle::acme::crypto::P256Key;
    use axle::acme::manager::{AcmeManager, FileTlsCertRef};
    use axle::acme::storage::AcmeStorage;
    use axle::proxy::l7::client::build_upstream_client;
    use std::sync::atomic::{AtomicBool, Ordering};

    // -----------------------------------------------------------------------
    // 1. Explicit Http01 with http_listener_enabled=false must fail
    //    fast WITHOUT triggering /chal/... on the ACME server.
    // -----------------------------------------------------------------------
    let chal_triggered = Arc::new(AtomicBool::new(false));
    let chal_flag = Arc::clone(&chal_triggered);
    let addr_holder: Arc<parking_lot::Mutex<Option<SocketAddr>>> =
        Arc::new(parking_lot::Mutex::new(None));
    let addr_ref = Arc::clone(&addr_holder);

    let mock_acme_addr = spawn_mock_http(move |req| {
        let chal_flag = Arc::clone(&chal_flag);
        let base = format!("http://{}", addr_ref.lock().unwrap());
        async move {
            let path = req.uri().path().to_string();
            if req.method() == http::Method::HEAD && path == "/new-nonce" {
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-1")
                    .body(full_body(""))
                    .unwrap();
            }
            if path == "/directory" {
                let dir = serde_json::json!({
                    "newNonce": format!("{base}/new-nonce"),
                    "newAccount": format!("{base}/new-account"),
                    "newOrder": format!("{base}/new-order"),
                });
                return Response::builder()
                    .status(200)
                    .body(full_body(serde_json::to_vec(&dir).unwrap()))
                    .unwrap();
            }
            if path == "/new-account" {
                return Response::builder()
                    .status(201)
                    .header("replay-nonce", "nonce-2")
                    .header("location", format!("{base}/acct/1"))
                    .body(full_body(r#"{"status":"valid"}"#))
                    .unwrap();
            }
            if path == "/new-order" {
                let ord = serde_json::json!({
                    "status": "pending",
                    "authorizations": [format!("{base}/authz/1")],
                    "finalize": format!("{base}/finalize/1"),
                });
                return Response::builder()
                    .status(201)
                    .header("replay-nonce", "nonce-3")
                    .header("location", format!("{base}/order/1"))
                    .body(full_body(serde_json::to_vec(&ord).unwrap()))
                    .unwrap();
            }
            if path == "/authz/1" {
                let authz = serde_json::json!({
                    "status": "pending",
                    "identifier": { "type": "dns", "value": "nohttp.example.com" },
                    "challenges": [
                        {
                            "type": "http-01",
                            "url": format!("{base}/chal/http01"),
                            "token": "http01Token0123456789abcdef",
                            "status": "pending"
                        }
                    ]
                });
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-4")
                    .body(full_body(serde_json::to_vec(&authz).unwrap()))
                    .unwrap();
            }
            if path.starts_with("/chal/") {
                chal_flag.store(true, Ordering::SeqCst);
                return Response::builder()
                    .status(200)
                    .header("replay-nonce", "nonce-5")
                    .body(full_body(r#"{"status":"valid"}"#))
                    .unwrap();
            }
            Response::builder()
                .status(404)
                .body(full_body("not found"))
                .unwrap()
        }
    })
    .await;
    *addr_holder.lock() = Some(mock_acme_addr);

    let http = build_upstream_client(&ServerConfig::default());
    let key = P256Key::generate().unwrap();
    let acme_client = AcmeClient::init(
        http,
        &format!("http://{mock_acme_addr}/directory"),
        "ops@example.com",
        key,
        None,
    )
    .await
    .unwrap();
    let store = AcmeChallengeStore::new();
    let err = acme_client
        .issue_certificate_with_options(
            &["nohttp.example.com".into()],
            &store,
            None,
            AcmeIssueOptions {
                challenge_type: AcmeChallengeType::Http01,
                http_listener_enabled: false,
                dns_propagation_delay: Duration::ZERO,
            },
        )
        .await
        .expect_err("explicit Http01 with http_listener_enabled=false MUST fail fast");
    assert!(
        err.message.contains("--http-listen=none"),
        "expected clear error mentioning --http-listen=none, got: {err}"
    );
    assert!(
        !chal_triggered.load(Ordering::SeqCst),
        "ACME /chal/ endpoint must NEVER be triggered when http_listener_enabled=false"
    );

    // -----------------------------------------------------------------------
    // 2. Empty startup must NOT wipe an existing acme.json, and
    //    static / @file tls.certificates private keys must NEVER be exported.
    // -----------------------------------------------------------------------
    let tmp_dir = std::env::temp_dir().join(format!("axle_p4_reg2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let static_ck = rcgen::generate_simple_self_signed(vec!["static.example.com".into()]).unwrap();
    let file_ck = rcgen::generate_simple_self_signed(vec!["file.example.com".into()]).unwrap();
    let static_cert = tmp_dir.join("static.crt");
    let static_key = tmp_dir.join("static.key");
    let file_cert = tmp_dir.join("file.crt");
    let file_key = tmp_dir.join("file.key");
    std::fs::write(&static_cert, static_ck.cert.pem()).unwrap();
    std::fs::write(&static_key, static_ck.signing_key.serialize_pem()).unwrap();
    std::fs::write(&file_cert, file_ck.cert.pem()).unwrap();
    std::fs::write(&file_key, file_ck.signing_key.serialize_pem()).unwrap();

    let export_path = tmp_dir.join("existing-acme.json");
    let sentinel = r#"{"sentinel":"must-not-be-wiped"}"#;
    std::fs::write(&export_path, sentinel).unwrap();

    let tls_holder = Arc::new(arc_swap::ArcSwap::from_pointee(None));
    let mgr_empty = AcmeManager::new(
        AcmeManagerConfig {
            tls_enabled: true,
            enabled: true,
            email: "ops@example.com".into(),
            storage_dir: tmp_dir.join("empty-storage"),
            static_cert_path: Some(static_cert.clone()),
            static_key_path: Some(static_key.clone()),
            export_traefik_acme: Some(export_path.clone()),
            ..Default::default()
        },
        Arc::new(AcmeChallengeStore::new()),
        Arc::clone(&tls_holder),
    )
    .unwrap();
    // Existing acme.json MUST be untouched on empty ACME startup (even with static cert loaded!)
    assert_eq!(
        std::fs::read_to_string(&export_path).unwrap(),
        sentinel,
        "empty ACME startup must NOT overwrite existing acme.json"
    );

    // Now test export with 1 real ACME cert + static cert + @file cert: only the ACME cert is exported!
    let acme_storage_dir = tmp_dir.join("populated-storage");
    let st = AcmeStorage::new(acme_storage_dir.clone()).unwrap();
    let acme_ck = rcgen::generate_simple_self_signed(vec!["acme-only.example.com".into()]).unwrap();
    st.save_cert(
        "acme-only.example.com",
        acme_ck.cert.pem().as_bytes(),
        acme_ck.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let export_path2 = tmp_dir.join("populated-export.json");
    let mgr_pop = AcmeManager::new(
        AcmeManagerConfig {
            tls_enabled: true,
            enabled: true,
            email: "ops@example.com".into(),
            storage_dir: acme_storage_dir,
            static_cert_path: Some(static_cert.clone()),
            static_key_path: Some(static_key.clone()),
            export_traefik_acme: Some(export_path2.clone()),
            ..Default::default()
        },
        Arc::new(AcmeChallengeStore::new()),
        Arc::clone(&tls_holder),
    )
    .unwrap();
    // Attach a @file cert too
    mgr_pop.update_desired_full(
        std::collections::BTreeSet::new(),
        vec![],
        None,
        vec![FileTlsCertRef {
            cert_file: file_cert.to_string_lossy().into_owned(),
            key_file: file_key.to_string_lossy().into_owned(),
            is_default: false,
        }],
        Default::default(),
    );
    let exported_str = std::fs::read_to_string(&export_path2).unwrap();
    let exported_json: serde_json::Value = serde_json::from_str(&exported_str).unwrap();
    let exported_certs = exported_json["letsencrypt"]["Certificates"]
        .as_array()
        .unwrap();
    assert_eq!(exported_certs.len(), 1);
    assert_eq!(exported_certs[0]["domain"]["main"], "acme-only.example.com");
    assert!(
        !exported_str.contains("static.example.com") && !exported_str.contains("file.example.com"),
        "static and @file tls.certificates MUST be excluded from exported acme.json"
    );

    // -----------------------------------------------------------------------
    // 3. Non-atomic @file cert rotation (mismatched cert/key) retains
    //    the previous valid certificate instead of dropping it.
    // -----------------------------------------------------------------------
    let cert_other = rcgen::generate_simple_self_signed(vec!["file.example.com".into()]).unwrap();
    // Overwrite ONLY cert file while keeping old key file -> keys mismatch!
    std::fs::write(&file_cert, cert_other.cert.pem()).unwrap();
    mgr_pop.update_desired_full(
        std::collections::BTreeSet::new(),
        vec![],
        None,
        vec![FileTlsCertRef {
            cert_file: file_cert.to_string_lossy().into_owned(),
            key_file: file_key.to_string_lossy().into_owned(),
            is_default: false,
        }],
        Default::default(),
    );
    // Start a temporary TLS listener on tls_holder and verify file.example.com still serves file_ck!
    let prev_acceptor = tls_holder.load().as_ref().clone().unwrap();
    let check_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let check_addr = check_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = check_listener.accept().await {
            let _ = prev_acceptor.accept(s).await;
        }
    });
    let conn = make_tls_connector(rustls::ALL_VERSIONS, vec![b"http/1.1".to_vec()]);
    let tcp = tokio::net::TcpStream::connect(check_addr).await.unwrap();
    let tls_s = conn
        .connect(
            rustls::pki_types::ServerName::try_from("file.example.com").unwrap(),
            tcp,
        )
        .await
        .expect("previous valid @file cert must still be served during transient key mismatch");
    assert_eq!(
        tls_s.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        file_ck.cert.der().as_ref()
    );

    // -----------------------------------------------------------------------
    // 4. Invalid tls.options.default.minVersion / minVersion > maxVersion
    //    must fail closed, @http cannot override invalid @file minVersion, and
    //    AcmeManager must publish PerHostTlsConfig when default transitions to fail_closed.
    // -----------------------------------------------------------------------
    let file_invalid_min: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": {
            "options": {
                "default": { "minVersion": "VersionTLS10" }
            }
        }
    }))
    .unwrap();
    let http_override: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": {
            "options": {
                "default": { "minVersion": "VersionTLS12" }
            }
        }
    }))
    .unwrap();
    let t_opts = TranslatorOptions {
        server: ServerConfig::default(),
        http_entrypoint: "web".into(),
        https_entrypoint: "websecure".into(),
        web_middlewares: vec![],
        websecure_middlewares: vec![],
        api_base_url: String::new(),
        insecure_skip_verify: true,
        trust_ips: vec![],
        disable_default_cf_ips: false,
        allow_raw_resources: false,
        tcp_entrypoints: Default::default(),
        udp_entrypoints: Default::default(),
        default_rule_syntax: Default::default(),
    };
    let translated_inv = translate_pangolin_configs(&file_invalid_min, &http_override, &t_opts);
    assert!(
        translated_inv.default_tls_options.fail_closed,
        "invalid @file tls.options.default.minVersion must fail closed and NOT be overridden by @http"
    );

    let file_conflict_ver: TraefikDynamicConfig = serde_json::from_value(serde_json::json!({
        "tls": {
            "options": {
                "default": {
                    "minVersion": "VersionTLS13",
                    "maxVersion": "VersionTLS12"
                }
            }
        }
    }))
    .unwrap();
    let translated_conflict = translate_pangolin_configs(
        &file_conflict_ver,
        &TraefikDynamicConfig::default(),
        &t_opts,
    );
    assert!(
        translated_conflict.default_tls_options.fail_closed,
        "minVersion=1.3 > maxVersion=1.2 must fail closed"
    );

    // Verify AcmeManager publishes PerHostTlsConfig when default_tls_options.fail_closed == true
    let per_host_seen = Arc::new(AtomicBool::new(false));
    let ph_flag = Arc::clone(&per_host_seen);
    mgr_empty.set_per_host_tls_callback(move |ph| {
        if ph.is_some() {
            ph_flag.store(true, Ordering::SeqCst);
        }
    });
    mgr_empty.update_desired_full(
        std::collections::BTreeSet::new(),
        vec![],
        Some(translated_inv.default_tls_options),
        vec![],
        Default::default(),
    );
    assert!(
        per_host_seen.load(Ordering::SeqCst),
        "AcmeManager must publish PerHostTlsConfig on fail_closed default_tls_options so persistent connections get 421"
    );
    // And new TLS handshakes against the fail-closed acceptor MUST fail!
    let fail_acceptor = tls_holder.load().as_ref().clone().unwrap();
    let fail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fail_addr = fail_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = fail_listener.accept().await {
            let _ = fail_acceptor.accept(s).await;
        }
    });
    let tcp_fail = tokio::net::TcpStream::connect(fail_addr).await.unwrap();
    assert!(
        conn.connect(
            rustls::pki_types::ServerName::try_from("static.example.com").unwrap(),
            tcp_fail,
        )
        .await
        .is_err(),
        "fail-closed tls.options.default must reject TLS handshakes"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
