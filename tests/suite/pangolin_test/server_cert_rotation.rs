//! `@file` server certificates whose files are replaced under new paths.

use super::*;
use axle::acme::challenge::AcmeChallengeStore;
use axle::acme::manager::{AcmeManager, DesiredCertOrder, FileTlsCertRef};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Collects what is logged on this thread.
#[derive(Clone, Default)]
struct Logs(Arc<RwLock<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run `f` with what is logged on this thread going to `writer`.
fn log_to<W: std::io::Write>(writer: impl Fn() -> W + Send + Sync + 'static, f: impl FnOnce()) {
    // With a single dispatcher, tracing lets the thread that reaches a log statement first decide
    // whether it is enabled, even if that is another test without a subscriber. Hence a second one.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        )
    });
    std::sync::LazyLock::force(&SECOND);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(writer)
        .finish();
    tracing::subscriber::with_default(subscriber, f);
}

fn logged(f: impl FnOnce()) -> String {
    let logs = Logs::default();
    let writer = logs.clone();
    log_to(move || writer.clone(), f);
    let logs = logs.0.read().clone();
    String::from_utf8(logs).unwrap()
}

struct Certs {
    dir: PathBuf,
    manager: Arc<AcmeManager>,
}

impl Drop for Certs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Certs {
    fn new(name: &str, acme_directory: Option<String>) -> Self {
        Self::with(name, |config, _| {
            config.enabled = acme_directory.is_some();
            config.directory_url = acme_directory.unwrap_or_default();
        })
    }

    fn with(name: &str, configure: impl FnOnce(&mut AcmeManagerConfig, &std::path::Path)) -> Self {
        let dir = std::env::temp_dir().join(format!("axle_certs_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = AcmeManagerConfig {
            tls_enabled: true,
            email: "ops@example.com".into(),
            storage_dir: dir.join("acme"),
            ..Default::default()
        };
        configure(&mut config, &dir);
        let manager = AcmeManager::new(
            config,
            Arc::new(AcmeChallengeStore::new()),
            Arc::new(ArcSwap::from_pointee(None)),
        )
        .unwrap();
        Self { dir, manager }
    }

    fn path(&self, name: &str, ext: &str) -> String {
        let path = self.dir.join(format!("{name}.{ext}"));
        path.to_str().unwrap().to_string()
    }

    /// Write `<name>.crt` and `<name>.key` for `host` and return the certificate.
    fn write(&self, name: &str, host: &str) -> Vec<u8> {
        self.write_pair(name, &generate_self_signed_pem_pair(host))
    }

    fn write_pair(&self, name: &str, (cert, key): &(String, String)) -> Vec<u8> {
        std::fs::write(self.path(name, "crt"), cert).unwrap();
        std::fs::write(self.path(name, "key"), key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let private = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(self.path(name, "key"), private).unwrap();
        }
        let der = CertificateDer::from_pem_slice(cert.as_bytes()).unwrap();
        der.to_vec()
    }

    /// Configure certificates by file name. A leading `=` marks the default of the store.
    fn configure(&self, names: &[&str]) {
        self.configure_with_orders(names, &[]);
    }

    fn configure_with_orders(&self, names: &[&str], orders: &[&str]) {
        let refs = names.iter().map(|name| {
            let file = name.trim_start_matches('=');
            FileTlsCertRef {
                cert_file: self.path(file, "crt"),
                key_file: self.path(file, "key"),
                is_default: name.starts_with('='),
            }
        });
        let orders: BTreeSet<_> = orders
            .iter()
            .map(|host| DesiredCertOrder {
                main: host.to_string(),
                sans: vec![],
                resolver: None,
            })
            .collect();
        self.manager
            .update_desired_full(orders, vec![], None, refs.collect(), Default::default());
    }

    fn served(&self, host: &str) -> Option<Vec<u8>> {
        let resolver = self.manager.sni_resolver_holder();
        let key = resolver.load().resolve_name(Some(host))?;
        Some(key.cert[0].to_vec())
    }

    fn generation(&self) -> u64 {
        self.manager.tls_generation().load(Ordering::SeqCst)
    }
}

fn pair_expiring_in(host: &str, left: Duration) -> (String, String) {
    let now = std::time::SystemTime::now();
    let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()]).unwrap();
    params.not_after = rcgen::date_time_ymd(1970, 1, 1) + now + left;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn store_acme_cert(config: &AcmeManagerConfig, (cert, key): &(String, String)) {
    let storage = axle::acme::storage::AcmeStorage::new(config.storage_dir.clone()).unwrap();
    storage
        .save_cert("stored", cert.as_bytes(), key.as_bytes())
        .unwrap();
}

fn use_static_cert(
    config: &mut AcmeManagerConfig,
    dir: &std::path::Path,
    (cert, key): &(String, String),
) {
    let paths = (dir.join("static.crt"), dir.join("static.key"));
    std::fs::write(&paths.0, cert).unwrap();
    std::fs::write(&paths.1, key).unwrap();
    config.static_cert_path = Some(paths.0);
    config.static_key_path = Some(paths.1);
}

const HOUR: Duration = Duration::from_secs(60 * 60);

const A: &str = "a.example.com";
const B: &str = "b.example.com";

#[test]
fn replaced_certificates_are_served_until_the_new_files_load() {
    let c = Certs::new("replaced", None);
    let (old_a, _old_b) = (c.write("a1", A), c.write("b1", B));
    c.configure(&["a1", "b1"]);
    let new_b = c.write("b2", B);
    let logs = logged(|| c.configure(&["a2", "b2"]));
    assert_eq!(logs.matches("cannot load @file TLS certificate").count(), 1);
    assert!(logs.contains("still served until"), "{logs}");
    assert_eq!(c.served(A).unwrap(), old_a);
    assert_eq!(c.served(B).unwrap(), new_b, "loaded ones take effect");

    // ACME and client CA changes rebuild the TLS state too.
    c.manager.rebuild_tls_acceptor();
    assert_eq!(c.served(A).unwrap(), old_a);
    // Nor is it lost or reported again when something else is reloaded.
    let logs = logged(|| c.configure(&["a2", "b2"]));
    assert_eq!(logs, "");

    // Files that are still being written.
    let generation = c.generation();
    let pair = generate_self_signed_pem_pair(A);
    let logs = logged(|| {
        c.manager.refresh_certificates();
        std::fs::write(c.path("a2", "crt"), "-----BEGIN CERT").unwrap();
        c.manager.refresh_certificates();
        c.write_pair("a2", &(pair.0.clone(), generate_self_signed_pem_pair(A).1));
        c.manager.refresh_certificates();
    });
    assert_eq!(logs, "", "checks are quiet");
    assert_eq!(c.generation(), generation, "and do not rebuild");
    assert_eq!(c.served(A).unwrap(), old_a);

    let new_a = c.write_pair("a2", &pair);
    c.manager.refresh_certificates();
    assert_eq!(
        c.served(A).unwrap(),
        new_a,
        "without a configuration change"
    );
    assert_eq!(c.served(B).unwrap(), new_b);
    assert_eq!(
        c.manager.active_certs_metadata().len(),
        2,
        "old ones are gone"
    );
}

#[test]
fn the_only_certificate_survives_every_kind_of_failure() {
    for failure in ["missing", "unparsable", "mismatched"] {
        let c = Certs::new(&format!("only_{failure}"), None);
        let old = c.write("old", A);
        c.configure(&["=old"]);
        match failure {
            "unparsable" => {
                c.write("new", A);
                std::fs::write(c.path("new", "crt"), "nothing").unwrap();
            }
            "mismatched" => {
                let key = generate_self_signed_pem_pair(A).1;
                c.write_pair("new", &(generate_self_signed_pem_pair(A).0, key));
            }
            _ => {}
        }
        c.configure(&["=new"]);
        assert_eq!(c.served(A).as_ref(), Some(&old), "{failure}");
        assert_eq!(c.served("other.test").as_ref(), Some(&old), "{failure}");
        // Replaced once more, still without success.
        c.configure(&["=newer"]);
        assert_eq!(c.served(A).as_ref(), Some(&old), "{failure}");
        let newer = c.write("newer", A);
        c.manager.refresh_certificates();
        assert_eq!(c.served(A), Some(newer), "{failure}");
    }
}

#[test]
fn removed_certificates_go_away() {
    let c = Certs::new("removed", None);
    c.write("a", A);
    c.write("b", B);
    c.configure(&["a", "b"]);
    c.configure(&["a"]);
    assert_eq!(c.manager.active_certs_metadata().len(), 1);

    // An entry that failed before replaces nothing that is removed later.
    c.configure(&["a", "broken"]);
    c.configure(&["broken"]);
    assert_eq!(c.served(A), None);

    // Giving up on the replacement ends the exception as well.
    c.configure(&["a"]);
    c.configure(&["new"]);
    assert!(c.served(A).is_some());
    c.configure(&[]);
    assert_eq!(c.served(A), None);
    assert!(c.manager.active_certs_metadata().is_empty());
}

#[test]
fn without_a_previous_certificate_nothing_is_served_until_the_files_load() {
    let c = Certs::new("startup", None);
    c.configure(&["a"]);
    assert_eq!(c.served(A), None);
    let cert = c.write("a", A);
    c.manager.refresh_certificates();
    assert_eq!(c.served(A), Some(cert));
}

#[test]
fn configured_certificates_take_precedence_over_replaced_ones() {
    // Among configured certificates the one that expires last wins, which is the old one here.
    for default in ["=", ""] {
        let c = Certs::new(&format!("precedence_{}", default.len()), None);
        c.write("old", A);
        c.configure(&[&format!("{default}old")]);
        let wildcard = c.write_pair("wild", &pair_expiring_in("*.example.com", 100 * HOUR));
        c.configure(&[&format!("{default}wild"), "missing"]);
        assert_eq!(c.served(A).as_ref(), Some(&wildcard), "covered by it");
        assert_eq!(c.served("other.test").as_ref(), Some(&wildcard), "default");
    }
}

#[test]
fn a_replaced_certificate_gives_way_to_static_and_acme_certificates() {
    // All of these expire earlier than the replaced one, which would win otherwise.
    for (source, host) in [
        ("static", A),
        ("static", "*.example.com"),
        ("acme", A),
        ("acme", "*.example.com"),
        ("static", B),
        ("acme", B),
        ("file", B),
    ] {
        let case = format!("{source}_{}", host.replace(['*', '.'], "_"));
        let other = pair_expiring_in(host, 100 * 24 * HOUR);
        let der = CertificateDer::from_pem_slice(other.0.as_bytes()).unwrap();
        let der = Some(der.to_vec());
        let c = Certs::with(&format!("way_{case}"), |config, dir| match source {
            "static" => use_static_cert(config, dir, &other),
            "acme" => {
                config.enabled = true;
                store_acme_cert(config, &other);
            }
            _ => {}
        });
        let old = c.write("old", A);
        let configured: &[&str] = if source == "file" {
            c.write_pair("other", &other);
            &["other"]
        } else {
            &[]
        };
        c.configure(&[&["=old"], configured].concat());
        assert_eq!(c.served(A).as_ref(), Some(&old), "{case}: configured");
        c.configure(&[&["=missing"], configured].concat());
        if host == B {
            assert_eq!(c.served(A).as_ref(), Some(&old), "{case}: only this one");
            assert_eq!(c.served(B), der, "{case}");
        } else {
            assert_eq!(c.served(A), der, "{case}");
        }
        assert_eq!(c.served("other.test"), der, "{case}: default");
    }
}

#[test]
fn a_replaced_certificate_that_expires_gives_way_without_another_change() {
    let c = Certs::new("expires", None);
    let short = c.write_pair("short", &pair_expiring_in(A, Duration::from_secs(6)));
    let wildcard = c.write("wild", "*.example.com");
    c.configure(&["short", "wild"]);
    c.configure(&["missing"]);
    c.manager.refresh_client_cas();
    let generation = c.generation();
    assert_eq!(c.served(A), Some(short), "the exact name wins");
    c.manager.refresh_client_cas();
    assert_eq!(c.generation(), generation, "nothing to do yet");

    std::thread::sleep(Duration::from_secs(7));
    c.manager.refresh_client_cas();
    assert_eq!(c.served(A), Some(wildcard));
    c.manager.refresh_client_cas();
    assert_eq!(c.generation(), generation + 1, "only once");
}

#[test]
fn a_valid_certificate_takes_over_when_the_one_served_expires() {
    let left = Duration::from_secs(10);
    let started = std::time::Instant::now();
    let mut cases = Vec::new();
    // The valid certificate is a replaced one that gave way to the other, or a configured one.
    for source in ["acme", "static", "file", "configured"] {
        let short = pair_expiring_in(A, left);
        let der = CertificateDer::from_pem_slice(short.0.as_bytes()).unwrap();
        let der = Some(der.to_vec());
        let c = Certs::with(
            &format!("takes_over_{source}"),
            |config, dir| match source {
                "acme" => {
                    config.enabled = true;
                    store_acme_cert(config, &short);
                }
                "static" => use_static_cert(config, dir, &short),
                _ => {}
            },
        );
        c.write_pair("short", &short);
        let valid = if source == "configured" {
            let wildcard = c.write("wild", "*.example.com");
            c.configure(&["=short", "wild"]);
            wildcard
        } else {
            let old = c.write("old", A);
            let short: &[&str] = if source == "file" { &["short"] } else { &[] };
            c.configure(&[&["=old"], short].concat());
            c.configure(&[&["=missing"], short].concat());
            old
        };
        assert_eq!(c.served(A), der, "{source}");
        assert_eq!(c.served("other.test"), der, "{source}: default");
        cases.push((source, c, valid));
    }
    let only = Certs::new("takes_over_only", None);
    let expired = only.write_pair("short", &pair_expiring_in(A, left));
    only.configure(&["short"]);
    let last_created = std::time::Instant::now();

    let generations: Vec<_> = cases.iter().map(|(_, c, _)| c.generation()).collect();
    for ((source, c, _), generation) in cases.iter().zip(&generations) {
        c.manager.refresh_client_cas();
        assert!(started.elapsed() < left, "too slow to test this");
        assert_eq!(c.generation(), *generation, "{source}: not yet");
    }
    std::thread::sleep(left + Duration::from_secs(1) - last_created.elapsed());
    for ((source, c, valid), generation) in cases.iter().zip(generations) {
        for _ in 0..3 {
            c.manager.refresh_client_cas();
            assert_eq!(c.served(A).as_ref(), Some(valid), "{source}");
            assert_eq!(c.served("other.test").as_ref(), Some(valid), "{source}");
            assert_eq!(c.generation(), generation + 1, "{source}: only once");
        }
    }
    let generation = only.generation();
    only.manager.refresh_client_cas();
    assert_eq!(only.generation(), generation, "there is nothing better");
    assert_eq!(only.served(A), Some(expired));
}

#[test]
fn unrelated_failures_do_not_prolong_the_use_of_a_replaced_certificate() {
    let c = Certs::new("unrelated", None);
    let old = c.write("old", A);
    c.configure(&["old"]);
    c.configure(&["new"]);
    c.configure(&["new", "unrelated"]);
    assert_eq!(c.served(A).as_ref(), Some(&old));
    let new = c.write_pair("new", &pair_expiring_in(B, 100 * HOUR));
    c.manager.refresh_certificates();
    assert_eq!(c.served(B), Some(new));
    assert_eq!(c.manager.active_certs_metadata().len(), 1, "old is gone");
}

#[test]
fn the_previous_default_keeps_its_role_until_the_new_one_loads() {
    let c = Certs::new("role", None);
    let long = c.write("other", B);
    let old = c.write_pair("old", &pair_expiring_in(A, 100 * HOUR));
    c.configure(&["=old", "other"]);
    let default = || c.served("other.test");
    assert_eq!(default().as_ref(), Some(&old));
    // Among ordinary certificates, the one that expires last would be the default.
    c.configure(&["=new", "other", "old"]);
    assert_eq!(default().as_ref(), Some(&old));
    c.configure(&["=newer", "other", "old"]);
    assert_eq!(default().as_ref(), Some(&old), "replaced once more");
    let newer = c.write_pair("newer", &pair_expiring_in(A, 200 * HOUR));
    c.manager.refresh_certificates();
    assert_eq!(default(), Some(newer));

    c.configure(&["=old", "other"]);
    c.configure(&["other", "old"]);
    assert_eq!(default(), Some(long), "no default is configured any more");
}

/// Blocks the thread that reads a private key with loose permissions, which is logged, until it is
/// told to go on.
#[cfg(unix)]
#[derive(Clone)]
struct PauseReading {
    reading: std::sync::mpsc::Sender<()>,
    go_on: Arc<parking_lot::Mutex<std::sync::mpsc::Receiver<()>>>,
}

#[cfg(unix)]
impl std::io::Write for PauseReading {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if String::from_utf8_lossy(buf).contains("overly permissive") {
            self.reading.send(()).unwrap();
            let _ = self.go_on.lock().recv();
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
#[test]
fn client_cas_are_checked_while_certificate_files_are_being_read() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::mpsc::channel;
    let c = Certs::new("slow", None);
    let ca = c.path("ca", "pem");
    let write_ca = || std::fs::write(&ca, generate_self_signed_pem_pair("ca.test").0).unwrap();
    write_ca();
    let options = axle::tls::TlsServerOptions {
        default_client_auth: Some((vec![ca.clone()], true)),
        ..Default::default()
    };
    // As the reload of a configuration does.
    let reload = || {
        let file = FileTlsCertRef {
            cert_file: c.path("a", "crt"),
            key_file: c.path("a", "key"),
            is_default: false,
        };
        c.manager.update_desired_full(
            Default::default(),
            vec![],
            Some(options.clone()),
            vec![file],
            [ca.clone()].into(),
        );
    };
    reload();
    let cert = c.write("a", A);
    let loose = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(c.path("a", "key"), loose).unwrap();

    let checks: [&(dyn Fn() + Sync); 2] = [&|| c.manager.refresh_certificates(), &reload];
    for check in checks {
        write_ca();
        let generation = c.generation();
        let (reading, is_reading) = channel();
        let (go_on, wait) = channel();
        let pause = PauseReading {
            reading,
            go_on: Arc::new(parking_lot::Mutex::new(wait)),
        };
        std::thread::scope(|scope| {
            scope.spawn(|| log_to(move || pause.clone(), check));
            let patience = Duration::from_secs(30);
            is_reading.recv_timeout(patience).unwrap();
            let (checked, is_checked) = channel();
            let (manager, during) = (&c.manager, &c);
            scope.spawn(move || {
                manager.refresh_client_cas();
                let _ = checked.send(during.generation());
            });
            let outcome = is_checked.recv_timeout(patience);
            drop(go_on);
            assert_eq!(outcome, Ok(generation + 1), "waited for the files");
        });
    }
    assert_eq!(c.served(A), Some(cert));
}

/// Counts the requests of an ACME client, which starts by fetching the directory.
async fn spawn_acme_directory() -> (String, Arc<AtomicUsize>, watch::Sender<bool>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requests);
    let (addr, stop) = spawn_http_mock(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        async {
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(full_body(""))
                .unwrap()
        }
    })
    .await;
    (format!("http://{addr}/directory"), requests, stop)
}

/// Run the ACME worker of a manager that starts with a file certificate for its only order.
async fn start_covered(
    name: &str,
    pair: (String, String),
) -> (Certs, Arc<AtomicUsize>, [watch::Sender<bool>; 2]) {
    let (directory, requests, stop_directory) = spawn_acme_directory().await;
    let c = Certs::new(name, Some(directory));
    c.write_pair("a", &pair);
    c.configure_with_orders(&["a"], &[A]);
    let (stop, stopped) = watch::channel(false);
    let client = axle::proxy::l7::client::build_upstream_client(&ServerConfig::default());
    tokio::spawn(Arc::clone(&c.manager).run_loop(client, stopped));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(requests.load(Ordering::SeqCst), 0, "covered by the file");
    (c, requests, [stop_directory, stop])
}

async fn asks_acme(requests: &AtomicUsize, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while requests.load(Ordering::SeqCst) == 0 {
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

#[tokio::test]
async fn acme_worker_wakes_up_when_a_file_certificate_no_longer_covers_an_order() {
    let pair = generate_self_signed_pem_pair(A);
    let (c, requests, _stops) = start_covered("wake", pair).await;
    let quiet = Duration::from_millis(400);

    std::fs::remove_file(c.path("a", "crt")).unwrap();
    c.configure_with_orders(&["a"], &[A]);
    assert!(!asks_acme(&requests, quiet).await, "still served");
    c.configure_with_orders(&["new"], &[A]);
    assert!(!asks_acme(&requests, quiet).await, "being replaced");

    c.configure_with_orders(&[], &[A]);
    assert!(
        asks_acme(&requests, Duration::from_secs(10)).await,
        "no need to wait for the hourly check"
    );
}

#[tokio::test]
async fn acme_worker_does_not_wait_for_a_replaced_certificate_to_expire() {
    let pair = pair_expiring_in(A, 2 * HOUR);
    let (c, requests, _stops) = start_covered("expiring", pair).await;

    c.configure_with_orders(&["new"], &[A]);
    assert!(c.served(A).is_some());
    assert!(asks_acme(&requests, Duration::from_secs(10)).await);
}

#[tokio::test]
async fn an_acme_certificate_is_renewed_while_it_replaces_a_file_certificate_in_use() {
    let (directory, requests, _stop_directory) = spawn_acme_directory().await;
    let stored = pair_expiring_in(A, 48 * HOUR);
    let c = Certs::with("renewed", |config, _| {
        config.enabled = true;
        config.directory_url = directory;
        store_acme_cert(config, &stored);
    });
    let old = c.write("old", A);
    c.configure_with_orders(&["old"], &[A]);
    let (_stop, stopped) = watch::channel(false);
    let client = axle::proxy::l7::client::build_upstream_client(&ServerConfig::default());
    tokio::spawn(Arc::clone(&c.manager).run_loop(client, stopped));
    let quiet = Duration::from_millis(400);
    assert!(!asks_acme(&requests, quiet).await, "covered by the file");

    c.configure_with_orders(&["missing"], &[A]);
    assert_ne!(c.served(A), Some(old), "the ACME certificate is served");
    assert!(asks_acme(&requests, Duration::from_secs(10)).await);
}

#[tokio::test]
async fn acme_worker_wakes_up_when_a_file_certificate_expires() {
    let left = Duration::from_secs(8);
    let (c, requests, _stops) = start_covered("wake_expired", pair_expiring_in(A, left)).await;
    c.write("b", B);
    c.configure_with_orders(&["a", "b"], &[A]);
    assert!(!asks_acme(&requests, Duration::from_millis(400)).await);
    tokio::time::sleep(left).await;
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    c.manager.refresh_client_cas();
    assert!(asks_acme(&requests, Duration::from_secs(10)).await);
}
