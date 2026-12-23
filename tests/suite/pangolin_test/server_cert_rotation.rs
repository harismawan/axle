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
        self.manager.tls_generation().load().number
    }
}

/// Certificate parameters for `host`, valid since `age` ago and for `left` from now on.
fn validity(host: &str, age: Duration, left: Duration) -> rcgen::CertificateParams {
    let now = std::time::SystemTime::now();
    let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![host.to_string()]).unwrap();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    params.not_before = epoch + now.saturating_sub(age);
    params.not_after = epoch + now + left;
    params
}

fn pair_valid(host: &str, age: Duration, left: Duration) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = validity(host, age, left).self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

/// A certificate that was issued years ago, so that it is renewed 30 days before it expires.
fn pair_expiring_in(host: &str, left: Duration) -> (String, String) {
    pair_valid(host, 5 * 365 * 24 * HOUR, left)
}

fn store_acme_cert(config: &AcmeManagerConfig, pair: &(String, String)) {
    store_acme_cert_as(config, "stored", pair);
}

fn store_acme_cert_as(config: &AcmeManagerConfig, name: &str, (cert, key): &(String, String)) {
    let storage = axle::acme::storage::AcmeStorage::new(config.storage_dir.clone()).unwrap();
    storage
        .save_cert(name, cert.as_bytes(), key.as_bytes())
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

fn start_worker(c: &Certs) -> watch::Sender<bool> {
    start_logged_worker(c, Logs::default())
}

fn start_logged_worker(c: &Certs, logs: Logs) -> watch::Sender<bool> {
    use tracing::instrument::WithSubscriber as _;
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || logs.clone())
        .finish();
    let (stop, stopped) = watch::channel(false);
    let client = axle::proxy::l7::client::build_upstream_client(&ServerConfig::default());
    let worker = Arc::clone(&c.manager).run_loop(client, stopped);
    tokio::spawn(worker.with_subscriber(subscriber));
    stop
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
    let stop = start_worker(&c);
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
    let _stop = start_worker(&c);
    let quiet = Duration::from_millis(400);
    assert!(!asks_acme(&requests, quiet).await, "covered by the file");

    c.configure_with_orders(&["missing"], &[A]);
    assert_ne!(c.served(A), Some(old), "the ACME certificate is served");
    assert!(asks_acme(&requests, Duration::from_secs(10)).await);
}

/// A manager with ACME that has `stored` as the certificate of an earlier order.
fn with_stored(name: &str, directory: String, stored: &(String, String)) -> Certs {
    Certs::with(name, |config, _| {
        config.enabled = true;
        config.directory_url = directory;
        store_acme_cert(config, stored);
    })
}

#[tokio::test]
async fn acme_worker_wakes_up_when_a_file_certificate_expires() {
    let (c, requests, _stops) = start_covered("wake_expired", pair_expiring_in(A, HOUR)).await;
    // The worker has to notice that it is due earlier than it thought.
    let short = c.write_pair("a", &pair_expiring_in(A, Duration::from_secs(5)));
    c.configure_with_orders(&["a"], &[A]);
    let generation = c.generation();
    assert!(!asks_acme(&requests, Duration::from_secs(1)).await);

    // There is no other certificate, and nothing else calls the manager.
    assert!(asks_acme(&requests, Duration::from_secs(10)).await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let failed = requests.load(Ordering::SeqCst);
    for _ in 0..5 {
        c.manager.refresh_client_cas();
        c.configure_with_orders(&["a"], &[A]);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(requests.load(Ordering::SeqCst), failed, "backs off");
    assert_eq!(c.generation(), generation, "there is nothing to rebuild");
    assert_eq!(c.served(A), Some(short));
}

#[tokio::test]
async fn acme_certificates_are_renewed_after_two_thirds_of_a_short_lifetime() {
    let (directory, requests, _stop_directory) = spawn_acme_directory().await;
    let soon = Duration::from_secs(5);
    let stored = pair_valid(A, 2 * HOUR - soon, HOUR + soon);
    let c = with_stored("short", directory, &stored);
    c.configure_with_orders(&[], &[A]);
    let _stop = start_worker(&c);
    assert!(!asks_acme(&requests, Duration::from_secs(1)).await);
    assert!(asks_acme(&requests, Duration::from_secs(10)).await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let failed = requests.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(requests.load(Ordering::SeqCst), failed, "backs off");
}

#[tokio::test]
async fn certificates_with_a_short_lifetime_are_not_due_all_the_time() {
    let (directory, requests, _stop_directory) = spawn_acme_directory().await;
    let quiet = Duration::from_millis(400);
    let six_days = pair_valid(A, 24 * HOUR, 5 * 24 * HOUR);
    let c = with_stored("six_days", directory.clone(), &six_days);
    c.configure_with_orders(&[], &[A]);
    let _stop = start_worker(&c);
    assert!(!asks_acme(&requests, quiet).await);
    c.write("b", B);
    c.configure_with_orders(&["b"], &[A]);
    assert!(!asks_acme(&requests, quiet).await, "after a wake-up");

    // It would always be within the reserve of 24 hours for replaced certificates.
    let c = Certs::new("one_day", Some(directory));
    c.write_pair("a", &pair_valid(A, 4 * HOUR, 20 * HOUR));
    c.configure_with_orders(&["a"], &[A]);
    let _stop = start_worker(&c);
    c.configure_with_orders(&["missing"], &[A]);
    assert!(c.served(A).is_some());
    assert!(!asks_acme(&requests, quiet).await, "being replaced");
}

struct CsrKey(Vec<u8>);

impl rcgen::PublicKeyData for CsrKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// An ACME server that issues certificates with the parameters from `next`, called with the number of
/// certificates issued before and the host of the order. Handles one order at a time.
async fn spawn_acme_ca(
    next: impl Fn(usize, &str) -> rcgen::CertificateParams + Send + Sync + 'static,
) -> (String, Arc<AtomicUsize>, watch::Sender<bool>) {
    spawn_acme_ca_with(|_| (Duration::ZERO, true), next).await
}

/// Like `spawn_acme_ca`, but answers to an order for a host after some time, and refuses it if
/// `on_order` returns `false`. It can be placed again after five seconds then.
async fn spawn_acme_ca_with(
    on_order: impl Fn(&str) -> (Duration, bool) + Send + Sync + 'static,
    next: impl Fn(usize, &str) -> rcgen::CertificateParams + Send + Sync + 'static,
) -> (String, Arc<AtomicUsize>, watch::Sender<bool>) {
    use base64::prelude::*;
    use x509_cert::der::Decode as _;
    let issued = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&issued);
    let (on_order, next) = (Arc::new(on_order), Arc::new(next));
    let certificate = Arc::new(RwLock::new(String::new()));
    let host = Arc::new(RwLock::new(String::new()));
    let (addr, stop) = spawn_http_mock(move |req| {
        let (count, next) = (Arc::clone(&count), Arc::clone(&next));
        let on_order = Arc::clone(&on_order);
        let (certificate, host) = (Arc::clone(&certificate), Arc::clone(&host));
        async move {
            let base = format!("http://{}", req.headers()[HOST].to_str().unwrap());
            let path = req.uri().path().to_string();
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let order = |status: &str| {
                serde_json::json!({
                    "status": status,
                    "authorizations": [format!("{base}/authz")],
                    "finalize": format!("{base}/finalize"),
                    "certificate": format!("{base}/cert"),
                })
            };
            let decode =
                |v: &serde_json::Value| BASE64_URL_SAFE_NO_PAD.decode(v.as_str().unwrap()).unwrap();
            let payload = || -> serde_json::Value {
                let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                serde_json::from_slice(&decode(&jws["payload"])).unwrap()
            };
            let answer = match path.as_str() {
                "/directory" => serde_json::json!({
                    "newNonce": format!("{base}/nonce"),
                    "newAccount": format!("{base}/account"),
                    "newOrder": format!("{base}/order"),
                }),
                "/account" => serde_json::json!({"status": "valid"}),
                "/order" => {
                    let ordered = payload()["identifiers"][0]["value"].clone();
                    *host.write() = ordered.as_str().unwrap().to_string();
                    let (wait, is_accepted) = on_order(ordered.as_str().unwrap());
                    tokio::time::sleep(wait).await;
                    if !is_accepted {
                        return Response::builder()
                            .status(StatusCode::TOO_MANY_REQUESTS)
                            .header("replay-nonce", "nonce")
                            .header("retry-after", "0")
                            .body(full_body("{}"))
                            .unwrap();
                    }
                    order("ready")
                }
                "/authz" => serde_json::json!({
                    "status": "valid",
                    "identifier": {"type": "dns", "value": host.read().trim_start_matches("*.")},
                    "challenges": [],
                }),
                "/finalize" => {
                    let csr = decode(&payload()["csr"]);
                    let csr = x509_cert::request::CertReq::from_der(&csr).unwrap();
                    let key = csr.info.public_key.subject_public_key.raw_bytes().to_vec();
                    let params = next(count.fetch_add(1, Ordering::SeqCst), &host.read());
                    let ca = rcgen::Issuer::new(
                        rcgen::CertificateParams::default(),
                        rcgen::KeyPair::generate().unwrap(),
                    );
                    let cert = params.signed_by(&CsrKey(key), &ca).unwrap();
                    *certificate.write() = cert.pem();
                    order("valid")
                }
                _ => serde_json::Value::Null,
            };
            let body = match path.as_str() {
                "/cert" => certificate.read().clone(),
                _ => answer.to_string(),
            };
            Response::builder()
                .header("replay-nonce", "nonce")
                .header(LOCATION, format!("{base}/account"))
                .body(full_body(body))
                .unwrap()
        }
    })
    .await;
    (format!("http://{addr}/directory"), issued, stop)
}

#[tokio::test]
async fn issued_acme_certificates_are_renewed_when_they_are_due() {
    let soon = Duration::from_secs(5);
    let (directory, issued, _stop_directory) = spawn_acme_ca(move |n, host| match n {
        0 => validity(host, 2 * HOUR - soon, HOUR + soon),
        _ => validity(host, Duration::ZERO, 24 * HOUR),
    })
    .await;
    let c = Certs::new("renew_issued", Some(directory));
    c.configure_with_orders(&[], &[A]);
    let _stop = start_worker(&c);
    assert!(asks_acme(&issued, Duration::from_secs(10)).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(issued.load(Ordering::SeqCst), 1, "not due yet");
    let first = c.served(A);
    assert!(first.is_some());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while c.served(A) == first {
        assert!(tokio::time::Instant::now() < deadline, "not renewed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(issued.load(Ordering::SeqCst), 2, "renewed once");
}

#[tokio::test]
async fn a_certificate_that_is_due_when_issued_is_not_ordered_over_and_over() {
    let (directory, issued, _stop_directory) =
        spawn_acme_ca(|_, host| validity(host, 3 * HOUR, HOUR)).await;
    let c = Certs::new("due_when_issued", Some(directory));
    c.configure_with_orders(&[], &[A]);
    let logs = Logs::default();
    let _stop = start_logged_worker(&c, logs.clone());
    assert!(asks_acme(&issued, Duration::from_secs(10)).await);
    for name in ["b1", "b2", "b3", "b4", "b5"] {
        tokio::time::sleep(Duration::from_millis(500)).await;
        c.write(name, B);
        c.configure_with_orders(&[name], &[A]);
    }
    assert!(c.served(A).is_some(), "it is used nevertheless");
    assert_eq!(issued.load(Ordering::SeqCst), 1);
    let logs = String::from_utf8(logs.0.read().clone()).unwrap();
    // Half of the hour that it is still valid for.
    let retry = logs.split_once("retry_in_secs=").unwrap().1;
    let end = retry.find(|c: char| !c.is_ascii_digit()).unwrap();
    let retry: u64 = retry[..end].parse().unwrap();
    assert!((1700..=1800).contains(&retry), "{logs}");
}

#[tokio::test]
async fn certificates_that_are_due_soon_are_renewed_in_the_same_round() {
    let (directory, issued, _stop_directory) =
        spawn_acme_ca(|_, host| validity(host, Duration::ZERO, 24 * HOUR)).await;
    let soon = Duration::from_secs(5);
    let c = Certs::with("batch", |config, _| {
        config.enabled = true;
        config.directory_url = directory;
        // All live for six days, so they are renewed two days before they expire.
        for (host, due_in) in [(A, soon), (B, HOUR / 2), ("c.example.com", 3 * HOUR)] {
            let pair = pair_valid(host, 96 * HOUR - due_in, 48 * HOUR + due_in);
            store_acme_cert_as(config, host, &pair);
        }
    });
    c.configure_with_orders(&[], &[A, B, "c.example.com"]);
    let _stop = start_worker(&c);
    let generation = c.generation();
    let last = c.served("c.example.com");
    assert!(
        !asks_acme(&issued, Duration::from_secs(1)).await,
        "too early"
    );
    assert!(asks_acme(&issued, Duration::from_secs(20)).await);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(issued.load(Ordering::SeqCst), 2);
    assert_eq!(c.generation(), generation + 1, "one rebuild for both");
    assert_eq!(c.served("c.example.com"), last);
}

#[tokio::test]
async fn a_host_without_a_certificate_does_not_wait_for_renewals() {
    const NEW: &str = "new.example.com";
    type IsServed = Box<dyn Fn() -> bool + Send + Sync>;
    let is_served: Arc<std::sync::OnceLock<IsServed>> = Arc::default();
    let orders = Arc::new(RwLock::new(Vec::new()));
    let (check, seen) = (Arc::clone(&is_served), Arc::clone(&orders));
    let (directory, issued, _stop_directory) = spawn_acme_ca(move |_, host| {
        let is_served = check.get().unwrap();
        seen.write().push((host.to_string(), is_served()));
        validity(host, Duration::ZERO, 24 * HOUR)
    })
    .await;
    let c = Certs::with("new_host", |config, _| {
        config.enabled = true;
        config.directory_url = directory;
        // The first is due, the second soon.
        for (host, left) in [(A, 47 * HOUR), (B, 48 * HOUR + HOUR / 2)] {
            store_acme_cert_as(config, host, &pair_valid(host, 144 * HOUR - left, left));
        }
    });
    let resolver = c.manager.sni_resolver_holder();
    let _ = is_served.set(Box::new(move || {
        resolver.load().resolve_name_strict(Some(NEW)).is_some()
    }));
    c.configure_with_orders(&[], &[A, B, NEW]);
    let generation = c.generation();
    let _stop = start_worker(&c);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while issued.load(Ordering::SeqCst) < 3 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let expected = [(NEW, false), (A, true), (B, true)].map(|(host, is)| (host.to_string(), is));
    assert_eq!(*orders.read(), expected);
    assert_eq!(c.generation(), generation + 2, "one more than for renewals");
}

#[tokio::test]
async fn a_new_host_does_not_wait_for_hosts_whose_orders_failed() {
    const BAD: &str = "bad.example.com";
    const NEW: &str = "new.example.com";
    const SLOW: &str = "slow.example.com";
    type IsServed = Box<dyn Fn() -> bool + Send + Sync>;
    let is_served: Arc<std::sync::OnceLock<IsServed>> = Arc::default();
    let orders = Arc::new(RwLock::new(Vec::new()));
    let (check, seen) = (Arc::clone(&is_served), Arc::clone(&orders));
    let on_order = move |host: &str| {
        let is_served = check.get().unwrap()();
        seen.write().push((host.to_string(), is_served));
        // While this one is in progress, the refused one may be placed again.
        let wait = if host == SLOW { 6 } else { 0 };
        (Duration::from_secs(wait), host != BAD)
    };
    let next = |_, host: &str| validity(host, Duration::ZERO, 24 * HOUR);
    let (directory, _issued, _stop_directory) = spawn_acme_ca_with(on_order, next).await;
    let c = Certs::new("new_and_failed", Some(directory));
    let resolver = c.manager.sni_resolver_holder();
    let _ = is_served.set(Box::new(move || {
        resolver.load().resolve_name_strict(Some(NEW)).is_some()
    }));
    let wait_for = |count: usize| {
        let orders = Arc::clone(&orders);
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            while orders.read().len() < count {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{:?}",
                    orders.read()
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    c.configure_with_orders(&[], &[BAD, SLOW]);
    let _stop = start_worker(&c);
    wait_for(2).await;
    c.configure_with_orders(&[], &[BAD, NEW, SLOW]);
    wait_for(4).await;
    let expected = [(BAD, false), (SLOW, false), (NEW, false), (BAD, true)];
    let expected = expected.map(|(host, is_served)| (host.to_string(), is_served));
    assert_eq!(*orders.read(), expected);
}

#[tokio::test]
async fn a_host_added_during_renewals_comes_before_the_rest_of_them() {
    const NEW: &str = "new.example.com";
    let orders = Arc::new(RwLock::new(Vec::new()));
    let seen = Arc::clone(&orders);
    let on_order = move |host: &str| {
        seen.write().push(host.to_string());
        // Time to add another host.
        let wait = if host == A { 2 } else { 0 };
        (Duration::from_secs(wait), true)
    };
    let next = |_, host: &str| validity(host, Duration::ZERO, 24 * HOUR);
    let (directory, issued, _stop_directory) = spawn_acme_ca_with(on_order, next).await;
    let c = Certs::with("added", |config, _| {
        config.enabled = true;
        config.directory_url = directory;
        for host in [A, B] {
            store_acme_cert_as(config, host, &pair_valid(host, 97 * HOUR, 47 * HOUR));
        }
    });
    c.configure_with_orders(&[], &[A, B]);
    let _stop = start_worker(&c);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut is_added = false;
    while issued.load(Ordering::SeqCst) < 3 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{:?}",
            orders.read()
        );
        if !is_added && !orders.read().is_empty() {
            is_added = true;
            c.configure_with_orders(&[], &[A, B, NEW]);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(*orders.read(), [A, NEW, B]);
}

#[tokio::test]
async fn hosts_of_a_wildcard_certificate_just_issued_are_not_ordered() {
    let (directory, issued, _stop_directory) =
        spawn_acme_ca(|_, host| validity(host, Duration::ZERO, 24 * HOUR)).await;
    let c = Certs::new("wildcard", Some(directory));
    c.configure_with_orders(&[], &["*.example.com", A, B]);
    let _stop = start_worker(&c);
    assert!(asks_acme(&issued, Duration::from_secs(20)).await);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(issued.load(Ordering::SeqCst), 1);
    assert!(c.served(A).is_some() && c.served(A) == c.served(B));
}
