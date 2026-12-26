#![allow(dead_code)]

pub mod mmdb;

use arc_swap::ArcSwap;
use axle::config::GatewayConfig;
use axle::proxy::l7::GatewayState;
use axle::server::serve_with_listener;
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, Issuer,
    KeyPair,
};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

/// Wait until `check` returns true.
#[allow(unused_macros)]
macro_rules! eventually {
    ($check:expr, $what:expr) => {{
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while !$check {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out: {}",
                $what
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }};
}
#[allow(unused_imports)]
pub(crate) use eventually;

/// A port of 127.0.0.1 that nobody uses for TCP or UDP. It is none of those that the system gives to
/// connections and sockets without a port of their own, as one of another test could get it before the
/// caller binds it.
pub fn free_port() -> u16 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let start = u64::from(std::process::id()) * 7;
    let mut ports = std::iter::repeat_with(|| {
        let port = 20_000 + (start + NEXT.fetch_add(1, Ordering::Relaxed)) % 10_000;
        port as u16
    });
    let is_free = |port: &u16| {
        let address = ("127.0.0.1", *port);
        std::net::TcpListener::bind(address).is_ok() && std::net::UdpSocket::bind(address).is_ok()
    };
    ports.find(is_free).unwrap()
}

/// Spawn a lightweight mock HTTP/1.1+HTTP/2 upstream server bound to an ephemeral loopback port
/// and return its `SocketAddr`.
pub async fn spawn_mock_server_addr<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let h = Arc::clone(&h);
                    async move { Ok::<_, Infallible>(h(req).await) }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    addr
}

/// Spawn a lightweight mock HTTP/1.1+HTTP/2 upstream server bound to an ephemeral loopback port
/// and return its base URL (`http://127.0.0.1:<port>`).
pub async fn spawn_mock_server<F, Fut>(handler: F) -> String
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let addr = spawn_mock_server_addr(handler).await;
    format!("http://{addr}")
}

/// Start an Axle gateway from an already-constructed `GatewayConfig` bound to an ephemeral loopback port,
/// returning `(base_url, holder, shutdown_tx)`.
pub async fn start_gateway_from_config(
    cfg: &GatewayConfig,
) -> (String, Arc<ArcSwap<GatewayState>>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let state = GatewayState::from_config(cfg).expect("gateway state");
    let holder = Arc::new(ArcSwap::from_pointee(state));
    let holder_ret = Arc::clone(&holder);

    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with_listener(listener, holder, None, async {
            let _ = rx.await;
        })
        .await;
    });

    (format!("http://{addr}"), holder_ret, tx)
}

/// Start an Axle gateway bound directly to an already-listening `TcpListener` (no port TOCTOU race
/// and no polling sleeps).
pub async fn start_gateway(yaml: &str) -> (String, oneshot::Sender<()>) {
    let (url, _holder, tx) = start_gateway_with_holder(yaml).await;
    (url, tx)
}

/// Same as [`start_gateway`], also returning the live `Arc<ArcSwap<GatewayState>>` for hot-reload
/// and metrics assertions (`(base_url, holder, shutdown_tx)`).
pub async fn start_gateway_with_holder(
    yaml: &str,
) -> (String, Arc<ArcSwap<GatewayState>>, oneshot::Sender<()>) {
    let cfg = GatewayConfig::from_yaml_str(yaml).expect("valid test config");
    start_gateway_from_config(&cfg).await
}

#[derive(Debug)]
pub struct NoVerifyCertVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifyCertVerifier {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a test-only `tokio_rustls::TlsConnector` that accepts any server certificate.
pub fn build_insecure_tls_connector() -> TlsConnector {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyCertVerifier))
            .with_no_client_auth(),
    );
    TlsConnector::from(client_cfg)
}

/// Build a test-only `tokio_rustls::TlsConnector` that accepts any server certificate with
/// explicit TLS protocol versions and ALPN protocols.
pub fn build_insecure_tls_connector_with(
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: Vec<Vec<u8>>,
) -> TlsConnector {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(NoVerifyCertVerifier))
    .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
}

/// Self-signed test CA helper for generating CA + signed server/client certificates with `rcgen`.
pub struct TestCa {
    pub cert: Certificate,
    pub issuer: Issuer<'static, KeyPair>,
}

impl TestCa {
    pub fn generate(cn: &str) -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let issuer = Issuer::new(params, key);
        Self { cert, issuer }
    }

    pub fn sign_leaf(&self, cn: Option<&str>, sans: Vec<String>) -> (Certificate, KeyPair) {
        let mut params = CertificateParams::new(sans).unwrap();
        if let Some(cn) = cn {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
        }
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (cert, key)
    }

    pub fn sign_leaf_pem_bundle(&self, cn: &str, sans: Vec<String>) -> String {
        let (cert, key) = self.sign_leaf(Some(cn), sans);
        format!("{}\n{}", cert.pem(), key.serialize_pem())
    }
}
