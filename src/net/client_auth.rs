//! Open connections whose TLS handshake asked for a client certificate. TLS checks it only once, so
//! when the client CAs change, the certificates of these are checked again, and the connections whose
//! certificate is no longer accepted are closed with everything in progress on them.

use parking_lot::Mutex;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpStream;

/// What a host or route wants from client certificates.
#[derive(Clone, Default)]
pub(crate) enum ClientAuth {
    /// Nothing.
    #[default]
    None,
    /// To be accepted by this verifier, which also knows whether there must be one.
    Verify(Arc<dyn ClientCertVerifier>),
    /// The CAs cannot be loaded, or the options are invalid. Handshakes are rejected, but that says
    /// nothing about certificates that were accepted before.
    #[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
    Unavailable,
}

impl ClientAuth {
    pub(crate) fn asks_for_certificate(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Whether a client that presented `chain` when it connected `at` this time may stay. A
    /// certificate that has expired since then does not matter, as for any open connection.
    fn accepts(&self, chain: &[CertificateDer<'static>], at: UnixTime) -> bool {
        match (self, chain) {
            (Self::None | Self::Unavailable, _) => true,
            (Self::Verify(verifier), []) => !verifier.client_auth_mandatory(),
            (Self::Verify(verifier), [leaf, intermediates @ ..]) => {
                verifier.verify_client_cert(leaf, intermediates, at).is_ok()
            }
        }
    }
}

/// The client authentication of a host or route, with a hash that changes along with it.
pub(crate) type ClientAuthPolicy = (u64, ClientAuth);

/// Looks up the policy for the SNI host name or the TCP router of a connection.
type CurrentPolicies = Arc<dyn Fn(Option<&str>) -> ClientAuthPolicy + Send + Sync>;

/// Closes a connection from outside of the task that serves it.
pub(crate) enum ConnectionHandle {
    /// Another descriptor of the same socket. Shutting that down ends all reads and writes, wherever
    /// the stream is by then, without a check on every read or write.
    Tcp(socket2::Socket),
    Quic(quinn::Connection),
}

impl ConnectionHandle {
    pub(crate) fn tcp(stream: &TcpStream) -> std::io::Result<Self> {
        socket2::SockRef::from(stream).try_clone().map(Self::Tcp)
    }

    fn close(&self) {
        match self {
            Self::Tcp(socket) => {
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
            Self::Quic(connection) => {
                const H3_NO_ERROR: u32 = 0x100;
                connection.close(H3_NO_ERROR.into(), b"client certificate no longer accepted");
            }
        }
    }
}

/// The TCP connection below a stream that TLS runs on.
pub(crate) trait ClientSocket {
    fn client_socket(&self) -> &TcpStream;
}

impl ClientSocket for TcpStream {
    fn client_socket(&self) -> &TcpStream {
        self
    }
}

/// A connection as it was accepted.
pub(crate) struct AcceptedClient {
    /// The SNI host name or the TCP router.
    pub name: Option<Arc<str>>,
    /// Empty if the client did not present a certificate.
    pub chain: Arc<[CertificateDer<'static>]>,
    /// Hash of the policy that accepted it.
    pub policy: u64,
    pub handle: ConnectionHandle,
}

struct OpenConnection {
    client: AcceptedClient,
    at: UnixTime,
}

#[derive(Default)]
struct Connections {
    policies: Option<CurrentPolicies>,
    open: HashMap<u64, Arc<OpenConnection>>,
    next_id: u64,
}

/// The open connections of one gateway, kept across configuration reloads.
#[derive(Default)]
pub(crate) struct ClientConnections {
    connections: Mutex<Connections>,
    /// Held while checking certificates, so that an older policy never decides after a newer one.
    checking: Mutex<()>,
}

/// Removes a connection when it has ended.
pub(crate) struct ConnectionGuard {
    connections: Arc<ClientConnections>,
    id: u64,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.connections.connections.lock().open.remove(&self.id);
    }
}

impl ClientConnections {
    /// Add a connection until the guard is dropped. `None` if its certificate is not accepted any
    /// more, because the policy has changed during the handshake: it must be closed then.
    pub(crate) fn add(self: &Arc<Self>, client: AcceptedClient) -> Option<ConnectionGuard> {
        let connection = Arc::new(OpenConnection {
            client,
            at: UnixTime::now(),
        });
        let mut connections = self.connections.lock();
        if let Some(policies) = &connections.policies {
            if !connection.is_accepted_by(policies) {
                return None;
            }
        }
        let id = connections.next_id;
        connections.next_id += 1;
        connections.open.insert(id, connection);
        Some(ConnectionGuard {
            connections: Arc::clone(self),
            id,
        })
    }

    /// Use other policies from now on, and close the connections that they do not accept. Checking
    /// many certificates takes a while, so that is left to a blocking thread if there is a runtime.
    pub(crate) fn set_policies(
        self: &Arc<Self>,
        policies: impl Fn(Option<&str>) -> ClientAuthPolicy + Send + Sync + 'static,
    ) {
        {
            let mut connections = self.connections.lock();
            connections.policies = Some(Arc::new(policies));
            if connections.open.is_empty() {
                return;
            }
        }
        let this = Arc::clone(self);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(move || this.close_rejected())),
            Err(_) => this.close_rejected(),
        }
    }

    fn close_rejected(&self) {
        let _checking = self.checking.lock();
        let (policies, open) = {
            let connections = self.connections.lock();
            let Some(policies) = connections.policies.clone() else {
                return;
            };
            let open: Vec<_> = connections.open.values().cloned().collect();
            (policies, open)
        };
        let mut closed = 0usize;
        for connection in open {
            if !connection.is_accepted_by(&policies) {
                connection.client.handle.close();
                closed += 1;
            }
        }
        if closed > 0 {
            tracing::info!(
                closed,
                "closed connections whose client certificate is no longer accepted"
            );
        }
    }
}

impl OpenConnection {
    fn is_accepted_by(&self, policies: &CurrentPolicies) -> bool {
        let (policy, client_auth) = policies(self.client.name.as_deref());
        policy == self.client.policy || client_auth.accepts(&self.client.chain, self.at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::WebPkiClientVerifier;
    use tokio::io::AsyncReadExt as _;

    struct Ca {
        issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
        der: CertificateDer<'static>,
    }

    impl Ca {
        fn new() -> Self {
            let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let key = rcgen::KeyPair::generate().unwrap();
            let der = params.self_signed(&key).unwrap().der().clone();
            let issuer = rcgen::Issuer::new(params, key);
            Self { issuer, der }
        }

        fn verifier(&self) -> ClientAuth {
            crate::tls::ensure_crypto_provider();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.der.clone()).unwrap();
            let verifier = WebPkiClientVerifier::builder(Arc::new(roots));
            ClientAuth::Verify(verifier.build().unwrap())
        }

        /// A client accepted by policy 1, and its end of the connection.
        async fn client(&self) -> (AcceptedClient, TcpStream) {
            let key = rcgen::KeyPair::generate().unwrap();
            let params = rcgen::CertificateParams::new(vec!["c.local".into()]).unwrap();
            let cert = params.signed_by(&key, &self.issuer).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let connect = TcpStream::connect(listener.local_addr().unwrap());
            let (ours, theirs) = tokio::join!(connect, listener.accept());
            let client = AcceptedClient {
                name: None,
                chain: [cert.der().clone()].into(),
                policy: 1,
                handle: ConnectionHandle::tcp(&theirs.unwrap().0).unwrap(),
            };
            (client, ours.unwrap())
        }
    }

    #[tokio::test]
    async fn a_connection_added_after_its_ca_was_revoked_is_refused() {
        let (old, new) = (Ca::new(), Ca::new());
        let connections = Arc::<ClientConnections>::default();
        let _first = connections.add(old.client().await.0).unwrap();
        let revoked = new.verifier();
        connections.set_policies(move |_| (2, revoked.clone()));
        // Its handshake was still done with the old CA.
        assert!(connections.add(old.client().await.0).is_none());
        assert!(connections.add(new.client().await.0).is_some());
    }

    #[tokio::test]
    async fn connections_are_forgotten_when_they_end() {
        let ca = Ca::new();
        let connections = Arc::<ClientConnections>::default();
        let is_empty = || connections.connections.lock().open.is_empty();
        let guard = connections.add(ca.client().await.0);
        assert!(!is_empty());
        drop(guard);
        assert!(is_empty());
    }

    #[tokio::test]
    async fn unavailable_cas_close_nothing_and_are_no_excuse_later() {
        let (old, new) = (Ca::new(), Ca::new());
        let connections = Arc::<ClientConnections>::default();
        let (client, mut stream) = old.client().await;
        let _guard = connections.add(client).unwrap();
        connections.set_policies(|_| (3, ClientAuth::Unavailable));
        let mut buf = [0u8; 1];
        let wait = std::time::Duration::from_millis(100);
        let read = tokio::time::timeout(wait, stream.read(&mut buf));
        assert!(read.await.is_err(), "still open");
        let verifier = new.verifier();
        connections.set_policies(move |_| (2, verifier.clone()));
        let wait = std::time::Duration::from_secs(10);
        let read = tokio::time::timeout(wait, stream.read(&mut buf));
        assert_eq!(read.await.unwrap().unwrap(), 0, "closed");
    }
}
