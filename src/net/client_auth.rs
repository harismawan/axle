//! Open connections whose TLS handshake asked for a client certificate. TLS checks it only once, so
//! when the client CAs change, the certificates of these are checked again, and the connections whose
//! certificate is no longer accepted are closed with everything in progress on them.

use crate::util::LogThrottle;
use parking_lot::Mutex;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use std::collections::HashMap;
use std::net::SocketAddr;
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
    /// Any certificate is accepted, but only one that this verifier accepts tells who the client is.
    #[cfg(feature = "k8s")]
    Unverified(Arc<dyn ClientCertVerifier>),
    /// The CAs cannot be loaded, or the options are invalid. Handshakes are rejected, but that says
    /// nothing about certificates that were accepted before.
    #[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
    Unavailable,
    /// Nobody may connect or stay.
    #[cfg(feature = "k8s")]
    Nobody,
}

impl ClientAuth {
    pub(crate) fn asks_for_certificate(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Whether the certificate in `chain` tells who the client is, after a handshake that accepted it.
    #[cfg(feature = "k8s")]
    pub(crate) fn identifies(&self, chain: &[CertificateDer<'static>]) -> bool {
        match (self, chain) {
            (Self::Unverified(verifier), [leaf, intermediates @ ..]) => {
                let now = UnixTime::now();
                verifier
                    .verify_client_cert(leaf, intermediates, now)
                    .is_ok()
            }
            _ => true,
        }
    }

    /// Whether a client that presented `chain` when it connected `at` this time may stay. A
    /// certificate that has expired since then does not matter, as for any open connection.
    fn accepts(&self, chain: &[CertificateDer<'static>], at: UnixTime) -> bool {
        match (self, chain) {
            (Self::None | Self::Unavailable, _) => true,
            #[cfg(feature = "k8s")]
            (Self::Unverified(_), _) => true,
            #[cfg(feature = "k8s")]
            (Self::Nobody, _) => false,
            (Self::Verify(verifier), []) => !verifier.client_auth_mandatory(),
            (Self::Verify(verifier), [leaf, intermediates @ ..]) => {
                verifier.verify_client_cert(leaf, intermediates, at).is_ok()
            }
        }
    }
}

/// The client authentication of a host or route, with a hash that changes along with it.
pub(crate) type ClientAuthPolicy = (u64, ClientAuth);

/// The policies for the SNI host names or the TCP routers of connections.
pub(crate) trait Policies: Send + Sync {
    /// May take a moment to parse CA certificates.
    fn policy(&self, name: Option<&str>) -> ClientAuthPolicy;

    /// The hash of the policy, or `None` if that takes a moment.
    fn known_hash(&self, name: Option<&str>) -> Option<u64> {
        Some(self.policy(name).0)
    }
}

impl<F: Fn(Option<&str>) -> ClientAuthPolicy + Send + Sync> Policies for F {
    fn policy(&self, name: Option<&str>) -> ClientAuthPolicy {
        self(name)
    }
}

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

/// A client as it was accepted.
pub(crate) struct AcceptedClient {
    pub peer: SocketAddr,
    /// The SNI host name or the TCP router.
    pub name: Option<Arc<str>>,
    /// Empty if the client did not present a certificate.
    pub chain: Arc<[CertificateDer<'static>]>,
    /// Hash of the policy that accepted it.
    pub policy: u64,
}

struct OpenConnection {
    client: AcceptedClient,
    handle: ConnectionHandle,
    at: UnixTime,
}

#[derive(Default)]
struct Connections {
    policies: Option<Arc<dyn Policies>>,
    open: HashMap<u64, Arc<OpenConnection>>,
    next_id: u64,
}

/// The open connections of one gateway, kept across configuration reloads.
#[derive(Default)]
pub(crate) struct ClientConnections {
    connections: Mutex<Connections>,
    /// Held while checking certificates, so that an older policy never decides after a newer one.
    checking: Mutex<()>,
    /// Called when policies are set.
    #[cfg(test)]
    pub(crate) on_set: Mutex<Option<Box<dyn Fn() + Send>>>,
    #[cfg(test)]
    pub(crate) checks: std::sync::atomic::AtomicUsize,
}

/// Removes a connection when it has ended.
pub(crate) struct ConnectionGuard {
    connections: Arc<ClientConnections>,
    id: u64,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let removed = self.connections.connections.lock().open.remove(&self.id);
        // Closing the descriptor may take a moment, so not while holding the lock.
        drop(removed);
    }
}

impl ClientConnections {
    /// Add a connection until the guard is dropped. `None` if it must be closed: its certificate is
    /// not accepted any more, because the policy has changed during the handshake, or there is no
    /// `handle` to close it with later.
    ///
    /// The current policies must never be older than those of the handshake, or connections that only
    /// the new ones accept would be closed. So policies are set before the TLS configuration that
    /// belongs to them is used.
    pub(crate) async fn add(
        self: &Arc<Self>,
        client: AcceptedClient,
        handle: std::io::Result<ConnectionHandle>,
    ) -> Option<ConnectionGuard> {
        static WARN_THROTTLE: LogThrottle = LogThrottle::new(60);
        let handle = match handle {
            Ok(handle) => handle,
            Err(e) => {
                if let Some(suppressed) = WARN_THROTTLE.should_log() {
                    tracing::warn!(
                        peer = %client.peer,
                        error = %e,
                        suppressed,
                        "cannot keep track of a connection with client authentication; closing it"
                    );
                }
                return None;
            }
        };
        let connection = Arc::new(OpenConnection {
            client,
            handle,
            at: UnixTime::now(),
        });
        let (guard, policies) = {
            let mut connections = self.connections.lock();
            let id = connections.next_id;
            connections.next_id += 1;
            connections.open.insert(id, Arc::clone(&connection));
            let guard = ConnectionGuard {
                connections: Arc::clone(self),
                id,
            };
            (guard, connections.policies.clone())
        };
        // Policies that are set from now on find it among the open connections.
        let Some(policies) = policies else {
            return Some(guard);
        };
        let client = &connection.client;
        if policies.known_hash(client.name.as_deref()) == Some(client.policy) {
            return Some(guard);
        }
        let check = {
            let connection = Arc::clone(&connection);
            move || connection.is_accepted_by(&*policies)
        };
        if tokio::task::spawn_blocking(check).await.unwrap_or(false) {
            return Some(guard);
        }
        tracing::debug!(
            peer = %client.peer,
            name = client.name.as_deref(),
            "closing a connection whose client certificate was revoked during the handshake"
        );
        None
    }

    /// Use other policies from now on, and close the connections that they do not accept.
    pub(crate) fn set_policies(
        self: &Arc<Self>,
        policies: impl Fn(Option<&str>) -> ClientAuthPolicy + Send + Sync + 'static,
    ) {
        self.set_policies_from(policies);
    }

    pub(crate) fn set_policies_from(self: &Arc<Self>, policies: impl Policies + 'static) {
        self.connections.lock().policies = Some(Arc::new(policies));
        #[cfg(test)]
        if let Some(hook) = &*self.on_set.lock() {
            hook();
        }
        self.check_all();
    }

    /// Close the connections that the current policies do not accept. Checking many certificates takes
    /// a while, so that is left to a blocking thread if there is a runtime.
    pub(crate) fn check_all(self: &Arc<Self>) {
        #[cfg(test)]
        self.checks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.connections.lock().open.is_empty() {
            return;
        }
        let this = Arc::clone(self);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(move || this.close_rejected())),
            Err(_) => this.close_rejected(),
        }
    }

    #[cfg(test)]
    #[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
    pub(crate) fn len(&self) -> usize {
        self.connections.lock().open.len()
    }

    #[cfg(test)]
    #[cfg_attr(not(feature = "pangolin"), allow(dead_code))]
    pub(crate) fn policies(&self) -> Arc<dyn Policies> {
        self.connections.lock().policies.clone().unwrap()
    }

    fn close_rejected(&self) {
        let _checking = self.checking.lock();
        let (policies, open) = {
            let connections = self.connections.lock();
            let Some(policies) = connections.policies.clone() else {
                return;
            };
            // Weak, because connections that end meanwhile are closed only with the last reference.
            let open: Vec<_> = connections.open.values().map(Arc::downgrade).collect();
            (policies, open)
        };
        let mut closed = 0usize;
        for connection in open {
            let Some(connection) = connection.upgrade() else {
                continue;
            };
            if !connection.is_accepted_by(&*policies) {
                connection.handle.close();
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
    fn is_accepted_by(&self, policies: &dyn Policies) -> bool {
        let (policy, client_auth) = policies.policy(self.client.name.as_deref());
        policy == self.client.policy || client_auth.accepts(&self.client.chain, self.at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt as _;
    use rustls::server::WebPkiClientVerifier;
    #[cfg(feature = "k8s")]
    use std::time::Duration;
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

        fn issue(&self, params: rcgen::CertificateParams) -> (CertificateDer<'static>, Self) {
            let key = rcgen::KeyPair::generate().unwrap();
            let der = params.signed_by(&key, &self.issuer).unwrap().der().clone();
            let issuer = rcgen::Issuer::new(params, key);
            let issued = Self {
                issuer,
                der: der.clone(),
            };
            (der, issued)
        }

        async fn client(&self) -> Client {
            let params = rcgen::CertificateParams::new(vec!["c.local".into()]).unwrap();
            Client::with_chain([self.issue(params).0].into()).await
        }
    }

    #[cfg(feature = "k8s")]
    #[tokio::test]
    async fn nobody_stays_if_nobody_may_connect() {
        let (ca, connections) = (Ca::new(), Arc::new(ClientConnections::default()));
        let verifier = ca.verifier();
        connections.set_policies(move |_| (1, verifier.clone()));
        let Client(client, handle, mut stream) = ca.client().await;
        let _guard = connections.add(client, Ok(handle)).await.unwrap();
        connections.set_policies(|_| (2, ClientAuth::Unavailable));
        let mut byte = [0];
        let wait = Duration::from_millis(100);
        assert!(tokio::time::timeout(wait, stream.read(&mut byte))
            .await
            .is_err());
        connections.set_policies(|_| (3, ClientAuth::Nobody));
        assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
    }

    /// A client accepted by policy 1, and its end of the connection.
    struct Client(AcceptedClient, ConnectionHandle, TcpStream);

    impl Client {
        async fn with_chain(chain: Arc<[CertificateDer<'static>]>) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let connect = TcpStream::connect(listener.local_addr().unwrap());
            let (ours, theirs) = tokio::join!(connect, listener.accept());
            let (theirs, peer) = theirs.unwrap();
            let client = AcceptedClient {
                peer,
                name: None,
                chain,
                policy: 1,
            };
            let handle = ConnectionHandle::tcp(&theirs).unwrap();
            Self(client, handle, ours.unwrap())
        }

        async fn add_to(self, connections: &Arc<ClientConnections>) -> Option<ConnectionGuard> {
            connections.add(self.0, Ok(self.1)).await
        }
    }

    fn accepting(verifier: ClientAuth) -> Arc<ClientConnections> {
        let connections = Arc::<ClientConnections>::default();
        connections.set_policies(move |_| (2, verifier.clone()));
        connections
    }

    #[tokio::test]
    async fn a_connection_added_after_its_ca_was_revoked_is_refused() {
        let (old, new) = (Ca::new(), Ca::new());
        let connections = Arc::<ClientConnections>::default();
        let _first = old.client().await.add_to(&connections).await.unwrap();
        let revoked = new.verifier();
        connections.set_policies(move |_| (2, revoked.clone()));
        // Its handshake was still done with the old CA.
        assert!(old.client().await.add_to(&connections).await.is_none());
        assert_eq!(connections.connections.lock().open.len(), 1);
        assert!(new.client().await.add_to(&connections).await.is_some());
    }

    #[tokio::test]
    async fn policies_that_are_not_ready_are_not_waited_for_on_an_async_worker() {
        struct Slow(ClientAuth, u64, std::thread::ThreadId);
        impl Policies for Slow {
            fn policy(&self, _: Option<&str>) -> ClientAuthPolicy {
                assert_ne!(std::thread::current().id(), self.2);
                (self.1, self.0.clone())
            }

            fn known_hash(&self, _: Option<&str>) -> Option<u64> {
                None
            }
        }
        let (ca, other) = (Ca::new(), Ca::new());
        let worker = std::thread::current().id();
        // The same policy, another one that accepts the client, and one that does not.
        for (policy, hash, is_accepted) in [(&other, 1, true), (&ca, 2, true), (&other, 2, false)] {
            let connections = Arc::<ClientConnections>::default();
            connections.set_policies_from(Slow(policy.verifier(), hash, worker));
            let guard = ca.client().await.add_to(&connections).await;
            assert_eq!(guard.is_some(), is_accepted);
        }
    }

    #[tokio::test]
    async fn whole_chains_are_checked_again() {
        let (root, other) = (Ca::new(), Ca::new());
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let (intermediate_der, intermediate) = root.issue(params);
        let params = rcgen::CertificateParams::new(vec!["c.local".into()]).unwrap();
        let (leaf, _) = intermediate.issue(params);
        for (trusted, with_intermediate, is_accepted) in [
            (&root, true, true),
            (&root, false, false),
            (&intermediate, false, true),
            (&other, true, false),
        ] {
            let connections = accepting(trusted.verifier());
            let mut chain = vec![leaf.clone()];
            chain.extend(with_intermediate.then(|| intermediate_der.clone()));
            let guard = Client::with_chain(chain.into())
                .await
                .add_to(&connections)
                .await;
            assert_eq!(guard.is_some(), is_accepted);
        }
    }

    #[tokio::test]
    async fn a_ca_issued_again_with_the_same_key_revokes_nothing() {
        let old = Ca::new();
        let client = old.client().await;
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.not_after = rcgen::date_time_ymd(4000, 1, 1);
        let der = params.self_signed(old.issuer.key()).unwrap().der().clone();
        assert_ne!(der, old.der);
        let new = Ca {
            issuer: old.issuer,
            der,
        };
        assert!(client.add_to(&accepting(new.verifier())).await.is_some());
    }

    #[tokio::test]
    async fn connections_are_forgotten_when_they_end() {
        let ca = Ca::new();
        let connections = Arc::<ClientConnections>::default();
        let is_empty = || connections.connections.lock().open.is_empty();
        let guard = ca.client().await.add_to(&connections).await;
        assert!(!is_empty());
        drop(guard);
        assert!(is_empty());
    }

    #[tokio::test]
    async fn connections_that_cannot_be_tracked_are_refused_with_few_warnings() {
        let ca = Ca::new();
        let connections = Arc::<ClientConnections>::default();
        let mut clients = Vec::new();
        for _ in 0..20 {
            clients.push(ca.client().await.0);
        }
        let logs = crate::core::util::captured_logs(|| {
            for client in clients {
                let error = std::io::Error::other("too many open files");
                let added = connections.add(client, Err(error)).now_or_never();
                assert!(added.unwrap().is_none());
            }
        });
        assert_eq!(logs.matches("cannot keep track").count(), 1, "{logs}");
        assert!(connections.connections.lock().open.is_empty());
    }

    #[tokio::test]
    async fn unavailable_cas_close_nothing_and_are_no_excuse_later() {
        let (old, new) = (Ca::new(), Ca::new());
        let connections = Arc::<ClientConnections>::default();
        let Client(client, handle, mut stream) = old.client().await;
        let _guard = connections.add(client, Ok(handle)).await.unwrap();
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
