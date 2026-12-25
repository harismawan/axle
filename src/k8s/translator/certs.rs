//! Which certificate a TLS client gets for a hostname.
//!
//! It is that of the namespace that serves the hostname, and for one of a route on a listener without
//! hostname, first the Gateway, then the namespace of the first route, and then Ingresses beside the
//! Gateway. If they have none, it is the oldest one that contains the hostname, so that nobody can
//! replace it later.

use super::hosts::{tls_wildcard, Server};
use super::*;

type Cert = Arc<TlsCert>;

/// Certificates by name, which can be wildcards. The first one for a name stays.
#[derive(Default)]
struct ByName<'a>(HashMap<String, (Since<'a>, Cert)>);

/// Age of the Ingress that brought a certificate, and nothing for Gateways, which come first.
type Since<'a> = Option<MetaKey<'a>>;

impl<'a> ByName<'a> {
    fn add(&mut self, since: Since<'a>, name: &str, cert: &Cert) {
        if !self.0.contains_key(name) {
            self.0.insert(name.to_string(), (since, Arc::clone(cert)));
        }
    }

    /// The one for exactly this name, and the one for the wildcard above it.
    fn matches(&self, name: &str) -> [Option<&(Since<'a>, Cert)>; 2] {
        let wildcard = tls_wildcard(name);
        [self.0.get(name), wildcard.and_then(|w| self.0.get(&w))]
    }

    fn find(&self, name: &str) -> Option<&Cert> {
        let mut matches = self.matches(name).into_iter().flatten();
        matches.next().map(|(_, cert)| cert)
    }
}

/// The certificates of one namespace, by precedence.
#[derive(Default)]
struct NamespaceCerts<'a> {
    /// By the hostname of the listener.
    listeners: ByName<'a>,
    /// Of listeners without hostname, by the names they contain.
    unnamed_listeners: ByName<'a>,
    first_unnamed: Option<Cert>,
    /// By `spec.tls[].hosts`, whatever names they contain.
    ingresses: ByName<'a>,
    /// Of all Ingresses, by the names they contain.
    ingress_names: ByName<'a>,
}

/// Everything has to be added in the order of precedence: Gateways, then Ingresses, the oldest first.
#[derive(Default)]
pub(super) struct CertTable<'a> {
    namespaces: HashMap<String, NamespaceCerts<'a>>,
    /// Of all namespaces, by the names they contain.
    names: ByName<'a>,
    default: Option<Cert>,
}

impl<'a> CertTable<'a> {
    fn of(&mut self, namespace: &str) -> &mut NamespaceCerts<'a> {
        self.namespaces.entry(namespace.to_string()).or_default()
    }

    pub(super) fn add_listener(&mut self, namespace: &str, host: Option<&str>, cert: &Cert) {
        let Some(host) = host else {
            let certs = self.of(namespace);
            certs.first_unnamed.get_or_insert_with(|| Arc::clone(cert));
            for name in &cert.dns_names {
                certs.unnamed_listeners.add(None, name, cert);
            }
            return self.add_names(None, cert, true);
        };
        self.of(namespace).listeners.add(None, host, cert);
        self.add_names(None, cert, false);
    }

    pub(super) fn add_ingress(
        &mut self,
        namespace: &str,
        age: MetaKey<'a>,
        hosts: &[String],
        cert: &Cert,
    ) {
        let since = Some(age);
        let certs = self.of(namespace);
        for host in hosts.iter().filter_map(|h| normalize_sni_host(h)) {
            certs.ingresses.add(since, &host, cert);
        }
        for name in &cert.dns_names {
            certs.ingress_names.add(since, name, cert);
        }
        self.add_names(since, cert, hosts.is_empty());
    }

    fn add_names(&mut self, since: Since<'a>, cert: &Cert, is_unnamed: bool) {
        for name in &cert.dns_names {
            self.names.add(since, name, cert);
        }
        if is_unnamed {
            self.default.get_or_insert_with(|| Arc::clone(cert));
        }
    }

    /// The certificate for a name.
    pub(super) fn select(&self, name: &str, server: Option<Server<'_>>) -> Option<&Cert> {
        let certs = |namespace: &str| self.namespaces.get(namespace);
        let gateway_certs = server.filter(|server| server.by.is_some());
        let gateway_certs = gateway_certs.and_then(|server| certs(server.namespace));
        let of_gateway = gateway_certs.and_then(|certs| {
            let listener = certs.listeners.find(name);
            listener.or_else(|| certs.unnamed_listeners.find(name))
        });
        let of_ingresses = |namespace: &str| {
            let certs = certs(namespace)?;
            let ingress = certs.ingresses.find(name);
            ingress.or_else(|| certs.ingress_names.find(name))
        };
        // Whoever has the hostname by a route can only bring a certificate with an Ingress.
        let of_route = || of_ingresses(server?.route?);
        let of_server = || of_ingresses(server?.namespace);
        let others = self.names.matches(name).into_iter().flatten();
        let oldest = || Some(&others.min_by_key(|(since, _)| *since)?.1);
        let first_unnamed = || gateway_certs?.first_unnamed.as_ref();
        of_gateway
            .or_else(of_route)
            .or_else(of_server)
            .or_else(oldest)
            .or_else(first_unnamed)
            .or(self.default.as_ref())
    }

    /// The entries for SNI. `served` are hostnames that are served over HTTPS.
    pub(super) fn finish<'s>(
        self,
        served: impl Iterator<Item = &'s str>,
        server: impl Fn(&str) -> Option<Server<'s>>,
    ) -> Vec<SniCert> {
        let mut names: BTreeSet<String> = served.filter_map(normalize_sni_host).collect();
        names.extend(self.names.0.keys().cloned());
        let own = self.namespaces.values();
        let own = own.flat_map(|certs| [&certs.listeners, &certs.ingresses]);
        names.extend(own.flat_map(|certs| certs.0.keys().cloned()));

        // Wildcards come first, as a name does not need an entry if the wildcard above it is enough.
        let (wildcards, exact): (Vec<String>, Vec<String>) =
            names.into_iter().partition(|name| name.starts_with("*."));
        let mut certs: Vec<SniCert> = Vec::new();
        let mut selected: HashMap<String, Cert> = HashMap::new();
        for name in wildcards.into_iter().chain(exact) {
            let Some(cert) = self.select(&name, server(&name)) else {
                continue;
            };
            let above = tls_wildcard(&name).and_then(|w| selected.get(&w));
            if above
                .or(self.default.as_ref())
                .is_some_and(|c| Arc::ptr_eq(c, cert))
            {
                continue;
            }
            if name.starts_with("*.") {
                selected.insert(name.clone(), Arc::clone(cert));
            }
            certs.push(SniCert {
                hosts: vec![name],
                cert: Arc::clone(cert),
                default: false,
            });
        }
        if let Some(cert) = self.default {
            certs.push(SniCert {
                hosts: Vec::new(),
                cert,
                default: true,
            });
        }
        certs
    }
}
