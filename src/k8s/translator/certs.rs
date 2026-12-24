//! Which certificate a TLS client gets for a hostname. It comes from whoever serves the hostname.

use super::*;

/// Who brought a certificate, the oldest first. For Ingresses this is their position by age.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CertSource {
    Gateway,
    Ingress(usize),
    /// A Gateway, but only for the sake of a route, which is newer than some of the Ingresses.
    Route,
}

#[derive(Default)]
pub(super) struct CertTable {
    certs: Vec<SniCert>,
    /// Position in `certs`.
    by_name: HashMap<String, usize>,
    /// The oldest certificate that there is for a wildcard, whether it is used or not.
    wildcards: HashMap<String, (CertSource, Arc<TlsCert>)>,
    default: Option<(CertSource, Arc<TlsCert>)>,
}

impl CertTable {
    /// Use a certificate for a name, unless there is one already.
    pub(super) fn add(&mut self, source: CertSource, cert: &Arc<TlsCert>, host: String) {
        self.note_wildcard(source, cert, &host);
        if let std::collections::hash_map::Entry::Vacant(entry) = self.by_name.entry(host) {
            let host = entry.key().clone();
            entry.insert(self.certs.len());
            self.certs.push(SniCert {
                hosts: vec![host],
                cert: Arc::clone(cert),
                default: false,
            });
        }
    }

    /// Remember a certificate for hosts that had it before a newer route or Ingress took the wildcard.
    pub(super) fn note_wildcard(&mut self, source: CertSource, cert: &Arc<TlsCert>, host: &str) {
        let known = self.wildcards.get(host);
        if host.starts_with("*.") && known.is_none_or(|(oldest, _)| source < *oldest) {
            self.wildcards
                .insert(host.to_string(), (source, Arc::clone(cert)));
        }
    }

    /// Use the one of the listener certificates that is valid for `host`, or the first if there is none.
    pub(super) fn add_best(&mut self, source: CertSource, certs: &[Arc<TlsCert>], host: &str) {
        let Some(host) = normalize_sni_host(host) else {
            return;
        };
        let valid = certs.iter().find(|c| cert_covers(&c.dns_names, &host));
        if let Some(cert) = valid.or(certs.first()) {
            self.add(source, cert, host);
        }
    }

    /// Use a certificate for clients that ask for a name without one, unless there is one already.
    pub(super) fn offer_default(&mut self, source: CertSource, cert: &Arc<TlsCert>) {
        self.default
            .get_or_insert_with(|| (source, Arc::clone(cert)));
    }

    /// `ingress_hosts` are the hosts of Ingresses without wildcard that are served over HTTPS, with the
    /// namespace and position of the first Ingress of each.
    ///
    /// Hosts without a certificate of their own keep what they had before newer Ingresses came. Those of a
    /// Gateway get its certificate, if that is known, whoever else adds paths to them.
    pub(super) fn finish<'h>(
        mut self,
        ingress_hosts: impl Iterator<Item = (&'h str, &'h str, usize)>,
        owners: &'h HostOwners,
    ) -> Vec<SniCert> {
        let route_hosts = owners
            .route_hosts()
            .filter(|(_, host, is_https)| *is_https && !host.starts_with("*."));
        let route_hosts = route_hosts.map(|(namespace, host, _)| (host, namespace, 0));
        for (host, namespace, first) in route_hosts.chain(ingress_hosts) {
            let Some(host) = normalize_sni_host(host).filter(|h| !self.by_name.contains_key(h))
            else {
                continue;
            };
            let wildcard = tls_wildcard(&host);
            let covering = wildcard.as_ref().and_then(|w| self.wildcards.get(w));
            let all = || covering.into_iter().chain(&self.default);
            if owners.ingress_protocols(namespace, Some(&host)).1.is_some() {
                continue;
            }
            let first = match owners.owner(Some(&host)) {
                Some(owner) if owner.namespace == namespace => CertSource::Ingress(0),
                _ => CertSource::Ingress(first),
            };
            let older = all().find(|(source, _)| *source < first);
            let Some((source, cert)) = older.or(all().min_by_key(|(source, _)| *source)) else {
                continue;
            };
            let used = wildcard.as_ref().and_then(|w| self.by_name.get(w));
            let used = used.map(|index| &self.certs[*index].cert);
            let used = used.or(self.default.as_ref().map(|(_, cert)| cert));
            if !used.is_some_and(|used| Arc::ptr_eq(used, cert)) {
                let (source, cert) = (*source, Arc::clone(cert));
                self.add(source, &cert, host);
            }
        }
        if let Some((_, cert)) = self.default {
            self.certs.push(SniCert {
                hosts: Vec::new(),
                cert,
                default: true,
            });
        }
        self.certs
    }
}
