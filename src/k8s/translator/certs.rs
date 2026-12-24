//! Which certificate a TLS client gets for a hostname. It comes from whoever serves the hostname.

use super::*;

/// Who brought a certificate, in the order of precedence. For Ingresses this is the position by age of
/// the first one in their namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CertSource {
    Gateway,
    Ingress(usize),
}

#[derive(Default)]
pub(super) struct CertTable {
    certs: Vec<SniCert>,
    sources: HashMap<String, CertSource>,
    /// The first certificate that was offered for a name, whether it is used or not.
    offered: HashMap<String, (CertSource, Arc<TlsCert>)>,
    default: Option<(CertSource, Arc<TlsCert>)>,
}

impl CertTable {
    /// Use a certificate for a name that its owner serves, unless there is one already.
    pub(super) fn add(&mut self, source: CertSource, cert: &Arc<TlsCert>, host: String) {
        if let std::collections::hash_map::Entry::Vacant(entry) = self.sources.entry(host) {
            let host = entry.key().clone();
            entry.insert(source);
            self.certs.push(SniCert {
                hosts: vec![host],
                cert: Arc::clone(cert),
                default: false,
            });
        }
    }

    /// Use the one of the listener certificates that is valid for `host`, or the first if there is none.
    /// This is not needed for wildcards, which no one else can use, but would cover names of others.
    pub(super) fn add_best(&mut self, certs: &[Arc<TlsCert>], host: &str) {
        let Some(host) = normalize_sni_host(host).filter(|h| !h.starts_with("*.")) else {
            return;
        };
        let valid = certs.iter().find(|c| cert_covers(&c.dns_names, &host));
        if let Some(cert) = valid.or(certs.first()) {
            self.add(CertSource::Gateway, cert, host);
        }
    }

    /// Use a certificate for a name that nobody has one for.
    pub(super) fn offer(&mut self, source: CertSource, cert: &Arc<TlsCert>, host: String) {
        self.offered
            .entry(host.clone())
            .or_insert_with(|| (source, Arc::clone(cert)));
        self.add(source, cert, host);
    }

    /// Use a certificate for clients that ask for a name without one, unless there is one already.
    pub(super) fn offer_default(&mut self, source: CertSource, cert: &Arc<TlsCert>) {
        self.default
            .get_or_insert_with(|| (source, Arc::clone(cert)));
    }

    /// `ingress_hosts` are the hosts of Ingresses without wildcard that are served over HTTPS, with the
    /// first Ingress of each.
    pub(super) fn finish<'h>(
        mut self,
        ingress_hosts: impl Iterator<Item = (&'h str, usize)>,
    ) -> Vec<SniCert> {
        // The wildcard of an Ingress would cover hosts of others that have no own certificate. They
        // keep what they had without this Ingress, if it is newer.
        for (host, first) in ingress_hosts {
            let Some(wildcard) = tls_wildcard(host) else {
                continue;
            };
            let Some(source @ CertSource::Ingress(_)) = self.sources.get(&wildcard).copied() else {
                continue;
            };
            let offered = self
                .offered
                .get(&wildcard)
                .filter(|(from, _)| *from < source);
            let newest = offered.map_or(source, |(from, _)| *from);
            let default = self
                .default
                .as_ref()
                .filter(|(from, _)| *from < newest && CertSource::Ingress(first) < newest);
            let kept = default.or(offered);
            let kept = kept.cloned();
            if let (Some((from, cert)), Some(host)) = (kept, normalize_sni_host(host)) {
                self.add(from, &cert, host);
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
