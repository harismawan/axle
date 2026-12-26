use crate::config::normalize_route_host;
use crate::k8s::limits::{MAX_CERT_DNS_NAMES, MAX_TLS_CERT_PEM_BYTES, MAX_TLS_KEY_PEM_BYTES};
use crate::util::ZeroizingBytes;
use rustls::sign::CertifiedKey;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// Certificate and key of a `kubernetes.io/tls` Secret, parsed once per version of the Secret and
/// shared by everything that refers to it.
pub struct TlsCert {
    pub key: Arc<CertifiedKey>,
    /// Distinct DNS names of the certificate, normalized and sorted.
    pub dns_names: Vec<String>,
    /// SHA-256 over both PEM files.
    pub fingerprint: [u8; 32],
    /// What the private key takes once it was used, which is a multiple of its file.
    pub key_bytes: usize,
}

impl std::fmt::Debug for TlsCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsCert")
            .field("dns_names", &self.dns_names.len())
            .finish_non_exhaustive()
    }
}

impl TlsCert {
    /// Whether a TLS client accepts the certificate for this name, by the names that it contains.
    pub fn is_valid_for(&self, name: &str) -> bool {
        let contains = |name: &str| self.dns_names.binary_search_by(|n| (**n).cmp(name)).is_ok();
        let wildcard = || Some(format!("*.{}", name.split_once('.')?.1));
        contains(name) || !name.starts_with("*.") && wildcard().is_some_and(|w| contains(&w))
    }

    pub fn from_secret_data(data: &BTreeMap<String, String>) -> Result<Arc<Self>, &'static str> {
        let decode = |key: &str, max: usize, missing, too_large, invalid| {
            let encoded = data.get(key).ok_or(missing)?.trim();
            if encoded.len() > max.div_ceil(3) * 4 {
                return Err(too_large);
            }
            ZeroizingBytes::from_base64(encoded).ok_or(invalid)
        };
        let cert_pem = decode(
            "tls.crt",
            MAX_TLS_CERT_PEM_BYTES,
            "has no tls.crt",
            "tls.crt is larger than 128 KiB",
            "tls.crt is not valid base64",
        )?;
        let key_pem = decode(
            "tls.key",
            MAX_TLS_KEY_PEM_BYTES,
            "has no tls.key",
            "tls.key is larger than 32 KiB",
            "tls.key is not valid base64",
        )?;
        let key = crate::tls::parse_certified_key_from_pem(&cert_pem, &key_pem, "k8s TLS secret")
            .map_err(|_| "does not hold a valid certificate and matching private key")?;
        let dns_names = dns_names(&key)?;

        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for part in [&cert_pem, &key_pem] {
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(&part[..]);
        }
        Ok(Arc::new(Self {
            key: Arc::new(key),
            dns_names,
            fingerprint: hasher.finalize().into(),
            // Measured with P-256 keys, and with RSA keys of 2048 to 8192 bits.
            key_bytes: 1024 + 3 * key_pem.len(),
        }))
    }
}

fn dns_names(key: &CertifiedKey) -> Result<Vec<String>, &'static str> {
    use x509_cert::der::Decode as _;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::SubjectAltName;

    let Some(Ok(cert)) = key
        .cert
        .first()
        .map(|der| x509_cert::Certificate::from_der(der.as_ref()))
    else {
        return Ok(Vec::new());
    };
    let Ok(Some((_, names))) = cert.tbs_certificate().get_extension::<SubjectAltName>() else {
        return Ok(Vec::new());
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for name in &names.0 {
        let GeneralName::DnsName(name) = name else {
            continue;
        };
        let Some(host) = normalize_sni_host(name.as_str()) else {
            continue;
        };
        if seen.insert(host.clone()) {
            if out.len() == MAX_CERT_DNS_NAMES {
                return Err("certificate has more than 1000 DNS names");
            }
            out.push(host);
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// Normalize a hostname to select certificates by, or `None` for IP addresses and invalid names.
pub fn normalize_sni_host(raw: &str) -> Option<String> {
    normalize_route_host(raw)
        .ok()
        .filter(|h| !h.starts_with('[') && h.parse::<IpAddr>().is_err())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    pub(crate) fn secret_data(names: &[&str], filler: usize) -> BTreeMap<String, String> {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        secret_data_with_names(names, filler)
    }

    fn secret_data_with_names(names: Vec<String>, filler: usize) -> BTreeMap<String, String> {
        let cert = rcgen::generate_simple_self_signed(names).unwrap();
        let pem = cert.cert.pem() + &"x".repeat(filler);
        BTreeMap::from([
            ("tls.crt".to_string(), B64.encode(pem)),
            (
                "tls.key".to_string(),
                B64.encode(cert.signing_key.serialize_pem()),
            ),
        ])
    }

    #[test]
    fn a_key_that_is_cut_off_is_cleared_as_well() {
        let mut data = secret_data(&["a.example.com"], 0);
        let whole = TlsCert::from_secret_data(&data).unwrap();
        let key = data.get_mut("tls.key").unwrap();
        // Everything before the end is valid.
        key.truncate(key.len() / 4 * 4 - 4);
        key.push('!');
        let key_len = key.len() / 4 * 3;
        crate::util::CLEARED_BYTES.set(0);
        let error = TlsCert::from_secret_data(&data).unwrap_err();
        assert_eq!(error, "tls.key is not valid base64");
        assert!(crate::util::CLEARED_BYTES.get() >= key_len);
        assert_eq!(whole.dns_names.len(), 1);
    }

    #[test]
    fn caps_pem_size_and_dns_names() {
        crate::tls::ensure_crypto_provider();
        let ok = TlsCert::from_secret_data(&secret_data(&["a.example.com", "A.example.com"], 0));
        assert_eq!(ok.unwrap().dns_names, ["a.example.com"]);
        assert_eq!(
            TlsCert::from_secret_data(&secret_data(&["a.example.com"], 1024 * 1024)).unwrap_err(),
            "tls.crt is larger than 128 KiB"
        );

        let names = |n: usize| (0..n).map(|i| format!("h{i}.example.com")).collect();
        assert!(TlsCert::from_secret_data(&secret_data_with_names(names(1000), 0)).is_ok());
        assert_eq!(
            TlsCert::from_secret_data(&secret_data_with_names(names(1001), 0)).unwrap_err(),
            "certificate has more than 1000 DNS names"
        );
    }
}
