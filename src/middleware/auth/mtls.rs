use super::*;

/// Pre-parsed X.509 certificate details for filtered Traefik `passTLSClientCert.info` formatting.
#[cfg(feature = "pangolin")]
#[derive(Debug, Clone)]
pub struct TraefikCertDetails {
    pub subject_attrs: Vec<(String, String)>,
    pub issuer_attrs: Vec<(String, String)>,
    pub not_before: u64,
    pub not_after: u64,
    pub serial_number: String,
}

/// Verified client certificate identity extracted once per TLS connection.
#[derive(Debug, Clone)]
pub struct ClientCertIdentity {
    pub subject: String,
    pub sans: Vec<String>,
    pub dns_sans_lower: Vec<String>,
    pub subject_header: HeaderValue,
    pub san_header: Option<HeaderValue>,
    /// Pre-formatted Traefik `X-Forwarded-Tls-Client-Cert-Info` header value
    /// (`passTLSClientCert` middleware default full format used by Pangolin mTLS).
    #[cfg(feature = "pangolin")]
    pub traefik_cert_info: Option<HeaderValue>,
    /// Pre-formatted Traefik `X-Forwarded-Tls-Client-Cert` header value (URL-encoded stripped PEM).
    #[cfg(feature = "pangolin")]
    pub traefik_cert_pem: Option<HeaderValue>,
    /// Pre-parsed X.509 fields for selective `passTLSClientCert.info` filtering.
    #[cfg(feature = "pangolin")]
    pub traefik_cert_details: Option<Arc<TraefikCertDetails>>,
}

impl ClientCertIdentity {
    /// Format an X.509 `Name` (`RdnSequence`) in forward DER order with `", "` between RDNs
    /// and `" + "` between multi-valued AVAs (preserving `x509-parser` output compatibility
    /// for `auth.mtls.allowed_subjects` and `X-Client-Cert-Subject`).
    fn format_subject_forward(name: &x509_cert::name::Name) -> String {
        use std::fmt::Write as _;

        let mut out = String::new();
        for (i, rdn) in name.as_ref().iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            for (j, atv) in rdn.as_ref().iter().enumerate() {
                if j > 0 {
                    out.push_str(" + ");
                }
                let _ = write!(out, "{atv}");
            }
        }
        out
    }

    /// Parse a verified DER-encoded leaf X.509 certificate into a `ClientCertIdentity`.
    pub fn from_der(der: &[u8]) -> Option<Self> {
        use x509_cert::der::Decode;
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::ext::pkix::SubjectAltName;

        let cert = x509_cert::Certificate::from_der(der).ok()?;
        let subject = Self::format_subject_forward(cert.tbs_certificate().subject());
        let mut sans = Vec::new();
        let mut dns_sans_lower = Vec::new();
        // Fail closed on malformed SAN extensions rather than silently ignoring them.
        if let Some((_, san_ext)) = cert
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .ok()?
        {
            for gn in &san_ext.0 {
                match gn {
                    GeneralName::DnsName(s) => {
                        let s_str = s.as_str();
                        sans.push(s_str.to_string());
                        dns_sans_lower.push(s_str.to_ascii_lowercase());
                    }
                    GeneralName::UniformResourceIdentifier(s) | GeneralName::Rfc822Name(s) => {
                        sans.push(s.as_str().to_string())
                    }
                    GeneralName::IpAddress(octets) => {
                        let bytes = octets.as_bytes();
                        if bytes.len() == 4 {
                            let ip =
                                std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                            sans.push(ip.to_string());
                        } else if bytes.len() == 16 {
                            let octets: [u8; 16] = bytes.try_into().ok()?;
                            let ip = std::net::Ipv6Addr::from(octets);
                            sans.push(ip.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        let subject_header = HeaderValue::from_str(&subject)
            .or_else(|_| HeaderValue::from_str(&percent_encode_header_bytes(&subject)))
            .ok()?;
        let san_header = if sans.is_empty() {
            None
        } else {
            let joined = sans.join(",");
            HeaderValue::from_str(&joined)
                .or_else(|_| HeaderValue::from_str(&percent_encode_header_bytes(&joined)))
                .ok()
        };
        #[cfg(feature = "pangolin")]
        let (traefik_cert_info, traefik_cert_pem, traefik_cert_details) = {
            let details = Self::extract_traefik_cert_details(&cert);
            let info = Self::format_traefik_cert_info_from_details(&details, &sans, None);
            let pem_b64 = base64::engine::general_purpose::STANDARD.encode(der);
            let pem_enc = crate::util::percent_encode_unreserved(&pem_b64);
            let pem = HeaderValue::from_str(&pem_enc).ok();
            (info, pem, Some(Arc::new(details)))
        };
        Some(Self {
            subject,
            sans,
            dns_sans_lower,
            subject_header,
            san_header,
            #[cfg(feature = "pangolin")]
            traefik_cert_info,
            #[cfg(feature = "pangolin")]
            traefik_cert_pem,
            #[cfg(feature = "pangolin")]
            traefik_cert_details,
        })
    }

    #[cfg(feature = "pangolin")]
    fn extract_traefik_cert_details(cert: &x509_cert::Certificate) -> TraefikCertDetails {
        let tbs = cert.tbs_certificate();
        let extract_dn = |name: &x509_cert::name::Name| -> Vec<(String, String)> {
            const ALLOWED_PREFIXES: &[&str] =
                &["CN", "O", "OU", "C", "L", "ST", "SERIALNUMBER", "DC"];
            let mut attrs = Vec::new();
            for rdn in name.as_ref().iter() {
                for atv in rdn.as_ref().iter() {
                    let s = format!("{atv}");
                    if let Some((k, _)) = s.split_once('=') {
                        let key_upper = k.trim().to_ascii_uppercase();
                        if ALLOWED_PREFIXES.contains(&key_upper.as_str()) {
                            attrs.push((key_upper, s));
                        }
                    }
                }
            }
            attrs
        };
        TraefikCertDetails {
            subject_attrs: extract_dn(tbs.subject()),
            issuer_attrs: extract_dn(tbs.issuer()),
            not_before: tbs.validity().not_before.to_unix_duration().as_secs(),
            not_after: tbs.validity().not_after.to_unix_duration().as_secs(),
            // Traefik uses Go's `big.Int.String()` (unsigned base-10 decimal) for SN.
            serial_number: be_bytes_to_decimal(tbs.serial_number().as_bytes()),
        }
    }

    #[cfg(feature = "pangolin")]
    fn format_traefik_cert_info_from_details(
        details: &TraefikCertDetails,
        sans: &[String],
        filter: Option<&crate::middleware::traefik_http::CompiledPassTlsClientCertInfo>,
    ) -> Option<HeaderValue> {
        let escape_quoted = |s: &str| -> String {
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                if ch == '\\' || ch == '"' {
                    out.push('\\');
                }
                out.push(ch);
            }
            out
        };

        let format_attrs =
            |attrs: &[(String, String)],
             dn_filter: Option<&crate::middleware::traefik_http::CompiledDistinguishedName>|
             -> String {
                let parts: Vec<&str> = attrs
                    .iter()
                    .filter(|(k, _)| dn_filter.is_none_or(|f| f.allows_attr(k)))
                    .map(|(_, full)| full.as_str())
                    .collect();
                escape_quoted(&parts.join(","))
            };

        let mut fields = Vec::with_capacity(6);
        match filter {
            None => {
                // Full Pangolin default (`passTLSClientCert: {}`)
                let subj = format_attrs(&details.subject_attrs, None);
                if !subj.is_empty() {
                    fields.push(format!("Subject=\"{subj}\""));
                }
                fields.push(format!("NB=\"{}\"", details.not_before));
                fields.push(format!("NA=\"{}\"", details.not_after));
                if !details.serial_number.is_empty() {
                    fields.push(format!("SN=\"{}\"", details.serial_number));
                }
                let iss = format_attrs(&details.issuer_attrs, None);
                if !iss.is_empty() {
                    fields.push(format!("Issuer=\"{iss}\""));
                }
                if !sans.is_empty() {
                    let escaped_sans = escape_quoted(&sans.join(","));
                    fields.push(format!("SAN=\"{escaped_sans}\""));
                }
            }
            Some(info) => {
                if let Some(ref subj_filter) = info.subject {
                    let subj = format_attrs(&details.subject_attrs, Some(subj_filter));
                    if !subj.is_empty() {
                        fields.push(format!("Subject=\"{subj}\""));
                    }
                }
                if info.not_before {
                    fields.push(format!("NB=\"{}\"", details.not_before));
                }
                if info.not_after {
                    fields.push(format!("NA=\"{}\"", details.not_after));
                }
                if info.serial_number && !details.serial_number.is_empty() {
                    fields.push(format!("SN=\"{}\"", details.serial_number));
                }
                if let Some(ref iss_filter) = info.issuer {
                    let iss = format_attrs(&details.issuer_attrs, Some(iss_filter));
                    if !iss.is_empty() {
                        fields.push(format!("Issuer=\"{iss}\""));
                    }
                }
                if info.sans && !sans.is_empty() {
                    let escaped_sans = escape_quoted(&sans.join(","));
                    fields.push(format!("SAN=\"{escaped_sans}\""));
                }
            }
        }
        if fields.is_empty() {
            return None;
        }
        let raw = fields.join(",");
        let encoded = crate::util::percent_encode_unreserved(&raw);
        HeaderValue::from_str(&encoded).ok()
    }

    /// Format `(X-Forwarded-Tls-Client-Cert, X-Forwarded-Tls-Client-Cert-Info)` according to
    /// `passTLSClientCert` (`pem` and `info` options).
    #[cfg(feature = "pangolin")]
    pub fn format_traefik_cert_headers(
        &self,
        cfg: &crate::middleware::traefik_http::CompiledPassTlsClientCert,
    ) -> (Option<HeaderValue>, Option<HeaderValue>) {
        let pem = if cfg.pem {
            self.traefik_cert_pem.clone()
        } else {
            None
        };
        let info = match &cfg.info {
            None => {
                if cfg.pem {
                    None
                } else {
                    self.traefik_cert_info.clone()
                }
            }
            Some(info_cfg) => self.traefik_cert_details.as_deref().and_then(|d| {
                Self::format_traefik_cert_info_from_details(d, &self.sans, Some(info_cfg))
            }),
        };
        (pem, info)
    }
}

/// Percent-encode any non-visible-ASCII bytes so valid UTF-8 client certificate subjects/SANs
/// (e.g. `O=Über GmbH`, `L=東京`) can always be represented in HTTP headers without rejecting the cert.
fn percent_encode_header_bytes(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Convert a big-endian unsigned integer byte slice (X.509 serial number) to base-10 decimal.
#[cfg(feature = "pangolin")]
fn be_bytes_to_decimal(bytes: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0];
    for &b in bytes {
        let mut carry = b as u32;
        for d in &mut digits {
            let v = (*d as u32) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && digits.last() == Some(&0) {
        digits.pop();
    }
    digits
        .into_iter()
        .rev()
        .map(|d| (b'0' + d) as char)
        .collect()
}

pub(super) struct CompiledMtls {
    required: bool,
    allowed_subjects: HashSet<String>,
    allowed_sans: HashSet<String>,
    allowed_sans_lower: HashSet<String>,
}

impl CompiledMtls {
    pub(super) fn compile(cfg: &MtlsAuthConfig) -> Self {
        Self {
            required: cfg.required
                || !cfg.allowed_subjects.is_empty()
                || !cfg.allowed_sans.is_empty(),
            allowed_subjects: cfg.allowed_subjects.iter().cloned().collect(),
            allowed_sans: cfg.allowed_sans.iter().cloned().collect(),
            allowed_sans_lower: cfg
                .allowed_sans
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
        }
    }

    pub(super) fn check(
        &self,
        client_cert: Option<&ClientCertIdentity>,
    ) -> Result<(), &'static str> {
        if !self.required {
            return Ok(());
        }
        let cert = client_cert.ok_or("client certificate required")?;
        if !self.allowed_subjects.is_empty() && !self.allowed_subjects.contains(&cert.subject) {
            return Err("client certificate subject not allowed");
        }
        if !self.allowed_sans.is_empty()
            && !cert.sans.iter().any(|s| self.allowed_sans.contains(s))
            && !cert
                .dns_sans_lower
                .iter()
                .any(|d| self.allowed_sans_lower.contains(d))
        {
            return Err("client certificate SAN not allowed");
        }
        Ok(())
    }
}
