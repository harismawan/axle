use std::ffi::OsStr;
#[cfg(any(feature = "k8s", feature = "pangolin"))]
use std::ffi::OsString;
#[cfg(any(feature = "k8s", feature = "pangolin"))]
use std::net::SocketAddr;
use std::path::PathBuf;
#[cfg(any(feature = "k8s", feature = "pangolin"))]
use std::time::Duration;

/// Strip a valid ASCII prefix from an `OsStr` without forcing UTF-8 conversion of the suffix.
pub(super) fn strip_ascii_prefix(arg: &OsStr, prefix: &str) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let suffix = arg.as_bytes().strip_prefix(prefix.as_bytes())?;
        Some(PathBuf::from(OsStr::from_bytes(suffix)))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<u16> = arg.encode_wide().collect();
        let pref: Vec<u16> = prefix.encode_utf16().collect();
        let suffix = wide.strip_prefix(pref.as_slice())?;
        Some(PathBuf::from(std::ffi::OsString::from_wide(suffix)))
    }
    #[cfg(not(any(unix, windows)))]
    {
        arg.to_str()?.strip_prefix(prefix).map(PathBuf::from)
    }
}

/// The value of a flag, which follows after `=` or as the next argument.
#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn flag_value(
    name: &str,
    inline: &Option<OsString>,
    args: &mut impl Iterator<Item = OsString>,
) -> Result<OsString, i32> {
    inline.clone().or_else(|| args.next()).ok_or_else(|| {
        eprintln!("error: a value is required for '{name}'");
        2
    })
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn split_os_flag(arg: &OsStr) -> (String, Option<OsString>) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw_bytes = arg.as_bytes();
        if let Some(eq_idx) = raw_bytes.iter().position(|&b| b == b'=') {
            let key_str = String::from_utf8_lossy(&raw_bytes[..eq_idx]).into_owned();
            let val_os = OsStr::from_bytes(&raw_bytes[eq_idx + 1..]).to_os_string();
            return (key_str, Some(val_os));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<u16> = arg.encode_wide().collect();
        if let Some(eq_idx) = wide.iter().position(|&w| w == u16::from(b'=')) {
            let key_str = String::from_utf16_lossy(&wide[..eq_idx]);
            let val_os = OsString::from_wide(&wide[eq_idx + 1..]);
            return (key_str, Some(val_os));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        if let Some((k, v)) = arg.to_str().and_then(|s| s.split_once('=')) {
            return (k.to_string(), Some(OsString::from(v)));
        }
    }
    (arg.to_string_lossy().into_owned(), None)
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn parse_positive_duration(flag: &str, raw: &str) -> Result<Duration, i32> {
    match axle::config::duration::parse_duration(raw) {
        Ok(d) if !d.is_zero() && d <= axle::config::duration::MAX_SAFE_DURATION => Ok(d),
        Ok(d) if d.is_zero() => {
            eprintln!("error: {flag} must be greater than 0");
            Err(2)
        }
        Ok(_) => {
            eprintln!("error: {flag} '{raw}' exceeds maximum supported duration (365d)");
            Err(2)
        }
        Err(msg) => {
            eprintln!("error: invalid {flag} '{raw}': {msg}");
            Err(2)
        }
    }
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn parse_nonzero_port(flag: &str, raw: &str) -> Result<u16, i32> {
    let p: u16 = raw.parse().map_err(|_| {
        eprintln!("error: invalid {flag} '{raw}'");
        2
    })?;
    if p == 0 {
        eprintln!("error: {flag} must be 1..=65535");
        return Err(2);
    }
    Ok(p)
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn parse_positive_byte_size(flag: &str, raw: &str) -> Result<usize, i32> {
    match axle::config::size::parse_byte_size(raw) {
        Ok(0) => {
            eprintln!("error: {flag} must be greater than 0");
            Err(2)
        }
        Ok(sz) => Ok(sz),
        Err(msg) => {
            eprintln!("error: invalid {flag} '{raw}': {msg}");
            Err(2)
        }
    }
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn extend_csv(dst: &mut Vec<String>, raw: &str) {
    dst.extend(
        raw.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty()),
    );
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn parse_tracing_protocol_flag(raw: &str) -> Result<axle::config::OtlpProtocol, i32> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "grpc" => Ok(axle::config::OtlpProtocol::Grpc),
        "http" | "http/protobuf" => Ok(axle::config::OtlpProtocol::Http),
        _ => {
            eprintln!("error: invalid --tracing-protocol '{raw}' (expected 'grpc' or 'http')");
            Err(2)
        }
    }
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn parse_tracing_sample_ratio_flag(raw: &str) -> Result<f64, i32> {
    match raw.trim().parse::<f64>() {
        Ok(r) if r.is_finite() && (0.0..=1.0).contains(&r) => Ok(r),
        _ => {
            eprintln!(
                "error: invalid --tracing-sample-ratio '{raw}' (expected finite number in 0.0..=1.0)"
            );
            Err(2)
        }
    }
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn validate_cli_tracing(tracing: &mut axle::config::TracingConfig) -> Result<(), i32> {
    if !tracing.sample_ratio.is_finite() || !(0.0..=1.0).contains(&tracing.sample_ratio) {
        eprintln!("error: --tracing-sample-ratio must be between 0.0 and 1.0");
        return Err(2);
    }
    if let Some(ep) = &mut tracing.otlp_endpoint {
        let trimmed = ep.trim();
        let valid_url = trimmed.parse::<http::Uri>().ok().is_some_and(|u| {
            matches!(u.scheme_str(), Some("http") | Some("https")) && u.authority().is_some()
        });
        if !valid_url {
            eprintln!(
                "error: invalid --tracing-endpoint '{}' (expected http:// or https:// URL)",
                axle::config::redact_configured_url(ep)
            );
            return Err(2);
        }
        *ep = trimmed.to_string();
    }
    if let Some(svc) = &mut tracing.service_name {
        let trimmed = svc.trim();
        if trimmed.is_empty() {
            eprintln!("error: --tracing-service-name must not be empty");
            return Err(2);
        }
        *svc = trimmed.to_string();
    }
    Ok(())
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn parse_socket_addr_cli(flag: &str, raw: &str) -> Result<SocketAddr, i32> {
    raw.parse().map_err(|_| {
        eprintln!("error: invalid {flag} socket address '{raw}'");
        2
    })
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn validate_proxy_protocol_and_cidrs(
    proxy_protocol: bool,
    trusted_proxies: &[String],
    proxy_protocol_trusted_proxies: &[String],
) -> Result<(), i32> {
    if proxy_protocol && trusted_proxies.is_empty() && proxy_protocol_trusted_proxies.is_empty() {
        eprintln!(
            "error: --proxy-protocol requires --trusted-proxies or --proxy-protocol-trusted-proxies"
        );
        return Err(2);
    }
    for cidr in trusted_proxies
        .iter()
        .chain(proxy_protocol_trusted_proxies.iter())
    {
        if cidr.parse::<ipnet::IpNet>().is_err() && cidr.parse::<std::net::IpAddr>().is_err() {
            eprintln!("error: invalid proxy CIDR/IP '{cidr}'");
            return Err(2);
        }
    }
    Ok(())
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) fn validate_log_flags(log_level: &str, log_format: &str) -> Result<(), i32> {
    if !matches!(
        log_level.to_ascii_lowercase().as_str(),
        "trace" | "debug" | "info" | "warn" | "error"
    ) {
        eprintln!(
            "error: invalid --log-level '{log_level}' (expected trace, debug, info, warn, or error)"
        );
        return Err(2);
    }
    if !matches!(log_format.to_ascii_lowercase().as_str(), "json" | "pretty") {
        eprintln!("error: invalid --log-format '{log_format}' (expected 'json' or 'pretty')");
        return Err(2);
    }
    Ok(())
}

/// Shared listener, proxy-protocol, timeout, tracing, and logging flags parsed by both
/// `axle kube` and `axle pangolin`.
#[cfg(any(feature = "k8s", feature = "pangolin"))]
pub(super) struct CommonServerFlags {
    pub listen: String,
    pub http3_advertised_port: Option<u16>,
    pub admin_listen: Option<String>,
    pub proxy_protocol: bool,
    pub trusted_proxies: Vec<String>,
    pub proxy_protocol_trusted_proxies: Vec<String>,
    pub default_timeout: Option<Duration>,
    pub connect_timeout: Option<Duration>,
    pub max_body_bytes: Option<usize>,
    pub idle_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    pub tracing: axle::config::TracingConfig,
    pub log_level: String,
    pub log_format: String,
}

#[cfg(any(feature = "k8s", feature = "pangolin"))]
impl CommonServerFlags {
    pub(super) fn new(default_listen: &str) -> Self {
        Self {
            listen: default_listen.to_string(),
            http3_advertised_port: None,
            admin_listen: None,
            proxy_protocol: false,
            trusted_proxies: Vec::new(),
            proxy_protocol_trusted_proxies: Vec::new(),
            default_timeout: None,
            connect_timeout: None,
            max_body_bytes: None,
            idle_timeout: None,
            write_timeout: None,
            tracing: axle::config::TracingConfig::default(),
            log_level: "info".to_string(),
            log_format: "json".to_string(),
        }
    }

    pub(super) fn try_parse_bool(&mut self, arg: &OsStr) -> bool {
        if arg == "--tracing-enabled" {
            self.tracing.enabled = true;
            true
        } else if arg == "--tracing-trust-incoming" {
            self.tracing.trust_incoming_trace = true;
            true
        } else if arg == "--proxy-protocol" {
            self.proxy_protocol = true;
            true
        } else {
            false
        }
    }

    pub(super) fn try_parse_kv(
        &mut self,
        flag: &str,
        next_val: &mut impl FnMut(&str) -> Result<String, i32>,
    ) -> Result<bool, i32> {
        match flag {
            "--listen" => self.listen = next_val("--listen")?,
            "--http3-advertised-port" => {
                let v = next_val("--http3-advertised-port")?;
                self.http3_advertised_port =
                    Some(parse_nonzero_port("--http3-advertised-port", &v)?);
            }
            "--admin-listen" => self.admin_listen = Some(next_val("--admin-listen")?),
            "--trusted-proxies" => {
                let v = next_val("--trusted-proxies")?;
                extend_csv(&mut self.trusted_proxies, &v);
            }
            "--proxy-protocol-trusted-proxies" => {
                let v = next_val("--proxy-protocol-trusted-proxies")?;
                extend_csv(&mut self.proxy_protocol_trusted_proxies, &v);
            }
            "--default-timeout" => {
                let v = next_val("--default-timeout")?;
                self.default_timeout = Some(parse_positive_duration("--default-timeout", &v)?);
            }
            "--connect-timeout" => {
                let v = next_val("--connect-timeout")?;
                self.connect_timeout = Some(parse_positive_duration("--connect-timeout", &v)?);
            }
            "--max-body-bytes" => {
                let v = next_val("--max-body-bytes")?;
                self.max_body_bytes = Some(parse_positive_byte_size("--max-body-bytes", &v)?);
            }
            "--idle-timeout" => {
                let v = next_val("--idle-timeout")?;
                self.idle_timeout = Some(parse_positive_duration("--idle-timeout", &v)?);
            }
            "--write-timeout" => {
                let v = next_val("--write-timeout")?;
                self.write_timeout = Some(parse_positive_duration("--write-timeout", &v)?);
            }
            "--tracing-endpoint" => {
                self.tracing.otlp_endpoint = Some(next_val("--tracing-endpoint")?);
            }
            "--tracing-protocol" => {
                let v = next_val("--tracing-protocol")?;
                self.tracing.protocol = Some(parse_tracing_protocol_flag(&v)?);
            }
            "--tracing-service-name" => {
                self.tracing.service_name = Some(next_val("--tracing-service-name")?);
            }
            "--tracing-sample-ratio" => {
                let v = next_val("--tracing-sample-ratio")?;
                self.tracing.sample_ratio = parse_tracing_sample_ratio_flag(&v)?;
            }
            "--log-level" => self.log_level = next_val("--log-level")?,
            "--log-format" => self.log_format = next_val("--log-format")?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub(super) fn validate_common(
        &mut self,
        http_listen: Option<&str>,
    ) -> Result<(SocketAddr, Option<SocketAddr>, Option<SocketAddr>), i32> {
        let parsed_listen = parse_socket_addr_cli("--listen", &self.listen)?;
        let parsed_http = match http_listen {
            Some(hl) => {
                let sa = parse_socket_addr_cli("--http-listen", hl)?;
                if sa.port() != 0 && sa == parsed_listen {
                    eprintln!("error: --http-listen must not be identical to --listen");
                    return Err(2);
                }
                Some(sa)
            }
            None => None,
        };
        let parsed_admin = match &self.admin_listen {
            Some(al) => {
                let sa = parse_socket_addr_cli("--admin-listen", al)?;
                if sa.port() != 0 && (sa == parsed_listen || parsed_http == Some(sa)) {
                    eprintln!(
                        "error: --admin-listen must not collide with --listen or --http-listen"
                    );
                    return Err(2);
                }
                Some(sa)
            }
            None => None,
        };
        validate_proxy_protocol_and_cidrs(
            self.proxy_protocol,
            &self.trusted_proxies,
            &self.proxy_protocol_trusted_proxies,
        )?;
        validate_log_flags(&self.log_level, &self.log_format)?;
        validate_cli_tracing(&mut self.tracing)?;
        Ok((parsed_listen, parsed_http, parsed_admin))
    }
}
