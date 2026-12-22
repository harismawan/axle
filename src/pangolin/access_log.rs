//! Non-blocking Traefik-compatible JSON Lines access log writer for Pangolin DMZ.
//!
//! Emits the exact JSON fields parsed by CrowdSec's `crowdsecurity/traefik-logs` acquisition
//! parser (`ClientAddr`, `ClientHost`, `ClientPort`, `DownstreamStatus`, `DownstreamContentSize`,
//! `Duration`, `OriginDuration`, `Overhead`, `RequestContentSize`, `RequestHost`, `RequestMethod`,
//! `RequestPath`, `RequestProtocol`, `RequestScheme`, `RetryAttempts`, `RouterName`, `StartUTC`,
//! `StartLocal`, `request_User-Agent`, `downstream_Content-Type`, `entryPointName`, `level`,
//! `time`) via a bounded channel drained by a dedicated OS thread so disk I/O never stalls
//! Tokio worker threads.

use super::access_log_options::{AccessLogFormat, AccessLogOptions, FieldMode};
use arc_swap::ArcSwapOption;
use http::header::{HeaderName, CONTENT_LENGTH, CONTENT_TYPE, REFERER, USER_AGENT};
use http::Version;
use serde::Serialize;
use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tracing::warn;

const LOG_CHANNEL_CAPACITY: usize = 8_192;
const DEFAULT_MAX_FILE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB (matches traefik_config.yml)
const DEFAULT_MAX_BACKUPS: usize = 3;
const EXTERNAL_ROTATE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
const REOPEN_RETRY_BACKOFF: Duration = Duration::from_secs(2);

#[derive(Serialize)]
struct TraefikAccessLogEntry<'a> {
    #[serde(rename = "ClientAddr")]
    client_addr: String,
    #[serde(rename = "ClientHost")]
    client_host: String,
    #[serde(rename = "ClientPort")]
    client_port: String,
    #[serde(rename = "ClientUsername")]
    client_username: &'static str,
    #[serde(rename = "DownstreamContentSize")]
    downstream_content_size: u64,
    #[serde(rename = "DownstreamStatus")]
    downstream_status: u16,
    #[serde(rename = "Duration")]
    duration_ns: u64,
    #[serde(rename = "OriginDuration")]
    origin_duration_ns: u64,
    #[serde(rename = "OriginStatus")]
    origin_status: u16,
    #[serde(rename = "Overhead")]
    overhead_ns: u64,
    #[serde(rename = "RequestAddr")]
    request_addr: &'a str,
    #[serde(rename = "RequestContentSize")]
    request_content_size: u64,
    #[serde(rename = "RequestHost")]
    request_host: &'a str,
    #[serde(rename = "RequestMethod")]
    request_method: &'a str,
    #[serde(rename = "RequestPath")]
    request_path: &'a str,
    #[serde(rename = "RequestPort")]
    request_port: &'static str,
    #[serde(rename = "RequestProtocol")]
    request_protocol: &'static str,
    #[serde(rename = "RequestScheme")]
    request_scheme: &'static str,
    #[serde(rename = "RetryAttempts")]
    retry_attempts: u32,
    #[serde(rename = "RouterName")]
    router_name: &'a str,
    #[serde(rename = "StartLocal")]
    start_local: &'a str,
    #[serde(rename = "StartUTC")]
    start_utc: &'a str,
    #[serde(
        rename = "downstream_Content-Type",
        skip_serializing_if = "Option::is_none"
    )]
    downstream_content_type: Option<&'a str>,
    #[serde(rename = "entryPointName")]
    entry_point_name: &'a str,
    level: &'static str,
    msg: &'static str,
    #[serde(rename = "request_User-Agent", skip_serializing_if = "Option::is_none")]
    request_user_agent: Option<&'a str>,
    time: &'a str,
}

#[derive(Serialize)]
struct TraefikL4AccessLogEntry<'a> {
    level: &'static str,
    msg: String,
    time: &'a str,
    protocol: &'static str,
    source_ip: String,
    source_port: u16,
    destination_ip: String,
    destination_port: u16,
    router_name: &'a str,
    entrypoint: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    sni: Option<&'a str>,
    #[serde(rename = "ClientAddr")]
    client_addr: String,
    #[serde(rename = "ClientHost")]
    client_host: String,
    #[serde(rename = "ClientPort")]
    client_port: String,
    #[serde(rename = "RouterName")]
    traefik_router_name: &'a str,
    #[serde(rename = "entryPointName")]
    entry_point_name: &'a str,
}

/// Handle to the Traefik-format JSON access log writer backed by a dedicated OS thread.
pub struct PangolinAccessLog {
    tx: ArcSwapOption<mpsc::Sender<String>>,
    writer_handle: parking_lot::Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped: Arc<AtomicU64>,
    http_entrypoint: String,
    https_entrypoint: String,
    options: AccessLogOptions,
    request_count: AtomicU64,
}

/// Borrowed per-request data for `PangolinAccessLog::record`.
#[derive(Clone, Copy)]
pub struct AccessLogRecord<'a> {
    pub peer_addr: SocketAddr,
    pub client_ip: std::net::IpAddr,
    pub is_tls: bool,
    pub parts: &'a http::request::Parts,
    pub status: u16,
    pub resp_headers: &'a http::HeaderMap,
    pub duration_ns: u64,
    pub router_name: Option<&'a str>,
    pub retry_attempts: u32,
}

impl PangolinAccessLog {
    /// Open (or create) `path` and spawn the dedicated background OS writer thread.
    pub fn spawn(
        path: PathBuf,
        http_entrypoint: String,
        https_entrypoint: String,
    ) -> io::Result<Arc<Self>> {
        Self::spawn_with_options(
            path,
            http_entrypoint,
            https_entrypoint,
            AccessLogOptions::default(),
        )
    }

    pub fn spawn_with_options(
        path: PathBuf,
        http_entrypoint: String,
        https_entrypoint: String,
        options: AccessLogOptions,
    ) -> io::Result<Arc<Self>> {
        Self::spawn_inner(
            path,
            http_entrypoint,
            https_entrypoint,
            DEFAULT_MAX_FILE_BYTES,
            DEFAULT_MAX_BACKUPS,
            options,
        )
    }

    pub fn spawn_with_rotation(
        path: PathBuf,
        http_entrypoint: String,
        https_entrypoint: String,
        max_bytes: u64,
        max_backups: usize,
    ) -> io::Result<Arc<Self>> {
        Self::spawn_inner(
            path,
            http_entrypoint,
            https_entrypoint,
            max_bytes,
            max_backups,
            AccessLogOptions::default(),
        )
    }

    fn spawn_inner(
        path: PathBuf,
        http_entrypoint: String,
        https_entrypoint: String,
        max_bytes: u64,
        max_backups: usize,
        options: AccessLogOptions,
    ) -> io::Result<Arc<Self>> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // Validate writability eagerly at startup so misconfigured paths fail fast.
        // Restrict file mode to `0640` on Unix so access logs are not world-readable.
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o640);
        }
        let file = opts.open(&path)?;
        let initial_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let dropped = Arc::new(AtomicU64::new(0));
        let writer_dropped = Arc::clone(&dropped);

        let (tx, rx) = mpsc::channel::<String>(LOG_CHANNEL_CAPACITY);
        let handle = std::thread::Builder::new()
            .name("axle-access-log".to_string())
            .spawn(move || {
                writer_thread(
                    path,
                    file,
                    initial_len,
                    max_bytes,
                    max_backups,
                    rx,
                    writer_dropped,
                );
            })?;

        Ok(Arc::new(Self {
            tx: ArcSwapOption::from(Some(Arc::new(tx))),
            writer_handle: parking_lot::Mutex::new(Some(handle)),
            dropped,
            http_entrypoint,
            https_entrypoint,
            options,
            request_count: AtomicU64::new(0),
        }))
    }

    /// Close the log channel and join the dedicated writer thread so all queued lines flush cleanly.
    /// Call from a blocking context (e.g. `spawn_blocking`) during graceful shutdown.
    pub fn flush_and_shutdown(&self) {
        self.tx.store(None);
        if let Some(handle) = self.writer_handle.lock().take() {
            let _ = handle.join();
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn dropped_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped)
    }

    /// Format and enqueue a Traefik-compatible JSON log line without blocking the caller.
    pub fn record(&self, rec: AccessLogRecord<'_>) {
        let AccessLogRecord {
            peer_addr,
            client_ip,
            is_tls,
            parts,
            status,
            resp_headers,
            duration_ns,
            router_name,
            retry_attempts,
        } = rec;
        let request_count = self.request_count.fetch_add(1, Ordering::Relaxed) + 1;
        if !self.options.keeps(status, duration_ns, retry_attempts) {
            return;
        }
        let host = parts
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| parts.uri.authority().map(|a| a.as_str()))
            .unwrap_or("-");
        let host_no_port = truncate_log_field(
            if host.starts_with('[') {
                host.find(']').map(|i| &host[..=i]).unwrap_or(host)
            } else {
                host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
            },
            256,
        );
        // Sanitize sensitive auth query tokens (e.g. Badger `p_session_request`, `token`,
        // `access_token`) and cap logged path length so tokens never leak to disk and oversized
        // URLs cannot flood log rotation buffers.
        let sanitized_path = sanitize_log_path_and_query(parts.uri.path(), parts.uri.query());
        let req_path = sanitized_path.as_str();
        let proto = match parts.version {
            Version::HTTP_10 => "HTTP/1.0",
            Version::HTTP_11 => "HTTP/1.1",
            Version::HTTP_2 => "HTTP/2.0",
            Version::HTTP_3 => "HTTP/3.0",
            _ => "HTTP/1.1",
        };

        let end_time = SystemTime::now();
        let start_time = end_time
            .checked_sub(Duration::from_nanos(duration_ns))
            .unwrap_or(end_time);
        let start_ts = format_rfc3339_utc_nanos(start_time);
        let end_ts = format_rfc3339_utc_nanos(end_time);

        let canonical_client = client_ip.to_canonical();
        let canonical_peer = peer_addr.ip().to_canonical();
        let (client_addr, client_port) = if canonical_client == canonical_peer {
            let port = peer_addr.port();
            // Use SocketAddr formatting so IPv6 addresses are properly bracketed (`[ip]:port`).
            (
                SocketAddr::new(canonical_client, port).to_string(),
                port.to_string(),
            )
        } else {
            // Do not combine a forwarded client IP with the proxy peer's TCP port.
            (canonical_client.to_string(), "-".to_string())
        };

        let request_content_size = parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let downstream_content_size = resp_headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);

        let user_agent = parts.headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
        let user_agent = user_agent.map(|s| redact_header_value(&USER_AGENT, s));

        let entry = TraefikAccessLogEntry {
            client_addr,
            client_host: canonical_client.to_string(),
            client_port,
            client_username: "-",
            downstream_content_size,
            downstream_status: status,
            duration_ns,
            origin_duration_ns: duration_ns,
            origin_status: status,
            overhead_ns: 0,
            request_addr: truncate_log_field(host, 256),
            request_content_size,
            request_host: host_no_port,
            request_method: parts.method.as_str(),
            request_path: req_path,
            request_port: "-",
            request_protocol: proto,
            request_scheme: if is_tls { "https" } else { "http" },
            retry_attempts,
            router_name: router_name.unwrap_or(""),
            start_local: &start_ts,
            start_utc: &start_ts,
            downstream_content_type: resp_headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|s| truncate_log_field(s, 256)),
            entry_point_name: if is_tls {
                &self.https_entrypoint
            } else {
                &self.http_entrypoint
            },
            level: "info",
            msg: "",
            request_user_agent: user_agent.as_deref().map(|s| truncate_log_field(s, 512)),
            time: &end_ts,
        };

        let common = self.options.format == AccessLogFormat::Common;
        if !common && !self.options.customizes_fields() {
            if let Ok(line) = serde_json::to_string(&entry) {
                self.enqueue(line);
            }
            return;
        }
        let Ok(serde_json::Value::Object(mut map)) = serde_json::to_value(&entry) else {
            return;
        };
        if common {
            if let Some(referer) = parts.headers.get(REFERER).and_then(|v| v.to_str().ok()) {
                let safe = redact_url_secrets(referer);
                map.insert(
                    "request_Referer".into(),
                    truncate_log_field(&safe, 512).into(),
                );
            }
        }
        if self.options.customizes_fields() {
            self.options
                .customize(&mut map, &parts.headers, resp_headers);
        }
        let line = if common {
            Some(format_common_line(&map, &start_ts, request_count))
        } else {
            serde_json::to_string(&map).ok()
        };
        if let Some(line) = line {
            self.enqueue(line);
        }
    }

    fn enqueue(&self, mut line: String) {
        line.push('\n');
        let sent = self
            .tx
            .load()
            .as_deref()
            .is_some_and(|tx| tx.try_send(line).is_ok());
        if !sent {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Format and enqueue a non-blocking structured L4 TCP/UDP access log line without blocking
    /// L4 hot paths. Emits standard CrowdSec-parseable `msg` alongside structured fields.
    pub fn record_l4(
        &self,
        protocol: &'static str,
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        router_name: Option<&str>,
        entrypoint: Option<&str>,
        sni: Option<&str>,
    ) {
        let canonical_src_ip = src_addr.ip().to_canonical();
        let canonical_src = SocketAddr::new(canonical_src_ip, src_addr.port());
        let canonical_dst_ip = dst_addr.ip().to_canonical();
        let canonical_dst = SocketAddr::new(canonical_dst_ip, dst_addr.port());

        let msg = if protocol == "udp" {
            format!("Handling UDP session from {canonical_src} to {canonical_dst}")
        } else {
            format!("Handling TCP connection from {canonical_src} to {canonical_dst}")
        };
        let ts = format_rfc3339_utc_nanos(SystemTime::now());
        let router_str = router_name
            .map(|s| truncate_log_field(s, 256))
            .unwrap_or("");
        let ep_str = entrypoint.map(|s| truncate_log_field(s, 128)).unwrap_or("");
        let sni_str = sni
            .filter(|s| !s.is_empty())
            .map(|s| truncate_log_field(s, 256));

        let entry = TraefikL4AccessLogEntry {
            level: "info",
            msg,
            time: &ts,
            protocol,
            source_ip: canonical_src_ip.to_string(),
            source_port: src_addr.port(),
            destination_ip: canonical_dst_ip.to_string(),
            destination_port: dst_addr.port(),
            router_name: router_str,
            entrypoint: ep_str,
            sni: sni_str,
            client_addr: canonical_src.to_string(),
            client_host: canonical_src_ip.to_string(),
            client_port: src_addr.port().to_string(),
            traefik_router_name: router_str,
            entry_point_name: ep_str,
        };

        let common = self.options.format == AccessLogFormat::Common;
        if !common && !self.options.customizes_fields() {
            if let Ok(line) = serde_json::to_string(&entry) {
                self.enqueue(line);
            }
            return;
        }
        let Ok(serde_json::Value::Object(mut map)) = serde_json::to_value(&entry) else {
            return;
        };
        let hides_client = ["ClientAddr", "ClientHost"]
            .iter()
            .any(|f| self.options.field_mode(f) != FieldMode::Keep);
        if hides_client {
            // These repeat the client address outside the Traefik field names.
            map.remove("source_ip");
            map.remove("source_port");
            let kind = if protocol == "udp" {
                "UDP session"
            } else {
                "TCP connection"
            };
            map.insert("msg".into(), format!("Handling {kind}").into());
        }
        let empty = http::HeaderMap::new();
        self.options.customize(&mut map, &empty, &empty);
        let line = if common {
            let request_count = self.request_count.fetch_add(1, Ordering::Relaxed) + 1;
            map.insert("RequestMethod".into(), protocol.to_ascii_uppercase().into());
            map.insert("RequestPath".into(), canonical_dst.to_string().into());
            Some(format_common_line(&map, &ts, request_count))
        } else {
            serde_json::to_string(&map).ok()
        };
        if let Some(line) = line {
            self.enqueue(line);
        }
    }
}

/// Render Traefik's extended Common Log Format line from (possibly customized) log fields,
/// escaping quotes and control bytes so client-supplied fields cannot forge log entries.
fn format_common_line(
    fields: &serde_json::Map<String, serde_json::Value>,
    start_utc: &str,
    request_count: u64,
) -> String {
    let field = |name: &str| match fields.get(name) {
        Some(serde_json::Value::String(s)) if !s.is_empty() => s.escape_default().to_string(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => "-".to_string(),
    };
    let millis = fields
        .get("Duration")
        .and_then(serde_json::Value::as_u64)
        .map_or(0, |ns| ns / 1_000_000);
    format!(
        "{} - {} [{}] \"{} {} {}\" {} {} \"{}\" \"{}\" {} \"{}\" \"-\" {}ms",
        field("ClientHost"),
        field("ClientUsername"),
        common_log_timestamp(start_utc),
        field("RequestMethod"),
        field("RequestPath"),
        field("RequestProtocol"),
        field("DownstreamStatus"),
        field("DownstreamContentSize"),
        field("request_Referer"),
        field("request_User-Agent"),
        request_count,
        field("RouterName"),
        millis,
    )
}

/// `2026-01-02T03:04:05.6Z` -> `02/Jan/2026:03:04:05 +0000`.
fn common_log_timestamp(rfc3339_utc: &str) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let field = |r: std::ops::Range<usize>| rfc3339_utc.get(r).unwrap_or("00");
    let month = field(5..7)
        .parse::<usize>()
        .ok()
        .and_then(|m| MONTHS.get(m.wrapping_sub(1)))
        .unwrap_or(&"Jan");
    format!(
        "{}/{month}/{}:{} +0000",
        field(8..10),
        field(0..4),
        field(11..19)
    )
}

pub(super) fn truncate_log_field(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[inline]
pub(crate) fn is_sensitive_query_param(key: &str) -> bool {
    if key.eq_ignore_ascii_case("p_session_request")
        || key.eq_ignore_ascii_case("p_token")
        || key.eq_ignore_ascii_case("access_token")
        || key.eq_ignore_ascii_case("refresh_token")
        || key.eq_ignore_ascii_case("id_token")
        || key.eq_ignore_ascii_case("client_secret")
        || key.eq_ignore_ascii_case("code")
        || key.eq_ignore_ascii_case("jwt")
        || key.eq_ignore_ascii_case("session_id")
        || key.eq_ignore_ascii_case("auth")
        || key.eq_ignore_ascii_case("token")
        || key.eq_ignore_ascii_case("api_key")
        || key.eq_ignore_ascii_case("apikey")
        || key.eq_ignore_ascii_case("secret")
        || key.eq_ignore_ascii_case("password")
        || key.eq_ignore_ascii_case("passwd")
        || key.eq_ignore_ascii_case("x-amz-security-token")
        || key.eq_ignore_ascii_case("x-amz-credential")
        || key.eq_ignore_ascii_case("x-amz-signature")
        || key.eq_ignore_ascii_case("sig")
        || key.eq_ignore_ascii_case("signature")
    {
        return true;
    }
    let bytes = key.as_bytes();
    let ends_with_ci = |suffix: &[u8]| {
        bytes.len() > suffix.len()
            && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    };
    ends_with_ci(b"_token")
        || ends_with_ci(b"-token")
        || ends_with_ci(b"_secret")
        || ends_with_ci(b"-secret")
        || ends_with_ci(b"_key")
        || ends_with_ci(b"-key")
        || ends_with_ci(b"_password")
        || ends_with_ci(b"-password")
}

/// Redact sensitive query parameters (`?api_key=...`) in an arbitrary URL/path string.
fn redact_query_params(raw: &str) -> Cow<'_, str> {
    let Some((before_q, rest)) = raw.split_once('?') else {
        return Cow::Borrowed(raw);
    };
    let (query, frag) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let mut changed = false;
    let mut rebuilt = String::new();
    for (idx, part) in query.split('&').enumerate() {
        let (k, has_val) = match part.split_once('=') {
            Some((k, _)) => (k, true),
            None => (part, false),
        };
        let decoded_k = decode_query_key_for_redaction(k);
        if has_val && is_sensitive_query_param(decoded_k.as_ref()) {
            if !changed {
                rebuilt.reserve(raw.len() + 16);
                rebuilt.push_str(before_q);
                rebuilt.push('?');
                for (prev_idx, prev_part) in query.split('&').take(idx).enumerate() {
                    if prev_idx > 0 {
                        rebuilt.push('&');
                    }
                    rebuilt.push_str(prev_part);
                }
                changed = true;
            }
            if idx > 0 {
                rebuilt.push('&');
            }
            rebuilt.push_str(k);
            rebuilt.push_str("=[REDACTED]");
        } else if changed {
            if idx > 0 {
                rebuilt.push('&');
            }
            rebuilt.push_str(part);
        }
    }
    if !changed {
        return Cow::Borrowed(raw);
    }
    if let Some(f) = frag {
        rebuilt.push('#');
        rebuilt.push_str(f);
    }
    Cow::Owned(rebuilt)
}

/// Redact both URL userinfo (`user:pass@`) and sensitive query parameters (`?api_key=...`) in
/// arbitrary URL strings (shared by `access_log` and `traefik_api`).
///
/// Redacts query parameters BEFORE `redact_url_userinfo` so an `@` inside an earlier query value
/// (e.g. `?email=alice@example.com&api_key=s3cr3t`) cannot strip `?` and leak trailing secrets;
/// if `redact_url_userinfo` modifies the URL (e.g. `?` inside userinfo `user:p?ss@host/p?token=x`),
/// runs query redaction once more on the redacted URL.
pub(crate) fn redact_url_secrets(raw: &str) -> Cow<'_, str> {
    let q_first = redact_query_params(raw);
    match crate::config::redact_url_userinfo(q_first.as_ref()) {
        Cow::Borrowed(_) => q_first,
        Cow::Owned(userinfo_redacted) => {
            Cow::Owned(redact_query_params(&userinfo_redacted).into_owned())
        }
    }
}

/// Longest `User-Agent` whose text is kept around redacted URLs; only 512 bytes are logged anyway.
const MAX_FREE_TEXT_BYTES: usize = 2048;

/// Redact a header value for the access log. Any header may hold a URL or credentials in a form
/// that cannot be told from text, so all are handled as one URL. Only in a `User-Agent`, which
/// commonly names a URL and an e-mail address, the text around them stays readable.
pub(crate) fn redact_header_value<'a>(name: &HeaderName, value: &'a str) -> Cow<'a, str> {
    if *name != USER_AGENT || value.len() > MAX_FREE_TEXT_BYTES {
        return redact_url_secrets(value);
    }
    if !value.bytes().any(|b| matches!(b, b'@' | b'?')) {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len());
    for piece in value.split_inclusive(char::is_whitespace) {
        let text = piece.trim_end();
        out.push_str(&if has_url_credentials(text) {
            redact_url_secrets(text)
        } else {
            redact_query_params(text)
        });
        out.push_str(&piece[text.len()..]);
    }
    Cow::Owned(out)
}

/// Whether an `@` in `text`, which has no spaces, can belong to credentials, and not to an e-mail
/// address after the path of a URL as in `+http://host:80/bot;me@host`. Credentials in an invalid
/// URL can look just like that, for example `http://u:12/3@host`, and are not recognized. The input
/// comes from clients, so this has to stay linear.
fn has_url_credentials(text: &str) -> bool {
    let is_scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
    let Some((before_at, _)) = text.rsplit_once('@') else {
        return false;
    };
    let before_scheme = |rest: &str| rest.trim_start_matches(is_scheme).starts_with("://");
    if text.split('@').skip(1).any(before_scheme) {
        return true;
    }
    let Some((_, url)) = before_at.split_once("://") else {
        return before_at.contains(':');
    };
    let Some(path_start) = url.find(['/', '?', '#']) else {
        return true;
    };
    let (authority, path) = url.split_at(path_start);
    let is_port = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    path.contains(':')
        || authority
            .split_once(':')
            .is_some_and(|(_, port)| !is_port(port))
}

fn decode_query_key_for_redaction(raw: &str) -> Cow<'_, str> {
    if !raw.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        return Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn sanitize_log_path_and_query(path: &str, query: Option<&str>) -> String {
    const MAX_LOG_PATH_BYTES: usize = 2048;
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return truncate_log_field(path, MAX_LOG_PATH_BYTES).to_string();
    };
    let mut out = String::with_capacity((path.len() + q.len() + 1).min(MAX_LOG_PATH_BYTES));
    out.push_str(truncate_log_field(path, MAX_LOG_PATH_BYTES));
    if out.len() >= MAX_LOG_PATH_BYTES {
        return out;
    }
    out.push('?');
    for (idx, part) in q.split('&').enumerate() {
        if out.len() >= MAX_LOG_PATH_BYTES {
            break;
        }
        if idx > 0 {
            out.push('&');
        }
        let (k, has_val) = match part.split_once('=') {
            Some((k, _)) => (k, true),
            None => (part, false),
        };
        let remaining = MAX_LOG_PATH_BYTES.saturating_sub(out.len());
        let decoded_k = decode_query_key_for_redaction(k);
        if has_val && is_sensitive_query_param(decoded_k.as_ref()) {
            let redacted = format!("{k}=[REDACTED]");
            out.push_str(truncate_log_field(&redacted, remaining));
        } else {
            out.push_str(truncate_log_field(part, remaining));
        }
    }
    out
}

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

struct ActiveLogFile {
    writer: BufWriter<File>,
    current_len: u64,
    identity: Option<(u64, u64)>,
}

impl ActiveLogFile {
    fn from_file(file: File, initial_len: u64) -> Self {
        let identity = file.metadata().ok().map(|m| file_identity(&m));
        Self {
            writer: BufWriter::with_capacity(64 * 1024, file),
            current_len: initial_len,
            identity,
        }
    }

    fn open(path: &Path) -> io::Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o640);
        }
        let file = opts.open(path)?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self::from_file(file, len))
    }

    /// Detect external logrotate (rename/unlink + recreate) on Unix by comparing `(dev, ino)`.
    #[cfg(unix)]
    fn path_replaced(&self, path: &Path) -> bool {
        let Some(open_id) = self.identity else {
            return false;
        };
        match fs::metadata(path) {
            Ok(meta) => file_identity(&meta) != open_id,
            Err(_) => true,
        }
    }

    #[cfg(not(unix))]
    fn path_replaced(&self, _path: &Path) -> bool {
        false
    }
}

fn writer_thread(
    path: PathBuf,
    initial_file: File,
    initial_len: u64,
    max_bytes: u64,
    max_backups: usize,
    mut rx: mpsc::Receiver<String>,
    dropped: Arc<AtomicU64>,
) {
    let mut active: Option<ActiveLogFile> =
        Some(ActiveLogFile::from_file(initial_file, initial_len));
    let mut last_stat_check = Instant::now();
    let mut next_reopen_at: Option<Instant> = None;

    while let Some(first) = rx.blocking_recv() {
        let mut batch = vec![first];
        while let Ok(next) = rx.try_recv() {
            batch.push(next);
            if batch.len() >= 256 {
                break;
            }
        }

        // Check for external logrotate (move + create) periodically so writes follow the new file.
        if let Some(ref cur) = active {
            if last_stat_check.elapsed() >= EXTERNAL_ROTATE_CHECK_INTERVAL {
                last_stat_check = Instant::now();
                if cur.path_replaced(&path) {
                    if let Some(mut old) = active.take() {
                        let _ = old.writer.flush();
                    }
                    match ActiveLogFile::open(&path) {
                        Ok(reopened) => {
                            active = Some(reopened);
                            next_reopen_at = None;
                        }
                        Err(e) => {
                            warn!(
                                path = %path.display(),
                                error = %e,
                                "failed to reopen Pangolin access log after external rotation; will retry"
                            );
                            next_reopen_at = Some(Instant::now() + REOPEN_RETRY_BACKOFF);
                        }
                    }
                }
            }
        }

        // Recover gracefully if a previous reopen failed instead of terminating the writer forever.
        if active.is_none() && next_reopen_at.is_none_or(|t| Instant::now() >= t) {
            match ActiveLogFile::open(&path) {
                Ok(reopened) => {
                    active = Some(reopened);
                    next_reopen_at = None;
                }
                Err(e) => {
                    warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to reopen Pangolin access log; dropping batch and retrying later"
                    );
                    next_reopen_at = Some(Instant::now() + REOPEN_RETRY_BACKOFF);
                }
            }
        }

        let Some(ref mut cur) = active else {
            dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
            continue;
        };

        let mut write_failed = false;
        let total_lines = batch.len();
        let mut written_lines = 0usize;
        for line in batch {
            if let Err(e) = cur.writer.write_all(line.as_bytes()) {
                warn!(path = %path.display(), error = %e, "failed to write Pangolin access log line");
                write_failed = true;
                break;
            }
            cur.current_len = cur.current_len.saturating_add(line.len() as u64);
            written_lines += 1;
        }
        if write_failed {
            let lost = if cur.writer.buffer().is_empty() {
                total_lines - written_lines
            } else {
                total_lines
            };
            dropped.fetch_add(lost as u64, Ordering::Relaxed);
            active = None;
            next_reopen_at = Some(Instant::now() + REOPEN_RETRY_BACKOFF);
            continue;
        }
        if let Err(e) = cur.writer.flush() {
            warn!(
                path = %path.display(),
                error = %e,
                dropped = written_lines,
                "failed to flush Pangolin access log batch; will reopen after backoff"
            );
            dropped.fetch_add(written_lines as u64, Ordering::Relaxed);
            active = None;
            next_reopen_at = Some(Instant::now() + REOPEN_RETRY_BACKOFF);
            continue;
        }

        if max_bytes > 0 && cur.current_len >= max_bytes {
            active = None;
            if let Err(e) = rotate_log_file(&path, max_backups) {
                warn!(path = %path.display(), error = %e, "failed to rotate Pangolin access log");
            }
            match ActiveLogFile::open(&path) {
                Ok(reopened) => {
                    active = Some(reopened);
                    next_reopen_at = None;
                }
                Err(e) => {
                    warn!(
                        path = %path.display(),
                        error = %e,
                        "failed to reopen Pangolin access log after rotation; will retry"
                    );
                    next_reopen_at = Some(Instant::now() + REOPEN_RETRY_BACKOFF);
                }
            }
        }
    }

    if let Some(mut cur) = active {
        if let Err(e) = cur.writer.flush() {
            warn!(
                path = %path.display(),
                error = %e,
                "failed to flush Pangolin access log on shutdown"
            );
        }
    }
}

fn rotate_log_file(path: &Path, max_backups: usize) -> io::Result<()> {
    if max_backups == 0 {
        let _ = OpenOptions::new().write(true).truncate(true).open(path)?;
        return Ok(());
    }
    let base = path.as_os_str().to_string_lossy();
    for i in (1..max_backups).rev() {
        let src = format!("{base}.{i}");
        let dst = format!("{base}.{}", i + 1);
        if Path::new(&src).exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    let first_backup = format!("{base}.1");
    fs::rename(path, &first_backup)?;
    Ok(())
}

/// Zero-dependency RFC 3339 UTC timestamp with nanosecond precision
/// (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`) using Howard Hinnant's civil-from-days algorithm.
pub(crate) fn format_rfc3339_utc_nanos(ts: SystemTime) -> String {
    let dur = ts.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (year, m, d, hour, min, sec) = crate::util::unix_to_utc_ymdhms(dur.as_secs());
    let nanos = dur.subsec_nanos();
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{nanos:09}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agents_are_redacted_without_any_options() {
        for format in [AccessLogFormat::Json, AccessLogFormat::Common] {
            let dir =
                std::env::temp_dir().join(format!("axle_ua_{format:?}_{}", std::process::id()));
            let path = dir.join("access.log");
            let log = PangolinAccessLog::spawn_with_options(
                path.clone(),
                "web".into(),
                "websecure".into(),
                AccessLogOptions {
                    format,
                    ..Default::default()
                },
            )
            .unwrap();
            let long = format!("{}http://u:SECRET@h/", "x".repeat(500));
            for (agent, shown) in [
                ("Mozilla/5.0 (X11; Linux)", "Mozilla/5.0 (X11; Linux)"),
                (
                    "Bot (+http://u:SECRET@h/a?token=SECRET; me@h)",
                    "Bot (+http://[REDACTED]@h/a?token=[REDACTED] me@h)",
                ),
                // Redacted before it is cut off at 512 bytes.
                (&long, "http://[REDA"),
            ] {
                let request = http::Request::builder()
                    .uri("/")
                    .header("user-agent", agent);
                let (parts, _) = request.body(()).unwrap().into_parts();
                log.record(AccessLogRecord {
                    peer_addr: "10.0.0.9:1234".parse().unwrap(),
                    client_ip: "10.0.0.9".parse().unwrap(),
                    is_tls: false,
                    parts: &parts,
                    status: 200,
                    resp_headers: &http::HeaderMap::new(),
                    duration_ns: 1,
                    router_name: None,
                    retry_attempts: 0,
                });
                let is_borrowed =
                    matches!(redact_header_value(&USER_AGENT, agent), Cow::Borrowed(_));
                assert_eq!(is_borrowed, agent == shown);
            }
            log.flush_and_shutdown();
            let text = fs::read_to_string(&path).unwrap();
            assert!(text.contains("Mozilla/5.0 (X11; Linux)\""), "{text}");
            assert!(text.contains("http://[REDACTED]@h/a?token="), "{text}");
            assert!(text.contains("xhttp://[REDA\""), "{text}");
            assert!(!text.contains("SECRET"), "{text}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn common_format_escapes_client_controlled_fields() {
        assert_eq!(
            common_log_timestamp("2026-01-02T03:04:05.123456789Z"),
            "02/Jan/2026:03:04:05 +0000"
        );
        let dir = std::env::temp_dir().join(format!("axle_clf_{}", std::process::id()));
        let path = dir.join("access.log");
        let log = PangolinAccessLog::spawn_with_options(
            path.clone(),
            "web".into(),
            "websecure".into(),
            AccessLogOptions {
                format: AccessLogFormat::Common,
                status_ranges: vec![(400, 499)],
                ..Default::default()
            },
        )
        .unwrap();
        let (parts, _) = http::Request::builder()
            .uri("/a?token=hunter2")
            .header("host", "a.example.com")
            .header("user-agent", "evil\" 200 \"x")
            .body(())
            .unwrap()
            .into_parts();
        let resp_headers = http::HeaderMap::new();
        for status in [200, 404] {
            log.record(AccessLogRecord {
                peer_addr: "10.0.0.9:1234".parse().unwrap(),
                client_ip: "10.0.0.9".parse().unwrap(),
                is_tls: false,
                parts: &parts,
                status,
                resp_headers: &resp_headers,
                duration_ns: 7_000_000,
                router_name: Some("r@http"),
                retry_attempts: 0,
            });
        }
        log.flush_and_shutdown();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(
            text.lines().count(),
            1,
            "status filter drops the 200: {text}"
        );
        assert!(text.starts_with("10.0.0.9 - - ["));
        assert!(
            text.contains(" 404 0 \"-\" \"evil\\\" 200 \\\"x\" 2 \"r@http\" \"-\" 7ms"),
            "{text}"
        );
        assert!(!text.contains("hunter2"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn common_format_and_l4_lines_honor_field_modes() {
        let dir = std::env::temp_dir().join(format!("axle_clf_modes_{}", std::process::id()));
        let (parts, _) = http::Request::builder()
            .uri("/a")
            .header("host", "a.example.com")
            .header("referer", "https://ref.example.com/")
            .header("user-agent", "curl")
            .body(())
            .unwrap()
            .into_parts();
        for format in [AccessLogFormat::Common, AccessLogFormat::Json] {
            let path = dir.join(format!("{format:?}.log"));
            let log = PangolinAccessLog::spawn_with_options(
                path.clone(),
                "web".into(),
                "websecure".into(),
                AccessLogOptions {
                    format,
                    fields: [
                        ("ClientHost".to_string(), FieldMode::Redact),
                        ("ClientAddr".to_string(), FieldMode::Drop),
                    ]
                    .into(),
                    headers_default: Some(FieldMode::Drop),
                    ..Default::default()
                },
            )
            .unwrap();
            let peer: SocketAddr = "10.0.0.9:1234".parse().unwrap();
            log.record(AccessLogRecord {
                peer_addr: peer,
                client_ip: peer.ip(),
                is_tls: false,
                parts: &parts,
                status: 200,
                resp_headers: &http::HeaderMap::new(),
                duration_ns: 0,
                router_name: None,
                retry_attempts: 0,
            });
            log.record_l4(
                "tcp",
                peer,
                "10.1.1.1:5432".parse().unwrap(),
                Some("db"),
                None,
                None,
            );
            log.flush_and_shutdown();
            let text = fs::read_to_string(&path).unwrap();
            assert_eq!(text.lines().count(), 2, "{text}");
            for hidden in ["10.0.0.9", "ref.example.com", "curl"] {
                assert!(!text.contains(hidden), "{hidden} leaked: {text}");
            }
            let json_lines = text.lines().filter(|l| l.starts_with('{')).count();
            assert_eq!(
                json_lines,
                if format == AccessLogFormat::Json {
                    2
                } else {
                    0
                }
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rfc3339_utc_format_is_valid() {
        let ts = format_rfc3339_utc_nanos(SystemTime::now());
        assert_eq!(ts.len(), 30);
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[7..8], "-");
        assert_eq!(&ts[10..11], "T");
        assert_eq!(&ts[13..14], ":");
        assert_eq!(&ts[16..17], ":");
        assert_eq!(&ts[19..20], ".");
    }

    #[test]
    fn ipv6_client_addr_is_bracketed_end_to_end() {
        let dir = std::env::temp_dir().join(format!(
            "axle-access-log-ipv6-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let log_path = dir.join("access.log");
        let logger =
            PangolinAccessLog::spawn(log_path.clone(), "web".into(), "websecure".into()).unwrap();
        let peer: SocketAddr = "[2001:db8::1]:54321".parse().unwrap();
        let req = http::Request::builder()
            .method("GET")
            .uri("/v6-check")
            .header("host", "v6.example.com")
            .body(())
            .unwrap();
        let (parts, ()) = req.into_parts();
        let resp_headers = http::HeaderMap::new();
        logger.record(AccessLogRecord {
            peer_addr: peer,
            client_ip: peer.ip(),
            is_tls: true,
            parts: &parts,
            status: 200,
            resp_headers: &resp_headers,
            duration_ns: 1_000,
            router_name: Some("v6-router@http"),
            retry_attempts: 0,
        });
        logger.flush_and_shutdown();
        assert_eq!(logger.dropped_counter().load(Ordering::Relaxed), 0);

        let content = fs::read_to_string(&log_path).unwrap();
        let v: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(v["ClientAddr"], "[2001:db8::1]:54321");
        assert_eq!(v["ClientHost"], "2001:db8::1");
        assert_eq!(v["ClientPort"], "54321");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_agents_keep_their_text_and_hide_url_credentials() {
        for unchanged in [
            "sqlmap/1.7#stable (https://sqlmap.org)",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Bot/1.0 (+https://bot.example/info; bot@bot.example)",
            "Bot/1.0 (+https://bot.example:8443/info;bot@bot.example)",
            "Bot (me@bot.example,http://bot.example)",
        ] {
            assert_eq!(redact_header_value(&USER_AGENT, unchanged), unchanged);
        }
        for (value, expected) in [
            (
                "Bot (+http://u:SECRET@bot.example/a; bot@bot.example)",
                "Bot (+http://[REDACTED]@bot.example/a; bot@bot.example)",
            ),
            (
                "Bot u:SECRET@http://bot.example/me@bot.example x",
                "Bot [REDACTED]://[REDACTED]@bot.example x",
            ),
            (
                "Bot http://bot.example/,http://SECRET@bot.example x",
                "Bot http://[REDACTED]@bot.example x",
            ),
            (
                "Bot http://bot.example/?token=SECRET x",
                "Bot http://bot.example/?token=[REDACTED] x",
            ),
            ("Bot u:SECRET@proxy:3128 x", "Bot [REDACTED]@proxy:3128 x"),
            (
                "Bot http://u:SEC/SECRET@bot.example/ x",
                "Bot http://[REDACTED]@bot.example/ x",
            ),
        ] {
            assert_eq!(redact_header_value(&USER_AGENT, value), expected);
        }
        for not_recognized in [
            "Bot http://u:12/3@bot.example",
            "Bot http://u:1 2@bot.example",
        ] {
            assert_eq!(
                redact_header_value(&USER_AGENT, not_recognized),
                not_recognized
            );
        }
        let long = format!("{} http://u:SEC RET@bot.example/", "x".repeat(2048));
        assert_eq!(
            redact_header_value(&USER_AGENT, &long),
            redact_url_secrets(&long)
        );
    }

    #[test]
    fn header_values_hide_credentials_next_to_delimiters() {
        let names = [
            "x-proxy",
            "link",
            "via",
            "referer",
            "origin",
            "location",
            "content-location",
            "user-agent",
        ];
        for (value, secrets) in [
            ("https://admin:2024;Secret@host/", &["2024", "Secret"][..]),
            ("https://tok,en@host/", &["tok", "en@"]),
            ("http://u:pa'ss@host/", &["pa'", "ss@"]),
            ("http://u:pa\"s<s>@host/", &["pa\"", "s<s"]),
            ("/a?token=ab'cd", &["ab'", "cd"]),
            ("https://app/cb?code=SECRET&x=1", &["SECRET"]),
            ("/login?next=https://u:SECRET@app/", &["SECRET"]),
        ] {
            for name in names {
                let name = HeaderName::from_static(name);
                let shown = redact_header_value(&name, value);
                for secret in secrets {
                    assert!(!shown.contains(secret), "{name}: {value} -> {shown}");
                }
            }
        }
        for name in names.iter().filter(|name| **name != "user-agent") {
            let name = HeaderName::from_static(name);
            for value in [
                "u:SECRET@proxy:3128, u:SECRET@proxy:3128",
                "SECRET@proxy:3128, SECRET@proxy:3128",
                "via http://u:SEC RET@proxy:3128 now",
                "<https://SECRET@app/a?token=SECRET>; rel=next",
            ] {
                let shown = redact_header_value(&name, value);
                assert_eq!(shown, redact_url_secrets(value), "{name}");
                assert!(!shown.contains("SEC") && !shown.contains("RET@"), "{shown}");
            }
            for unchanged in [
                "https://app.example/path?q=1#top",
                "/login?next=https://app/path",
                "<https://app.example/a>; rel=\"next\", </b>; rel=x",
            ] {
                assert_eq!(redact_header_value(&name, unchanged), unchanged, "{name}");
            }
        }
    }

    #[test]
    fn redaction_of_hostile_header_values_stays_linear() {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            const PART: usize = 256 * 1024;
            let fill = |s: &str| s.repeat(PART / s.len());
            for hostile in [
                format!("{}{}@x", fill("://"), fill(":1/")),
                format!("{}@x", fill("a://b:1/;")),
                format!("{}{}", fill("a"), fill("@a")),
                format!("{}@://", fill("a@a.")),
                format!("/?{}token=x", fill("a&")),
                format!("/?{}@x", fill("%74oken=x&")),
                format!("{}@x", fill("a:@ ?")),
            ] {
                has_url_credentials(&hostile);
                redact_header_value(&USER_AGENT, &hostile);
                redact_header_value(&REFERER, &hostile);
                sanitize_log_path_and_query("/", Some(&hostile));
                for piece in hostile.as_bytes().chunks(MAX_FREE_TEXT_BYTES) {
                    redact_header_value(&USER_AGENT, std::str::from_utf8(piece).unwrap());
                }
            }
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(60))
            .expect("redaction takes more than linear time");
    }

    #[test]
    fn redact_url_secrets_handles_at_in_query_and_question_in_userinfo() {
        let u1 =
            redact_url_secrets("https://example.com/hook?email=alice@example.com&api_key=s3cr3t");
        assert!(!u1.contains("s3cr3t"), "got {u1}");
        assert!(u1.contains("api_key=[REDACTED]"), "got {u1}");

        let u2 = redact_url_secrets("/login?email=a@b.com&token=t0k3n");
        assert!(!u2.contains("t0k3n"), "got {u2}");

        let u3 = redact_url_secrets("https://user:p?ss@example.com/hook?token=xyz999");
        assert!(!u3.contains("p?ss"), "got {u3}");
        assert!(!u3.contains("xyz999"), "got {u3}");
        assert!(u3.contains("token=[REDACTED]"), "got {u3}");
    }
}
