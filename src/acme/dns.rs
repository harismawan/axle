//! ACME DNS-01 challenge solvers:
//! - Pure-Rust zero-dep REST solvers (work inside distroless containers with no shell/curl):
//!   Cloudflare, DigitalOcean, Porkbun, Hetzner DNS, DuckDNS, deSEC, AWS Route53 (SigV4),
//!   and generic HTTP Webhook.
//! - Timeout-bounded external hook executable (`--acme-dns-hook`).

use crate::acme::crypto::unix_to_utc_ymdhms;
use crate::proxy::l7::aggregate::read_limited_body;
use crate::proxy::l7::client::{UpstreamBody, UpstreamClient};
use aws_lc_rs::hmac;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE, HOST, USER_AGENT};
use http::{Method, Request, StatusCode};
use serde::Deserialize;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const DO_API_BASE: &str = "https://api.digitalocean.com/v2";
const PORKBUN_API_BASE: &str = "https://api.porkbun.com/api/json/v3";
const HETZNER_API_BASE: &str = "https://dns.hetzner.com/api/v1";
const DUCKDNS_API_BASE: &str = "https://www.duckdns.org";
const DESEC_API_BASE: &str = "https://desec.io/api/v1";
const ROUTE53_API_BASE: &str = "https://route53.amazonaws.com";

const DNS_API_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_HOOK_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_DNS_API_BODY: usize = 512 * 1024;

/// Default propagation wait after presenting a DNS-01 TXT record.
pub const DEFAULT_DNS_PROPAGATION_DELAY: Duration = Duration::from_secs(10);
/// Upper bound for `--acme-dns-propagation-delay`.
pub const MAX_DNS_PROPAGATION_DELAY: Duration = Duration::from_secs(300);

/// Configured DNS-01 challenge provider for wildcard & DNS-validated ACME certificates.
#[derive(Clone, PartialEq, Eq)]
pub enum Dns01Provider {
    Cloudflare {
        api_token: String,
        api_base: Option<String>,
    },
    DigitalOcean {
        api_token: String,
        api_base: Option<String>,
    },
    Porkbun {
        api_key: String,
        secret_api_key: String,
        api_base: Option<String>,
    },
    Hetzner {
        api_key: String,
        api_base: Option<String>,
    },
    DuckDns {
        token: String,
        api_base: Option<String>,
    },
    DeSec {
        token: String,
        api_base: Option<String>,
    },
    Route53 {
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        api_base: Option<String>,
    },
    Webhook {
        url: String,
        token: Option<String>,
    },
    Hook {
        command: PathBuf,
    },
}

impl std::fmt::Debug for Dns01Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cloudflare { api_base, .. } => f
                .debug_struct("Cloudflare")
                .field("api_token", &"[REDACTED]")
                .field("api_base", api_base)
                .finish(),
            Self::DigitalOcean { api_base, .. } => f
                .debug_struct("DigitalOcean")
                .field("api_token", &"[REDACTED]")
                .field("api_base", api_base)
                .finish(),
            Self::Porkbun { api_base, .. } => f
                .debug_struct("Porkbun")
                .field("api_key", &"[REDACTED]")
                .field("secret_api_key", &"[REDACTED]")
                .field("api_base", api_base)
                .finish(),
            Self::Hetzner { api_base, .. } => f
                .debug_struct("Hetzner")
                .field("api_key", &"[REDACTED]")
                .field("api_base", api_base)
                .finish(),
            Self::DuckDns { api_base, .. } => f
                .debug_struct("DuckDns")
                .field("token", &"[REDACTED]")
                .field("api_base", api_base)
                .finish(),
            Self::DeSec { api_base, .. } => f
                .debug_struct("DeSec")
                .field("token", &"[REDACTED]")
                .field("api_base", api_base)
                .finish(),
            Self::Route53 {
                session_token,
                api_base,
                ..
            } => f
                .debug_struct("Route53")
                .field("access_key_id", &"[REDACTED]")
                .field("secret_access_key", &"[REDACTED]")
                .field(
                    "session_token",
                    &session_token.as_ref().map(|_| "[REDACTED]"),
                )
                .field("api_base", api_base)
                .finish(),
            Self::Webhook { url, token } => f
                .debug_struct("Webhook")
                .field("url", &crate::config::redact_url_userinfo(url))
                .field("token", &token.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::Hook { command } => f.debug_struct("Hook").field("command", command).finish(),
        }
    }
}

impl Dns01Provider {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Cloudflare { .. } => "cloudflare",
            Self::DigitalOcean { .. } => "digitalocean",
            Self::Porkbun { .. } => "porkbun",
            Self::Hetzner { .. } => "hetzner",
            Self::DuckDns { .. } => "duckdns",
            Self::DeSec { .. } => "desec",
            Self::Route53 { .. } => "route53",
            Self::Webhook { .. } => "webhook",
            Self::Hook { .. } => "hook",
        }
    }
}

/// Active TXT record handle returned by `present` and cleaned up by `cleanup`.
pub struct DnsRecordHandle {
    provider_handle: ProviderHandle,
}

enum ProviderHandle {
    Cloudflare {
        zone_id: String,
        record_id: String,
    },
    DigitalOcean {
        zone: String,
        record_id: String,
    },
    Porkbun {
        zone: String,
        record_id: String,
    },
    Hetzner {
        record_id: String,
    },
    DuckDns {
        subdomain: String,
    },
    DeSec {
        zone: String,
        subname: String,
    },
    Route53 {
        zone_id: String,
        fqdn: String,
        txt_value: String,
    },
    Webhook {
        fqdn: String,
        value: String,
    },
    Hook {
        fqdn: String,
        value: String,
    },
}

fn validate_dns_domain(raw: &str) -> Result<String, String> {
    let clean = raw
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 {
        return Err(format!("invalid DNS domain '{raw}' for DNS-01 challenge"));
    }
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "invalid DNS label '{label}' in domain '{raw}' for DNS-01 challenge"
            ));
        }
    }
    Ok(clean)
}

fn relative_record_name(fqdn: &str, zone: &str) -> String {
    let suffix = format!(".{zone}");
    fqdn.strip_suffix(&suffix)
        .filter(|s| !s.is_empty())
        .unwrap_or(fqdn)
        .to_string()
}

fn percent_encode(input: &str) -> String {
    crate::util::percent_encode_unreserved(input)
}

fn sha256_hex(data: &[u8]) -> String {
    crate::util::sha256_hex(data)
}

fn hex_lower(bytes: &[u8]) -> String {
    crate::cluster::ids::hex_encode(bytes)
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

async fn send_dns_request(
    client: &UpstreamClient,
    req: Request<UpstreamBody>,
    label: &str,
) -> Result<(StatusCode, Bytes), String> {
    let deadline = tokio::time::Instant::now() + DNS_API_TIMEOUT;
    let resp = tokio::time::timeout_at(deadline, client.request(req))
        .await
        .map_err(|_| format!("{label} timed out"))?
        .map_err(|e| format!("{label} transport error: {e}"))?;
    let status = resp.status();
    let body = tokio::time::timeout_at(
        deadline,
        read_limited_body(resp.into_body(), MAX_DNS_API_BODY),
    )
    .await
    .map_err(|_| format!("{label} body read timed out"))?
    .map_err(|e| format!("{label} body read error: {e:?}"))?;
    Ok((status, body))
}

fn run_hook_with_timeout(
    cmd: PathBuf,
    action: &'static str,
    fqdn: String,
    val: String,
) -> Result<std::process::ExitStatus, String> {
    let mut child = std::process::Command::new(&cmd)
        .arg(action)
        .arg(&fqdn)
        .arg(&val)
        .spawn()
        .map_err(|e| format!("failed to spawn DNS-01 hook '{}': {e}", cmd.display()))?;

    let deadline = Instant::now() + DNS_HOOK_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "DNS-01 hook '{}' ({action}) timed out after {}s",
                        cmd.display(),
                        DNS_HOOK_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("failed waiting on DNS-01 hook: {e}")),
        }
    }
}

fn candidate_zones(clean_domain: &str) -> Vec<String> {
    let labels: Vec<&str> = clean_domain.split('.').collect();
    let mut out = Vec::new();
    for start in 0..labels.len().saturating_sub(1) {
        out.push(labels[start..].join("."));
    }
    if out.is_empty() && !clean_domain.is_empty() {
        out.push(clean_domain.to_string());
    }
    out
}

impl Dns01Provider {
    pub async fn present(
        &self,
        client: &UpstreamClient,
        domain: &str,
        txt_value: &str,
    ) -> Result<DnsRecordHandle, String> {
        let clean_domain = validate_dns_domain(domain)?;
        let fqdn = format!("_acme-challenge.{clean_domain}");

        match self {
            Self::Cloudflare {
                api_token,
                api_base,
            } => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(CF_API_BASE)
                    .trim_end_matches('/');
                let zone_id = cf_find_zone_id(client, base, api_token, &clean_domain).await?;
                let record_id =
                    cf_create_txt_record(client, base, api_token, &zone_id, &fqdn, txt_value)
                        .await?;
                info!(fqdn = %fqdn, "created Cloudflare DNS-01 TXT record");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::Cloudflare { zone_id, record_id },
                })
            }
            Self::DigitalOcean {
                api_token,
                api_base,
            } => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(DO_API_BASE)
                    .trim_end_matches('/');
                let zone = do_find_zone(client, base, api_token, &clean_domain).await?;
                let rel_name = relative_record_name(&fqdn, &zone);
                let record_id =
                    do_create_txt_record(client, base, api_token, &zone, &rel_name, txt_value)
                        .await?;
                info!(fqdn = %fqdn, zone = %zone, "created DigitalOcean DNS-01 TXT record");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::DigitalOcean { zone, record_id },
                })
            }
            Self::Porkbun {
                api_key,
                secret_api_key,
                api_base,
            } => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(PORKBUN_API_BASE)
                    .trim_end_matches('/');
                let zone =
                    porkbun_find_zone(client, base, api_key, secret_api_key, &clean_domain).await?;
                let rel_name = relative_record_name(&fqdn, &zone);
                let record_id = porkbun_create_txt_record(
                    client,
                    base,
                    api_key,
                    secret_api_key,
                    &zone,
                    &rel_name,
                    txt_value,
                )
                .await?;
                info!(fqdn = %fqdn, zone = %zone, "created Porkbun DNS-01 TXT record");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::Porkbun { zone, record_id },
                })
            }
            Self::Hetzner { api_key, api_base } => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(HETZNER_API_BASE)
                    .trim_end_matches('/');
                let (zone_id, zone_name) =
                    hetzner_find_zone(client, base, api_key, &clean_domain).await?;
                let rel_name = relative_record_name(&fqdn, &zone_name);
                let record_id = hetzner_create_txt_record(
                    client, base, api_key, &zone_id, &rel_name, txt_value,
                )
                .await?;
                info!(fqdn = %fqdn, zone = %zone_name, "created Hetzner DNS-01 TXT record");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::Hetzner { record_id },
                })
            }
            Self::DuckDns { token, api_base } => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(DUCKDNS_API_BASE)
                    .trim_end_matches('/');
                let subdomain = extract_duckdns_subdomain(&clean_domain)?;
                duckdns_update(client, base, token, &subdomain, Some(txt_value)).await?;
                info!(fqdn = %fqdn, subdomain = %subdomain, "updated DuckDNS DNS-01 TXT record");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::DuckDns { subdomain },
                })
            }
            Self::DeSec { token, api_base } => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(DESEC_API_BASE)
                    .trim_end_matches('/');
                let zone = desec_find_zone(client, base, token, &clean_domain).await?;
                let subname = relative_record_name(&fqdn, &zone);
                desec_create_txt_rrset(client, base, token, &zone, &subname, txt_value).await?;
                info!(fqdn = %fqdn, zone = %zone, "created deSEC DNS-01 TXT RRset");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::DeSec { zone, subname },
                })
            }
            Self::Route53 {
                access_key_id,
                secret_access_key,
                session_token,
                api_base,
            } => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(ROUTE53_API_BASE)
                    .trim_end_matches('/');
                let zone_id = route53_find_hosted_zone(
                    client,
                    base,
                    access_key_id,
                    secret_access_key,
                    session_token.as_deref(),
                    &clean_domain,
                )
                .await?;
                route53_change_txt_record(
                    client,
                    base,
                    access_key_id,
                    secret_access_key,
                    session_token.as_deref(),
                    &zone_id,
                    "UPSERT",
                    &fqdn,
                    txt_value,
                )
                .await?;
                info!(fqdn = %fqdn, zone_id = %zone_id, "upserted AWS Route53 DNS-01 TXT record");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::Route53 {
                        zone_id,
                        fqdn,
                        txt_value: txt_value.to_string(),
                    },
                })
            }
            Self::Webhook { url, token } => {
                webhook_call(client, url, token.as_deref(), "present", &fqdn, txt_value).await?;
                info!(fqdn = %fqdn, "presented DNS-01 TXT record via HTTP webhook");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::Webhook {
                        fqdn,
                        value: txt_value.to_string(),
                    },
                })
            }
            Self::Hook { command } => {
                let cmd = command.clone();
                let fqdn_arg = fqdn.clone();
                let val_arg = txt_value.to_string();
                let status = tokio::task::spawn_blocking(move || {
                    run_hook_with_timeout(cmd, "present", fqdn_arg, val_arg)
                })
                .await
                .map_err(|e| format!("DNS-01 hook task join failed: {e}"))??;
                if !status.success() {
                    return Err(format!("DNS-01 hook present failed with status {status}"));
                }
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::Hook {
                        fqdn,
                        value: txt_value.to_string(),
                    },
                })
            }
        }
    }

    pub async fn cleanup(&self, client: &UpstreamClient, handle: DnsRecordHandle) {
        match (self, handle.provider_handle) {
            (
                Self::Cloudflare {
                    api_token,
                    api_base,
                },
                ProviderHandle::Cloudflare { zone_id, record_id },
            ) => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(CF_API_BASE)
                    .trim_end_matches('/');
                let url = format!(
                    "{base}/zones/{}/dns_records/{}",
                    percent_encode(&zone_id),
                    percent_encode(&record_id)
                );
                if let Ok(req) = Request::builder()
                    .method(Method::DELETE)
                    .uri(&url)
                    .header(AUTHORIZATION, format!("Bearer {api_token}"))
                    .body(UpstreamBody::empty())
                {
                    let _ = send_dns_request(client, req, "Cloudflare DNS delete").await;
                    debug!(record_id = %record_id, "deleted Cloudflare DNS-01 TXT record");
                }
            }
            (
                Self::DigitalOcean {
                    api_token,
                    api_base,
                },
                ProviderHandle::DigitalOcean { zone, record_id },
            ) => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(DO_API_BASE)
                    .trim_end_matches('/');
                let url = format!(
                    "{base}/domains/{}/records/{}",
                    percent_encode(&zone),
                    percent_encode(&record_id)
                );
                if let Ok(req) = Request::builder()
                    .method(Method::DELETE)
                    .uri(&url)
                    .header(AUTHORIZATION, format!("Bearer {api_token}"))
                    .body(UpstreamBody::empty())
                {
                    let _ = send_dns_request(client, req, "DigitalOcean DNS delete").await;
                    debug!(zone = %zone, record_id = %record_id, "deleted DigitalOcean DNS-01 TXT record");
                }
            }
            (
                Self::Porkbun {
                    api_key,
                    secret_api_key,
                    api_base,
                },
                ProviderHandle::Porkbun { zone, record_id },
            ) => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(PORKBUN_API_BASE)
                    .trim_end_matches('/');
                let url = format!(
                    "{base}/dns/delete/{}/{}",
                    percent_encode(&zone),
                    percent_encode(&record_id)
                );
                let payload = serde_json::json!({
                    "apikey": api_key,
                    "secretapikey": secret_api_key,
                });
                if let Ok(bytes) = serde_json::to_vec(&payload) {
                    if let Ok(req) = Request::builder()
                        .method(Method::POST)
                        .uri(&url)
                        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
                        .body(UpstreamBody::full(Bytes::from(bytes)))
                    {
                        let _ = send_dns_request(client, req, "Porkbun DNS delete").await;
                        debug!(zone = %zone, record_id = %record_id, "deleted Porkbun DNS-01 TXT record");
                    }
                }
            }
            (Self::Hetzner { api_key, api_base }, ProviderHandle::Hetzner { record_id }) => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(HETZNER_API_BASE)
                    .trim_end_matches('/');
                let url = format!("{base}/records/{}", percent_encode(&record_id));
                if let Ok(req) = Request::builder()
                    .method(Method::DELETE)
                    .uri(&url)
                    .header("Auth-API-Token", api_key.as_str())
                    .body(UpstreamBody::empty())
                {
                    let _ = send_dns_request(client, req, "Hetzner DNS delete").await;
                    debug!(record_id = %record_id, "deleted Hetzner DNS-01 TXT record");
                }
            }
            (Self::DuckDns { token, api_base }, ProviderHandle::DuckDns { subdomain }) => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(DUCKDNS_API_BASE)
                    .trim_end_matches('/');
                let _ = duckdns_update(client, base, token, &subdomain, None).await;
                debug!(subdomain = %subdomain, "cleared DuckDNS DNS-01 TXT record");
            }
            (Self::DeSec { token, api_base }, ProviderHandle::DeSec { zone, subname }) => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(DESEC_API_BASE)
                    .trim_end_matches('/');
                let url = format!(
                    "{base}/domains/{}/rrsets/{}/TXT/",
                    percent_encode(&zone),
                    percent_encode(&subname)
                );
                if let Ok(req) = Request::builder()
                    .method(Method::DELETE)
                    .uri(&url)
                    .header(AUTHORIZATION, format!("Token {token}"))
                    .body(UpstreamBody::empty())
                {
                    let _ = send_dns_request(client, req, "deSEC DNS delete").await;
                    debug!(zone = %zone, subname = %subname, "deleted deSEC DNS-01 TXT RRset");
                }
            }
            (
                Self::Route53 {
                    access_key_id,
                    secret_access_key,
                    session_token,
                    api_base,
                },
                ProviderHandle::Route53 {
                    zone_id,
                    fqdn,
                    txt_value,
                },
            ) => {
                let base = api_base
                    .as_deref()
                    .unwrap_or(ROUTE53_API_BASE)
                    .trim_end_matches('/');
                let _ = route53_change_txt_record(
                    client,
                    base,
                    access_key_id,
                    secret_access_key,
                    session_token.as_deref(),
                    &zone_id,
                    "DELETE",
                    &fqdn,
                    &txt_value,
                )
                .await;
                debug!(zone_id = %zone_id, fqdn = %fqdn, "deleted AWS Route53 DNS-01 TXT record");
            }
            (Self::Webhook { url, token }, ProviderHandle::Webhook { fqdn, value }) => {
                let _ = webhook_call(client, url, token.as_deref(), "cleanup", &fqdn, &value).await;
                debug!(fqdn = %fqdn, "cleaned up DNS-01 TXT record via HTTP webhook");
            }
            (Self::Hook { command }, ProviderHandle::Hook { fqdn, value }) => {
                let cmd = command.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = run_hook_with_timeout(cmd, "cleanup", fqdn, value);
                })
                .await;
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Cloudflare
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CfZonesResponse {
    success: bool,
    #[serde(default)]
    result: Vec<CfZone>,
}

#[derive(Deserialize)]
struct CfZone {
    id: String,
}

#[derive(Deserialize)]
struct CfCreateRecordResponse {
    success: bool,
    result: Option<CfRecord>,
}

#[derive(Deserialize)]
struct CfRecord {
    id: String,
}

fn dns_zone_lookup_hard_error(provider: &str, status: StatusCode, body: &[u8]) -> Option<String> {
    if status == StatusCode::UNAUTHORIZED
        || status == StatusCode::FORBIDDEN
        || status == StatusCode::TOO_MANY_REQUESTS
        || status.is_server_error()
    {
        let snippet = String::from_utf8_lossy(&body[..body.len().min(256)]);
        return Some(format!(
            "{provider} DNS zone lookup failed with HTTP {}: {}",
            status.as_u16(),
            snippet.trim()
        ));
    }
    None
}

async fn cf_find_zone_id(
    client: &UpstreamClient,
    base: &str,
    api_token: &str,
    domain: &str,
) -> Result<String, String> {
    for candidate in candidate_zones(domain) {
        let url = format!("{base}/zones?name={candidate}&status=active");
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(AUTHORIZATION, format!("Bearer {api_token}"))
            .body(UpstreamBody::empty())
            .map_err(|e| format!("failed to build Cloudflare zones request: {e}"))?;
        let (status, body) = send_dns_request(client, req, "Cloudflare zones API").await?;
        if let Some(err) = dns_zone_lookup_hard_error("Cloudflare", status, &body) {
            return Err(err);
        }
        if status.is_success() {
            if let Ok(parsed) = serde_json::from_slice::<CfZonesResponse>(&body) {
                if parsed.success {
                    if let Some(zone) = parsed.result.into_iter().next() {
                        return Ok(zone.id);
                    }
                }
            }
        }
    }
    Err(format!(
        "no active Cloudflare DNS zone found for domain '{domain}'"
    ))
}

async fn cf_create_txt_record(
    client: &UpstreamClient,
    base: &str,
    api_token: &str,
    zone_id: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<String, String> {
    let url = format!("{base}/zones/{}/dns_records", percent_encode(zone_id));
    let payload = serde_json::json!({
        "type": "TXT",
        "name": fqdn,
        "content": txt_value,
        "ttl": 60
    });
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize Cloudflare DNS record payload: {e}"))?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(AUTHORIZATION, format!("Bearer {api_token}"))
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(UpstreamBody::full(Bytes::from(bytes)))
        .map_err(|e| format!("failed to build Cloudflare DNS record request: {e}"))?;

    let (_, body) = send_dns_request(client, req, "Cloudflare DNS create API").await?;
    let parsed: CfCreateRecordResponse = serde_json::from_slice(&body)
        .map_err(|e| format!("failed to parse Cloudflare create record response: {e}"))?;
    if !parsed.success {
        return Err(format!(
            "Cloudflare rejected TXT record creation for {fqdn}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    parsed
        .result
        .map(|r| r.id)
        .ok_or_else(|| "Cloudflare create record response missing id".to_string())
}

// ---------------------------------------------------------------------------
// 2. DigitalOcean
// ---------------------------------------------------------------------------

async fn do_find_zone(
    client: &UpstreamClient,
    base: &str,
    api_token: &str,
    domain: &str,
) -> Result<String, String> {
    for candidate in candidate_zones(domain) {
        let url = format!("{base}/domains/{candidate}");
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(AUTHORIZATION, format!("Bearer {api_token}"))
            .body(UpstreamBody::empty())
            .map_err(|e| format!("failed to build DigitalOcean domain request: {e}"))?;
        let (status, body) = send_dns_request(client, req, "DigitalOcean domains API").await?;
        if let Some(err) = dns_zone_lookup_hard_error("DigitalOcean", status, &body) {
            return Err(err);
        }
        if status.is_success() {
            return Ok(candidate);
        }
    }
    Err(format!("no DigitalOcean DNS domain found for '{domain}'"))
}

async fn do_create_txt_record(
    client: &UpstreamClient,
    base: &str,
    api_token: &str,
    zone: &str,
    rel_name: &str,
    txt_value: &str,
) -> Result<String, String> {
    let url = format!("{base}/domains/{}/records", percent_encode(zone));
    let payload = serde_json::json!({
        "type": "TXT",
        "name": rel_name,
        "data": txt_value,
        "ttl": 60
    });
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize DigitalOcean DNS record payload: {e}"))?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(AUTHORIZATION, format!("Bearer {api_token}"))
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(UpstreamBody::full(Bytes::from(bytes)))
        .map_err(|e| format!("failed to build DigitalOcean DNS create request: {e}"))?;
    let (status, body) = send_dns_request(client, req, "DigitalOcean DNS create API").await?;
    if !status.is_success() {
        return Err(format!(
            "DigitalOcean rejected TXT record creation ({status}): {}",
            String::from_utf8_lossy(&body)
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| format!("failed to parse DigitalOcean create response: {e}"))?;
    val.get("domain_record")
        .and_then(|r| r.get("id"))
        .and_then(|id| {
            id.as_str()
                .map(String::from)
                .or_else(|| id.as_u64().map(|n| n.to_string()))
                .or_else(|| id.as_i64().map(|n| n.to_string()))
        })
        .ok_or_else(|| "DigitalOcean create record response missing domain_record.id".to_string())
}

// ---------------------------------------------------------------------------
// 3. Porkbun
// ---------------------------------------------------------------------------

async fn porkbun_find_zone(
    client: &UpstreamClient,
    base: &str,
    api_key: &str,
    secret_api_key: &str,
    domain: &str,
) -> Result<String, String> {
    let auth_payload = serde_json::to_vec(&serde_json::json!({
        "apikey": api_key,
        "secretapikey": secret_api_key,
    }))
    .map_err(|e| format!("failed to serialize Porkbun auth payload: {e}"))?;
    for candidate in candidate_zones(domain) {
        let url = format!("{base}/dns/retrieve/{candidate}");
        let req = Request::builder()
            .method(Method::POST)
            .uri(&url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(UpstreamBody::full(Bytes::from(auth_payload.clone())))
            .map_err(|e| format!("failed to build Porkbun retrieve request: {e}"))?;
        let (status, body) = send_dns_request(client, req, "Porkbun DNS retrieve API").await?;
        if let Some(err) = dns_zone_lookup_hard_error("Porkbun", status, &body) {
            return Err(err);
        }
        if status.is_success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                if v.get("status").and_then(|s| s.as_str()) == Some("SUCCESS") {
                    return Ok(candidate);
                }
            }
        }
    }
    Err(format!("no Porkbun DNS zone found for '{domain}'"))
}

async fn porkbun_create_txt_record(
    client: &UpstreamClient,
    base: &str,
    api_key: &str,
    secret_api_key: &str,
    zone: &str,
    rel_name: &str,
    txt_value: &str,
) -> Result<String, String> {
    let url = format!("{base}/dns/create/{}", percent_encode(zone));
    let payload = serde_json::json!({
        "apikey": api_key,
        "secretapikey": secret_api_key,
        "name": rel_name,
        "type": "TXT",
        "content": txt_value,
        "ttl": "600"
    });
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize Porkbun DNS create payload: {e}"))?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(UpstreamBody::full(Bytes::from(bytes)))
        .map_err(|e| format!("failed to build Porkbun create request: {e}"))?;
    let (status, body) = send_dns_request(client, req, "Porkbun DNS create API").await?;
    let val: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| format!("failed to parse Porkbun create response: {e}"))?;
    if !status.is_success() || val.get("status").and_then(|s| s.as_str()) != Some("SUCCESS") {
        return Err(format!(
            "Porkbun rejected TXT record creation ({status}): {}",
            String::from_utf8_lossy(&body)
        ));
    }
    val.get("id")
        .and_then(|id| {
            id.as_str()
                .map(String::from)
                .or_else(|| id.as_u64().map(|n| n.to_string()))
                .or_else(|| id.as_i64().map(|n| n.to_string()))
        })
        .ok_or_else(|| "Porkbun create record response missing id".to_string())
}

// ---------------------------------------------------------------------------
// 4. Hetzner DNS
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct HetznerZonesResponse {
    #[serde(default)]
    zones: Vec<HetznerZone>,
}

#[derive(Deserialize)]
struct HetznerZone {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct HetznerCreateRecordResponse {
    record: Option<HetznerRecord>,
}

#[derive(Deserialize)]
struct HetznerRecord {
    id: String,
}

async fn hetzner_find_zone(
    client: &UpstreamClient,
    base: &str,
    api_key: &str,
    domain: &str,
) -> Result<(String, String), String> {
    for candidate in candidate_zones(domain) {
        let url = format!("{base}/zones?name={}", percent_encode(&candidate));
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header("Auth-API-Token", api_key)
            .body(UpstreamBody::empty())
            .map_err(|e| format!("failed to build Hetzner zones request: {e}"))?;
        let (status, body) = send_dns_request(client, req, "Hetzner zones API").await?;
        if let Some(err) = dns_zone_lookup_hard_error("Hetzner", status, &body) {
            return Err(err);
        }
        if status.is_success() {
            if let Ok(parsed) = serde_json::from_slice::<HetznerZonesResponse>(&body) {
                if let Some(zone) = parsed
                    .zones
                    .into_iter()
                    .find(|z| z.name.eq_ignore_ascii_case(&candidate))
                {
                    return Ok((zone.id, zone.name.to_ascii_lowercase()));
                }
            }
        }
    }
    Err(format!("no Hetzner DNS zone found for '{domain}'"))
}

async fn hetzner_create_txt_record(
    client: &UpstreamClient,
    base: &str,
    api_key: &str,
    zone_id: &str,
    rel_name: &str,
    txt_value: &str,
) -> Result<String, String> {
    let url = format!("{base}/records");
    let payload = serde_json::json!({
        "zone_id": zone_id,
        "type": "TXT",
        "name": rel_name,
        "value": txt_value,
        "ttl": 60
    });
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize Hetzner DNS create payload: {e}"))?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header("Auth-API-Token", api_key)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(UpstreamBody::full(Bytes::from(bytes)))
        .map_err(|e| format!("failed to build Hetzner create record request: {e}"))?;
    let (status, body) = send_dns_request(client, req, "Hetzner DNS create API").await?;
    if !status.is_success() {
        return Err(format!(
            "Hetzner DNS rejected TXT record creation ({status}): {}",
            String::from_utf8_lossy(&body)
        ));
    }
    let parsed: HetznerCreateRecordResponse = serde_json::from_slice(&body)
        .map_err(|e| format!("failed to parse Hetzner create record response: {e}"))?;
    parsed
        .record
        .map(|r| r.id)
        .ok_or_else(|| "Hetzner create record response missing record.id".to_string())
}

// ---------------------------------------------------------------------------
// 5. DuckDNS
// ---------------------------------------------------------------------------

fn extract_duckdns_subdomain(clean_domain: &str) -> Result<String, String> {
    let prefix = clean_domain.strip_suffix(".duckdns.org").ok_or_else(|| {
        format!("DuckDNS DNS-01 domain '{clean_domain}' must end with '.duckdns.org'")
    })?;
    // For nested subdomains like `a.myhost.duckdns.org`, DuckDNS manages TXT at `myhost`.
    let sub = prefix.rsplit('.').next().unwrap_or("");
    if sub.is_empty() {
        return Err(format!("invalid DuckDNS domain '{clean_domain}'"));
    }
    Ok(sub.to_string())
}

async fn duckdns_update(
    client: &UpstreamClient,
    base: &str,
    token: &str,
    subdomain: &str,
    txt_value: Option<&str>,
) -> Result<(), String> {
    let url = match txt_value {
        Some(val) => format!(
            "{base}/update?domains={}&token={}&txt={}",
            percent_encode(subdomain),
            percent_encode(token),
            percent_encode(val),
        ),
        None => format!(
            "{base}/update?domains={}&token={}&txt=&clear=true",
            percent_encode(subdomain),
            percent_encode(token),
        ),
    };
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(USER_AGENT, HeaderValue::from_static("axle-acme/1.0"))
        .body(UpstreamBody::empty())
        .map_err(|_| "failed to build DuckDNS update request".to_string())?;
    let (status, body) = send_dns_request(client, req, "DuckDNS API").await?;
    let body_str = String::from_utf8_lossy(&body);
    if !status.is_success() || !body_str.trim().starts_with("OK") {
        return Err(format!(
            "DuckDNS update failed for subdomain '{subdomain}' ({status}): {}",
            body_str.trim()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. deSEC
// ---------------------------------------------------------------------------

async fn desec_find_zone(
    client: &UpstreamClient,
    base: &str,
    token: &str,
    domain: &str,
) -> Result<String, String> {
    for candidate in candidate_zones(domain) {
        let url = format!("{base}/domains/{candidate}/");
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(AUTHORIZATION, format!("Token {token}"))
            .body(UpstreamBody::empty())
            .map_err(|e| format!("failed to build deSEC domain request: {e}"))?;
        let (status, body) = send_dns_request(client, req, "deSEC domains API").await?;
        if let Some(err) = dns_zone_lookup_hard_error("deSEC", status, &body) {
            return Err(err);
        }
        if status.is_success() {
            return Ok(candidate);
        }
    }
    Err(format!("no deSEC DNS domain found for '{domain}'"))
}

async fn desec_create_txt_rrset(
    client: &UpstreamClient,
    base: &str,
    token: &str,
    zone: &str,
    subname: &str,
    txt_value: &str,
) -> Result<(), String> {
    let quoted = format!("\"{txt_value}\"");
    let enc_zone = percent_encode(zone);
    let enc_subname = percent_encode(subname);

    // Upsert via `PUT /domains/{zone}/rrsets/{subname}/TXT/` first so stale TXT records left
    // behind by a prior crash are replaced cleanly without 400 conflict errors.
    let put_url = format!("{base}/domains/{enc_zone}/rrsets/{enc_subname}/TXT/");
    let put_payload = serde_json::json!({
        "ttl": 3600,
        "records": [quoted],
    });
    let put_bytes = serde_json::to_vec(&put_payload)
        .map_err(|e| format!("failed to serialize deSEC RRset PUT payload: {e}"))?;
    let put_req = Request::builder()
        .method(Method::PUT)
        .uri(&put_url)
        .header(AUTHORIZATION, format!("Token {token}"))
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(UpstreamBody::full(Bytes::from(put_bytes)))
        .map_err(|e| format!("failed to build deSEC RRset PUT request: {e}"))?;
    let (put_status, put_body) = send_dns_request(client, put_req, "deSEC RRset PUT API").await?;
    if put_status.is_success() {
        return Ok(());
    }
    if put_status != StatusCode::NOT_FOUND {
        return Err(format!(
            "deSEC rejected TXT RRset upsert ({put_status}): {}",
            String::from_utf8_lossy(&put_body)
        ));
    }

    // If the RRset did not exist yet (404), create it via POST.
    let post_url = format!("{base}/domains/{enc_zone}/rrsets/");
    let post_payload = serde_json::json!({
        "subname": subname,
        "type": "TXT",
        "ttl": 3600,
        "records": [quoted],
    });
    let post_bytes = serde_json::to_vec(&post_payload)
        .map_err(|e| format!("failed to serialize deSEC RRset POST payload: {e}"))?;
    let post_req = Request::builder()
        .method(Method::POST)
        .uri(&post_url)
        .header(AUTHORIZATION, format!("Token {token}"))
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(UpstreamBody::full(Bytes::from(post_bytes)))
        .map_err(|e| format!("failed to build deSEC RRset POST request: {e}"))?;
    let (status, body) = send_dns_request(client, post_req, "deSEC RRset create API").await?;
    if !status.is_success() {
        return Err(format!(
            "deSEC rejected TXT RRset creation ({status}): {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 7. AWS Route53 (Pure-Rust AWS Signature Version 4 + XML)
// ---------------------------------------------------------------------------

/// Compute AWS Signature Version 4 headers (`host`, `x-amz-date`, `x-amz-content-sha256`,
/// optional `x-amz-security-token`, and `authorization`) for an HTTP request.
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4(
    method: &str,
    url: &str,
    body: &[u8],
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    unix_secs: u64,
) -> Result<Vec<(String, String)>, String> {
    let uri: http::Uri = url
        .parse()
        .map_err(|e| format!("invalid AWS URL '{url}': {e}"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| format!("AWS URL '{url}' missing authority"))?;
    let host = authority.as_str().to_ascii_lowercase();
    let canonical_uri = if uri.path().is_empty() {
        "/"
    } else {
        uri.path()
    };

    // Build canonical query string (RFC 3986 URI-encoded, sorted by (key, value))
    let mut query_pairs: Vec<(String, String)> = Vec::new();
    if let Some(q) = uri.query() {
        if !q.is_empty() {
            for part in q.split('&') {
                let (k, v) = part.split_once('=').unwrap_or((part, ""));
                query_pairs.push((percent_encode(k), percent_encode(v)));
            }
            query_pairs.sort();
        }
    }
    let canonical_query = query_pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let (year, month, day, hour, minute, second) = unix_to_utc_ymdhms(unix_secs);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    let payload_hash = sha256_hex(body);

    let mut hdrs: Vec<(String, String)> = vec![
        ("host".to_string(), host),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    if let Some(tok) = session_token.filter(|s| !s.is_empty()) {
        hdrs.push(("x-amz-security-token".to_string(), tok.to_string()));
    }
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (idx, (k, v)) in hdrs.iter().enumerate() {
        if idx > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
        let _ = writeln!(canonical_headers, "{k}:{}", v.trim());
    }

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    hdrs.push(("authorization".to_string(), authorization));
    Ok(hdrs)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Build an AWS Route53 `ChangeResourceRecordSets` XML request body (`UPSERT` or `DELETE`).
pub fn build_route53_change_xml(action: &str, fqdn: &str, txt_value: &str) -> String {
    let fqdn_dot = if fqdn.ends_with('.') {
        fqdn.to_string()
    } else {
        format!("{fqdn}.")
    };
    let esc_action = xml_escape(action);
    let esc_name = xml_escape(&fqdn_dot);
    let esc_val = xml_escape(txt_value);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">\
<ChangeBatch><Changes><Change>\
<Action>{esc_action}</Action>\
<ResourceRecordSet>\
<Name>{esc_name}</Name>\
<Type>TXT</Type>\
<TTL>60</TTL>\
<ResourceRecords><ResourceRecord><Value>\"{esc_val}\"</Value></ResourceRecord></ResourceRecords>\
</ResourceRecordSet>\
</Change></Changes></ChangeBatch>\
</ChangeResourceRecordSetsRequest>"
    )
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

/// Parse the public hosted zone ID matching `candidate_zone` from a Route53
/// `ListHostedZonesByName` XML response, skipping Private VPC hosted zones (`<PrivateZone>true`).
pub fn parse_route53_hosted_zone_id(xml: &str, candidate_zone: &str) -> Option<String> {
    let expected = format!("{}.", candidate_zone.trim_end_matches('.')).to_ascii_lowercase();
    let mut rest = xml;
    while let Some(hz_start) = rest.find("<HostedZone>") {
        let after_start = &rest[hz_start + "<HostedZone>".len()..];
        let Some(hz_end) = after_start.find("</HostedZone>") else {
            break;
        };
        let block = &after_start[..hz_end];
        let is_private = extract_xml_tag(block, "PrivateZone")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        if !is_private {
            if let (Some(id), Some(name)) =
                (extract_xml_tag(block, "Id"), extract_xml_tag(block, "Name"))
            {
                if name.trim().to_ascii_lowercase() == expected {
                    let clean_id = id
                        .trim()
                        .strip_prefix("/hostedzone/")
                        .unwrap_or(id.trim())
                        .to_string();
                    if !clean_id.is_empty() {
                        return Some(clean_id);
                    }
                }
            }
        }
        rest = &after_start[hz_end + "</HostedZone>".len()..];
    }
    None
}

async fn route53_find_hosted_zone(
    client: &UpstreamClient,
    base: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    domain: &str,
) -> Result<String, String> {
    for candidate in candidate_zones(domain) {
        let url = format!("{base}/2013-04-01/hostedzonesbyname?dnsname={candidate}&maxitems=100");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let signed = sign_aws_sigv4(
            "GET",
            &url,
            b"",
            access_key_id,
            secret_access_key,
            session_token,
            "us-east-1",
            "route53",
            now,
        )?;
        let mut builder = Request::builder().method(Method::GET).uri(&url);
        for (k, v) in signed {
            if k == "host" {
                builder = builder.header(HOST, v);
            } else if let Ok(hn) = HeaderName::from_bytes(k.as_bytes()) {
                builder = builder.header(hn, v);
            }
        }
        let req = builder
            .body(UpstreamBody::empty())
            .map_err(|e| format!("failed to build Route53 ListHostedZonesByName request: {e}"))?;
        let (status, body) = send_dns_request(client, req, "Route53 ListHostedZonesByName").await?;
        if let Some(err) = dns_zone_lookup_hard_error("AWS Route53", status, &body) {
            return Err(err);
        }
        if status.is_success() {
            let xml = String::from_utf8_lossy(&body);
            if let Some(zone_id) = parse_route53_hosted_zone_id(&xml, &candidate) {
                return Ok(zone_id);
            }
        }
    }
    Err(format!(
        "no public AWS Route53 hosted zone found for domain '{domain}'"
    ))
}

#[allow(clippy::too_many_arguments)]
async fn route53_change_txt_record(
    client: &UpstreamClient,
    base: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    zone_id: &str,
    action: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<(), String> {
    let url = format!(
        "{base}/2013-04-01/hostedzone/{}/rrset",
        percent_encode(zone_id)
    );
    let xml_body = build_route53_change_xml(action, fqdn, txt_value);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let signed = sign_aws_sigv4(
        "POST",
        &url,
        xml_body.as_bytes(),
        access_key_id,
        secret_access_key,
        session_token,
        "us-east-1",
        "route53",
        now,
    )?;
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
    for (k, v) in signed {
        if k == "host" {
            builder = builder.header(HOST, v);
        } else if let Ok(hn) = HeaderName::from_bytes(k.as_bytes()) {
            builder = builder.header(hn, v);
        }
    }
    let req = builder
        .body(UpstreamBody::full(Bytes::from(xml_body.into_bytes())))
        .map_err(|e| format!("failed to build Route53 ChangeResourceRecordSets request: {e}"))?;
    let (status, body) = send_dns_request(client, req, "Route53 ChangeResourceRecordSets").await?;
    if !status.is_success() {
        return Err(format!(
            "Route53 {action} TXT record failed ({status}): {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Generic HTTP Webhook (distroless-friendly)
// ---------------------------------------------------------------------------

async fn webhook_call(
    client: &UpstreamClient,
    url: &str,
    token: Option<&str>,
    action: &str,
    fqdn: &str,
    value: &str,
) -> Result<(), String> {
    if let Ok(uri) = url.parse::<http::Uri>() {
        if uri.scheme_str() == Some("http")
            && token.is_some_and(|t| !t.trim().is_empty())
            && !uri
                .host()
                .is_some_and(crate::cluster::store::is_loopback_host)
        {
            warn!(
                url = %crate::config::redact_url_userinfo(url),
                "sending DNS-01 webhook bearer token over cleartext non-loopback HTTP"
            );
        }
    }
    let payload = serde_json::json!({
        "action": action,
        "fqdn": fqdn,
        "value": value,
    });
    let bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize DNS-01 webhook payload: {e}"))?;
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(USER_AGENT, HeaderValue::from_static("axle-acme/1.0"));
    if let Some(tok) = token.filter(|t| !t.trim().is_empty()) {
        let hv = HeaderValue::from_str(&format!("Bearer {}", tok.trim()))
            .map_err(|e| format!("invalid DNS webhook token header: {e}"))?;
        builder = builder.header(AUTHORIZATION, hv);
    }
    let req = builder
        .body(UpstreamBody::full(Bytes::from(bytes)))
        .map_err(|e| format!("failed to build DNS webhook request: {e}"))?;
    let (status, body) = send_dns_request(client, req, "DNS-01 webhook").await?;
    if !status.is_success() {
        return Err(format!(
            "DNS-01 webhook '{action}' returned HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route53_sigv4_matches_deterministic_signature_and_xml_payload() {
        // Test AWS SigV4 with fixed timestamp 2015-08-30T12:36:00Z
        let hdrs = sign_aws_sigv4(
            "GET",
            "https://route53.amazonaws.com/2013-04-01/hostedzonesbyname?maxitems=1&dnsname=example.com",
            b"",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("session-tok-1"),
            "us-east-1",
            "route53",
            1_440_938_160,
        )
        .expect("sigv4 sign");

        let map: std::collections::HashMap<String, String> = hdrs.into_iter().collect();
        assert_eq!(map["host"], "route53.amazonaws.com");
        assert_eq!(map["x-amz-date"], "20150830T123600Z");
        assert_eq!(
            map["x-amz-content-sha256"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(map["x-amz-security-token"], "session-tok-1");
        let auth = &map["authorization"];
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20150830/us-east-1/route53/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ));
        let sig_hex = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig_hex.len(), 64);
        assert!(sig_hex.chars().all(|c| c.is_ascii_hexdigit()));

        // Verify query sorting determinism: swapped query params yield identical signature
        let hdrs2 = sign_aws_sigv4(
            "GET",
            "https://route53.amazonaws.com/2013-04-01/hostedzonesbyname?dnsname=example.com&maxitems=1",
            b"",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("session-tok-1"),
            "us-east-1",
            "route53",
            1_440_938_160,
        )
        .unwrap();
        let map2: std::collections::HashMap<String, String> = hdrs2.into_iter().collect();
        assert_eq!(map["authorization"], map2["authorization"]);

        // XML builder & hosted zone parser
        let xml = build_route53_change_xml("UPSERT", "_acme-challenge.app.example.com", "val123");
        assert!(xml.contains("<Action>UPSERT</Action>"));
        assert!(xml.contains("<Name>_acme-challenge.app.example.com.</Name>"));
        assert!(xml.contains("<Value>\"val123\"</Value>"));

        let list_xml = r#"<ListHostedZonesByNameResponse>
            <HostedZones>
                <HostedZone><Id>/hostedzone/Z999OTHER</Id><Name>other.com.</Name></HostedZone>
                <HostedZone><Id>/hostedzone/Z123EXAMPLE</Id><Name>example.com.</Name></HostedZone>
            </HostedZones>
        </ListHostedZonesByNameResponse>"#;
        assert_eq!(
            parse_route53_hosted_zone_id(list_xml, "example.com").as_deref(),
            Some("Z123EXAMPLE")
        );
        assert_eq!(parse_route53_hosted_zone_id(list_xml, "missing.com"), None);
    }

    #[test]
    fn debug_redacts_all_dns_provider_secrets() {
        let providers = [
            Dns01Provider::Cloudflare {
                api_token: "cf-secret-xyz".into(),
                api_base: None,
            },
            Dns01Provider::DigitalOcean {
                api_token: "do-secret-xyz".into(),
                api_base: None,
            },
            Dns01Provider::Porkbun {
                api_key: "pb-key-xyz".into(),
                secret_api_key: "pb-sec-xyz".into(),
                api_base: None,
            },
            Dns01Provider::Hetzner {
                api_key: "hz-secret-xyz".into(),
                api_base: None,
            },
            Dns01Provider::DuckDns {
                token: "duck-secret-xyz".into(),
                api_base: None,
            },
            Dns01Provider::DeSec {
                token: "desec-secret-xyz".into(),
                api_base: None,
            },
            Dns01Provider::Route53 {
                access_key_id: "aws-ak-xyz".into(),
                secret_access_key: "aws-sk-xyz".into(),
                session_token: Some("aws-st-xyz".into()),
                api_base: None,
            },
            Dns01Provider::Webhook {
                url: "https://user:pass-xyz@hooks.local/dns".into(),
                token: Some("wh-secret-xyz".into()),
            },
        ];
        for p in providers {
            let dbg = format!("{p:?}");
            assert!(!dbg.contains("-xyz"), "secret leaked in Debug: {dbg}");
            assert!(dbg.contains("[REDACTED]"));
        }
    }

    #[test]
    fn route53_parser_skips_private_vpc_hosted_zones_for_split_horizon_dns() {
        let xml = r#"
<ListHostedZonesByNameResponse>
  <HostedZones>
    <HostedZone>
      <Id>/hostedzone/ZPRIVATE123</Id>
      <Name>example.com.</Name>
      <Config><PrivateZone>true</PrivateZone></Config>
    </HostedZone>
    <HostedZone>
      <Id>/hostedzone/ZPUBLIC456</Id>
      <Name>example.com.</Name>
      <Config><PrivateZone>false</PrivateZone></Config>
    </HostedZone>
  </HostedZones>
</ListHostedZonesByNameResponse>
"#;
        assert_eq!(
            parse_route53_hosted_zone_id(xml, "example.com").as_deref(),
            Some("ZPUBLIC456")
        );
    }
}
