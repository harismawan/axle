//! ACME DNS-01 challenge solvers (built-in Cloudflare API + timeout-bounded external hook).

use crate::proxy::l7::aggregate::read_limited_body;
use crate::proxy::l7::client::{UpstreamBody, UpstreamClient};
use bytes::Bytes;
use http::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request};
use serde::Deserialize;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tracing::{debug, info};

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const DNS_API_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_HOOK_TIMEOUT: Duration = Duration::from_secs(60);

/// Configured DNS-01 challenge provider for wildcard & DNS-validated ACME certificates.
#[derive(Clone)]
pub enum Dns01Provider {
    Cloudflare { api_token: String },
    Hook { command: PathBuf },
}

impl std::fmt::Debug for Dns01Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cloudflare { .. } => f
                .debug_struct("Cloudflare")
                .field("api_token", &"[REDACTED]")
                .finish(),
            Self::Hook { command } => f.debug_struct("Hook").field("command", command).finish(),
        }
    }
}

/// Active TXT record handle returned by `present` and cleaned up by `cleanup`.
pub struct DnsRecordHandle {
    provider_handle: ProviderHandle,
}

enum ProviderHandle {
    Cloudflare { zone_id: String, record_id: String },
    Hook { fqdn: String, value: String },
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
            Self::Cloudflare { api_token } => {
                let zone_id = cf_find_zone_id(client, api_token, &clean_domain).await?;
                let record_id =
                    cf_create_txt_record(client, api_token, &zone_id, &fqdn, txt_value).await?;
                info!(fqdn = %fqdn, "created Cloudflare DNS-01 TXT record");
                Ok(DnsRecordHandle {
                    provider_handle: ProviderHandle::Cloudflare { zone_id, record_id },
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
            (Self::Cloudflare { api_token }, ProviderHandle::Cloudflare { zone_id, record_id }) => {
                let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records/{record_id}");
                if let Ok(req) = Request::builder()
                    .method(Method::DELETE)
                    .uri(&url)
                    .header(AUTHORIZATION, format!("Bearer {api_token}"))
                    .body(UpstreamBody::empty())
                {
                    let _ = tokio::time::timeout(DNS_API_TIMEOUT, client.request(req)).await;
                    debug!(record_id = %record_id, "deleted Cloudflare DNS-01 TXT record");
                }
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

async fn cf_find_zone_id(
    client: &UpstreamClient,
    api_token: &str,
    domain: &str,
) -> Result<String, String> {
    let labels: Vec<&str> = domain.split('.').collect();
    for start in 0..labels.len().saturating_sub(1) {
        let candidate = labels[start..].join(".");
        let url = format!("{CF_API_BASE}/zones?name={candidate}&status=active");
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(AUTHORIZATION, format!("Bearer {api_token}"))
            .body(UpstreamBody::empty())
            .map_err(|e| format!("failed to build Cloudflare zones request: {e}"))?;

        let deadline = tokio::time::Instant::now() + DNS_API_TIMEOUT;
        let resp = tokio::time::timeout_at(deadline, client.request(req))
            .await
            .map_err(|_| "Cloudflare zones API timed out".to_string())?
            .map_err(|e| format!("Cloudflare zones API error: {e}"))?;
        let body =
            tokio::time::timeout_at(deadline, read_limited_body(resp.into_body(), 512 * 1024))
                .await
                .map_err(|_| "Cloudflare zones body read timed out".to_string())?
                .map_err(|e| format!("Cloudflare zones body error: {e:?}"))?;
        if let Ok(parsed) = serde_json::from_slice::<CfZonesResponse>(&body) {
            if parsed.success {
                if let Some(zone) = parsed.result.into_iter().next() {
                    return Ok(zone.id);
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
    api_token: &str,
    zone_id: &str,
    fqdn: &str,
    txt_value: &str,
) -> Result<String, String> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records");
    let payload = serde_json::json!({
        "type": "TXT",
        "name": fqdn,
        "content": txt_value,
        "ttl": 60
    });
    let bytes = serde_json::to_vec(&payload).unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(AUTHORIZATION, format!("Bearer {api_token}"))
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .body(UpstreamBody::full(Bytes::from(bytes)))
        .map_err(|e| format!("failed to build Cloudflare DNS record request: {e}"))?;

    let deadline = tokio::time::Instant::now() + DNS_API_TIMEOUT;
    let resp = tokio::time::timeout_at(deadline, client.request(req))
        .await
        .map_err(|_| "Cloudflare DNS create API timed out".to_string())?
        .map_err(|e| format!("Cloudflare DNS create API error: {e}"))?;
    let body = tokio::time::timeout_at(deadline, read_limited_body(resp.into_body(), 256 * 1024))
        .await
        .map_err(|_| "Cloudflare DNS create body read timed out".to_string())?
        .map_err(|e| format!("Cloudflare DNS create body error: {e:?}"))?;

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
