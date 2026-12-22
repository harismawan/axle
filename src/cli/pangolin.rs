use super::common::{
    extend_csv, parse_nonzero_port, parse_positive_duration, parse_socket_addr_cli, split_os_flag,
    CommonServerFlags,
};
use axle::pangolin::access_log_options::{AccessLogFormat, AccessLogOptions, FieldMode};
use axle::pangolin::metrics_export::{
    InfluxDb2Target, MetricsExportConfig, OtlpTarget, StatsdTarget,
};
use std::ffi::OsString;
use std::path::PathBuf;

pub(super) const PANGOLIN_USAGE: &str = "\
Run Axle as a full drop-in Traefik replacement in a Pangolin DMZ

Usage: axle pangolin [OPTIONS]

Options:
  --traefik-config <PATH>               Import Traefik's static traefik_config.yml (read at startup; other flags override it)
  --endpoint <URL>                      Pangolin traefik-config HTTP endpoint [default: $PANGOLIN_ENDPOINT or http://pangolin:3001/api/v1/traefik-config]
  --poll-interval <DURATION>            Config polling interval [default: 5s]
  --config-token <TOKEN>                Optional Bearer token for traefik-config [default: $TRAEFIK_CONFIG_TOKEN]
  --api-base-url <URL>                  Pangolin API base URL for Badger auth [default: derived from --endpoint]
  --dynamic-config <PATH>               Optional Traefik-format dynamic_config.yml (dashboard routes, middlewares, TCP transports)
  --dashboard-domain <DOMAIN>           Auto-generate Pangolin dashboard routes without dynamic_config.yml [default: $PANGOLIN_DASHBOARD_DOMAIN]
  --dashboard-next-url <URL>            Pangolin Next.js upstream URL [default: http://pangolin:3002]
  --dashboard-api-url <URL>             Pangolin API/WS upstream URL [default: http://pangolin:3000]
  --listen <IP:PORT>                    Primary HTTPS listener [default: 0.0.0.0:443]
  --http-listen <IP:PORT>               Plain-HTTP listener (redirects + ACME HTTP-01) [default: 0.0.0.0:80]
  --no-tls                              Run HTTP-only on --listen (disables TLS & ACME)
  --https-redirect                      Redirect plain HTTP to HTTPS (ACME challenges and /ping stay reachable)
  --https-redirect-port <PORT>          HTTPS port in redirect Location [default: omitted (443)]
  --https-redirect-temporary            Use 307 instead of 308 for --https-redirect
  --http3                               Enable HTTP/3 (QUIC) on --listen UDP port and advertise Alt-Svc
  --http3-advertised-port <PORT>        Override UDP port advertised in Alt-Svc header
  --admin-listen <IP:PORT>              Optional dedicated listener for /__health, /__ready, /__metrics, /ping
  --proxy-protocol                      Enable HAProxy PROXY protocol v1/v2 on public listeners
  --trusted-proxies <CIDR,...>          Comma-separated trusted proxy IPs/CIDRs
  --proxy-protocol-trusted-proxies <..> Separate L4 PROXY protocol trusted IPs/CIDRs
  --ping-on-web                         Serve GET/HEAD /ping on plain-HTTP listener (matches Traefik ping.entryPoint=web)
  --traefik-api                         Serve Traefik v3 read-only REST API (/api/*) on --admin-listen
  --traefik-api-listen <IP:PORT>        Optional dedicated listener for Traefik v3 read-only API (/api/*, /ping)
  --traefik-metrics                     Expose Traefik v3 Prometheus metrics on /__metrics (and /metrics on admin/API listeners)
  --http-entrypoint <NAME>              Traefik HTTP entryPoint name [default: web]
  --https-entrypoint <NAME>             Traefik HTTPS entryPoint name [default: websecure]
  --web-middlewares <NAME,...>          Middlewares prepended to every HTTP entryPoint router
  --websecure-middlewares <NAME,...>    Middlewares prepended to every HTTPS entryPoint router (e.g. crowdsec@file)
  --default-rule-syntax <v2|v3>         Rule syntax for routers without ruleSyntax (matches Traefik core.defaultRuleSyntax) [default: v3]
  --allow-encoded-slash                 Allow %2F/%2f in request paths (matches Traefik allowEncodedSlash; still blocks .. traversal)
  --access-log-file <PATH>              Write Traefik-format JSON Lines access logs for CrowdSec log parser
  --access-log-format <json|common>     Access log format [default: json]
  --access-log-status-codes <RANGE,...> Only log these statuses (e.g. 404,500-599); filters combine with OR
  --access-log-min-duration <DURATION>  Only log requests slower than this
  --access-log-retry-attempts           Only log requests that were retried upstream
  --access-log-fields-default <MODE>    Default JSON field mode (keep|drop) [default: keep]
  --access-log-field <NAME=MODE>        Per-field mode keep|drop|redact (repeatable, e.g. ClientHost=redact)
  --access-log-headers-default <MODE>   Default header mode (keep|drop|redact); credential headers are always redacted
  --access-log-header <NAME=MODE>       Per-header mode keep|drop|redact (repeatable, e.g. X-Real-Ip=keep)
  --metrics-statsd-address <HOST:PORT>  Push Traefik metrics to StatsD (UDP)
  --metrics-statsd-prefix <PREFIX>      StatsD metric prefix [default: traefik]
  --metrics-datadog-address <HOST:PORT> Push Traefik metrics to a Datadog agent (DogStatsD, UDP)
  --metrics-datadog-prefix <PREFIX>     Datadog metric prefix [default: traefik]
  --metrics-influxdb2-address <URL>     Push Traefik metrics to InfluxDB v2
  --metrics-influxdb2-token <TOKEN>     InfluxDB v2 API token [default: $INFLUXDB2_TOKEN]
  --metrics-influxdb2-org <ORG>         InfluxDB v2 organization
  --metrics-influxdb2-bucket <BUCKET>   InfluxDB v2 bucket
  --metrics-otlp-endpoint <URL>         Push Traefik metrics over OTLP/HTTP JSON (e.g. http://otel:4318/v1/metrics)
  --metrics-otlp-header <NAME=VALUE>    Extra OTLP metrics request header (repeatable)
  --metrics-push-interval <DURATION>    Push interval for all metric exporters [default: 10s]
  --acme-email <EMAIL>                  Let's Encrypt registration email [default: $ACME_EMAIL]
  --acme-storage <DIR>                  Directory for ACME account & certificates [default: $ACME_STORAGE or /letsencrypt]
  --acme-directory <URL>                ACME v2 directory URL [default: Let's Encrypt production]
  --acme-staging                        Use Let's Encrypt staging directory URL
  --acme-disable                        Disable built-in ACME client (use --static-cert/--static-key)
  --acme-challenge <MODE>               Default ACME challenge (auto|http01|tlsalpn01|dns01) [default: auto]
  --acme-resolver <NAME=CHALLENGE>      Per-certResolver challenge mapping (repeatable, e.g. letsencrypt-dns=dns01)
  --acme-eab-kid <KID>                  ACME External Account Binding (EAB) key ID [default: $ACME_EAB_KID]
  --acme-eab-hmac <BASE64URL_KEY>       ACME EAB base64url HMAC key [default: $ACME_EAB_HMAC]
  --acme-dns-provider <PROVIDER>        DNS-01 provider (cloudflare|digitalocean|porkbun|hetzner|duckdns|desec|route53|webhook|hook)
  --acme-cf-api-token <TOKEN>           Cloudflare API token for DNS-01 wildcard certs [default: $CF_DNS_API_TOKEN]
  --acme-dns-webhook-url <URL>          HTTP webhook URL for DNS-01 present/cleanup JSON requests
  --acme-dns-webhook-token <TOKEN>      Optional Bearer token for --acme-dns-webhook-url [default: $ACME_DNS_WEBHOOK_TOKEN]
  --acme-dns-hook <PATH>                External DNS-01 hook executable (present/cleanup <fqdn> <value>)
  --acme-dns-propagation-delay <DUR>    DNS-01 propagation wait before ACME trigger (1s..300s) [default: 10s]
  --import-traefik-acme <PATH>          Import existing certs from Traefik acme.json [default: <acme-storage>/acme.json]
  --acme-export-traefik-json <PATH>     Atomically write active ACME certs to Traefik acme.json (mode 0600)
  --static-cert <PATH>                  Optional static/wildcard TLS certificate PEM file
  --static-key <PATH>                   Optional static/wildcard TLS private key PEM file
  --insecure-skip-verify                Skip upstream HTTPS certificate verification (NOT recommended in production)
  --verify-upstream-tls                 Verify upstream HTTPS certificates (default)
  --trust-ips <CIDR,...>                Extra trusted proxy CIDRs for Badger real-IP extraction
  --disable-default-cf-ips              Disable Badger's built-in Cloudflare IP trust list
  --disable-raw-resources               Disable dynamic L4 raw TCP/UDP proxy listeners
  --l4-bind-ip <IP>                     Bind IP for dynamic L4 TCP/UDP listeners [default: 0.0.0.0]
  --tcp-entrypoint <NAME=PORT>          Map custom TCP entryPoint name to port (repeatable, e.g. ssh=2222)
  --udp-entrypoint <NAME=PORT>          Map custom UDP entryPoint name to port (repeatable, e.g. wg=51820)
  --default-timeout <DURATION>          Default upstream timeout [default: 30m]
  --connect-timeout <DURATION>          Upstream TCP connect timeout [default: 10s]
  --max-body-bytes <SIZE>               Max request body size [default: 10g]
  --idle-timeout <DURATION>             Keep-alive and WebSocket idle timeout [default: 5m]
  --write-timeout <DURATION>            Slow-reader response write timeout [default: 5m]
  --tracing-enabled                     Enable OpenTelemetry span export & W3C trace propagation
  --tracing-endpoint <URL>              OTLP collector endpoint URL (fallback: $OTEL_EXPORTER_OTLP_TRACES_ENDPOINT / $OTEL_EXPORTER_OTLP_ENDPOINT)
  --tracing-protocol <grpc|http>        OTLP transport protocol [default: $OTEL_EXPORTER_OTLP_TRACES_PROTOCOL / $OTEL_EXPORTER_OTLP_PROTOCOL or grpc]
  --tracing-service-name <NAME>         OpenTelemetry service.name [default: $OTEL_SERVICE_NAME or axle-pangolin]
  --tracing-sample-ratio <FLOAT>        ParentBased head sampling ratio in [0.0, 1.0] [default: 1.0]
  --tracing-trust-incoming              Trust incoming W3C traceparent/tracestate headers as parent context
  --log-level <LEVEL>                   Log level (trace|debug|info|warn|error) [default: info]
  --log-format <pretty|json>            Log format [default: json]
  -h, --help                            Print help";

#[derive(PartialEq)]
pub(crate) struct PangolinCliArgs {
    pub endpoint: String,
    pub poll_interval: std::time::Duration,
    pub config_token: Option<String>,
    pub api_base_url: Option<String>,
    pub dynamic_config: Option<PathBuf>,
    pub dashboard_domain: Option<String>,
    pub dashboard_next_url: String,
    pub dashboard_api_url: String,
    pub listen: String,
    pub http_listen: Option<String>,
    pub no_tls: bool,
    pub https_redirect: Option<axle::config::HttpsRedirectConfig>,
    pub http3: bool,
    pub http3_advertised_port: Option<u16>,
    pub admin_listen: Option<String>,
    pub proxy_protocol: bool,
    pub trusted_proxies: Vec<String>,
    pub proxy_protocol_trusted_proxies: Vec<String>,
    pub ping_on_web: bool,
    pub traefik_api: bool,
    pub traefik_api_listen: Option<String>,
    pub traefik_metrics: bool,
    pub http_entrypoint: String,
    pub https_entrypoint: String,
    pub web_middlewares: Vec<String>,
    pub websecure_middlewares: Vec<String>,
    pub allow_encoded_slash: bool,
    pub default_rule_syntax: axle::pangolin::rule::RuleSyntax,
    pub access_log_file: Option<PathBuf>,
    pub access_log_options: axle::pangolin::access_log_options::AccessLogOptions,
    pub metrics_export: axle::pangolin::metrics_export::MetricsExportConfig,
    pub acme_email: String,
    pub acme_storage: PathBuf,
    pub acme_directory: String,
    pub acme_disable: bool,
    pub acme_challenge: axle::acme::client::AcmeChallengeType,
    pub acme_resolvers: std::collections::HashMap<String, axle::acme::client::AcmeChallengeType>,
    pub acme_eab: Option<axle::acme::crypto::AcmeEabConfig>,
    pub acme_dns_provider: Option<axle::acme::dns::Dns01Provider>,
    pub acme_dns_propagation_delay: std::time::Duration,
    pub import_traefik_acme: Option<PathBuf>,
    pub acme_export_traefik_json: Option<PathBuf>,
    pub static_cert: Option<PathBuf>,
    pub static_key: Option<PathBuf>,
    pub insecure_skip_verify: bool,
    pub trust_ips: Vec<String>,
    pub disable_default_cf_ips: bool,
    pub allow_raw_resources: bool,
    pub l4_bind_ip: std::net::IpAddr,
    pub tcp_entrypoints: std::collections::BTreeMap<String, u16>,
    pub udp_entrypoints: std::collections::BTreeMap<String, u16>,
    pub default_timeout: std::time::Duration,
    pub connect_timeout: std::time::Duration,
    pub max_body_bytes: usize,
    pub idle_timeout: std::time::Duration,
    pub write_timeout: std::time::Duration,
    pub tracing: axle::config::TracingConfig,
    pub log_level: String,
    pub log_format: String,
}

impl std::fmt::Debug for PangolinCliArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PangolinCliArgs")
            .field(
                "endpoint",
                &axle::config::redact_configured_url(&self.endpoint),
            )
            .field("poll_interval", &self.poll_interval)
            .field(
                "config_token",
                &self.config_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "api_base_url",
                &self
                    .api_base_url
                    .as_deref()
                    .map(axle::config::redact_configured_url),
            )
            .field("dynamic_config", &self.dynamic_config)
            .field("listen", &self.listen)
            .field("http_listen", &self.http_listen)
            .field("no_tls", &self.no_tls)
            .field("http3", &self.http3)
            .field("admin_listen", &self.admin_listen)
            .field("proxy_protocol", &self.proxy_protocol)
            .field("trusted_proxies", &self.trusted_proxies)
            .field(
                "proxy_protocol_trusted_proxies",
                &self.proxy_protocol_trusted_proxies,
            )
            .field("ping_on_web", &self.ping_on_web)
            .field("traefik_api", &self.traefik_api)
            .field("traefik_api_listen", &self.traefik_api_listen)
            .field("traefik_metrics", &self.traefik_metrics)
            .field("acme_challenge", &self.acme_challenge)
            .field("acme_resolvers", &self.acme_resolvers)
            .field("acme_eab", &self.acme_eab)
            .field("acme_dns_provider", &self.acme_dns_provider)
            .field(
                "acme_dns_propagation_delay",
                &self.acme_dns_propagation_delay,
            )
            .field("acme_export_traefik_json", &self.acme_export_traefik_json)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("allow_raw_resources", &self.allow_raw_resources)
            .finish()
    }
}

fn parse_l4_entrypoint_mapping(
    flag: &str,
    raw: &str,
    out: &mut std::collections::BTreeMap<String, u16>,
) -> Result<(), i32> {
    let mut added = false;
    for part in raw.split(',') {
        let entry = part.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((name_raw, port_raw)) = entry.split_once('=') else {
            eprintln!("error: invalid {flag} '{entry}' (expected NAME=PORT)");
            return Err(2);
        };
        let name = name_raw.trim();
        if name.is_empty() {
            eprintln!("error: empty entrypoint name in {flag} '{entry}'");
            return Err(2);
        }
        let port: u16 = port_raw.trim().parse().map_err(|_| {
            eprintln!("error: invalid port in {flag} '{entry}' (expected 1..=65535)");
            2
        })?;
        if port == 0 {
            eprintln!("error: port must be 1..=65535 in {flag} '{entry}'");
            return Err(2);
        }
        out.insert(name.to_string(), port);
        added = true;
    }
    if !added {
        eprintln!("error: empty value for {flag} (expected NAME=PORT)");
        return Err(2);
    }
    Ok(())
}

fn try_parse_access_log_flag(
    opts: &mut AccessLogOptions,
    flag: &str,
    next_val: &mut impl FnMut(&str) -> Result<String, i32>,
) -> Result<bool, i32> {
    let invalid = |e: String| {
        eprintln!("error: {flag}: {e}");
        2
    };
    let name_mode = |raw: &str| -> Result<(String, FieldMode), i32> {
        let (name, mode) = raw
            .split_once('=')
            .filter(|(n, _)| !n.trim().is_empty())
            .ok_or_else(|| invalid(format!("invalid value '{raw}' (expected NAME=MODE)")))?;
        Ok((
            name.trim().to_string(),
            FieldMode::parse(mode).map_err(invalid)?,
        ))
    };
    match flag {
        "--access-log-format" => {
            opts.format = AccessLogFormat::parse(&next_val(flag)?).map_err(invalid)?;
        }
        "--access-log-status-codes" => {
            for part in next_val(flag)?.split(',').filter(|p| !p.trim().is_empty()) {
                opts.status_ranges
                    .push(AccessLogOptions::parse_status_range(part).map_err(invalid)?);
            }
        }
        "--access-log-min-duration" => {
            opts.min_duration = Some(parse_positive_duration(flag, &next_val(flag)?)?);
        }
        "--access-log-fields-default" => {
            opts.fields_default = Some(match FieldMode::parse(&next_val(flag)?) {
                Ok(FieldMode::Redact) => {
                    return Err(invalid("expected keep or drop".to_string()));
                }
                Ok(mode) => mode,
                Err(e) => return Err(invalid(e)),
            });
        }
        "--access-log-field" => {
            let (name, mode) = name_mode(&next_val(flag)?)?;
            opts.fields.insert(name, mode);
        }
        "--access-log-headers-default" => {
            opts.headers_default = Some(FieldMode::parse(&next_val(flag)?).map_err(invalid)?);
        }
        "--access-log-header" => {
            let (name, mode) = name_mode(&next_val(flag)?)?;
            let name = http::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| invalid(format!("invalid header name '{name}'")))?;
            opts.headers.insert(name, mode);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

#[derive(Default)]
struct MetricsFlags {
    statsd_address: Option<String>,
    statsd_prefix: Option<String>,
    datadog_address: Option<String>,
    datadog_prefix: Option<String>,
    influx_address: Option<String>,
    influx_token: Option<String>,
    influx_org: String,
    influx_bucket: String,
    otlp_endpoint: Option<String>,
    otlp_headers: Vec<(http::HeaderName, http::HeaderValue)>,
    push_interval: Option<std::time::Duration>,
}

impl MetricsFlags {
    fn try_parse_kv(
        &mut self,
        flag: &str,
        next_val: &mut impl FnMut(&str) -> Result<String, i32>,
    ) -> Result<bool, i32> {
        match flag {
            "--metrics-statsd-address" => self.statsd_address = Some(next_val(flag)?),
            "--metrics-statsd-prefix" => self.statsd_prefix = Some(next_val(flag)?),
            "--metrics-datadog-address" => self.datadog_address = Some(next_val(flag)?),
            "--metrics-datadog-prefix" => self.datadog_prefix = Some(next_val(flag)?),
            "--metrics-influxdb2-address" => self.influx_address = Some(next_val(flag)?),
            "--metrics-influxdb2-token" => self.influx_token = Some(next_val(flag)?),
            "--metrics-influxdb2-org" => self.influx_org = next_val(flag)?,
            "--metrics-influxdb2-bucket" => self.influx_bucket = next_val(flag)?,
            "--metrics-otlp-endpoint" => self.otlp_endpoint = Some(next_val(flag)?),
            "--metrics-otlp-header" => {
                let raw = next_val(flag)?;
                let parsed = raw.split_once('=').and_then(|(n, v)| {
                    let name = http::HeaderName::from_bytes(n.trim().as_bytes()).ok()?;
                    let mut value = http::HeaderValue::from_str(v.trim()).ok()?;
                    value.set_sensitive(true);
                    Some((name, value))
                });
                let Some(header) = parsed else {
                    // The value may be a credential, so it is not echoed.
                    eprintln!("error: invalid {flag} (expected NAME=VALUE)");
                    return Err(2);
                };
                self.otlp_headers.push(header);
            }
            "--metrics-push-interval" => {
                self.push_interval = Some(parse_positive_duration(flag, &next_val(flag)?)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn finish(self) -> Result<MetricsExportConfig, i32> {
        let statsd_target = |address: Option<String>, prefix: Option<String>| {
            address.map(|address| StatsdTarget {
                address,
                prefix: prefix.unwrap_or_else(|| "traefik".to_string()),
            })
        };
        let influx_token = self
            .influx_token
            .or_else(|| non_empty_env("INFLUXDB2_TOKEN"))
            .unwrap_or_default();
        let cfg = MetricsExportConfig {
            push_interval: self
                .push_interval
                .unwrap_or(axle::pangolin::metrics_export::DEFAULT_PUSH_INTERVAL),
            statsd: statsd_target(self.statsd_address, self.statsd_prefix),
            datadog: statsd_target(self.datadog_address, self.datadog_prefix),
            influxdb2: self.influx_address.map(|address| InfluxDb2Target {
                address,
                token: influx_token,
                org: self.influx_org,
                bucket: self.influx_bucket,
            }),
            otlp: self.otlp_endpoint.map(|endpoint| OtlpTarget {
                endpoint: with_default_otlp_path(endpoint),
                headers: self.otlp_headers,
            }),
        };
        cfg.validate().map_err(|e| {
            eprintln!("error: {e}");
            2
        })?;
        Ok(cfg)
    }
}

/// OTLP/HTTP exporters post metrics to `/v1/metrics` when the URL has no path.
fn with_default_otlp_path(endpoint: String) -> String {
    match endpoint.parse::<http::Uri>() {
        Ok(u) if u.path() == "/" && u.query().is_none() => {
            format!("{}/v1/metrics", endpoint.trim_end_matches('/'))
        }
        _ => endpoint,
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_dns_provider(
    explicit_provider: Option<&str>,
    cf_token: Option<String>,
    cf_cli_explicit: bool,
    webhook_url: Option<String>,
    webhook_token: Option<String>,
    hook_cmd: Option<PathBuf>,
) -> Result<Option<axle::acme::dns::Dns01Provider>, String> {
    use axle::acme::dns::Dns01Provider;

    let do_token = non_empty_env("DO_AUTH_TOKEN");
    let pb_key = non_empty_env("PORKBUN_API_KEY");
    let pb_secret = non_empty_env("PORKBUN_SECRET_API_KEY");
    let hetzner_key = non_empty_env("HETZNER_API_KEY");
    let duckdns_token = non_empty_env("DUCKDNS_TOKEN");
    let desec_token = non_empty_env("DESEC_TOKEN");
    let aws_key = non_empty_env("AWS_ACCESS_KEY_ID");
    let aws_secret = non_empty_env("AWS_SECRET_ACCESS_KEY");
    let aws_session = non_empty_env("AWS_SESSION_TOKEN");

    let resolved_name = explicit_provider
        .map(|s| s.trim().to_ascii_lowercase())
        .or_else(|| {
            if cf_cli_explicit && cf_token.is_some() {
                Some("cloudflare".to_string())
            } else if webhook_url.is_some() {
                Some("webhook".to_string())
            } else if hook_cmd.is_some() {
                Some("hook".to_string())
            } else if cf_token.is_some() {
                Some("cloudflare".to_string())
            } else if do_token.is_some() {
                Some("digitalocean".to_string())
            } else if pb_key.is_some() && pb_secret.is_some() {
                Some("porkbun".to_string())
            } else if hetzner_key.is_some() {
                Some("hetzner".to_string())
            } else if duckdns_token.is_some() {
                Some("duckdns".to_string())
            } else if desec_token.is_some() {
                Some("desec".to_string())
            } else if aws_key.is_some() && aws_secret.is_some() {
                Some("route53".to_string())
            } else {
                None
            }
        });

    let Some(name) = resolved_name else {
        return Ok(None);
    };

    match name.as_str() {
        "cloudflare" | "cf" => {
            let api_token = cf_token.ok_or_else(|| {
                "--acme-dns-provider=cloudflare requires --acme-cf-api-token or CF_DNS_API_TOKEN"
                    .to_string()
            })?;
            Ok(Some(Dns01Provider::Cloudflare {
                api_token,
                api_base: None,
            }))
        }
        "digitalocean" | "do" => {
            let api_token = do_token.ok_or_else(|| {
                "--acme-dns-provider=digitalocean requires DO_AUTH_TOKEN".to_string()
            })?;
            Ok(Some(Dns01Provider::DigitalOcean {
                api_token,
                api_base: None,
            }))
        }
        "porkbun" => match (pb_key, pb_secret) {
            (Some(api_key), Some(secret_api_key)) => Ok(Some(Dns01Provider::Porkbun {
                api_key,
                secret_api_key,
                api_base: None,
            })),
            _ => Err(
                "--acme-dns-provider=porkbun requires PORKBUN_API_KEY and PORKBUN_SECRET_API_KEY"
                    .to_string(),
            ),
        },
        "hetzner" => {
            let api_key = hetzner_key.ok_or_else(|| {
                "--acme-dns-provider=hetzner requires HETZNER_API_KEY".to_string()
            })?;
            Ok(Some(Dns01Provider::Hetzner {
                api_key,
                api_base: None,
            }))
        }
        "duckdns" => {
            let token = duckdns_token.ok_or_else(|| {
                "--acme-dns-provider=duckdns requires DUCKDNS_TOKEN".to_string()
            })?;
            Ok(Some(Dns01Provider::DuckDns {
                token,
                api_base: None,
            }))
        }
        "desec" => {
            let token = desec_token
                .ok_or_else(|| "--acme-dns-provider=desec requires DESEC_TOKEN".to_string())?;
            Ok(Some(Dns01Provider::DeSec {
                token,
                api_base: None,
            }))
        }
        "route53" => match (aws_key, aws_secret) {
            (Some(access_key_id), Some(secret_access_key)) => Ok(Some(Dns01Provider::Route53 {
                access_key_id,
                secret_access_key,
                session_token: aws_session,
                api_base: None,
            })),
            _ => Err(
                "--acme-dns-provider=route53 requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
                    .to_string(),
            ),
        },
        "webhook" => {
            let url = webhook_url.ok_or_else(|| {
                "--acme-dns-provider=webhook requires --acme-dns-webhook-url".to_string()
            })?;
            Ok(Some(Dns01Provider::Webhook {
                url,
                token: webhook_token,
            }))
        }
        "hook" => {
            let command = hook_cmd.ok_or_else(|| {
                "--acme-dns-provider=hook requires --acme-dns-hook <PATH>".to_string()
            })?;
            Ok(Some(Dns01Provider::Hook { command }))
        }
        other => Err(format!(
            "unrecognized --acme-dns-provider '{other}' (expected cloudflare, digitalocean, porkbun, hetzner, duckdns, desec, route53, webhook, or hook)"
        )),
    }
}

const MAX_TRAEFIK_CONFIG_BYTES: u64 = 1024 * 1024;

/// Expand `--traefik-config` into flags placed before the explicit ones, so the latter win.
fn expand_traefik_config(args: Vec<OsString>) -> Result<Vec<OsString>, i32> {
    let mut path: Option<OsString> = None;
    for (i, arg) in args.iter().enumerate() {
        let (flag, inline) = split_os_flag(arg);
        if flag == "--traefik-config" {
            path = inline.or_else(|| args.get(i + 1).cloned());
        }
    }
    let Some(path) = path.map(PathBuf::from) else {
        return Ok(args);
    };
    let fail = |e: String| {
        eprintln!("error: --traefik-config '{}': {e}", path.display());
        2
    };
    let bytes =
        axle::pangolin::static_config::read_static_config_file(&path, MAX_TRAEFIK_CONFIG_BYTES)
            .map_err(fail)?;
    let import =
        axle::pangolin::static_config::import_traefik_static_config(&bytes).map_err(fail)?;
    for warning in &import.warnings {
        eprintln!("warning: --traefik-config: {warning}");
    }
    let no_tls = args.iter().any(|a| a == "--no-tls");
    Ok(import
        .args
        .into_iter()
        // `--no-tls` has no "off" counterpart for these, so it cancels the imported ones.
        .filter(|a| !no_tls || !(a.starts_with("--https-redirect") || a.starts_with("--http3")))
        .map(OsString::from)
        .chain(args)
        .collect())
}

pub(super) fn parse_pangolin_flags(
    args: impl Iterator<Item = OsString>,
) -> Result<PangolinCliArgs, i32> {
    let mut args = expand_traefik_config(args.collect())?.into_iter();
    let mut common = CommonServerFlags::new("0.0.0.0:443");
    let mut endpoint = std::env::var("PANGOLIN_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://pangolin:3001/api/v1/traefik-config".to_string());
    let mut poll_interval = std::time::Duration::from_secs(5);
    let mut config_token = std::env::var("TRAEFIK_CONFIG_TOKEN")
        .ok()
        .or_else(|| std::env::var("PANGOLIN_CONFIG_TOKEN").ok())
        .filter(|s| !s.trim().is_empty());
    let mut api_base_url = None;
    let mut dynamic_config = None;
    let mut dashboard_domain = std::env::var("PANGOLIN_DASHBOARD_DOMAIN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut dashboard_next_url = "http://pangolin:3002".to_string();
    let mut dashboard_api_url = "http://pangolin:3000".to_string();
    let mut http_listen: Option<String> = Some("0.0.0.0:80".to_string());
    let mut no_tls = false;
    let mut https_redirect = false;
    let mut https_redirect_port = None;
    let mut https_redirect_temporary = false;
    let mut http3 = false;
    let mut ping_on_web = false;
    let mut traefik_api = false;
    let mut traefik_api_listen = None;
    let mut traefik_metrics = false;
    let mut http_entrypoint = "web".to_string();
    let mut https_entrypoint = "websecure".to_string();
    let mut web_middlewares = Vec::new();
    let mut websecure_middlewares = Vec::new();
    let mut allow_encoded_slash = false;
    let mut default_rule_syntax = axle::pangolin::rule::RuleSyntax::V3;
    let mut access_log_file = None;
    let mut access_log_options = AccessLogOptions::default();
    let mut metrics = MetricsFlags::default();
    let mut acme_email = std::env::var("ACME_EMAIL").unwrap_or_default();
    let mut acme_storage = PathBuf::from(
        std::env::var("ACME_STORAGE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/letsencrypt".to_string()),
    );
    let mut acme_directory = axle::acme::client::LETS_ENCRYPT_PRODUCTION.to_string();
    let mut acme_disable = false;
    let mut acme_challenge = axle::acme::client::AcmeChallengeType::Auto;
    let mut acme_resolvers: std::collections::HashMap<
        String,
        axle::acme::client::AcmeChallengeType,
    > = std::collections::HashMap::new();
    let mut acme_eab_kid = std::env::var("ACME_EAB_KID")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut acme_eab_hmac = std::env::var("ACME_EAB_HMAC")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut acme_dns_provider_name: Option<String> = None;
    let mut acme_cf_api_token = std::env::var("CF_DNS_API_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut acme_cf_cli_explicit = false;
    let mut acme_dns_webhook_url: Option<String> = None;
    let mut acme_dns_webhook_token = std::env::var("ACME_DNS_WEBHOOK_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut acme_dns_hook: Option<PathBuf> = None;
    let mut acme_dns_propagation_delay = axle::acme::dns::DEFAULT_DNS_PROPAGATION_DELAY;
    let mut import_traefik_acme = None;
    let mut acme_export_traefik_json = None;
    let mut static_cert = None;
    let mut static_key = None;
    let mut insecure_skip_verify = false;
    let mut trust_ips = Vec::new();
    let mut disable_default_cf_ips = false;
    let mut allow_raw_resources = true;
    let mut l4_bind_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    let mut tcp_entrypoints = std::collections::BTreeMap::new();
    let mut udp_entrypoints = std::collections::BTreeMap::new();

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            println!("{PANGOLIN_USAGE}");
            return Err(0);
        }
        if common.try_parse_bool(&arg) {
            continue;
        }
        if arg == "--no-tls" {
            no_tls = true;
            continue;
        }
        if arg == "--https-redirect" {
            https_redirect = true;
            continue;
        }
        if arg == "--https-redirect-temporary" {
            https_redirect_temporary = true;
            continue;
        }
        if arg == "--http3" {
            http3 = true;
            continue;
        }
        if arg == "--acme-staging" {
            acme_directory = axle::acme::client::LETS_ENCRYPT_STAGING.to_string();
            continue;
        }
        if arg == "--acme-disable" {
            acme_disable = true;
            continue;
        }
        if arg == "--verify-upstream-tls" {
            insecure_skip_verify = false;
            continue;
        }
        if arg == "--insecure-skip-verify" {
            insecure_skip_verify = true;
            continue;
        }
        if arg == "--disable-default-cf-ips" {
            disable_default_cf_ips = true;
            continue;
        }
        if arg == "--disable-raw-resources" {
            allow_raw_resources = false;
            continue;
        }
        if arg == "--allow-encoded-slash" {
            allow_encoded_slash = true;
            continue;
        }
        if arg == "--ping-on-web" {
            ping_on_web = true;
            continue;
        }
        if arg == "--traefik-api" {
            traefik_api = true;
            continue;
        }
        if arg == "--access-log-retry-attempts" {
            access_log_options.only_retries = true;
            continue;
        }
        if arg == "--traefik-metrics" {
            traefik_metrics = true;
            continue;
        }

        let (flag_owned, inline_os_val) = split_os_flag(&arg);
        let flag = flag_owned.as_str();
        let mut next_os_val = |name: &str| -> Result<OsString, i32> {
            if let Some(v) = inline_os_val.clone() {
                return Ok(v);
            }
            match args.next() {
                Some(v) => Ok(v),
                None => {
                    eprintln!("error: a value is required for '{name}'");
                    Err(2)
                }
            }
        };
        let mut next_val = |name: &str| -> Result<String, i32> {
            next_os_val(name).map(|v| v.to_string_lossy().into_owned())
        };

        if common.try_parse_kv(flag, &mut next_val)?
            || try_parse_access_log_flag(&mut access_log_options, flag, &mut next_val)?
            || metrics.try_parse_kv(flag, &mut next_val)?
        {
            continue;
        }

        match flag {
            "--traefik-config" => {
                next_os_val("--traefik-config")?;
            }
            "--https-redirect-port" => {
                let v = next_val("--https-redirect-port")?;
                https_redirect_port = Some(parse_nonzero_port("--https-redirect-port", &v)?);
            }
            "--endpoint" => endpoint = next_val("--endpoint")?,
            "--poll-interval" => {
                let v = next_val("--poll-interval")?;
                poll_interval = parse_positive_duration("--poll-interval", &v)?;
            }
            "--config-token" => config_token = Some(next_val("--config-token")?),
            "--api-base-url" => api_base_url = Some(next_val("--api-base-url")?),
            "--dynamic-config" => {
                dynamic_config = Some(PathBuf::from(next_os_val("--dynamic-config")?))
            }
            "--dashboard-domain" => dashboard_domain = Some(next_val("--dashboard-domain")?),
            "--dashboard-next-url" => dashboard_next_url = next_val("--dashboard-next-url")?,
            "--dashboard-api-url" => dashboard_api_url = next_val("--dashboard-api-url")?,
            "--http-listen" => {
                let v = next_val("--http-listen")?;
                http_listen = if v.is_empty() || v.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(v)
                };
            }
            "--traefik-api-listen" => {
                traefik_api_listen = Some(next_val("--traefik-api-listen")?);
            }
            "--http-entrypoint" => http_entrypoint = next_val("--http-entrypoint")?,
            "--https-entrypoint" => https_entrypoint = next_val("--https-entrypoint")?,
            "--web-middlewares" => {
                let v = next_val("--web-middlewares")?;
                extend_csv(&mut web_middlewares, &v);
            }
            "--websecure-middlewares" => {
                let v = next_val("--websecure-middlewares")?;
                extend_csv(&mut websecure_middlewares, &v);
            }
            "--default-rule-syntax" => {
                let v = next_val("--default-rule-syntax")?;
                default_rule_syntax = axle::pangolin::rule::RuleSyntax::parse(&v).map_err(|e| {
                    eprintln!("error: invalid --default-rule-syntax: {e}");
                    2
                })?;
            }
            "--access-log-file" => {
                access_log_file = Some(PathBuf::from(next_os_val("--access-log-file")?));
            }
            "--acme-email" => acme_email = next_val("--acme-email")?,
            "--acme-storage" => acme_storage = PathBuf::from(next_os_val("--acme-storage")?),
            "--acme-directory" => acme_directory = next_val("--acme-directory")?,
            "--acme-challenge" => {
                let v = next_val("--acme-challenge")?;
                acme_challenge = axle::acme::client::AcmeChallengeType::parse(&v).map_err(|e| {
                    eprintln!("error: {e}");
                    2
                })?;
            }
            "--acme-resolver" => {
                let v = next_val("--acme-resolver")?;
                for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let Some((name, chal)) = item.split_once('=') else {
                        eprintln!(
                            "error: invalid --acme-resolver '{item}' (expected NAME=CHALLENGE)"
                        );
                        return Err(2);
                    };
                    let name = name.trim();
                    if name.is_empty() {
                        eprintln!("error: --acme-resolver name must not be empty");
                        return Err(2);
                    }
                    let parsed =
                        axle::acme::client::AcmeChallengeType::parse(chal).map_err(|e| {
                            eprintln!("error: invalid --acme-resolver '{item}': {e}");
                            2
                        })?;
                    acme_resolvers.insert(name.to_string(), parsed);
                }
            }
            "--acme-eab-kid" => acme_eab_kid = Some(next_val("--acme-eab-kid")?),
            "--acme-eab-hmac" => acme_eab_hmac = Some(next_val("--acme-eab-hmac")?),
            "--acme-dns-provider" => {
                acme_dns_provider_name = Some(next_val("--acme-dns-provider")?)
            }
            "--acme-cf-api-token" => {
                acme_cf_api_token = Some(next_val("--acme-cf-api-token")?);
                acme_cf_cli_explicit = true;
            }
            "--acme-dns-webhook-url" => {
                acme_dns_webhook_url = Some(next_val("--acme-dns-webhook-url")?)
            }
            "--acme-dns-webhook-token" => {
                acme_dns_webhook_token = Some(next_val("--acme-dns-webhook-token")?)
            }
            "--acme-dns-hook" => {
                acme_dns_hook = Some(PathBuf::from(next_os_val("--acme-dns-hook")?))
            }
            "--acme-dns-propagation-delay" => {
                let v = next_val("--acme-dns-propagation-delay")?;
                let dur = parse_positive_duration("--acme-dns-propagation-delay", &v)?;
                if dur < std::time::Duration::from_secs(1)
                    || dur > axle::acme::dns::MAX_DNS_PROPAGATION_DELAY
                {
                    eprintln!(
                        "error: --acme-dns-propagation-delay must be between 1s and {}s",
                        axle::acme::dns::MAX_DNS_PROPAGATION_DELAY.as_secs()
                    );
                    return Err(2);
                }
                acme_dns_propagation_delay = dur;
            }
            "--import-traefik-acme" => {
                import_traefik_acme = Some(PathBuf::from(next_os_val("--import-traefik-acme")?))
            }
            "--acme-export-traefik-json" => {
                acme_export_traefik_json =
                    Some(PathBuf::from(next_os_val("--acme-export-traefik-json")?))
            }
            "--static-cert" => static_cert = Some(PathBuf::from(next_os_val("--static-cert")?)),
            "--static-key" => static_key = Some(PathBuf::from(next_os_val("--static-key")?)),
            "--trust-ips" => {
                let v = next_val("--trust-ips")?;
                extend_csv(&mut trust_ips, &v);
            }
            "--l4-bind-ip" => {
                let v = next_val("--l4-bind-ip")?;
                l4_bind_ip = v.parse().map_err(|_| {
                    eprintln!("error: invalid --l4-bind-ip '{v}'");
                    2
                })?;
            }
            "--tcp-entrypoint" => {
                let v = next_val("--tcp-entrypoint")?;
                parse_l4_entrypoint_mapping("--tcp-entrypoint", &v, &mut tcp_entrypoints)?;
            }
            "--udp-entrypoint" => {
                let v = next_val("--udp-entrypoint")?;
                parse_l4_entrypoint_mapping("--udp-entrypoint", &v, &mut udp_entrypoints)?;
            }
            other => {
                let shown = super::shown_argument(other.as_ref());
                eprintln!("error: unrecognized flag '{shown}' for 'axle pangolin'");
                return Err(2);
            }
        }
    }

    // Apply `--no-tls` after flag parsing so `--no-tls --http-listen ...` and
    // `--http-listen ... --no-tls` behave identically.
    if no_tls {
        acme_disable = true;
        http_listen = None;
    }

    if (https_redirect_port.is_some() || https_redirect_temporary) && !https_redirect {
        eprintln!(
            "error: --https-redirect-port and --https-redirect-temporary require --https-redirect"
        );
        return Err(2);
    }
    if https_redirect && http_listen.is_none() {
        eprintln!("error: --https-redirect requires TLS and a plain-HTTP --http-listen");
        return Err(2);
    }
    let https_redirect = https_redirect.then(|| axle::config::HttpsRedirectConfig {
        enabled: true,
        status_code: if https_redirect_temporary { 307 } else { 308 },
        port: https_redirect_port,
        exclude_paths: vec!["/.well-known/acme-challenge/".to_string()],
    });

    let (parsed_listen, parsed_http_listen, parsed_admin_listen) =
        common.validate_common(http_listen.as_deref())?;

    if let Some(addr) = &traefik_api_listen {
        let sa = parse_socket_addr_cli("--traefik-api-listen", addr)?;
        if sa.port() != 0
            && (sa == parsed_listen
                || parsed_http_listen == Some(sa)
                || parsed_admin_listen == Some(sa))
        {
            eprintln!(
                "error: --traefik-api-listen '{addr}' must not collide with --listen/--http-listen/--admin-listen"
            );
            return Err(2);
        }
    }
    if static_cert.is_some() != static_key.is_some() {
        eprintln!("error: --static-cert and --static-key must be provided together");
        return Err(2);
    }
    if !no_tls && !acme_disable && http_listen.is_none() {
        if acme_challenge == axle::acme::client::AcmeChallengeType::Http01 {
            eprintln!(
                "error: --acme-challenge=http01 cannot be used with --http-listen=none (use tlsalpn01, dns01, or auto)"
            );
            return Err(2);
        }
        if let Some((res_name, _)) = acme_resolvers
            .iter()
            .find(|(_, &ch)| ch == axle::acme::client::AcmeChallengeType::Http01)
        {
            eprintln!(
                "error: --acme-resolver={res_name}=http01 cannot be used with --http-listen=none (use tlsalpn01 or dns01)"
            );
            return Err(2);
        }
    }
    if let (Some(ref imp), Some(ref exp)) = (&import_traefik_acme, &acme_export_traefik_json) {
        if axle::acme::manager::paths_equivalent(imp, exp) {
            eprintln!(
                "error: --import-traefik-acme and --acme-export-traefik-json must not point to the same path"
            );
            return Err(2);
        }
    }
    let acme_eab = match (acme_eab_kid, acme_eab_hmac) {
        (None, None) => None,
        (Some(kid), Some(hmac)) => {
            match axle::acme::crypto::AcmeEabConfig::from_base64url(kid, &hmac) {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    eprintln!("error: {e}");
                    return Err(2);
                }
            }
        }
        _ => {
            eprintln!(
                "error: --acme-eab-kid (ACME_EAB_KID) and --acme-eab-hmac (ACME_EAB_HMAC) must both be provided together"
            );
            return Err(2);
        }
    };
    if let Some(ref wh_url) = acme_dns_webhook_url {
        let valid_uri = wh_url.parse::<http::Uri>().ok().is_some_and(|u| {
            matches!(u.scheme_str(), Some("http") | Some("https")) && u.authority().is_some()
        });
        if !valid_uri {
            eprintln!(
                "error: invalid --acme-dns-webhook-url (expected http:// or https:// URL with host)"
            );
            return Err(2);
        }
    }
    let acme_dns_provider = resolve_dns_provider(
        acme_dns_provider_name.as_deref(),
        acme_cf_api_token,
        acme_cf_cli_explicit,
        acme_dns_webhook_url,
        acme_dns_webhook_token,
        acme_dns_hook,
    )
    .map_err(|e| {
        eprintln!("error: {e}");
        2
    })?;
    for cidr in &trust_ips {
        let valid =
            cidr.parse::<ipnet::IpNet>().is_ok() || cidr.parse::<std::net::IpAddr>().is_ok();
        if !valid {
            eprintln!("error: invalid IP/CIDR '{cidr}' in --trust-ips");
            return Err(2);
        }
    }

    #[cfg(target_pointer_width = "64")]
    const DEFAULT_PANGOLIN_MAX_BODY_BYTES: usize = 10 * 1024 * 1024 * 1024; // 10 GiB
    #[cfg(not(target_pointer_width = "64"))]
    const DEFAULT_PANGOLIN_MAX_BODY_BYTES: usize = 1024 * 1024 * 1024; // 1 GiB

    Ok(PangolinCliArgs {
        endpoint,
        poll_interval,
        config_token,
        api_base_url,
        dynamic_config,
        dashboard_domain,
        dashboard_next_url,
        dashboard_api_url,
        listen: common.listen,
        http_listen,
        no_tls,
        https_redirect,
        http3,
        http3_advertised_port: common.http3_advertised_port,
        admin_listen: common.admin_listen,
        proxy_protocol: common.proxy_protocol,
        trusted_proxies: common.trusted_proxies,
        proxy_protocol_trusted_proxies: common.proxy_protocol_trusted_proxies,
        ping_on_web,
        traefik_api,
        traefik_api_listen,
        traefik_metrics,
        http_entrypoint,
        https_entrypoint,
        web_middlewares,
        websecure_middlewares,
        allow_encoded_slash,
        default_rule_syntax,
        access_log_file,
        access_log_options,
        metrics_export: metrics.finish()?,
        acme_email,
        acme_storage,
        acme_directory,
        acme_disable,
        acme_challenge,
        acme_resolvers,
        acme_eab,
        acme_dns_provider,
        acme_dns_propagation_delay,
        import_traefik_acme,
        acme_export_traefik_json,
        static_cert,
        static_key,
        insecure_skip_verify,
        trust_ips,
        disable_default_cf_ips,
        allow_raw_resources,
        l4_bind_ip,
        tcp_entrypoints,
        udp_entrypoints,
        default_timeout: common
            .default_timeout
            .unwrap_or_else(|| std::time::Duration::from_secs(30 * 60)),
        connect_timeout: common
            .connect_timeout
            .unwrap_or_else(|| std::time::Duration::from_secs(10)),
        max_body_bytes: common
            .max_body_bytes
            .unwrap_or(DEFAULT_PANGOLIN_MAX_BODY_BYTES),
        idle_timeout: common
            .idle_timeout
            .unwrap_or_else(|| std::time::Duration::from_secs(300)),
        write_timeout: common
            .write_timeout
            .unwrap_or_else(|| std::time::Duration::from_secs(300)),
        tracing: common.tracing,
        log_level: common.log_level,
        log_format: common.log_format,
    })
}
