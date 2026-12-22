//! Push exporters for the Traefik-compatible metric set: StatsD, DogStatsD, InfluxDB v2, and
//! OTLP/HTTP (JSON). A background task periodically snapshots the Prometheus registry, so
//! request handling pays nothing extra for them.

use crate::metrics::Metrics;
use crate::proxy::l7::client::{UpstreamBody, UpstreamClient};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Uri};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::warn;

pub const DEFAULT_PUSH_INTERVAL: Duration = Duration::from_secs(10);
/// Keeps StatsD datagrams below a typical 1500-byte MTU.
const MAX_DATAGRAM_BYTES: usize = 1400;
const PUSH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsdTarget {
    pub address: String,
    pub prefix: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct InfluxDb2Target {
    pub address: String,
    pub token: String,
    pub org: String,
    pub bucket: String,
}

impl std::fmt::Debug for InfluxDb2Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InfluxDb2Target")
            .field(
                "address",
                &crate::config::redact_configured_url(&self.address),
            )
            .field("token", &"[REDACTED]")
            .field("org", &self.org)
            .field("bucket", &self.bucket)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OtlpTarget {
    pub endpoint: String,
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

impl std::fmt::Debug for OtlpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("OtlpTarget")
            .field(
                "endpoint",
                &crate::config::redact_configured_url(&self.endpoint),
            )
            .field("header_names", &names)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsExportConfig {
    pub push_interval: Duration,
    pub statsd: Option<StatsdTarget>,
    pub datadog: Option<StatsdTarget>,
    pub influxdb2: Option<InfluxDb2Target>,
    pub otlp: Option<OtlpTarget>,
}

impl Default for MetricsExportConfig {
    fn default() -> Self {
        Self {
            push_interval: DEFAULT_PUSH_INTERVAL,
            statsd: None,
            datadog: None,
            influxdb2: None,
            otlp: None,
        }
    }
}

impl MetricsExportConfig {
    pub fn is_enabled(&self) -> bool {
        self.statsd.is_some()
            || self.datadog.is_some()
            || self.influxdb2.is_some()
            || self.otlp.is_some()
    }

    pub fn validate(&self) -> Result<(), String> {
        for t in self.statsd.iter().chain(&self.datadog) {
            let port = t
                .address
                .rsplit_once(':')
                .and_then(|(h, p)| (!h.is_empty()).then(|| p.parse::<u16>().ok())?);
            if port.is_none_or(|p| p == 0) {
                return Err(format!(
                    "invalid StatsD address '{}'",
                    crate::config::redact_configured_url(&t.address)
                ));
            }
        }
        let urls = self
            .influxdb2
            .iter()
            .map(|t| &t.address)
            .chain(self.otlp.iter().map(|t| &t.endpoint));
        for url in urls {
            let ok = url.parse::<Uri>().is_ok_and(|u| {
                matches!(u.scheme_str(), Some("http" | "https")) && u.authority().is_some()
            });
            if !ok {
                return Err(format!(
                    "invalid metrics endpoint '{}' (expected http:// or https:// URL)",
                    crate::config::redact_configured_url(url)
                ));
            }
        }
        if let Some(t) = &self.influxdb2 {
            if t.org.is_empty() || t.bucket.is_empty() || t.token.is_empty() {
                return Err("InfluxDB2 metrics require token, org, and bucket".to_string());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Counter,
    Gauge,
}

type Labels = Vec<(String, String)>;

#[derive(Debug, Clone, PartialEq)]
struct Point {
    name: String,
    labels: Labels,
    kind: Kind,
    value: f64,
}

#[derive(Debug, Default, PartialEq)]
struct Histogram {
    /// `(upper bound, cumulative count)`, excluding `+Inf`.
    buckets: Vec<(f64, f64)>,
    sum: f64,
    count: f64,
}

#[derive(Debug, Default)]
struct Snapshot {
    points: Vec<Point>,
    histograms: BTreeMap<(String, Labels), Histogram>,
}

fn parse_labels(raw: &str) -> Labels {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some((key, after)) = rest.split_once("=\"") {
        let mut value = String::new();
        let mut chars = after.char_indices();
        let mut end = after.len();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => {
                    end = i + 1;
                    break;
                }
                '\\' => match chars.next() {
                    Some((_, 'n')) => value.push('\n'),
                    Some((_, other)) => value.push(other),
                    None => break,
                },
                other => value.push(other),
            }
        }
        out.push((key.trim_start_matches(',').trim().to_string(), value));
        rest = &after[end..];
    }
    out
}

/// Parse the Prometheus text exposition produced by our own registry.
fn parse_exposition(text: &str) -> Snapshot {
    let mut snap = Snapshot::default();
    let mut types: HashMap<&str, &str> = HashMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            if let Some((name, kind)) = rest.split_once(' ') {
                types.insert(name, kind.trim());
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let Some((series, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(value) = value.parse::<f64>() else {
            continue;
        };
        let (name, mut labels) = match series.split_once('{') {
            Some((n, l)) => (n, parse_labels(l.strip_suffix('}').unwrap_or(l))),
            None => (series, Vec::new()),
        };
        if let Some(kind) = types.get(name) {
            snap.points.push(Point {
                name: name.to_string(),
                labels,
                kind: if *kind == "counter" {
                    Kind::Counter
                } else {
                    Kind::Gauge
                },
                value,
            });
            continue;
        }
        let histogram_part = ["_bucket", "_sum", "_count"].iter().find_map(|suffix| {
            let base = name.strip_suffix(suffix)?;
            (types.get(base) == Some(&"histogram")).then_some((base, *suffix))
        });
        let Some((base, suffix)) = histogram_part else {
            continue;
        };
        let le = labels
            .iter()
            .position(|(k, _)| k == "le")
            .map(|i| labels.remove(i).1);
        let h = snap
            .histograms
            .entry((base.to_string(), labels))
            .or_default();
        match suffix {
            "_sum" => h.sum = value,
            "_count" => h.count = value,
            _ => {
                if let Some(bound) = le.and_then(|b| b.parse::<f64>().ok()) {
                    if bound.is_finite() {
                        h.buckets.push((bound, value));
                    }
                }
            }
        }
    }
    snap
}

/// Traefik's dotted metric name for its StatsD, Datadog, and InfluxDB providers.
fn dotted_name(prom: &str) -> String {
    match prom {
        "traefik_config_reloads_total" => "config.reload.total".into(),
        "traefik_config_last_reload_success" => "config.reload.lastSuccessTimestamp".into(),
        "traefik_open_connections" => "open.connections".into(),
        "traefik_tls_certs_not_after" => "tls.certs.notAfterTimestamp".into(),
        "traefik_entrypoint_requests_total" => "entrypoint.request.total".into(),
        "traefik_router_requests_total" => "router.request.total".into(),
        "traefik_service_requests_total" => "service.request.total".into(),
        "traefik_router_request_duration_seconds" => "router.request.duration".into(),
        other => other
            .strip_prefix("traefik_")
            .unwrap_or(other)
            .replace('_', "."),
    }
}

/// Per-flush increments of cumulative counters, tracked per full label set so a series pruned by
/// a config reload never makes another series' total look new.
#[derive(Default)]
struct DeltaTracker {
    last: HashMap<(String, Labels), f64>,
}

impl DeltaTracker {
    fn apply(&mut self, snap: &Snapshot) -> Snapshot {
        let mut next = HashMap::new();
        let mut delta = |name: String, labels: &Labels, value: f64| {
            let key = (name, labels.clone());
            let prev = self.last.get(&key).copied().unwrap_or(0.0);
            next.insert(key, value);
            // A pruned and re-created series restarts from zero.
            if value >= prev {
                value - prev
            } else {
                value
            }
        };
        let points = snap
            .points
            .iter()
            .map(|p| Point {
                value: match p.kind {
                    Kind::Counter => delta(p.name.clone(), &p.labels, p.value),
                    Kind::Gauge => p.value,
                },
                ..p.clone()
            })
            .collect();
        let histograms = snap
            .histograms
            .iter()
            .map(|((name, labels), h)| {
                let h = Histogram {
                    buckets: Vec::new(),
                    sum: delta(format!("{name}_sum"), labels, h.sum),
                    count: delta(format!("{name}_count"), labels, h.count),
                };
                ((name.clone(), labels.clone()), h)
            })
            .collect();
        self.last = next;
        Snapshot { points, histograms }
    }
}

fn statsd_safe(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '|' | ',' | '#' | '\n' | '\r' => '_',
            c => c,
        })
        .collect()
}

/// Render StatsD lines from a [`DeltaTracker`] snapshot. DogStatsD carries labels as tags; plain StatsD has no tags, so series
/// are summed across labels.
fn statsd_lines(snap: &Snapshot, prefix: &str, dogstatsd: bool) -> Vec<String> {
    let mut gauges: BTreeMap<(String, String), f64> = BTreeMap::new();
    let mut counters: BTreeMap<(String, String), f64> = BTreeMap::new();
    let tags = |labels: &Labels| {
        if !dogstatsd || labels.is_empty() {
            return String::new();
        }
        let joined: Vec<String> = labels
            .iter()
            .map(|(k, v)| format!("{k}:{}", statsd_safe(v)))
            .collect();
        format!("|#{}", joined.join(","))
    };
    for p in &snap.points {
        // Without tags, per-certificate expiry timestamps cannot be summed meaningfully.
        if !dogstatsd && p.name == "traefik_tls_certs_not_after" {
            continue;
        }
        let map = match p.kind {
            Kind::Counter => &mut counters,
            Kind::Gauge => &mut gauges,
        };
        *map.entry((dotted_name(&p.name), tags(&p.labels)))
            .or_default() += p.value;
    }
    for ((name, labels), h) in &snap.histograms {
        let name = dotted_name(name);
        let tags = tags(labels);
        *counters
            .entry((format!("{name}.sum"), tags.clone()))
            .or_default() += h.sum;
        *counters.entry((format!("{name}.count"), tags)).or_default() += h.count;
    }
    let mut lines: Vec<String> = gauges
        .into_iter()
        .map(|((name, tags), v)| format!("{prefix}.{name}:{v}|g{tags}"))
        .collect();
    lines.extend(
        counters
            .into_iter()
            .filter(|(_, v)| *v > 0.0)
            .map(|((name, tags), v)| format!("{prefix}.{name}:{v}|c{tags}")),
    );
    lines
}

fn influx_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' | '\r' => out.push(' '),
            ',' | '=' | ' ' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// Render line protocol from a [`DeltaTracker`] snapshot: like Traefik, each push carries the
/// increments since the previous one, so dashboards can `sum("count")`.
fn influx_lines(snap: &Snapshot, unix_secs: u64) -> String {
    let mut out = String::new();
    let head = |name: &str, labels: &Labels| {
        let mut s = format!("traefik.{}", dotted_name(name));
        for (k, v) in labels {
            // Line protocol forbids empty tag values.
            if !v.is_empty() {
                let _ = write!(s, ",{}={}", influx_escape(k), influx_escape(v));
            }
        }
        s
    };
    for p in &snap.points {
        let field = match p.kind {
            Kind::Counter => "count",
            Kind::Gauge => "value",
        };
        let _ = writeln!(
            out,
            "{} {field}={} {unix_secs}",
            head(&p.name, &p.labels),
            p.value
        );
    }
    for ((name, labels), h) in &snap.histograms {
        let _ = writeln!(
            out,
            "{} sum={},count={} {unix_secs}",
            head(name, labels),
            h.sum,
            h.count
        );
    }
    out
}

fn otlp_payload(snap: &Snapshot, start_nanos: u128, now_nanos: u128) -> serde_json::Value {
    use serde_json::{json, Value};
    let attrs = |labels: &Labels| -> Value {
        labels
            .iter()
            .map(|(k, v)| json!({ "key": k, "value": { "stringValue": v } }))
            .collect()
    };
    let times = |mut dp: Value| -> Value {
        dp["startTimeUnixNano"] = json!(start_nanos.to_string());
        dp["timeUnixNano"] = json!(now_nanos.to_string());
        dp
    };
    let mut by_name: BTreeMap<&str, (Kind, Vec<Value>)> = BTreeMap::new();
    for p in &snap.points {
        by_name
            .entry(&p.name)
            .or_insert_with(|| (p.kind, Vec::new()))
            .1
            .push(times(
                json!({ "attributes": attrs(&p.labels), "asDouble": p.value }),
            ));
    }
    let mut metrics: Vec<Value> = by_name
        .into_iter()
        .map(|(name, (kind, points))| match kind {
            Kind::Counter => json!({
                "name": name,
                "sum": { "aggregationTemporality": 2, "isMonotonic": true, "dataPoints": points }
            }),
            Kind::Gauge => json!({ "name": name, "gauge": { "dataPoints": points } }),
        })
        .collect();
    let mut histograms: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for ((name, labels), h) in &snap.histograms {
        let mut prev = 0.0;
        let mut counts: Vec<String> = h
            .buckets
            .iter()
            .map(|&(_, cumulative)| {
                let n = (cumulative - prev).max(0.0);
                prev = cumulative;
                format!("{n:.0}")
            })
            .collect();
        counts.push(format!("{:.0}", (h.count - prev).max(0.0)));
        let bounds: Vec<f64> = h.buckets.iter().map(|b| b.0).collect();
        histograms.entry(name).or_default().push(times(json!({
            "attributes": attrs(labels),
            "count": format!("{:.0}", h.count),
            "sum": h.sum,
            "bucketCounts": counts,
            "explicitBounds": bounds,
        })));
    }
    metrics.extend(histograms.into_iter().map(|(name, points)| {
        json!({
            "name": name,
            "histogram": { "aggregationTemporality": 2, "dataPoints": points }
        })
    }));
    json!({
        "resourceMetrics": [{
            "resource": { "attributes": [
                { "key": "service.name", "value": { "stringValue": "axle-pangolin" } }
            ]},
            "scopeMetrics": [{
                "scope": { "name": "axle", "version": env!("CARGO_PKG_VERSION") },
                "metrics": metrics
            }]
        }]
    })
}

async fn send_statsd(address: &str, lines: &[String]) -> Result<(), String> {
    if lines.is_empty() {
        return Ok(());
    }
    let resolved: Vec<_> = tokio::net::lookup_host(address)
        .await
        .map_err(|e| e.to_string())?
        .collect();
    // UDP gives no connect error to fall back on, and agents commonly listen on IPv4 only.
    let target = *resolved
        .iter()
        .find(|a| a.is_ipv4())
        .or(resolved.first())
        .ok_or("address did not resolve")?;
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    let mut packet = String::with_capacity(MAX_DATAGRAM_BYTES);
    for line in lines {
        if !packet.is_empty() && packet.len() + 1 + line.len() > MAX_DATAGRAM_BYTES {
            sock.send_to(packet.as_bytes(), target)
                .await
                .map_err(|e| e.to_string())?;
            packet.clear();
        }
        if !packet.is_empty() {
            packet.push('\n');
        }
        packet.push_str(line);
    }
    sock.send_to(packet.as_bytes(), target)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn post(
    client: &UpstreamClient,
    url: &str,
    content_type: &'static str,
    headers: &[(HeaderName, HeaderValue)],
    body: Vec<u8>,
) -> Result<(), String> {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, content_type);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let req = req
        .body(UpstreamBody::full(Bytes::from(body)))
        .map_err(|e| e.to_string())?;
    let resp = client.request(req).await.map_err(|e| e.to_string())?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status().as_u16()))
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn log_push_result(exporter: &'static str, result: Result<Result<(), String>, impl Sized>) {
    let error = match result {
        Ok(Ok(())) => return,
        Ok(Err(e)) => e,
        Err(_) => "timed out".to_string(),
    };
    warn!(exporter, error = %error, "metrics push failed; retrying on the next interval");
}

pub struct MetricsExporter {
    cfg: MetricsExportConfig,
    metrics: Arc<Metrics>,
    acme: Arc<crate::acme::manager::AcmeManager>,
    client: UpstreamClient,
    start_nanos: u128,
    deltas: DeltaTracker,
}

impl MetricsExporter {
    pub fn new(
        cfg: MetricsExportConfig,
        metrics: Arc<Metrics>,
        acme: Arc<crate::acme::manager::AcmeManager>,
        client: UpstreamClient,
    ) -> Self {
        Self {
            cfg,
            metrics,
            acme,
            client,
            start_nanos: unix_nanos(),
            deltas: DeltaTracker::default(),
        }
    }

    /// Push every `push_interval`, plus a best-effort push when shutdown starts.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(self.cfg.push_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            let stop = tokio::select! {
                _ = ticker.tick() => false,
                _ = shutdown.changed() => true,
            };
            self.push().await;
            if stop {
                return;
            }
        }
    }

    async fn push(&mut self) {
        let mut text = String::with_capacity(8192);
        self.metrics
            .append_traefik_prometheus(&mut text, &self.acme.active_certs_metadata());
        let snap = parse_exposition(&text);
        let increments = self.deltas.apply(&snap);
        let now = unix_nanos();

        let statsd = self.cfg.statsd.as_ref().map(|t| {
            let lines = statsd_lines(&increments, &t.prefix, false);
            (t.address.as_str(), lines)
        });
        let datadog = self.cfg.datadog.as_ref().map(|t| {
            let lines = statsd_lines(&increments, &t.prefix, true);
            (t.address.as_str(), lines)
        });
        let statsd_push = async {
            if let Some((addr, lines)) = &statsd {
                let res = tokio::time::timeout(PUSH_TIMEOUT, send_statsd(addr, lines)).await;
                log_push_result("statsd", res);
            }
        };
        let datadog_push = async {
            if let Some((addr, lines)) = &datadog {
                let res = tokio::time::timeout(PUSH_TIMEOUT, send_statsd(addr, lines)).await;
                log_push_result("datadog", res);
            }
        };
        let influx_push = async {
            if let Some(t) = &self.cfg.influxdb2 {
                let url = format!(
                    "{}/api/v2/write?org={}&bucket={}&precision=s",
                    t.address.trim_end_matches('/'),
                    percent_encode(&t.org),
                    percent_encode(&t.bucket)
                );
                let body = influx_lines(&increments, (now / 1_000_000_000) as u64);
                let auth = HeaderValue::from_str(&format!("Token {}", t.token));
                let push = async {
                    let mut auth = auth.map_err(|_| "invalid token".to_string())?;
                    auth.set_sensitive(true);
                    let headers = [(AUTHORIZATION, auth)];
                    let content_type = "text/plain; charset=utf-8";
                    post(
                        &self.client,
                        &url,
                        content_type,
                        &headers,
                        body.into_bytes(),
                    )
                    .await
                };
                log_push_result("influxdb2", tokio::time::timeout(PUSH_TIMEOUT, push).await);
            }
        };
        let otlp_push = async {
            if let Some(t) = &self.cfg.otlp {
                let body = otlp_payload(&snap, self.start_nanos, now).to_string();
                let push = post(
                    &self.client,
                    &t.endpoint,
                    "application/json",
                    &t.headers,
                    body.into_bytes(),
                );
                log_push_result("otlp", tokio::time::timeout(PUSH_TIMEOUT, push).await);
            }
        };
        tokio::join!(statsd_push, datadog_push, influx_push, otlp_push);
    }
}

fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\
# HELP traefik_router_requests_total x
# TYPE traefik_router_requests_total counter
traefik_router_requests_total{code=\"200\",router=\"a@http\"} 3
traefik_router_requests_total{code=\"500\",router=\"we|ird, \\\"r\\\"\"} 1
# TYPE traefik_open_connections gauge
traefik_open_connections{entrypoint=\"web\"} 2
# TYPE traefik_router_request_duration_seconds histogram
traefik_router_request_duration_seconds_bucket{router=\"a@http\",le=\"0.1\"} 2
traefik_router_request_duration_seconds_bucket{router=\"a@http\",le=\"1\"} 3
traefik_router_request_duration_seconds_bucket{router=\"a@http\",le=\"+Inf\"} 4
traefik_router_request_duration_seconds_sum{router=\"a@http\"} 2.5
traefik_router_request_duration_seconds_count{router=\"a@http\"} 4
";

    #[test]
    fn parses_labels_and_histograms() {
        let snap = parse_exposition(TEXT);
        assert_eq!(snap.points.len(), 3);
        assert_eq!(snap.points[1].labels[1].1, "we|ird, \"r\"");
        let h = snap.histograms.values().next().unwrap();
        assert_eq!(h.buckets, vec![(0.1, 2.0), (1.0, 3.0)]);
        assert_eq!((h.sum, h.count), (2.5, 4.0));
    }

    #[test]
    fn statsd_sends_deltas_and_datadog_tags() {
        let snap = parse_exposition(TEXT);
        let mut deltas = DeltaTracker::default();
        let plain = statsd_lines(&deltas.apply(&snap), "traefik", false);
        assert!(
            plain.contains(&"traefik.router.request.total:4|c".to_string()),
            "{plain:?}"
        );
        assert!(plain.contains(&"traefik.open.connections:2|g".to_string()));
        assert!(plain.contains(&"traefik.router.request.duration.count:4|c".to_string()));
        let again = statsd_lines(&deltas.apply(&snap), "traefik", false);
        assert_eq!(again, vec!["traefik.open.connections:2|g".to_string()]);

        let dog = statsd_lines(&snap, "p", true);
        assert!(dog.contains(&"p.router.request.total:3|c|#code:200,router:a@http".to_string()));
        assert!(
            dog.iter().any(|l| l.contains("router:we_ird_ \"r\"")),
            "{dog:?}"
        );
    }

    #[test]
    fn pruned_series_never_resend_old_totals() {
        let text = |series: &str| {
            parse_exposition(&format!(
                "# TYPE traefik_router_requests_total counter\n{series}"
            ))
        };
        let mut deltas = DeltaTracker::default();
        deltas.apply(&text(
            "traefik_router_requests_total{router=\"a\"} 600\n\
             traefik_router_requests_total{router=\"b\"} 400\n",
        ));
        let after = deltas.apply(&text("traefik_router_requests_total{router=\"b\"} 405\n"));
        assert_eq!(
            statsd_lines(&after, "t", false),
            vec!["t.router.request.total:5|c".to_string()]
        );
        assert!(influx_lines(&after, 1).contains("count=5 1"));
    }

    #[test]
    fn influx_and_otlp_encoding() {
        let snap = parse_exposition(TEXT);
        let influx = influx_lines(&snap, 42);
        assert!(influx.contains("traefik.router.request.total,code=200,router=a@http count=3 42\n"));
        assert!(
            influx.contains("router=we|ird\\,\\ \"r\" count=1 42\n"),
            "{influx}"
        );

        let otlp = otlp_payload(&snap, 1, 2);
        let metrics = otlp["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .unwrap();
        let by = |n: &str| metrics.iter().find(|m| m["name"] == n).unwrap();
        assert_eq!(
            by("traefik_router_requests_total")["sum"]["isMonotonic"],
            true
        );
        let h = &by("traefik_router_request_duration_seconds")["histogram"]["dataPoints"][0];
        assert_eq!(h["bucketCounts"], serde_json::json!(["2", "1", "1"]));
        assert_eq!(h["explicitBounds"], serde_json::json!([0.1, 1.0]));
        assert_eq!(h["timeUnixNano"], "2");
    }

    #[test]
    fn config_validation_and_redaction() {
        let mut cfg = MetricsExportConfig {
            statsd: Some(StatsdTarget {
                address: "localhost:8125".into(),
                prefix: "traefik".into(),
            }),
            influxdb2: Some(InfluxDb2Target {
                address: "http://influx:8086".into(),
                token: "hunter2".into(),
                org: "o".into(),
                bucket: "b".into(),
            }),
            ..Default::default()
        };
        assert!(cfg.is_enabled() && cfg.validate().is_ok());
        assert!(!format!("{cfg:?}").contains("hunter2"));
        cfg.influxdb2.as_mut().unwrap().org.clear();
        assert!(cfg.validate().is_err());
        cfg.influxdb2 = None;
        cfg.statsd.as_mut().unwrap().address = "localhost".into();
        assert!(cfg.validate().is_err());
    }
}
