use crate::config::{ConfigError, LogFormat, LoggingConfig, OtlpProtocol, TracingConfig};
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use opentelemetry::propagation::TextMapPropagator;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::Context as OtelContext;
use opentelemetry_http::{HeaderExtractor, HttpClient, HttpError};
use opentelemetry_otlp::tonic_types::metadata::MetadataMap;
use opentelemetry_otlp::{SpanExporter, WithExportConfig, WithHttpConfig, WithTonicConfig};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::resource::Resource;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

const DEFAULT_OTLP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OTLP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Guard that flushes and shuts down the OpenTelemetry tracer provider on graceful shutdown.
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
    shutdown_done: AtomicBool,
    fmt_error_enabled: bool,
}

impl TelemetryGuard {
    pub fn disabled() -> Self {
        Self {
            provider: None,
            shutdown_done: AtomicBool::new(true),
            fmt_error_enabled: true,
        }
    }

    pub fn enabled(provider: SdkTracerProvider) -> Self {
        Self {
            provider: Some(provider),
            shutdown_done: AtomicBool::new(false),
            fmt_error_enabled: true,
        }
    }

    fn with_fmt_error_enabled(mut self, enabled: bool) -> Self {
        self.fmt_error_enabled = enabled;
        self
    }

    /// Returns `true` when the installed `fmt` log layer will emit `ERROR` events from the `axle`
    /// binary target (independent of the OpenTelemetry span layer filter).
    #[inline]
    pub fn fmt_error_enabled(&self) -> bool {
        self.fmt_error_enabled
    }

    pub fn force_flush(&self) {
        if let Some(provider) = &self.provider {
            if let Err(err) = provider.force_flush() {
                eprintln!("WARN: OpenTelemetry tracer force_flush failed: {err}");
            }
        }
    }

    pub fn shutdown(&self) {
        if self.shutdown_done.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(provider) = &self.provider {
            // `SdkTracerProvider::shutdown()` flushes pending spans before tearing down.
            if let Err(err) = provider.shutdown() {
                eprintln!("WARN: OpenTelemetry tracer shutdown failed: {err}");
            }
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Pure-Rust `hyper` + `hyper-rustls` (`aws-lc-rs`) HTTP client for OTLP/HTTP span export.
/// Runs requests on the captured Tokio runtime handle so it works cleanly from the SDK's
/// background `BatchSpanProcessor` thread.
#[derive(Debug)]
struct HyperOtlpClient {
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
    handle: tokio::runtime::Handle,
    timeout: Duration,
}

impl HyperOtlpClient {
    fn new(timeout: Duration) -> Result<Self, ConfigError> {
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            ConfigError::Compile("OTLP HTTP exporter requires an active Tokio runtime".to_string())
        })?;

        crate::tls::ensure_crypto_provider();

        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(timeout));

        let https = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);

        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(4)
            .build(https);

        Ok(Self {
            client,
            handle,
            timeout,
        })
    }
}

impl HttpClient for HyperOtlpClient {
    fn send_bytes<'life0, 'async_trait>(
        &'life0 self,
        request: Request<Bytes>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, HttpError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let client = self.client.clone();
            let timeout = self.timeout.min(crate::config::duration::MAX_SAFE_DURATION);
            let (parts, body) = request.into_parts();
            let hyper_req = Request::from_parts(parts, Full::new(body));

            let task = self.handle.spawn(async move {
                // Single overall deadline spanning both request send and full response body read
                // so a slow-dripping OTLP endpoint cannot stall the batch exporter indefinitely.
                let deadline = tokio::time::Instant::now() + timeout;
                let resp = tokio::time::timeout_at(deadline, client.request(hyper_req))
                    .await
                    .map_err(|_| -> HttpError { "OTLP HTTP export timed out".into() })?
                    .map_err(|e| -> HttpError { Box::new(e) })?;

                let (resp_parts, mut resp_body) = resp.into_parts();
                let mut buf = Vec::new();
                while let Some(frame_res) = tokio::time::timeout_at(deadline, resp_body.frame())
                    .await
                    .map_err(|_| -> HttpError { "OTLP HTTP response read timed out".into() })?
                {
                    let frame = frame_res.map_err(|e| -> HttpError { Box::new(e) })?;
                    if let Ok(data) = frame.into_data() {
                        if buf.len().saturating_add(data.len()) > MAX_OTLP_RESPONSE_BYTES {
                            return Err("OTLP HTTP response body exceeded 4 MiB limit".into());
                        }
                        buf.extend_from_slice(&data);
                    }
                }

                Ok::<Response<Bytes>, HttpError>(Response::from_parts(resp_parts, Bytes::from(buf)))
            });

            task.await
                .map_err(|e| -> HttpError { format!("OTLP HTTP export task failed: {e}").into() })?
        })
    }
}

fn resolve_protocol(cfg: &TracingConfig) -> OtlpProtocol {
    if let Some(proto) = cfg.protocol {
        return proto;
    }
    let env_val = std::env::var("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("OTEL_EXPORTER_OTLP_PROTOCOL")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    match env_val.as_deref().map(str::trim) {
        Some("http/protobuf") | Some("http") => OtlpProtocol::Http,
        _ => OtlpProtocol::Grpc,
    }
}

fn resolve_service_name(cfg: &TracingConfig, default_name: &str) -> String {
    if let Some(name) = &cfg.service_name {
        return name.clone();
    }
    if let Ok(env_name) = std::env::var("OTEL_SERVICE_NAME") {
        let trimmed = env_name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    default_name.to_string()
}

fn resolve_otlp_timeout() -> Duration {
    let raw = std::env::var("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("OTEL_EXPORTER_OTLP_TIMEOUT")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    if let Some(ms_str) = raw {
        if let Ok(ms) = ms_str.trim().parse::<u64>() {
            if ms > 0 {
                return Duration::from_millis(ms).min(crate::config::duration::MAX_SAFE_DURATION);
            }
        }
    }
    DEFAULT_OTLP_TIMEOUT
}

/// Build an OpenTelemetry `SdkTracerProvider` configured with OTLP gRPC or HTTP export,
/// a parent-based ratio sampler, and a batch span processor.
pub fn build_tracer_provider(
    cfg: &TracingConfig,
    default_service_name: &str,
) -> Result<SdkTracerProvider, ConfigError> {
    let protocol = resolve_protocol(cfg);
    let service_name = resolve_service_name(cfg, default_service_name);
    let timeout = resolve_otlp_timeout();

    let exporter = match protocol {
        OtlpProtocol::Grpc => {
            let mut builder = SpanExporter::builder().with_tonic().with_timeout(timeout);
            if let Some(ep) = &cfg.otlp_endpoint {
                builder = builder.with_endpoint(ep.clone());
            }
            if !cfg.headers.is_empty() {
                let mut hdr_map =
                    HeaderMap::try_with_capacity(cfg.headers.len()).map_err(|_| {
                        ConfigError::Compile(
                            "tracing.headers exceeds HeaderMap capacity limit".into(),
                        )
                    })?;
                for (k, v) in &cfg.headers {
                    let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                        ConfigError::Compile(format!("invalid tracing.headers key '{k}': {e}"))
                    })?;
                    let val = HeaderValue::from_str(v).map_err(|e| {
                        ConfigError::Compile(format!(
                            "invalid tracing.headers value for '{k}': {e}"
                        ))
                    })?;
                    hdr_map.try_insert(name, val).map_err(|_| {
                        ConfigError::Compile(
                            "tracing.headers exceeds HeaderMap capacity limit".into(),
                        )
                    })?;
                }
                builder = builder.with_metadata(MetadataMap::from_headers(hdr_map));
            }
            builder.build().map_err(|e| {
                ConfigError::Compile(format!("failed to build OTLP gRPC span exporter: {e}"))
            })?
        }
        OtlpProtocol::Http => {
            let http_client = HyperOtlpClient::new(timeout)?;
            let mut builder = SpanExporter::builder()
                .with_http()
                .with_http_client(http_client);
            if let Some(ep) = &cfg.otlp_endpoint {
                builder = builder.with_endpoint(ep.clone());
            }
            if !cfg.headers.is_empty() {
                builder = builder.with_headers(cfg.headers.clone());
            }
            builder.build().map_err(|e| {
                ConfigError::Compile(format!("failed to build OTLP HTTP span exporter: {e}"))
            })?
        }
    };

    let resource = Resource::builder().with_service_name(service_name).build();
    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(cfg.sample_ratio)));

    let provider = SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(sampler)
        .with_resource(resource)
        .build();

    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    opentelemetry::global::set_tracer_provider(provider.clone());

    Ok(provider)
}

fn fmt_filter_enables_axle_error(filter: &EnvFilter) -> bool {
    struct AxleErrorCallsite;
    static AXLE_ERROR_CALLSITE: AxleErrorCallsite = AxleErrorCallsite;
    static META: tracing::Metadata<'static> = tracing::Metadata::new(
        "axle_fatal",
        "axle",
        tracing::Level::ERROR,
        None,
        None,
        None,
        tracing::field::FieldSet::new(&[], tracing::callsite::Identifier(&AXLE_ERROR_CALLSITE)),
        tracing::metadata::Kind::EVENT,
    );
    impl tracing::Callsite for AxleErrorCallsite {
        fn set_interest(&self, _: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &tracing::Metadata<'static> {
            &META
        }
    }
    tracing_subscriber::layer::Filter::<tracing_subscriber::Registry>::callsite_enabled(
        filter, &META,
    )
    .is_always()
}

/// Initialize the global `tracing` subscriber for logging and optional OpenTelemetry OTLP export.
/// When `tracing_cfg.enabled` is `false`, no OpenTelemetry layer or exporter is installed.
pub fn init_logging_and_tracing(
    logging: &LoggingConfig,
    tracing_cfg: &TracingConfig,
    default_service_name: &str,
) -> Result<TelemetryGuard, ConfigError> {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(f) => f,
        Err(_) => EnvFilter::try_new(&logging.level).map_err(|e| {
            ConfigError::Compile(format!("invalid logging.level '{}': {e}", logging.level))
        })?,
    };
    let fmt_error_enabled = fmt_filter_enables_axle_error(&filter);

    if !tracing_cfg.enabled {
        match logging.format {
            LogFormat::Json => {
                tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .json()
                    .try_init()
                    .map_err(|e| {
                        ConfigError::Compile(format!("failed to install tracing subscriber: {e}"))
                    })?;
            }
            LogFormat::Pretty => {
                tracing_subscriber::fmt()
                    .with_env_filter(filter)
                    .compact()
                    .try_init()
                    .map_err(|e| {
                        ConfigError::Compile(format!("failed to install tracing subscriber: {e}"))
                    })?;
            }
        }
        return Ok(TelemetryGuard::disabled().with_fmt_error_enabled(fmt_error_enabled));
    }

    let provider = build_tracer_provider(tracing_cfg, default_service_name)?;
    let tracer = provider.tracer("axle");
    // Construct guard BEFORE `try_init()` so its `Drop` shuts down the batch exporter thread
    // cleanly if installing the global subscriber fails.
    let guard = TelemetryGuard::enabled(provider).with_fmt_error_enabled(fmt_error_enabled);
    // Apply per-layer filtering: `EnvFilter` controls log output only, while OpenTelemetry
    // always receives Axle `INFO` spans (even when `logging.level: warn`/`error`) and never
    // exports noisy internal hyper/h2/tonic debug spans when `logging.level: debug`.
    let otel_filter = Targets::new().with_target("axle", tracing::Level::INFO);

    match logging.format {
        LogFormat::Json => {
            tracing_subscriber::registry()
                .with(tracing_subscriber::fmt::layer().json().with_filter(filter))
                .with(
                    tracing_opentelemetry::layer()
                        .with_tracer(tracer)
                        .with_filter(otel_filter),
                )
                .try_init()
                .map_err(|e| {
                    ConfigError::Compile(format!("failed to install tracing subscriber: {e}"))
                })?;
        }
        LogFormat::Pretty => {
            tracing_subscriber::registry()
                .with(
                    tracing_subscriber::fmt::layer()
                        .compact()
                        .with_filter(filter),
                )
                .with(
                    tracing_opentelemetry::layer()
                        .with_tracer(tracer)
                        .with_filter(otel_filter),
                )
                .try_init()
                .map_err(|e| {
                    ConfigError::Compile(format!("failed to install tracing subscriber: {e}"))
                })?;
        }
    }

    Ok(guard)
}

/// Extract W3C `traceparent`/`tracestate` from incoming request headers when `trust_incoming`
/// is `true`. When `false`, always returns a fresh empty context so untrusted clients cannot
/// force trace sampling or spoof parent span IDs.
#[inline]
pub fn extract_parent_context(headers: &HeaderMap, trust_incoming: bool) -> OtelContext {
    if !trust_incoming {
        return OtelContext::new();
    }
    TraceContextPropagator::new().extract(&HeaderExtractor(headers))
}

struct SafeHeaderInjector<'a>(&'a mut HeaderMap);

impl opentelemetry::propagation::Injector for SafeHeaderInjector<'_> {
    #[inline]
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(key.as_bytes()),
            HeaderValue::from_str(&value),
        ) {
            let _ = self.0.try_insert(name, val);
        }
    }
}

/// Inject W3C `traceparent`/`tracestate` for `span` into outgoing upstream request headers,
/// replacing any client-supplied copies without ever panicking on `HeaderMap::MAX_SIZE`.
#[inline]
pub fn inject_span_context(span: &tracing::Span, headers: &mut HeaderMap) {
    headers.remove("traceparent");
    headers.remove("tracestate");
    let cx = span.context();
    TraceContextPropagator::new().inject_context(&cx, &mut SafeHeaderInjector(headers));
}

/// Lightweight W3C trace propagation headers extracted directly from a `tracing::Span` without
/// allocating an intermediate `HeaderMap` (used by the lock-free `fast_http1` transport).
#[derive(Default)]
pub struct TraceHeaders {
    pub traceparent: Option<String>,
    pub tracestate: Option<String>,
}

impl opentelemetry::propagation::Injector for TraceHeaders {
    #[inline]
    fn set(&mut self, key: &str, value: String) {
        // Validate against CR/LF/control bytes via `HeaderValue::from_str` before raw HTTP/1.1 serialization.
        if HeaderValue::from_str(&value).is_err() {
            return;
        }
        if key.eq_ignore_ascii_case("traceparent") {
            self.traceparent = Some(value);
        } else if key.eq_ignore_ascii_case("tracestate") {
            self.tracestate = Some(value);
        }
    }
}

/// Extract W3C `traceparent`/`tracestate` directly from `span` for `fast_http1` serialization.
#[inline]
pub fn extract_span_trace_headers(span: &tracing::Span) -> TraceHeaders {
    let mut out = TraceHeaders::default();
    let cx = span.context();
    TraceContextPropagator::new().inject_context(&cx, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt_filter_enables_axle_error_detects_suppressed_filters() {
        assert!(fmt_filter_enables_axle_error(
            &EnvFilter::try_new("info").unwrap()
        ));
        assert!(fmt_filter_enables_axle_error(
            &EnvFilter::try_new("error").unwrap()
        ));
        assert!(fmt_filter_enables_axle_error(
            &EnvFilter::try_new("axle=error").unwrap()
        ));
        assert!(!fmt_filter_enables_axle_error(
            &EnvFilter::try_new("off").unwrap()
        ));
        assert!(!fmt_filter_enables_axle_error(
            &EnvFilter::try_new("axle::proxy=debug").unwrap()
        ));
    }
}
