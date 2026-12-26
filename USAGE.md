# Axle Usage & Configuration Guide

Complete guide for running **Axle API Gateway**, covering every YAML configuration option, global-to-endpoint override rules, JSON transformation pipeline, authentication, resilience, upstream discovery, and observability.

---

## Table of Contents

1. [CLI Commands & Signal Handling](#1-cli-commands--signal-handling)
2. [Environment Variable Interpolation](#2-environment-variable-interpolation)
3. [Global Config Structure (Root)](#3-global-config-structure-root)
   - [JSON Schema (`schema/axle.schema.json`)](#json-schema-schemaaxleschemajson)
4. [`server`](#4-server)
   - [`server.tls`](#41-servertls)
   - [`server.compression`](#42-servercompression)
5. [`logging`](#5-logging)
6. [`cors`](#6-cors)
7. [`rate_limit`](#7-rate_limit)
8. [`auth`](#8-auth)
   - [`auth.api_key`](#81-authapi_key)
   - [`auth.jwt`](#82-authjwt)
9. [`endpoints[]`](#9-endpoints)
   - [`endpoints[].authorization`](#91-endpointsauthorization)
   - [Global-to-Endpoint Inheritance & Override Rules](#92-global-to-endpoint-inheritance--override-rules)
   - [Route Path & Host/Subdomain Syntax](#93-route-path--hostsubdomain-syntax)
   - [`output_encoding` Modes (`json` vs `no-op`)](#94-output_encoding-modes-json-vs-no-op)
   - [Cache Security, Forwarding Headers, & Route Param Validation](#95-cache-security-forwarding-headers--route-param-validation)
10. [`endpoints[].backends[]`](#10-endpointsbackends)
    - [`backends[].tls`](#101-backendstls)
    - [`backends[].discovery`](#102-backendsdiscovery)
    - [`backends[].health_check`](#103-backendshealth_check)
    - [`backends[].outlier_detection`](#104-backendsoutlier_detection)
    - [`backends[].circuit_breaker`](#105-backendscircuit_breaker)
    - [JSON Transformation Pipeline Order](#106-json-transformation-pipeline-order)
    - [Nested Dot-Notation (`target`, `allow`, `deny`, `mapping`)](#107-nested-dot-notation-target-allow-deny-mapping)
    - [Retry, Failover, Circuit Breaker, & Fallback](#108-retry-failover-circuit-breaker--fallback)
11. [Built-in Operational Endpoints (`/__health` & `/__metrics`)](#11-built-in-operational-endpoints-__health--__metrics)
12. [Complete Configuration Examples](#12-complete-configuration-examples)
    - [Production BFF, Public, Upload, & Streaming Gateway](#121-production-bff-public-upload--streaming-gateway)
    - [DNS Discovery, Upstream mTLS, Health Checks, Outlier Detection, & gRPC over h2c](#122-dns-discovery-upstream-mtls-health-checks-outlier-detection--grpc-over-h2c)
13. [Deploying to Kubernetes](#13-deploying-to-kubernetes)
14. [`cluster`](#14-cluster)
    - [Configuration Reference](#141-configuration-reference)
    - [Shared Components & Semantics](#142-shared-components--semantics)
    - [Failure Behavior (Redis Unreachable or Slow)](#143-failure-behavior-redis-unreachable-or-slow)
    - [Metrics](#144-metrics)
    - [Security](#145-security)
    - [Different Versions on One Redis](#146-different-versions-on-one-redis)
    - [Pros / Cons](#147-pros--cons)
    - [When to Use / When Not to Use](#148-when-to-use--when-not-to-use)
15. [`l4` (Standalone TCP/UDP Proxy)](#15-l4-standalone-tcpudp-proxy)

---

## 1. CLI Commands & Signal Handling

### Build Binary (Release)

```bash
cargo build --release
# Binary is created at: ./target/release/axle
```

### Validate Configuration (`check`)

Checks YAML syntax, validates every field, checks for duplicate routes, verifies host URI formats and dot-paths, and compiles the router, middleware, and upstream TLS clients without starting the server or spawning background probe/discovery tasks. For the bundled sample `axle.yaml`, set the required environment variables `JWT_SECRET` (at least 32 bytes for HS256/HS384/HS512) and `INTERNAL_API_KEY` (non-empty):

```bash
export JWT_SECRET="change-me-to-a-32-byte-or-longer-secret-key"
export INTERNAL_API_KEY="change-me-to-an-api-key"
axle check -c axle.yaml
```

### Run Gateway (`run`)

```bash
axle run -c axle.yaml
```

The `-c` / `--config` flag is optional (default: `axle.yaml`).

### Zero-Downtime Hot Reload (`SIGHUP`)

On Linux/macOS, send `SIGHUP` after editing the YAML file or rotating TLS certificate files on disk:

```bash
kill -HUP $(pidof axle)
```

- Axle re-reads, validates, and compiles the new configuration.
- When `server.tls` is enabled, Axle reloads the server TLS certificate, private key, and any configured `server.tls.client_auth` CA/CRL files from disk and swaps the `TlsAcceptor` atomically for new connections (zero-downtime certificate and client-CA rotation). Open connections whose client certificate the new CA, CRL or `mode` does not accept are closed with everything in progress on them, over HTTP/1.1, HTTP/2 and HTTP/3; a certificate that has only expired since the connection was opened stays accepted. Connections that were opened while `mode` was `none` are not tracked and stay open, also after a change to `required`. With `client_auth`, each open HTTPS connection needs a second file descriptor.
- If valid, the active state is swapped atomically via `ArcSwap` **without dropping in-flight connections**, preserving metric counters (`axle_config_reloads_total` increments).
- If the new YAML or TLS certificate files are invalid, Axle logs the error and **keeps the previous active configuration and certificates**. The same happens when the storage of one of these files does not answer (no progress for 10 seconds, or less if another one has not answered either), including `static_files.root`.
- Changes to listener/socket `server.*` fields captured at startup (`listen`, `http_listen`, `admin_listen`, `proxy_protocol`, `http3` / `http3_*` / `tls.http3*`, `max_connections`, `header_read_timeout`, `tls_handshake_timeout`, `http2_keep_alive_interval`, `http2_keep_alive_timeout`, `idle_timeout`, `write_timeout`, `tcp_nodelay`, `shutdown_timeout`, enabling/disabling `tls`, `logging`, `metrics.latency_buckets`, or `tracing` exporter/sampler settings) require a full process restart. Axle logs a `WARN` listing the changed fields; in particular, adding or removing `server.admin_listen` keeps the startup listener behavior until restart so `/__health` is never orphaned. (`tracing.trust_incoming_trace` takes effect immediately on reload.)
- **Selective state preservation**: Unchanged runtime state is carried over across reload by fingerprinting each owning component's effective config, and only changed components are reset (logged at `INFO`):
  - **Global & per-endpoint rate limiters**: reused when `(per_second, burst, strategy, overflow_multiplier)` is unchanged (for per-endpoint limiters, also keyed by `(method, path)`). Endpoints inheriting the global rate limiter continue sharing the reused global `Arc<RateLimiter>`.
  - **Circuit breakers**: reused per `(method, path, backend_index)` when `(hosts, discovery, url_pattern, max_errors, timeout)` is unchanged.
  - **JWKS & introspection caches**: JWKS caches are reused per `(jwks_url, jwks_refresh_interval)`; OAuth2 introspection caches (and their IdP circuit breakers) are reused when `(url, client_id, client_secret, client_auth, token_type_hint, cache_ttl, cache_max_entries, negative_cache_ttl, circuit_breaker)` is unchanged.
  - **Host health / outlier / discovery pools**: reused per `(method, path, backend_index)` when `(hosts, url_pattern, discovery, health_check, outlier_detection)` is unchanged. Background probe and DNS-discovery tasks attached to a reused pool are carried over when their probe client and `Host` override are also unchanged so at most one set of tasks runs per live pool; tasks for removed or replaced pools abort when the old state drops.
  - **Response caches & global cache budget**: the shared `GlobalCacheBudget` is reused when `server.cache_total_max_bytes` is unchanged (dropped endpoint caches release their bytes on `Drop`). An endpoint's `ResponseCache` is reused only when its entire effective config (backends, transforms, filters, headers, compression, auth, `cache_ttl`, `cache_stale_while_revalidate`, `cache_max_bytes`) is identical, so stale responses can never be served under modified transforms. Any in-flight stale-while-revalidate background refresh tasks bound to the old `GatewayState` are cancelled when it drops.
  - **Upstream HTTP/HTTPS/h2c clients & connection pools**: default pools are reused when `(pool_max_idle_per_host, pool_idle_timeout, tcp_nodelay, timeout)` is unchanged; per-backend custom TLS clients are reused when pool settings, `backends[].tls`, `http2_only`, and on-disk CA/client cert file timestamps and sizes are unchanged.
  - **Cluster mode handle (`cluster`)**: when `cluster.enabled: true` and the `cluster` block is unchanged, the existing `ClusterHandle` (Redis connection pool, pub/sub subscriber, and background tasks) is reused. Changing any field under `cluster` creates a new `ClusterHandle` and aborts the previous handle's background tasks once the old state drops; enabling or disabling `cluster` attaches or detaches shared sinks on carried-over breakers and health pools.

### Graceful Shutdown (`SIGINT` / `SIGTERM`)

Upon receiving `Ctrl+C` (`SIGINT`) or `SIGTERM`, Axle stops accepting new connections and waits for active connections to finish up to `server.shutdown_timeout`.

---

## 2. Environment Variable Interpolation

All YAML files undergo environment variable interpolation before parsing so secrets and hosts do not need to be hardcoded:

- `${VAR}` - replaced with the value of environment variable `VAR` (empty string if unset).
- `${VAR:-default_value}` - uses `VAR`, or `default_value` if `VAR` is unset or empty.
- `${VAR:?error_message}` - fails config loading with `error_message` if `VAR` is unset or empty.
- `$$` - escapes a literal `$` character (YAML `#` comments are skipped; single-quoted scalars still interpolate `${VAR}`/`$$` while escaping `'` as `''` and rejecting newlines/control characters).

```yaml
auth:
  jwt:
    secret: "${JWT_SECRET}" # Must be >= 32 bytes for HS256/HS384/HS512

endpoints:
  - path: "/v1/users/{id}"
    backends:
      - hosts: ["${USERS_SVC_URL:-http://127.0.0.1:9001}"]
        url_pattern: "/users/{id}"
```

### Duration Format

All `duration` fields use human-readable `humantime` syntax (capped at `365d`):
- Valid examples: `"50ms"`, `"500ms"`, `"2s"`, `"5m"`, `"12h"`, `"1h30m"`.

---

## 3. Global Config Structure (Root)

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `version` | `u32` | No | `1` | Config schema version (currently only `1` is supported). |
| `name` | `string` | No | `"axle"` | Gateway instance name (returned in `/__health` and startup logs). |
| `server` | `ServerConfig` | No | see [Section 4](#4-server) | HTTP/HTTPS listener, timeouts, connection pool, trusted proxies, cache budgets, and compression settings. |
| `logging` | `LoggingConfig` | No | see [Section 5](#5-logging) | Application log level and format. |
| `metrics` | `MetricsConfig` | No | default buckets | Prometheus latency histogram bucket configuration (see [Section 11](#11-built-in-operational-endpoints-__health--__metrics)). |
| `tracing` | `TracingConfig` | No | disabled (`enabled: false`) | OpenTelemetry OTLP distributed tracing configuration (see [Section 5.1](#51-tracing-opentelemetry)). |
| `cluster` | `ClusterConfig` | No | `null` (disabled) | Optional Redis-backed cluster mode for sharing rate limits, L2 caches, circuit breakers, and host health across replicas (see [Section 14](#14-cluster)). |
| `cors` | `CorsConfig` | No | `null` (disabled) | Global default CORS policy (overridable or disableable per endpoint). |
| `rate_limit` | `RateLimitConfig` | No | `null` (disabled) | Global default rate limiter (overridable or disableable per endpoint; also protects unmatched 404/405 routes). |
| `auth` | `AuthConfig` | No | `null` (disabled) | Global default authentication (overridable or disableable per endpoint; shares compiled validator/JWKS cache). |
| `input_headers` | `string[]` | No | `[]` | Global default incoming header allowlist forwarded to backends (`["*"]` forwards all non-hop-by-hop headers). Overridable per endpoint. |
| `input_query_strings` | `string[]` | No | `[]` | Global default incoming query parameter allowlist forwarded to backends (`["*"]` forwards all). Overridable per endpoint. |
| `request_headers` | `map<string, string>` | No | `{}` | Static headers set on outbound upstream requests (merged with `endpoints[].request_headers` and `backends[].extra_headers`). |
| `remove_request_headers` | `string[]` | No | `[]` | Incoming client request headers stripped before forwarding upstream (merged with endpoint and backend `remove_request_headers`). |
| `response_headers` | `map<string, string>` | No | `{}` | Static headers appended to every endpoint response (merged with `endpoints[].response_headers`). |
| `set_response_headers` | `map<string, string>` | No | `{}` | Static headers set/overwritten on every endpoint response (replaces existing upstream values; merged with `endpoints[].set_response_headers`). |
| `remove_response_headers` | `string[]` | No | `[]` | Upstream response headers stripped before returning to clients (merged with `endpoints[].remove_response_headers`). |
| `endpoints` | `EndpointConfig[]` | Yes, unless `default_backend` or `l4` is set | `[]` | List of endpoint definitions. |
| `default_backend` | `BackendConfig` | No | `null` | Optional catch-all fallback backend (Kubernetes Ingress `defaultBackend` semantics) matched only when no configured endpoint matches `(host, method, path)`. Uses `output_encoding: no-op` and is recorded under the `"DEFAULT"` endpoint metric label. |
| `l4` | `L4Config` | No | empty (`tcp: [], udp: []`) | Optional standalone Layer 4 TCP/UDP proxy listeners (see [Section 15](#15-l4-standalone-tcpudp-proxy)). |

### JSON Schema (`schema/axle.schema.json`)

[`schema/axle.schema.json`](./schema/axle.schema.json) is a JSON Schema (draft 2020-12) for the standalone `axle.yaml` file, intended for editors and config tooling (form generation, completion, inline docs). It is written by hand and kept in sync with the config structs by `tests/suite/config_schema_test.rs`, which fails when a field, default, nullability, `required` flag, `enum` value, numeric range, or item count differs from what Axle actually loads and validates.

- **Covers**: every field's type, default, description, `enum` values, numeric ranges, and item counts. Property order is the canonical field order.
- **Does not cover**: cross-field rules (mutual exclusions such as `jwt` vs `introspection`, listener overlaps, duplicate routes, `cache_max_bytes <= cache_total_max_bytes`), file existence, or the syntax of addresses, URLs, hosts, and paths. Duration lower and upper bounds (greater than 0 where required, at most `365d`) are described in text only. `axle check -c axle.yaml` remains the only complete validation.
- **Interpolation**: the schema describes the document *after* `${VAR}` interpolation. A raw file that uses `${VAR}` in a numeric or boolean field (e.g. `per_second: ${RATE}`) or in a string `enum` field (e.g. `logging.format: "${LOG_FORMAT:-json}"`) is valid for Axle but is reported by a plain JSON Schema validator. Axle also reads an unquoted number or boolean in a text field as text (e.g. `name: 123`, or a header value `2`), which a plain validator reports as a type error; quote such values to satisfy both.
- **Custom annotations**: `format: "axle-duration"` marks [duration](#duration-format) strings, `format: "multiline"` marks values that are usually multi-line (PEM), and `writeOnly: true` marks secrets.

---

## 4. `server`

| Field | Type | Default | Per-Endpoint Override? | Description |
| --- | --- | --- | --- | --- |
| `listen` | `string` (`ip:port`) | `"0.0.0.0:8080"` | No | Public TCP listener address (must be a valid `SocketAddr`). |
| `http_listen` | `string` (`ip:port`) | `null` | No | Optional plain-HTTP listener address bound alongside a TLS `server.listen` (e.g. `"0.0.0.0:80"` + `"0.0.0.0:443"`). Requires `server.tls` to be configured and must not overlap `listen` or `admin_listen`. When `server.tls.client_auth.mode: "required"`, requires `https_redirect.enabled: true` with `exclude_paths` limited to `["/.well-known/acme-challenge/"]`. |
| `https_redirect` | `HttpsRedirectConfig` | `null` | No | Optional automatic HTTP -> HTTPS redirect on plain-HTTP requests (`enabled`, `status_code`: `301\|302\|307\|308` default `308`, optional `port`, `exclude_paths` default `["/.well-known/acme-challenge/"]`). Requires `server.http_listen` and `server.tls`. Strictly validates incoming `Host` (`400` on missing/malformed). |
| `proxy_protocol` | `bool` | `false` | No | Enables HAProxy PROXY protocol v1 & v2 parsing on public listeners (before TLS handshake / HTTP parsing) to preserve real client IPs behind L4 TCP load balancers (NLB/MetalLB/HAProxy). **Fail-closed**: requires non-empty `server.proxy_protocol_trusted_proxies` or `server.trusted_proxies` and immediately drops connections from untrusted peers. |
| `proxy_protocol_trusted_proxies` | `string[]` | `[]` | No | Optional separate IP/CIDR allowlist for L4 PROXY protocol peers (falls back to `server.trusted_proxies` when empty). Setting this separately prevents L4 PROXY clients inside the LB subnet from being trusted for L7 `X-Forwarded-*` headers. |
| `admin_listen` | `string` (`ip:port`) | `null` | No | Optional dedicated TCP listener exclusively for `/__health`, `/__ready`, and `/__metrics` (must be a valid `SocketAddr` and not overlap `listen` or `http_listen` unless port is `0`). When set, operational endpoints are not served on `server.listen`. When unset and `metrics_enabled: true` on a non-loopback `listen`, Axle logs a startup warning. |
| `timeout` | `duration` | `"3s"` | **Yes** (`endpoints[].timeout` & `backends[].timeout`) | Default request and backend timeout (and fallback for `connect_timeout` when unset). Must be `> 0`. |
| `connect_timeout` | `duration` | `null` (`server.timeout`) | No (shared pool) | Optional separate TCP connect timeout for upstream connections so dead hosts fail fast without lowering slow endpoint timeouts. Must be `> 0` if set. |
| `upstream_tcp_keepalive` | `duration` | `"60s"` | No (shared pool) | Optional TCP keepalive probe interval on upstream sockets to prevent silent L4/NAT idle drops. Set `"0s"` to disable. |
| `upstream_http2_keep_alive_interval` | `duration` | `"30s"` | No (shared pool) | Optional HTTP/2 PING keep-alive interval on upstream pools (including idle connections). Set `"0s"` to disable. |
| `upstream_http2_keep_alive_timeout` | `duration` | `"10s"` | No (shared pool) | Timeout waiting for an upstream HTTP/2 PING acknowledgement before closing the pooled connection. Must be `> 0`. |
| `max_body_bytes` | `usize` | `4194304` (4 MiB) | **Yes** (`endpoints[].max_body_bytes`) | Maximum incoming request body size (`413` if exceeded) and buffered upstream response size (`502` if exceeded). Must be `> 0`. |
| `pool_max_idle_per_host` | `usize` | `128` | No (shared pool) | Maximum idle keep-alive connections per upstream host. |
| `pool_idle_timeout` | `duration` | `"90s"` | No (shared pool) | Idle duration before closing connections in the upstream pool. |
| `tcp_nodelay` | `bool` | `true` | No | Enables `TCP_NODELAY` (disables Nagle's algorithm) on server and upstream sockets for lower latency. |
| `metrics_enabled` | `bool` | `true` | No | Enables `GET /__metrics` (Prometheus text exposition format). |
| `health_enabled` | `bool` | `true` | No | Enables `GET`/`HEAD /__health` (liveness) and `GET`/`HEAD /__ready` (readiness). |
| `shutdown_timeout` | `duration` | `"10s"` | No | Maximum time to drain active connections during graceful shutdown. |
| `trusted_proxies` | `string[]` | `[]` | No | Trusted proxy IPs or CIDRs (e.g. `"127.0.0.1/32"`, `"10.0.0.0/8"`). When the peer socket IP matches, Axle extracts the real client IP from `X-Forwarded-For` (right-to-left, first untrusted hop) or `X-Real-IP`. |
| `tls` | `TlsConfig` | `null` | No | Enables HTTPS termination with HTTP/2 ALPN when set. |
| `compression` | `CompressionConfig` | `null` | **Yes** (`endpoints[].compression`) | Automatic response compression (`br` / `gzip`) for buffered responses. |
| `access_log` | `bool` | `false` | **Yes** (`endpoints[].access_log`) | Emits structured per-request access logs (`request_id`, `client_ip`, `method`, `path`, `status`, `latency_ms`). Defaults to `false` for maximum throughput. |
| `request_id_header` | `string` | `"X-Request-Id"` | No | Correlation ID header name. If absent on the incoming request, Axle generates a lock-free per-thread unique ID, forwards it to backends, and returns it on the response. |
| `header_read_timeout` | `duration` | `"10s"` | No | Timeout for reading HTTP/1.1 request headers and for closing silent TCP connections before their first request (Slowloris protection). Must be `> 0`. |
| `tls_handshake_timeout` | `duration` | `"10s"` | No | Timeout for completing incoming TLS handshakes when `server.tls` is enabled. Must be `> 0`. |
| `http2_keep_alive_interval` | `duration` | `"30s"` | No | Interval for sending HTTP/2 PING keep-alive frames to clients. Must be `> 0`. |
| `http2_keep_alive_timeout` | `duration` | `"10s"` | No | Timeout waiting for an HTTP/2 PING acknowledgement before closing the connection. Must be `> 0`. |
| `idle_timeout` | `duration` | `"60s"` | No | Idle timeout for keep-alive HTTP/1.1 and HTTP/2 connections with no active streams before graceful close/GOAWAY. Must be `> 0`. |
| `write_timeout` | `duration` | `"60s"` | No | Maximum time a yielded response frame may wait for the client to drain before Axle acts on the stall. On HTTP/1.1 (one active response per connection), Axle hard-closes the connection and releases its `max_connections` slot. On HTTP/2, stalls are tracked per stream and Axle resets only the stalled stream (`RST_STREAM(CANCEL)`) by aborting that stream's `hyper` task via a custom `Executor`, leaving the HTTP/2 connection and healthy sibling streams alive. Quiet streams where the upstream has no data to send (`Poll::Pending`, e.g. idle SSE) are never affected. Must be `> 0`. |
| `max_connections` | `usize` | `10000` | No | Maximum concurrent client TCP connections (enforced via semaphore; `accept()` errors use exponential backoff from 50ms to 1s). Must be between `1` and `tokio::sync::Semaphore::MAX_PERMITS`. |
| `cache_max_bytes` | `usize` | `67108864` (64 MiB) | **Yes** (`endpoints[].cache_max_bytes`) | Maximum memory budget (bytes) per endpoint response cache (including memoized gzip/brotli variants). Single bodies larger than `min(2 MiB, effective_cap / 4)` are skipped; O(1) amortized FIFO eviction when full. Must be `> 0` and `<= server.cache_total_max_bytes`. |
| `cache_total_max_bytes` | `usize` | `268435456` (256 MiB) | No (shared global) | Gateway-wide total response cache memory budget shared across all cached endpoints. Evicts round-robin across peer caches when full. Must be `> 0`. |
| `cache_stale_while_revalidate` | `duration` | `null` (disabled) | **Yes** (`endpoints[].cache_stale_while_revalidate`) | Default stale-while-revalidate window inherited by cached endpoints (`cache_ttl` set). Within this window after TTL expiry, Axle serves the stale entry immediately (`X-Axle-Cache: STALE`) and triggers at most one background refresh. |
| `http3` | `bool` | `false` | No | Enables HTTP/3 (QUIC) UDP listener on `server.listen` alongside TCP TLS (also configurable via `server.tls.http3`). |
| `http3_advertised_port` | `u16` | `null` (listener port) | No | Optional port (`1..=65535`) advertised in `Alt-Svc: h3=":PORT"` headers when behind a port-mapping load balancer. |
| `http3_alt_svc_max_age` | `u64` | `86400` | No | `ma=` lifetime (seconds) for the `Alt-Svc` header. |
| `http3_max_concurrent_bidi_streams` | `u32` | `100` | No | Maximum concurrent bidirectional QUIC streams per HTTP/3 connection. |
| `http3_max_concurrent_uni_streams` | `u32` | `16` | No | Maximum concurrent unidirectional QUIC streams per HTTP/3 connection. |
| `http3_max_field_section_size` | `usize` | `65536` (64 KiB) | No | Maximum decoded HTTP/3 QPACK header section size in bytes (`1024..=196608`). |
| `http3_receive_window` | `u32` | `8388608` (8 MiB) | No | Connection-level QUIC receive flow-control window in bytes. |
| `http3_stream_receive_window` | `u32` | `1048576` (1 MiB) | No | Per-stream QUIC receive flow-control window in bytes. |
| `http3_keep_alive_interval` | `duration` | `null` (disabled) | No | Optional QUIC keep-alive PING interval (`> 0` if set). |

### 4.1 `server.tls`

Supports either a single legacy certificate (`cert_path` + `key_path`) or multi-certificate SNI selection (`certificates[]`) with exact hostname, RFC 6125 single-label wildcard (`*.example.com`), and default fallback matching (all rotated atomically on `SIGHUP`):

```yaml
server:
  tls:
    # Option A: single default certificate (backward compatible)
    cert_path: "/etc/axle/fullchain.pem"
    key_path: "/etc/axle/privkey.pem"
    # Option B: multi-cert SNI (may also be combined with cert_path/key_path as default)
    certificates:
      - hosts: ["api.example.com"]
        cert_path: "/etc/axle/api-fullchain.pem"
        key_path: "/etc/axle/api-privkey.pem"
      - hosts: ["*.tenant.example.com"]
        cert_path: "/etc/axle/wildcard-fullchain.pem"
        key_path: "/etc/axle/wildcard-privkey.pem"
      - default: true
        cert_path: "/etc/axle/default-fullchain.pem"
        key_path: "/etc/axle/default-privkey.pem"
    client_auth:
      mode: "optional" # "none" | "optional" | "required"
      ca_file: "/etc/axle/client-ca.pem"
      crl_file: "/etc/axle/client-crl.pem" # optional
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `cert_path` | `string` | Yes, unless `certificates` is non-empty | `""` | Path to default PEM certificate file (may include intermediate chain). Must be paired with `key_path`. |
| `key_path` | `string` | Yes, unless `certificates` is non-empty | `""` | Path to default PEM private key file (PKCS#8 / PKCS#1 / SEC1). Must be paired with `cert_path`. |
| `certificates` | `TlsCertConfig[]` | No | `[]` | Multi-certificate SNI entries (`hosts`: exact DNS names or `*.domain` wildcards, `cert_path`, `key_path`, optional `default: true`). At most one default certificate across `cert_path`/`key_path` and `certificates[]`. |
| `client_auth` | `ClientAuthConfig` | No | `null` (`mode: none`) | Optional listener-side client certificate verification (mTLS). |
| `http3` | `bool` | No | `false` | Alias for `server.http3` enabling HTTP/3 (QUIC) on the TLS listener. |
| `http3_advertised_port` | `u16` | No | `null` | Alias for `server.http3_advertised_port` (`1..=65535`). |
| `min_version` | `string` | No | `"VersionTLS12"` | Minimum TLS protocol version (`"VersionTLS12"` / `"tls1.2"` or `"VersionTLS13"` / `"tls1.3"`). |
| `curve_preferences` | `string[]` | No | `aws-lc-rs` defaults | Ordered key-exchange group preferences supporting post-quantum hybrid ML-KEM (`X25519MLKEM768`, `SecP256r1MLKEM768`/`P256MLKEM768`, `MLKEM768`, `MLKEM1024`, `X25519`, `CurveP256`/`P256`, `CurveP384`/`P384`). |

#### `server.tls.client_auth`

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `mode` | `"none" \| "optional" \| "required"` | No | `"none"` | `none` disables client auth; `required` rejects TLS handshakes without a valid client certificate; `optional` verifies presented client certs while allowing unauthenticated connections (pair with per-route `endpoints[].auth.mtls`). |
| `ca_file` | `string` | **Yes** (when `mode != none`) | `""` | Path to PEM file containing one or more trusted client CA certificates. Rotated automatically on `SIGHUP`. |
| `crl_file` | `string` | No | `null` | Optional path to PEM file containing Certificate Revocation List(s) (CRLs). Rotated automatically on `SIGHUP`. |

The server automatically advertises ALPN `["h2", "http/1.1"]` via pure-Rust `rustls`. When a client certificate is verified during the TLS handshake, Axle extracts its Subject DN and Subject Alternative Names (DNS, URI, email, IP) once per connection and propagates them upstream via gateway-controlled `X-Client-Cert-Subject` and `X-Client-Cert-SAN` headers. Any client-supplied copies of `X-Client-Cert-Subject` or `X-Client-Cert-SAN` are always stripped on every route.

### 4.2 `server.compression`

```yaml
server:
  compression:
    enabled: true
    min_bytes: 1024
    gzip: true
    brotli: true
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | `bool` | `true` | Enables or disables compression. Set `false` at the endpoint level to disable global compression. |
| `min_bytes` | `usize` | `1024` | Minimum body size (bytes) eligible for compression. |
| `gzip` | `bool` | `true` | Enables `gzip` encoding. |
| `brotli` | `bool` | `true` | Enables `br` encoding (preferred over `gzip` when the client accepts both). |
| `excluded_content_types` | `string[]` | `[]` | Exact media types or trailing-`*` wildcards (e.g. `text/*`, `*/*`) excluded from compression (overrides default eligibility). |
| `included_content_types` | `string[]` | `[]` | Explicit media-type allowlist (exact or trailing-`*` wildcards); when non-empty, only matching `Content-Type` responses are compressed (`text/event-stream` and `application/grpc` remain excluded). |
| `default_encoding` | `string` | `null` | Fallback encoding when `Accept-Encoding` is absent (`"gzip"`, `"br"`, `"brotli"`, `"identity"`, or `"none"`). |
| `prefer_gzip` | `bool` | `false` | Choose gzip over Brotli when the client weights both equally. |

Behavior notes:
- Applies to buffered responses (`output_encoding: json`, cached responses, and small static assets). Streaming `no-op` responses pass through untouched (except optional Pangolin compression, which spills to streaming above `max_body_bytes`).
- Automatically skips responses that already carry `Content-Encoding` or `Content-Range` (including `206 Partial Content` / `416 Range Not Satisfiable`), streaming protocols (`text/event-stream`, `application/grpc`), or already-compressed/binary content types (`image/*` except `image/svg+xml`, `video/*`, `audio/*`, `font/woff`, `font/woff2`, `application/zip`, `application/gzip`, `application/x-gzip`, `application/zstd`, `application/x-bzip2`, `application/x-xz`, `application/x-7z-compressed`, `application/vnd.rar`, `application/pdf`, `application/octet-stream`).
- If compressed output is not smaller than the original body, the original uncompressed payload is sent.
- Large bodies (`>= 16 KiB` for Brotli, `>= 64 KiB` for gzip) are offloaded to `tokio::task::spawn_blocking` so compression workloads do not stall async reactor worker threads.
- Adds `Vary: Accept-Encoding` to every compression-eligible response (even if the client did not send `Accept-Encoding` or compression did not shrink the body), sets `Content-Encoding`, weakens strong `ETag` validators, and strips non-`none` `Accept-Ranges` values (preserving/normalizing `Accept-Ranges: none`) when compressed.
- In `output_encoding: json` mode, client `Accept-Encoding` is never forwarded upstream so backends always return uncompressed JSON that Axle can parse and transform.

---

## 5. `logging`

```yaml
logging:
  level: "info"
  format: "pretty"
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `level` | `string` | `"info"` | `tracing` filter level (`trace`, `debug`, `info`, `warn`, `error`). Overridable via the `RUST_LOG` environment variable. |
| `format` | `"pretty" \| "json"` | `"pretty"` | Log output format: `pretty` (compact terminal output) or `json` (structured JSON for log aggregators). |

### 5.1 `tracing` (OpenTelemetry)

Distributed tracing via `tracing-opentelemetry` and OTLP (`grpc` or `http/protobuf`). Disabled by default with zero exporter initialization and zero hot-path span creation when `enabled: false`.

```yaml
tracing:
  enabled: true
  otlp_endpoint: "http://127.0.0.1:4317"
  protocol: "grpc"
  service_name: "axle-gateway"
  sample_ratio: 0.1
  trust_incoming_trace: false
  headers:
    authorization: "Bearer ${OTLP_TOKEN}"
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | No | `false` | Enables OpenTelemetry span creation, W3C TraceContext propagation, and OTLP batch export. When `false`, no exporter or tracing layer is installed and the request hot path skips span creation completely. |
| `otlp_endpoint` | `string` | No | SDK / env default | OTLP collector URL (`http://` or `https://`). When omitted, falls back to `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT` (or `http://localhost:4317` for gRPC, `http://localhost:4318/v1/traces` for HTTP). |
| `protocol` | `"grpc" \| "http"` | No | env or `"grpc"` | OTLP transport protocol: `grpc` (Tonic with `aws-lc-rs` TLS) or `http` (`http/protobuf` over `hyper-rustls`). Falls back to `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` / `OTEL_EXPORTER_OTLP_PROTOCOL`, then `"grpc"`. |
| `service_name` | `string` | No | env or top-level `name` | Value of the OpenTelemetry `service.name` resource attribute. Falls back to `OTEL_SERVICE_NAME`, then the gateway `name` (`"axle"`). |
| `sample_ratio` | `f64` | No | `1.0` | Head-based trace sampling ratio in `[0.0, 1.0]` used inside `ParentBased(TraceIdRatioBased(sample_ratio))`. |
| `headers` | `map<string, string>` | No | `{}` | Extra HTTP headers (or gRPC metadata) sent with OTLP export batches. Supports `${ENV}` interpolation. |
| `trust_incoming_trace` | `bool` | No | `false` | When `true`, extracts incoming W3C `traceparent`/`tracestate` headers as the server span's parent context. When `false` (default), incoming trace headers are ignored and every request starts a fresh root trace so untrusted external clients cannot force sampling. |

Span structure and propagation:
- **Server span** (`SpanKind::Server`, name `"{METHOD} {route}"` using the matched route template, never the raw path): records `http.request.method`, `http.route`, `http.response.status_code`, `client.address` (post-`trusted_proxies`), and `request.id`.
- **Backend attempt child span** (`SpanKind::Client`, name `"upstream {METHOD}"`): one child span per upstream attempt recording `server.address`, `retry.attempt`, `outcome` (`ok`, `client_error`, `server_error`, `timeout`, `error`, `client_body_error`), and `http.response.status_code` when received.
- **Upstream propagation**: injects the child span's W3C `traceparent` (and `tracestate`) into every outgoing upstream request, overwriting any client-supplied copy.
- **Shutdown**: flushes and shuts down the batch span processor on graceful shutdown (`SIGINT`/`SIGTERM`).

---

## 6. `cors`

Can be set globally at the YAML root or overridden/disabled per endpoint.

```yaml
cors:
  allow_origins: ["https://app.example.com", "https://admin.example.com"]
  allow_methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
  allow_headers: ["Authorization", "Content-Type", "X-API-Key"]
  expose_headers: ["X-Request-Id", "X-Axle-Cache"]
  allow_credentials: true
  max_age: "12h"
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `disabled` | `bool` | `false` | Set `true` at the endpoint level to disable global CORS for that endpoint (including `OPTIONS` preflight). |
| `allow_origins` | `string[]` | `["*"]` | Allowed origins (`["*"]` allows any origin; cannot be combined with `allow_credentials: true`). |
| `allow_origin_regexes` | `string[]` | `[]` | Regex patterns matched against `Origin` (cannot be combined with `allow_origins: ["*"]` when `allow_credentials: true`). The work for one request is limited; an `Origin` that needs more, which takes both heavy patterns and a very long value, is not allowed. |
| `allow_methods` | `string[]` | `["GET","POST","PUT","PATCH","DELETE","OPTIONS"]` | `Access-Control-Allow-Methods` returned on `OPTIONS` preflight responses. |
| `allow_headers` | `string[]` | `["Authorization","Content-Type","X-API-Key"]` | `Access-Control-Allow-Headers` returned on preflight responses. |
| `expose_headers` | `string[]` | `[]` | `Access-Control-Expose-Headers` returned on normal responses. |
| `allow_credentials` | `bool` | `false` | Adds `Access-Control-Allow-Credentials: true`. Validation rejects combining `allow_origins` containing `"*"` with `allow_credentials: true`. |
| `add_vary_header` | `bool` | `false` | Always appends `Vary: Origin` on CORS responses even when wildcard origins are used. |
| `max_age` | `duration` | `"12h"` | Preflight cache duration (`Access-Control-Max-Age` in seconds). |

---

## 7. `rate_limit`

Stateless in-memory lock-free GCRA (Generic Cell Rate Algorithm) rate limiter with the same sustained `per_second` and `burst` semantics as a token bucket. For partitioned strategies (`ip`, `header`, `api_key`, `jwt_claim`), buckets are stored in an internal lock-free `ShardedMap` with shared read-lock lookups (`AtomicIpBucket`), a hard cap of `100,000` buckets, background `spawn_blocking` stale sweeps (>60s idle, at most once per second), and a lock-free shared overflow bucket scaled by `overflow_multiplier` (tracked via `axle_rate_limit_overflow_total`). For `api_key` and `jwt_claim`, identity values are hashed to a 128-bit SHA-256 key (raw secrets/claims are never stored in memory) and evaluated **post-auth** so unauthenticated bogus keys/tokens never enter the bucket table; if an optional header or claim is absent, requests safely fall back to client IP.

```yaml
rate_limit:
  per_second: 100
  burst: 200
  strategy: "jwt_claim"   # "global" | "ip" | "header" | "api_key" | "jwt_claim"
  claim: "tenant.id"      # required for "jwt_claim" (dot-notation supported)
  # header: "X-Tenant-Id" # required for "header"
  overflow_multiplier: 10
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `disabled` | `bool` | `false` | Set `true` at the endpoint level to disable global rate limiting for that endpoint. |
| `per_second` | `f64` | Required (unless `disabled: true`) | Token refill rate per second (must be finite and `> 0`). |
| `burst` | `u32` | `max(1, ceil(per_second))` | Maximum burst capacity. Must be `>= 1` if set. |
| `strategy` | `"global" \| "ip" \| "header" \| "api_key" \| "jwt_claim"` | `"global"` | `"global"` = single shared bucket; `"ip"` = per client IP (IPv6 `/64` prefix, honoring `trusted_proxies`); `"header"` = per value of `header`; `"api_key"` = per verified API key (requires effective `auth.api_key`, evaluated post-auth); `"jwt_claim"` = per verified JWT/introspection claim at `claim` (requires effective `jwt`/`introspection`, evaluated post-auth). |
| `header` | `string` | `null` | HTTP header name to partition by when `strategy: "header"`. Falls back to client IP when absent/empty. |
| `claim` | `string` | `null` | Dot-separated JWT/introspection claim path to partition by when `strategy: "jwt_claim"` (e.g. `"sub"`, `"tenant.id"`). Falls back to client IP when absent. |
| `overflow_multiplier` | `u32` | `10` | Scales `per_second` and `burst` for the shared overflow bucket when the `100,000`-entry table is saturated. Must be `>= 1`. |
| `cluster_mode` | `"exact" \| "batched" \| "local"` | Inherits `cluster.rate_limit.mode` (`"exact"`) | Optional override for cluster rate-limit synchronization mode on either the global `rate_limit` block or `endpoints[].rate_limit` when `cluster.enabled: true` and `cluster.rate_limit.enabled: true` (see [Section 14.2](#142-shared-components--semantics)). Ignored when cluster mode is disabled. |

Rate-limited requests receive `429 Too Many Requests` with `Retry-After`, `RateLimit-Limit`, `RateLimit-Remaining: 0`, and `RateLimit-Reset` headers and increment `axle_rate_limited_total`.

---

## 8. `auth`

Can be set globally at the YAML root or overridden/disabled per endpoint. When multiple methods (`api_key`, `jwt` or `introspection`, `mtls`) are configured in the same `auth` block, **all** configured methods must succeed. `jwt` and `introspection` are mutually exclusive on the same `auth` block.

```yaml
auth:
  disabled: false
  api_key: ...
  jwt: ...           # mutually exclusive with introspection
  introspection: ... # mutually exclusive with jwt
  mtls: ...
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `disabled` | `bool` | `false` | Set `true` at the endpoint level to disable global authentication (e.g. `/login` or `/public/*`). |
| `api_key` | `ApiKeyAuthConfig` | `null` | Static API key header validation. |
| `jwt` | `JwtAuthConfig` | `null` | Stateless JWT validation (static secret/PEM or dynamic JWKS) and claim propagation. Mutually exclusive with `introspection`. |
| `introspection` | `IntrospectionAuthConfig` | `null` | OAuth2 RFC 7662 token introspection with SHA-256 keyed bounded caching, singleflight miss coalescing, and IdP circuit breaker. Mutually exclusive with `jwt`. |
| `mtls` | `MtlsAuthConfig` | `null` | Client certificate requirement and Subject/SAN allowlist (requires `server.tls.client_auth` in `optional` or `required` mode). |

Failed `api_key`, `jwt`, or `introspection` (`active: false`) authentication returns `401 Unauthorized`; failed `mtls` checks return `403 Forbidden`; an unreachable, timed-out, or failing introspection IdP fails closed with `503 Service Unavailable`. All rejections increment `axle_auth_rejected_total`.

### 8.3 `auth.mtls`

```yaml
endpoints:
  - path: "/v1/internal/admin"
    auth:
      mtls:
        required: true
        allowed_subjects: ["CN=billing-svc"]
        allowed_sans: ["billing.internal", "spiffe://cluster.local/ns/prod/sa/billing"]
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `required` | `bool` | No | `false` | Require a verified client certificate on this route (automatically implied when `allowed_subjects` or `allowed_sans` is non-empty). Returns `403 Forbidden` if absent. |
| `allowed_subjects` | `string[]` | No | `[]` | Optional allowlist of exact RFC 2253 / X.500 Subject DNs (e.g. `"CN=service-a"`). When non-empty, the verified client cert Subject must match one entry. |
| `allowed_sans` | `string[]` | No | `[]` | Optional allowlist of Subject Alternative Names (DNS, URI, email, or IP). When non-empty, at least one SAN on the verified client cert must match. |

### 8.1 `auth.api_key`

```yaml
auth:
  api_key:
    header: "X-API-Key"
    keys:
      - "${API_KEY_1}"
      - "${API_KEY_2}"
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `header` | `string` | No | `"X-API-Key"` | Incoming header containing the API key (must be a valid HTTP header name). |
| `keys` | `string[]` | **Yes** | — | List of accepted API keys (must be non-empty; every entry must be non-empty/non-whitespace). |

### 8.2 `auth.jwt`

Supports two key sources (configure exactly one of `secret` **or** `jwks_url`):

#### Mode A: Static Secret / Public Key PEM

```yaml
auth:
  jwt:
    secret: "${JWT_SECRET}"
    algorithm: "HS256"
    header: "Authorization"
    issuer: "https://auth.example.com"
    audience: ["my-api"]
    propagate_claims:
      sub: "X-User-Id"
      role: "X-User-Role"
```

#### Mode B: Dynamic JWKS (`jwks_url`)

```yaml
auth:
  jwt:
    jwks_url: "https://auth.example.com/.well-known/jwks.json"
    jwks_refresh_interval: "5m"
    algorithm: "RS256"
    issuer: "https://auth.example.com"
    audience: ["my-api"]
    propagate_claims:
      sub: "X-User-Id"
```

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `secret` | `string` | `null` | HMAC secret (must be at least 32 bytes for `HS256`/`HS384`/`HS512`) or PEM public key (for `RS*`/`ES*`). Mutually exclusive with `jwks_url`. JWT validation enforces both `exp` and `nbf` (not-before) claims. |
| `jwks_url` | `string` | `null` | JWKS endpoint URL (`http://` or `https://`). Supports RSA (`kty: RSA`) and EC (`kty: EC`) keys (rejects `HS256`/`HS384`/`HS512`), lookup by `kid` (unknown `kid` triggers a cooldown-bounded refresh for seamless key rotation; fallback key is only used when `kid` is absent), lock-free `ArcSwap` cache, 1 MiB body limit, 5-second anti-storm cooldown, and a hard stale-key cap of `max(10 * jwks_refresh_interval, 1h)` (after which cached keys are cleared and validation fails closed during prolonged outages). Mutually exclusive with `secret`. |
| `jwks_refresh_interval` | `duration` | `"5m"` | JWKS cache refresh interval. Must be `> 0`. |
| `algorithm` | `string` | `"HS256"` | Allowed JWT algorithm: `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, or `ES384`. |
| `header` | `string` | `"Authorization"` | Header carrying the token (automatically strips a `Bearer ` or `bearer ` prefix if present). |
| `issuer` | `string` | `null` | When set, validates that the `iss` claim matches. |
| `audience` | `string[]` | `null` | When set, validates that the `aud` claim matches one of the listed values. |
| `propagate_claims` | `map<string, string>` | `{}` | Map of `jwt_claim: Upstream-Header-Name` forwarding verified claim values to backends (e.g. `sub: X-User-Id`). Rejects hop-by-hop/framing headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, etc.); client-supplied copies are always stripped. |

### 8.4 `auth.introspection` (OAuth2 RFC 7662)

Validates opaque or JWT bearer tokens against an OAuth2 RFC 7662 introspection endpoint. Returned JSON claims feed both `propagate_claims` and per-route `endpoints[].authorization`. Mutually exclusive with `auth.jwt` on the same `auth` block.

```yaml
auth:
  introspection:
    url: "https://idp.example.com/oauth2/introspect"
    client_id: "${INTROSPECT_CLIENT_ID}"
    client_secret: "${INTROSPECT_CLIENT_SECRET}"
    client_auth: "basic" # "basic" | "post"
    token_type_hint: "access_token"
    timeout: "3s"
    cache_ttl: "60s"
    cache_max_entries: 10000
    negative_cache_ttl: "5s"
    header: "Authorization"
    propagate_claims:
      sub: "X-User-Id"
      scope: "X-Token-Scope"
    circuit_breaker:
      max_errors: 5
      timeout: "30s"
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `url` | `string` | **Yes** | — | RFC 7662 introspection endpoint URL (`http://` or `https://`). |
| `client_id` | `string` | **Yes** | — | OAuth2 client identifier. Must be non-empty. |
| `client_secret` | `string` | **Yes** | — | OAuth2 client secret (supports `${ENV}` interpolation; redacted from debug output and never logged). Must be non-empty. |
| `client_auth` | `"basic" \| "post"` | No | `"basic"` | Presents credentials via RFC 6749 HTTP Basic `Authorization` header (`basic`) or `client_id`/`client_secret` form fields (`post`). |
| `token_type_hint` | `string` | No | `null` | Optional RFC 7662 `token_type_hint` form parameter (e.g. `"access_token"`). |
| `timeout` | `duration` | No | `"3s"` | Per-request timeout for calling the introspection IdP. Must be `> 0`. |
| `cache_ttl` | `duration` | No | `"60s"` | Maximum cache duration for `active: true` responses. Effective TTL is strictly bounded by `min(cache_ttl, exp - now)` so cached entries never outlive the token's `exp`. Must be `> 0` (`0s` is rejected by validation). |
| `cache_max_entries` | `usize` | No | `10000` | Maximum number of SHA-256 keyed cache entries (FIFO eviction when full). Must be `>= 1`. |
| `negative_cache_ttl` | `duration` | No | `"5s"` | Cache duration for `active: false` responses (`0s` disables negative caching, including L2 Redis reads for inactive tokens in cluster mode). |
| `header` | `string` | No | `"Authorization"` | Incoming request header carrying the token (strips `Bearer ` / `bearer ` prefix). |
| `propagate_claims` | `map<string, string>` | No | `{}` | Map of introspected JSON claim name -> upstream HTTP header name (client-supplied copies are always stripped). |
| `circuit_breaker` | `CircuitBreakerConfig` | No | `max_errors: 5`, `timeout: 30s` | Circuit breaker guarding the IdP. |

Security & resilience notes:
- **Fail-closed on IdP outages**: If the IdP is unreachable, times out, returns non-`200`, exceeds the 1 MiB response cap, returns invalid JSON, or the circuit breaker is open, Axle always fails closed with `503 Service Unavailable` (never fails open).
- **Singleflight coalescing**: Concurrent cache misses for the same token hash coalesce into a single IdP call.
- **No secret/token storage or logging**: Cache keys are SHA-256 digests of the raw token; tokens and `client_secret` are never written to logs.

---

## 9. `endpoints[]`

| Field | Type | Required | Default / Inheritance | Description |
| --- | --- | --- | --- | --- |
| `hosts` | `string[]` | No | `[]` (matches any host) | Optional host / subdomain matchers for virtual-host routing (e.g. `["api.example.com", "*.tenant.example.com"]`). Supports exact DNS hostnames, wildcard subdomains (`*.domain`), IPv4, and bracketed IPv6 (`[::1]`, canonicalized per RFC 5952). Configured values must not include URL schemes, ports, paths, or leading/trailing dots; incoming `Host` / `:authority` headers are strictly validated (`400 Bad Request` on malformed, duplicate, or mismatched `Host`/`:authority`) and normalized (case-insensitive, port and trailing `.` stripped). Built-in `/__health`, `/__ready`, and `/__metrics` endpoints are not host-scoped. Precedence: exact host > longest-suffix wildcard > default unscoped route (see [Section 9.3](#93-route-path--hostsubdomain-syntax)). |
| `path` | `string` | **Yes** | — | Route URL pattern (must start with `'/'`). |
| `path_type` | `"template" \| "exact" \| "prefix"` | No | `"template"` | Matching mode: `"template"` uses `matchit` named/catch-all params (`{id}`, `{*rest}`); `"exact"` matches the exact path only; `"prefix"` uses Kubernetes Ingress / Gateway API segment-boundary longest-prefix matching (`/api` matches `/api`, `/api/`, `/api/v1`, never `/apiv2`). Within the same host tier, `Exact`/`Template` always take precedence over `Prefix`. |
| `method` | `string` | No | `"GET"` | HTTP method: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, or `ANY`. Route uniqueness is keyed by `(host, listener_protocol, method, path, is_prefix, match_headers, match_query_params)`. `HEAD` requests automatically fall back to a matching `GET` route within the same host tier (preserving headers and suppressing body bytes), and `405 Method Not Allowed` responses include a host-scoped `Allow` header. |
| `listener_protocol` | `"http" \| "https"` | No | `null` (both) | Optional listener protocol isolation restricting this route to plain-HTTP (`http_listen`) or TLS (`listen`). |
| `match_headers` | `{ name, value }[]` | No | `[]` | Exact HTTP request header matchers (Gateway API `HTTPRoute` precedence). |
| `match_query_params` | `{ name, value }[]` | No | `[]` | Exact query-parameter matchers (Gateway API `HTTPRoute` precedence). |
| `timeout` | `duration` | No | Inherits `server.timeout` | End-to-end execution timeout for this endpoint (covering all fan-out backends). Must be `> 0` if set. |
| `max_body_bytes` | `usize` | No | Inherits `server.max_body_bytes` | Maximum request body size and buffered upstream response size for this endpoint. Must be `> 0` if set. |
| `access_log` | `bool` | No | Inherits `server.access_log` | Enables or disables structured access logging for this endpoint. |
| `compression` | `CompressionConfig` | No | Inherits `server.compression` | Per-endpoint compression override (`enabled: false` disables global compression). |
| `cors` | `CorsConfig` | No | Inherits global `cors` | Per-endpoint CORS override (`disabled: true` disables global CORS). |
| `output_encoding` | `"json" \| "no-op"` | No | `"json"` | Response processing mode (see [Section 9.4](#94-output_encoding-modes-json-vs-no-op)). |
| `input_headers` | `string[]` | No | Inherits global `input_headers` | Incoming request header allowlist forwarded to backends (`["*"]` = all non-hop-by-hop headers, `[]` = none). |
| `input_query_strings` | `string[]` | No | Inherits global `input_query_strings` | Incoming query parameter allowlist forwarded to backends (`["*"]` = all, `[]` = none). |
| `request_headers` | `map<string, string>` | No | Merged with global `request_headers` | Static headers set on outbound upstream requests for this endpoint (endpoint wins over global; backend `extra_headers` wins over endpoint). |
| `add_request_headers` | `map<string, string>` | No | `{}` | Static headers appended (without replacing existing values) on outbound upstream requests. |
| `remove_request_headers` | `string[]` | No | Merged with global `remove_request_headers` | Incoming client headers stripped before forwarding upstream (unioned with global and backend `remove_request_headers`). |
| `response_headers` | `map<string, string>` | No | Merged with global `response_headers` | Static headers appended to responses. On case-insensitive key conflict, the endpoint value wins. |
| `set_response_headers` | `map<string, string>` | No | Merged with global `set_response_headers` | Static headers set/overwritten on responses (replaces upstream values instead of appending). Applied after `remove_response_headers`. |
| `remove_response_headers` | `string[]` | No | Merged with global `remove_response_headers` | Upstream response headers stripped before applying `set_response_headers` / `response_headers` and before caching (e.g. `Server`, `X-Powered-By`). |
| `cache_ttl` | `duration` | No | `null` (disabled) | Stateless in-memory TTL response cache (`GET`/`HEAD` only, bypassed when `auth` or a client cert is active or `input_headers` is `["*"]`, `2xx` responses without `Set-Cookie`/`Vary: *`/`no-store`/`private`/`no-cache`/`max-age=0`/`s-maxage=0`, up to 10,000 entries and `cache_max_bytes` / `cache_total_max_bytes`). Honors RFC 9111 `s-maxage`/`max-age` TTL clamping (subtracting incoming `Age`), disables `stale-while-revalidate` on `must-revalidate`/`proxy-revalidate`/`s-maxage`, emits `Age` on cached hits, and enforces RFC 9111 §3.5 `Authorization` isolation (`BYPASS` unless the origin response carries `public`, positive `s-maxage`, or `must-revalidate` with explicit freshness). Concurrent misses per key are coalesced via per-cache singleflight (bounded to 10,000 distinct in-flight keys; non-cacheable leader responses fall back uncoalesced). Sets `X-Axle-Cache: HIT \| MISS \| COALESCED \| STALE \| BYPASS`. Must be `> 0` if set. |
| `cache_max_bytes` | `usize` | No | Inherits `server.cache_max_bytes` | Per-endpoint response cache byte budget override. Must be `> 0` and `<= server.cache_total_max_bytes` if set. |
| `cache_stale_while_revalidate` | `duration` | No | Inherits `server.cache_stale_while_revalidate` (`null` / disabled) | Window after `cache_ttl` expiry during which Axle serves the expired entry immediately (`X-Axle-Cache: STALE`) while running at most one background refresh bounded by `endpoint.timeout` (cancelled if `GatewayState` drops on reload). Set `"0s"` to disable a server-level default on an endpoint. Requires `cache_ttl` to be set when `> 0`. |
| `rate_limit` | `RateLimitConfig` | No | Inherits global `rate_limit` | Per-endpoint rate limit override (`disabled: true` disables global rate limiting). |
| `auth` | `AuthConfig` | No | Inherits global `auth` | Per-endpoint auth override (`disabled: true` disables global auth). |
| `authorization` | `AuthorizationConfig` | No | `null` | Per-endpoint scope/role claim checks applied on top of effective `jwt` (or `introspection`) auth, even when inheriting global `auth` (see [Section 9.1](#91-endpointsauthorization)). |
| `redirect` | `RedirectConfig` | No | `null` | Built-in HTTP redirect response (Gateway API `RequestRedirect` compatible): `status_code` (`301\|302\|307\|308`, default `301`), optional `scheme` (`"http"\|"https"`), `hostname`, `port`, `path` (full path replacement), or `replace_prefix` (requires `path_type: "prefix"`, mutually exclusive with `path`). Mutually exclusive with `backends`, `static_files`, `static_status`, `cache_*`, and `mirror`. |
| `static_status` | `u16` | No | `null` | Returns a fixed HTTP error status (`400..=599`) directly without contacting upstreams. Mutually exclusive with `backends`, `redirect`, `static_files`, `cache_*`, and `mirror`. |
| `static_files` | `StaticFilesConfig` | No | `null` | Built-in zero-copy static file & SPA server (`root`, `index` default `"index.html"`, `spa_fallback`, `cache_control`, `immutable_cache_control`, `immutable_prefixes`, `immutable_extensions`, `precompressed` default `false`, `allow_hidden` default `false`, `max_memory_cache_bytes` default `16 MiB`). Supports `ETag` / `Last-Modified` (`304 Not Modified`) and RFC 9110 single-range HTTP byte ranges (`Accept-Ranges: bytes`, `Range`, `If-Range`, `206 Partial Content`, `416 Range Not Satisfiable`) across both in-memory cached and `> 4 MiB` streamed files. Only allows `GET`/`HEAD`/`ANY` without template params; mutually exclusive with `backends`, `redirect`, `static_status`, `cache_*`, and `mirror`. |
| `mirror` | `MirrorConfig` | No | `null` | Fire-and-forget traffic shadowing (`backend: BackendConfig`, `percentage`: `0.0..=100.0` default `100.0`, optional `max_body_size`, at most 1 MiB). In `no-op` mode, uploads without a `Content-Length` are only mirrored if the body limit of the endpoint is not above that size. Bodies of all mirrored requests may take 32 MiB together until they are answered, and 256 requests are mirrored at once; others are only sent to `backends`. Disallowed on `redirect`, `static_status`, and `static_files`. |
| `backends` | `BackendConfig[]` | Yes, unless `redirect`, `static_files`, or `static_status` is set | `[]` | Upstream backend definitions (`output_encoding: no-op` requires exactly 1 backend). Mutually exclusive with `redirect`, `static_files`, and `static_status`. |

### 9.1 `endpoints[].authorization`

Enforces scope and role requirements against validated token claims while allowing endpoints to inherit a shared global `auth` block. Claims are decoded lazily only when `authorization` or `propagate_claims` is configured, keeping the zero-allocation validation fast path otherwise.

```yaml
endpoints:
  - path: "/v1/admin/orders"
    method: "POST"
    authorization:
      scopes_all: ["orders:write"]
      scopes_any: ["billing", "admin"]
      roles_all: ["ops"]
      roles_any: ["superadmin", "admin"]
      roles_claim: "realm_access.roles"
      scope_claim: "scope"
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `scopes_all` | `string[]` | No | `[]` | Every listed scope must be present in the token's scope claim. |
| `scopes_any` | `string[]` | No | `[]` | At least one listed scope must be present in the token's scope claim. |
| `roles_all` | `string[]` | No | `[]` | Every listed role must be present in the token's roles claim. |
| `roles_any` | `string[]` | No | `[]` | At least one listed role must be present in the token's roles claim. |
| `roles_claim` | `string` | No | `"roles"` | Dot-separated claim path containing roles (array of strings or whitespace-delimited string, e.g. `"realm_access.roles"`). |
| `scope_claim` | `string` | No | `"scope"` | Dot-separated claim path containing scopes (space-delimited string or JSON array). When set to the default `"scope"` and `"scope"` is absent, Axle also checks `"scp"`. |

Behavior notes:
- Validation requires that at least one of `scopes_all`, `scopes_any`, `roles_all`, or `roles_any` is non-empty and that effective auth on the endpoint (endpoint override or inherited global) has `jwt` or `introspection` configured (not `disabled: true`).
- Missing or invalid tokens return `401 Unauthorized`. Valid tokens failing scope checks return `403 Forbidden` with `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."`; valid tokens failing role checks return `403 Forbidden`.

### 9.2 Global-to-Endpoint Inheritance & Override Rules

- **Omitted on endpoint** -> inherits the global configuration (sharing `Arc` instances for `auth`, `rate_limit`, and `cors`).
- **Set on endpoint** -> replaces the global configuration for that block.
  - Exception: header manipulation lists/maps (`request_headers`, `remove_request_headers`, `response_headers`, `set_response_headers`, `remove_response_headers`) **merge** global and endpoint values, with endpoint values overriding matching keys (case-insensitive).
- **Explicitly disabled on endpoint**:
  - `auth: { disabled: true }`
  - `rate_limit: { disabled: true }`
  - `cors: { disabled: true }`
  - `compression: { enabled: false }`
  - `access_log: false`
  - `input_headers: []` / `input_query_strings: []`

### 9.3 Route Path & Host/Subdomain Syntax

Powered by the `matchit` radix-tree router with zero-allocation host/subdomain partitioning:
- **Named parameter**: `/v1/users/{id}/orders/{order_id}` -> `{id}` and `{order_id}` can be substituted in `backends[].url_pattern`.
- **Catch-all wildcard**: `/v1/proxy/{*rest}` -> captures the remaining path (including `/`), referenced in `url_pattern` as `/{rest}`.
- **Host / Subdomain routing (`endpoints[].hosts`)**:
  - **Omitted / `[]`**: matches any incoming `Host` / `:authority` as a fallback after host-scoped routes (zero overhead when no endpoint configures `hosts`).
  - **Exact host**: `["api.example.com", "localhost"]` — case-insensitive; incoming `:port` and trailing FQDN `.` are stripped automatically.
  - **Wildcard subdomain**: `["*.example.com"]`, `["*.tenant.example.com"]` — matches any non-empty subdomain prefix (single or multi-level), never matches the bare apex domain (`example.com`).
  - **Precedence**: exact host > longest-suffix wildcard (`*.tenant.example.com` before `*.example.com`) > default unscoped route. CORS preflights, `405 Allow` headers, Prometheus `endpoint` labels (`GET api.example.com/v1/users`), caches, rate limiters, circuit breakers, and cluster IDs are all isolated per host-scoped endpoint.

```yaml
endpoints:
  - hosts: ["api.example.com"]
    path: "/v1/users"
    method: "GET"
    backends:
      - hosts: ["http://users-api:8080"]
  - hosts: ["*.tenant.example.com"]
    path: "/v1/users"
    method: "GET"
    backends:
      - hosts: ["http://tenant-service:8080"]
        preserve_host: true
  - path: "/v1/users"
    method: "GET"
    backends:
      - hosts: ["http://default-service:8080"]
```

### 9.4 `output_encoding` Modes (`json` vs `no-op`)

- **`json` (default)**:
  - Buffers the incoming request body (since fan-out may send it to multiple backends), executes all `backends[]` concurrently, applies JSON transforms (`target`, `is_collection`, `allow`/`deny`, `mapping`), and merges the results into a single JSON response.
  - Short-circuits immediately when an `on_error: fail` backend without `fallback` fails (cancelling in-flight sibling backend calls).
  - Supports `group`, `on_error: ignore`, `fallback`, and response compression.
- **`no-op` (zero-copy streaming pass-through)**:
  - Requires exactly **1 backend**.
  - Skips JSON parsing/serialization completely; streams **both request bodies and response bodies** chunk-by-chunk without buffering (enforcing `max_body_bytes` incrementally and returning `413` if exceeded before response headers are sent, or `400` if the client aborts its upload), preserving request/response HTTP/2 trailers and `TE: trailers` for **gRPC** (unary, client-streaming, server-streaming, and bidirectional, including h2c via `backends[].http2_only: true`) as well as **SSE**.
  - Supports full-duplex **WebSocket upgrades** (`Connection: Upgrade`, `Upgrade: websocket` -> `101 Switching Protocols`).
  - Retries in `no-op` mode apply to empty-body requests (`GET`/`HEAD`) and small retry-eligible request bodies (`0 < Content-Length <= 64 KiB`, without `Expect: 100-continue` or unbounded gRPC streams), which are pre-buffered automatically when `retries > 0`. Larger or chunked streamed request bodies are never buffered and do not retry.
  - When `cache_ttl` is enabled on a `no-op` endpoint, responses are buffered for caching.

### 9.5 Cache Security, Forwarding Headers, & Route Param Validation

- **Response Cache Rules (`cache_ttl`)**:
  - Endpoints with active `auth` (global or per-endpoint) or verified client certs **always bypass the cache** (both read and write) to prevent cross-user leaks.
  - Requests carrying an `Authorization` header on a cached endpoint without gateway `auth` follow **RFC 9111 §3.5**: Axle bypasses shared cache (`X-Axle-Cache: BYPASS`) unless the upstream origin response explicitly authorizes shared caching via `Cache-Control: public`, positive `s-maxage`, or `must-revalidate` with explicit freshness.
  - Endpoints with wildcard `input_headers: ["*"]` **always bypass the cache** (both read and write) to prevent unbounded cache cardinality from headers like `User-Agent` or `Cookie`.
  - Responses with status `206 Partial Content` or containing `Content-Range`, `Set-Cookie`, `Vary: *`, or `Cache-Control` with `no-store`, `private`, `no-cache`, `max-age=0`, `s-maxage=0`, or malformed directives/quotes are **never cached** (fail closed, RFC 9111 §3.3).
  - **Cached Byte Ranges (RFC 9110)**: When `input_headers` does not forward `Range`/`If-Range` and `remove_response_headers` does not strip `Accept-Ranges`, stored `200 OK` uncompressed responses advertise `Accept-Ranges: bytes` (unless the origin set `Accept-Ranges: none`) and serve single byte ranges (`206 Partial Content` / `416 Range Not Satisfiable` + strong-`ETag` or strong exact-`Last-Modified` with `Date > Last-Modified` `If-Range`) directly from memory across `HIT`, `STALE`, `COALESCED`, L2, and stored cold `MISS` responses without compressing partial slices. Uncacheable responses (`no-store`/`private`/`Set-Cookie`/`BYPASS`) are not sliced and do not synthesize `Accept-Ranges: bytes`. When `input_headers` explicitly forwards `Range` or `If-Range`, `GET` requests carrying those headers bypass `ResponseCache` so the upstream handles ranges directly (while `HEAD` requests falling back to a `GET` route strip `Range`/`If-Range` per RFC 9110 §14.2).
  - Upstream `Cache-Control: s-maxage` (taking precedence over `max-age` per RFC 9111 §5.2.2.10) clamps the effective TTL to `min(cache_ttl, max_age - incoming_Age)` (skipping caching if already expired); `must-revalidate`, `proxy-revalidate`, and `s-maxage` disable `stale-while-revalidate`; and cached hits/stale responses emit RFC 9111 `Age` headers (preserved across L2 Redis nodes).
  - Cache keys include `method`, `path`, filtered query string, allowlisted forwarded request headers (excluding `server.request_id_header`, `Connection`-nominated hop-by-hop headers, and `Accept-Encoding` in `json` mode since `json` never forwards `Accept-Encoding` upstream), plus the incoming `Host` header (raw lowercased when `preserve_host: true`, or normalized with `:port` and trailing `.` stripped for wildcard/multi-host routes without `preserve_host`) and lowercased `X-Forwarded-Host` when the peer matches `trusted_proxies`.
- **Header Anti-Spoofing & Hop-by-Hop Stripping**:
  - All `auth.jwt.propagate_claims` target headers are stripped from client headers (even if the claim is absent from the JWT) before gateway values are inserted.
  - `backends[].extra_headers` always overwrite client headers with the same name.
  - Headers nominated via incoming request or upstream response `Connection` headers are stripped as hop-by-hop. `TE` is forwarded only when its value is exclusively `trailers`; all other `TE` values are stripped.
  - Client-supplied proxy forwarding headers (`X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Real-IP`, `Forwarded`) are never forwarded verbatim, even with `input_headers: ["*"]`. Axle always sets canonical values:
    - `X-Forwarded-For`: extends the incoming chain only when the peer IP matches `trusted_proxies`, then appends the peer IP.
    - `X-Forwarded-Proto`: preserves valid `http`/`https` from a trusted proxy; otherwise derives it from gateway TLS state.
    - `X-Forwarded-Host`: preserves non-empty `X-Forwarded-Host` from a trusted proxy; otherwise uses incoming `Host` / `:authority` (normalized without `:port` or trailing `.` on cached host-scoped routes without `preserve_host` to prevent cache poisoning).
    - `X-Real-IP`: resolved client IP.
- **Path Traversal & Query Injection Protection**:
  - Route parameters containing `.` or `..` segments - including percent-encoded forms (`%2e`, `%2E`, mixed) and matrix-parameter forms (`..;`, `.;`, `..;x`, `%2e%2e;`, `..%3b`) - as well as encoded slashes/backslashes (`%2f`, `%5c`) are rejected with `400 Bad Request`. Catch-all `{*rest}` allows literal `/` while still rejecting dot segments and `%2f`/`%5c`.
  - Parameters substituted into the query part of `url_pattern` are percent-encoded (`&`, `=`, `#`, `+`, `?`, spaces, etc.), while path substitutions encode `?`, `#`, and unsafe characters.

---

## 10. `endpoints[].backends[]`

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `hosts` | `(string \| { url, weight })[]` | Yes, unless `discovery` is set | `[]` | Static upstream base URLs (`http://` or `https://`) as plain strings (weight = `1`) or weighted objects `{ url: "...", weight: 90 }` (`weight >= 1`) for canary traffic splitting. Mutually exclusive with `discovery`. |
| `lb_strategy` | `"round_robin" \| "least_connections" \| "hrw"` | No | `"round_robin"` | `"round_robin"` uses pre-expanded O(1) lock-free smooth weighted round-robin (with proportional redistribution if a host is unhealthy); `"least_connections"` picks the healthy host with lowest weighted active load (`in_flight / weight`, exact scan for `<= 8` hosts, Power-of-Two-Choices for `> 8` hosts); `"hrw"` pins each resolved client IP to a host via weighted rendezvous hashing, remapping only the clients of a host that becomes unavailable. |
| `discovery` | `DiscoveryConfig` | Yes, unless `hosts` is set | `null` | Dynamic background DNS A/AAAA host discovery (mutually exclusive with `hosts`). See [Section 10.2](#102-backendsdiscovery). |
| `url_pattern` | `string` | No | Incoming request path | Optional upstream path/query template (must start with `'/'`). Every `{param}` placeholder must be declared in the endpoint's route `path`. When omitted, the incoming matched request path is forwarded verbatim. |
| `strip_prefix` | `string` | No | `null` | Optional leading path prefix stripped at a segment boundary from the upstream path (must start with `'/'`, e.g. `"/api/v1"` turns `"/api/v1/users"` into `"/users"`, `"/api/v1"` into `"/"`, and leaves `"/api/v10/users"` untouched). |
| `add_prefix` | `string` | No | `null` | Optional path prefix prepended to the upstream path after `strip_prefix` (must start with `'/'`, e.g. `"/internal/v2"`). |
| `method` | `string` | No | Incoming method | Overrides the HTTP method sent to this backend (e.g. client sends `POST`, backend receives `GET`). |
| `timeout` | `duration` | No | Inherits `endpoints[].timeout` | Per-backend attempt timeout override. Must be `> 0` if set. |
| `group` | `string` | No | `null` | Nests this backend's JSON result under the given top-level key (e.g. `group: "profile"` -> `{"profile": {...}}`). |
| `target` | `string` | No | `null` | Extracts a nested dot-separated field (e.g. `"data.user"`) from upstream JSON before further transforms. |
| `is_collection` | `bool` | No | `false` | Wraps a JSON array response `[...]` into `{"collection": [...]}`. |
| `allow` | `string[]` | No | `[]` | JSON field allowlist (supports dot-notation and arrays of objects). Mutually exclusive with `deny`. |
| `deny` | `string[]` | No | `[]` | JSON field denylist (supports dot-notation and arrays of objects). Mutually exclusive with `allow`. |
| `mapping` | `map<string, string>` | No | `{}` | Renames or moves JSON fields (`source_path: target_path`, full dot-notation support). |
| `extra_headers` | `map<string, string>` | No | `{}` | Static headers always set on requests to this backend (overrides global/endpoint `request_headers` and client values). |
| `remove_request_headers` | `string[]` | No | `[]` | Incoming client headers stripped before forwarding to this backend (merged with global and endpoint `remove_request_headers`; ideal alongside `input_headers: ["*"]`). |
| `on_error` | `"fail" \| "ignore"` | No | `"fail"` | `"fail"` fails the endpoint on backend error; `"ignore"` omits this backend from the merged JSON response (graceful degradation). |
| `fallback` | `any (JSON)` | No | `null` | Static JSON value returned if this backend fails (`json` mode only; wrapped in `group` if set; takes precedence over `on_error: ignore`). |
| `retries` | `u32` | No | `0` | Retry/failover count on connect error, timeout, or retryable status across hosts. In `no-op` mode, retries apply only when the request body is not streamed. |
| `retry_backoff` | `duration` | No | `"50ms"` | Base exponential retry delay with equal jitter in `[exp / 2, exp]` (`exp = retry_backoff * 2^(attempt-1)`, capped at `2^5`). Set `"0ms"` for immediate failover. |
| `retry_non_idempotent` | `bool` | No | `false` | By default only idempotent methods (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`) retry. Set `true` to allow retrying `POST`/`PATCH`. |
| `retry_on_status` | `u16[]` | No | `[]` (`5xx` except `501`/`505`) | Optional explicit list of HTTP status codes (`100..=599`) eligible for retry (e.g. `[429, 502, 503, 504]`). When empty, retries all `5xx` except non-transient `501` and `505`. |
| `retry_budget` | `RetryBudgetConfig` | No | `null` | Optional lock-free retry budget (`ratio` in `(0.0, 1.0]`, default `0.2`; `min_retries_per_sec`, default `10`) capping retry amplification during partial outages. Skipped retries increment `axle_retry_budget_exhausted_total`. |
| `circuit_breaker` | `CircuitBreakerConfig` | No | `null` | Per-backend lock-free circuit breaker. See [Section 10.5](#105-backendscircuit_breaker). |
| `http2_only` | `bool` | No | `false` | Uses a prior-knowledge HTTP/2 client (supports h2c to `http://` upstreams and HTTP/2-only to `https://`; suited for gRPC). Automatically forwards `TE: trailers` while stripping other `TE` values. Mutually exclusive with `http1_only`. |
| `http1_only` | `bool` | No | `false` | Forces HTTP/1.1 to this backend (disables HTTP/2 ALPN). Mutually exclusive with `http2_only`. |
| `connect_timeout` | `duration` | No | Inherits `server.connect_timeout` | Optional per-backend TCP connect timeout override (`> 0` if set). |
| `pool_max_idle_per_host` | `usize` | No | Inherits `server.pool_max_idle_per_host` | Optional per-backend idle connection pool cap per host. |
| `pool_idle_timeout` | `duration` | No | Inherits `server.pool_idle_timeout` | Optional per-backend idle pool timeout override. |
| `http2_keep_alive_interval` | `duration` | No | Inherits `server.upstream_http2_keep_alive_interval` | Optional per-backend HTTP/2 PING keep-alive interval override (`"0s"` disables). |
| `http2_keep_alive_timeout` | `duration` | No | Inherits `server.upstream_http2_keep_alive_timeout` | Optional per-backend HTTP/2 PING acknowledgement timeout override (`> 0` if set). |
| `tls` | `BackendTlsConfig` | No | `null` | Per-backend upstream TLS/mTLS configuration (compiled once per unique TLS config). See [Section 10.1](#101-backendstls). |
| `host_header` | `string` | No | `null` | Fixed `Host` header value sent to upstream (must be a valid authority; mutually exclusive with `preserve_host: true`). Default derives `Host` from the upstream URL. |
| `preserve_host` | `bool` | No | `false` | Forwards the incoming client `Host` / `:authority` to upstream (mutually exclusive with `host_header`). |
| `health_check` | `HealthCheckConfig` | No | `null` | Periodic concurrent background HTTP health probes per host. See [Section 10.3](#103-backendshealth_check). |
| `outlier_detection` | `OutlierDetectionConfig` | No | `null` | Passive host ejection with exponential backoff and gradual decay. See [Section 10.4](#104-backendsoutlier_detection). |

### 10.1 `backends[].tls`

Per-backend upstream TLS and mTLS settings (`BackendTlsConfig`). Axle compiles and reuses a single `UpstreamClient` per distinct `(tls, http2_only)` configuration at compile time.

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `ca_file` | `string` | No | `null` | Path to a PEM CA certificate bundle trusted when verifying upstream TLS certificates. Must be non-empty and contain at least one valid PEM cert if set; uses built-in WebPKI roots when omitted. |
| `ca_files` | `string[]` | No | `[]` | Additional PEM CA certificate bundle file paths trusted for upstream TLS verification. |
| `ca_pems` | `string[]` | No | `[]` | Inline PEM CA certificate strings (must contain `"-----BEGIN "`). |
| `client_cert_file` | `string` | No (required with `client_key_file`) | `null` | Path to a PEM client certificate chain for upstream mTLS. Must be non-empty and paired with `client_key_file`. |
| `client_key_file` | `string` | No (required with `client_cert_file`) | `null` | Path to a PEM client private key for upstream mTLS. Must be non-empty and paired with `client_cert_file`. |
| `server_name` | `string` | No | `null` (or `discovery.dns` when `discovery.scheme: "https"`) | Overrides TLS SNI and server certificate verification hostname. Must be a valid non-empty DNS name or IP if set. |
| `insecure_skip_verify` | `bool` | No | `false` | Disables upstream server certificate verification. Logs a startup warning when `true`. |

### 10.2 `backends[].discovery`

Background DNS A/AAAA service discovery (`DiscoveryConfig`), mutually exclusive with `backends[].hosts`. Resolved hosts are swapped atomically via `ArcSwap` (zero locks on the hot path). On a resolution error or empty answer, the last known good host list is kept; if initial resolution has not yet succeeded, requests return `503 Service Unavailable`. Active `health_check`, passive `outlier_detection`, and `/__metrics` per-host gauges apply automatically to discovered hosts. Background discovery tasks are aborted when `GatewayState` is dropped on `SIGHUP` reload or shutdown.

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `dns` | `string` | **Yes** | — | DNS hostname to resolve via A/AAAA records. Must be non-empty with no whitespace, `://`, or `/`. When `scheme: "https"` and `tls.server_name` is unset (and `insecure_skip_verify: false`), must also be a valid TLS `ServerName`. |
| `port` | `u16` | **Yes** | — | Upstream TCP port. Must be `>= 1`. |
| `scheme` | `"http" \| "https"` | No | `"http"` | Upstream URL scheme (case-insensitive `"http"` or `"https"`). When `"https"`, upstream TLS `server_name` automatically defaults to `discovery.dns` unless `tls.server_name` or `tls.insecure_skip_verify: true` is set. |
| `refresh_interval` | `duration` | No | `"30s"` | Interval between background DNS refreshes. Must be `> 0`. |

### 10.3 `backends[].health_check`

Active background HTTP health probing (`HealthCheckConfig`). Each tick probes all hosts concurrently (bounded to 32 concurrent probes) so one slow/hanging host does not delay other hosts' probes. Unhealthy hosts are skipped by round-robin; if **all** hosts are unhealthy, Axle **fails open** and tries hosts round-robin anyway. Per-host status is exposed as `axle_backend_host_healthy` in `/__metrics`, and probe tasks are aborted automatically on `SIGHUP` reload or shutdown.

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | `string` | **Yes** | — | Upstream HTTP path probed in `http` mode. Must start with `'/'`. |
| `interval` | `duration` | No | `"10s"` | Interval between probe ticks. Must be `> 0`. |
| `timeout` | `duration` | No | `"2s"` | Timeout for each individual probe request. Must be `> 0`. |
| `healthy_threshold` | `u32` | No | `2` | Consecutive successful probes required to transition an unhealthy host back to healthy. Must be `>= 1`. |
| `unhealthy_threshold` | `u32` | No | `3` | Consecutive failed probes required to mark a healthy host unhealthy. Must be `>= 1`. |
| `expected_status` | `u16` | No | `200` | Exact HTTP status code required for a probe to count as healthy (ignored when `accept_2xx_3xx: true`). Must be between `100` and `599`. |
| `accept_2xx_3xx` | `bool` | No | `false` | When `true`, any `2xx` or `3xx` probe status counts as healthy. |
| `follow_redirects` | `bool` | No | `false` | When `true`, follows up to 5 HTTP redirects during health probes. |
| `scheme` | `"http" \| "https"` | No | Backend host scheme | Optional scheme override for health probe requests. |
| `port` | `u16` | No | Backend host port | Optional port override (`>= 1`) for health probe requests. |
| `hostname` | `string` | No | Backend host | Optional `Host` header override sent on health probe requests. |
| `headers` | `map<string, string>` | No | `{}` | Extra HTTP headers sent on health probe requests. |
| `mode` | `"http" \| "grpc"` | No | `"http"` | Probe protocol. `"grpc"` calls the standard gRPC health protocol (`grpc.health.v1.Health/Check`, empty service name) over HTTP/2 (`h2c` for `http://` hosts) and requires a `SERVING` reply; `path`, `method`, `expected_status`, `accept_2xx_3xx`, and `follow_redirects` are ignored. |
| `method` | `string` | No | `GET` | HTTP method used for `http` mode probes. |
| `unhealthy_interval` | `duration` | No | `interval` | Interval between probes of hosts currently marked unhealthy. Must be `> 0`. |

### 10.4 `backends[].outlier_detection`

Passive per-host ejection (`OutlierDetectionConfig`). Ejects a host after consecutive connect errors, timeouts, or `5xx` responses, doubling ejection duration on repeated ejections up to `max_ejection_time`. Backoff decays gradually (by 1 step per sustained healthy `ejection_decay` window after ejection expiry) so flapping hosts still receive exponentially longer ejections. Round-robin skips ejected hosts and **fails open** if all hosts are unhealthy/ejected. Client-aborted or oversized request bodies (`400`/`413`) never count as host failures.

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `consecutive_failures` | `u32` | No | `5` | Consecutive connect/timeout/`5xx` failures before ejecting the host. Must be `>= 1`. |
| `base_ejection_time` | `duration` | No | `"30s"` | Initial ejection duration (`base_ejection_time * 2^(ejections - 1)`). Must be `> 0`. |
| `max_ejection_time` | `duration` | No | `"300s"` | Upper cap on exponential ejection duration. Must be `>= base_ejection_time`. |
| `ejection_decay` | `duration` | No | `base_ejection_time` (`null`) | Sustained healthy duration after ejection expires required to decrement the ejection backoff counter by 1. Must be `> 0` if set. |

### 10.5 `backends[].circuit_breaker`

Per-backend lock-free circuit breaker (`CircuitBreakerConfig`).

```yaml
circuit_breaker:
  max_errors: 5
  timeout: "30s"
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `max_errors` | `u32` | No | `5` | Consecutive backend failures before transitioning `Closed` -> `Open`. Must be `>= 1`. |
| `timeout` | `duration` | No | `"30s"` | Duration the circuit stays `Open` before allowing a single `HalfOpen` probe. A succeeding probe closes the circuit; a failing probe reopens it; a dropped/cancelled probe reopens without incrementing `consecutive_errors`. Must be `> 0`. |
| `response_code` | `u16` | No | `503` | HTTP status code returned when the circuit breaker is `Open` (`200..=599`). |

### 10.6 JSON Transformation Pipeline Order

For each backend on an `output_encoding: json` endpoint, transformations run in this fixed order:

1. **`target`** - unwrap nested sub-object (e.g. `data.user`)
2. **`is_collection`** - wrap JSON array into `{"collection": [...]}`
3. **`allow` or `deny`** - filter fields (supports nested objects and arrays of objects)
4. **`mapping`** - rename or move fields (flat <-> nested)
5. **`group` & merge** - wrap under `group` (if set), then merge all backends into a single JSON response

### 10.7 Nested Dot-Notation (`target`, `allow`, `deny`, `mapping`)

All dot-notation paths are validated during `axle check` (must not be empty, start/end with `.`, or contain `..`).

- **Nested `allow` & `deny`** (applies to nested objects and arrays of objects):
  ```yaml
  allow:
    - "id"
    - "address.city"        # keep only `city` inside `address`
    - "address.geo.lat"     # deeper nesting
    - "items.name"          # for an array of objects `items`, keep only `name` in each element
  ```
- **Nested `mapping`** (supports all three directions and automatically prunes empty parent objects left behind):
  ```yaml
  mapping:
    email: "contact.email"              # flat -> nested
    address.city: "city"                # nested -> flattened top-level
    address.geo.lat: "location.lat"     # nested -> nested
  ```

### 10.8 Retry, Failover, Circuit Breaker, & Fallback

Backend execution order:
1. If `circuit_breaker` is **Open** (or a half-open probe is already in flight): on failover services (e.g. Pangolin `failover` routes with fallback backends), Axle immediately increments `axle_circuit_open_total` and fails over to the next fallback backend without consuming the request body; otherwise the call fails immediately (`503` or `circuit_breaker.response_code`) without contacting upstream (falling back to `fallback` / `on_error: ignore` in `json` mode). Once `circuit_breaker.timeout` elapses, the pre-check admits a single half-open recovery probe to primary.
2. Host selection uses lock-free round-robin; when `health_check`, `outlier_detection`, or `discovery` is configured, unhealthy/ejected hosts are skipped (failing open round-robin if all hosts are unhealthy).
3. If `retries > 0` and the request is retry-eligible (idempotent method or `retry_non_idempotent: true`, and either empty body, `json` mode, or small `no-op` body with `Content-Length <= 64 KiB` and no `Expect` header), connect errors, timeouts, and retryable responses (default: `5xx` excluding `501`/`505`, or explicit `retry_on_status`) retry on the next host with jittered exponential backoff subject to optional `retry_budget`. Non-retryable `4xx` responses and client-aborted/oversized uploads (`400`/`413`) do not retry and do not count against `circuit_breaker`, `outlier_detection`, or `axle_backend_errors_total`.
4. If all attempts fail, `circuit_breaker` records 1 failure.
5. In `json` mode: if `fallback` is set -> return fallback JSON (`200 OK`); else if `on_error: ignore` -> omit this backend from the merged response; else -> short-circuit sibling fan-out backends immediately and return the error status (`502` / `503` / `504`).

---

## 11. Built-in Operational Endpoints (`/__health` & `/__metrics`)

Operational endpoints bypass auth and rate limiting and do not pollute business HTTP request metrics. When `server.admin_listen` is configured, they are served exclusively on the admin listener.

### `GET` / `HEAD /__health`

Enabled when `server.health_enabled: true` (liveness probe; `HEAD` returns the same status, `Content-Type`, and `Content-Length` with an empty body):

```json
{
  "status": "ok",
  "gateway": "axle-gateway",
  "uptime_seconds": 3621,
  "in_flight": 4
}
```

### `GET` / `HEAD /__ready`

Enabled when `server.health_enabled: true` (readiness probe):
- Returns `200 OK` (`{"status": "ready", ...}`) when serving traffic normally.
- Returns `503 Service Unavailable` (`{"status": "draining", ...}`) as soon as graceful shutdown (`SIGINT`/`SIGTERM`) begins.
- Returns `503 Service Unavailable` (`{"status": "not_ready", "reason": "no discovered upstream hosts", ...}`) if any backend using `discovery` currently has zero resolved hosts.

### `GET /__metrics`

Enabled when `server.metrics_enabled: true`, returning **Prometheus 0.0.4** text format (stale per-endpoint and per-backend series removed by `SIGHUP` reload are automatically pruned). Of an `endpoint` label over 256 bytes only the first 120 and the last 80 bytes are left, with a hash of the whole:

| Metric | Type | Description |
| --- | --- | --- |
| `axle_uptime_seconds` | gauge | Gateway process uptime in seconds. |
| `axle_config_reloads_total` | counter | Total successful `SIGHUP` hot config reloads. |
| `axle_http_requests_total` | counter | Total incoming HTTP requests processed. |
| `axle_http_in_flight_requests` | gauge | Current in-flight HTTP requests. |
| `axle_active_connections` | gauge | Current active public client TCP connections. |
| `axle_max_connections` | gauge | Configured `server.max_connections` limit. |
| `axle_http_responses_total{class="1xx\|2xx\|3xx\|4xx\|5xx"}` | counter | Total responses grouped by HTTP status class. |
| `axle_access_log_dropped_total` | counter | Access log entries dropped due to bounded writer channel saturation (emitted when Pangolin `--access-log-file` is active). |
| `axle_rate_limited_total` | counter | Total requests rejected by rate limiting (`429`, returned with `Retry-After` and `RateLimit-*` headers). |
| `axle_rate_limit_overflow_total` | counter | Partitioned rate-limit requests routed to the shared overflow bucket due to table saturation. |
| `axle_auth_rejected_total` | counter | Total requests rejected by authentication/authorization (`401`/`403`/`503`). |
| `axle_circuit_open_total` | counter | Total backend calls short-circuited by an open circuit breaker (default `503`, or custom `circuit_breaker.response_code`). |
| `axle_circuit_breaker_state{endpoint="...",backend="..."}` | gauge | Current circuit breaker state (`0` = closed, `1` = open, `2` = half-open). `backend` is the backend index, `"mirror"`, `"mirror-N"`, or `"fallback-N"`. |
| `axle_cache_requests_total{result="hit\|miss\|stale"}` | counter | In-memory response cache fresh hit, miss, and stale-while-revalidate serve counts. |
| `axle_cache_coalesced_total` | counter | Cache miss requests coalesced via singleflight and served from an in-flight leader (`X-Axle-Cache: COALESCED`). |
| `axle_cache_bytes{endpoint="..."}` | gauge | Current in-memory response cache bytes per cached endpoint. |
| `axle_cache_entries{endpoint="..."}` | gauge | Current in-memory response cache entry count per cached endpoint. |
| `axle_cache_total_bytes` | gauge | Current gateway-wide in-memory response cache bytes. |
| `axle_cache_total_max_bytes` | gauge | Configured gateway-wide response cache byte budget. |
| `axle_backend_requests_total` | counter | Total outbound upstream backend requests. |
| `axle_backend_retries_total` | counter | Total upstream retry attempts. |
| `axle_retry_budget_exhausted_total` | counter | Upstream retries skipped because `retry_budget` was exhausted. |
| `axle_backend_errors_total` | counter | Total upstream connect errors, timeouts, and `5xx` responses. |
| `axle_l4_connections_total{protocol="tcp"}` | counter | Total L4 TCP proxy connections accepted (emitted when L4 traffic is observed). |
| `axle_l4_active_connections{protocol="tcp"}` | gauge | Current active L4 TCP proxy connections. |
| `axle_l4_udp_sessions_active` | gauge | Current active L4 UDP proxy sessions. |
| `axle_l4_errors_total{protocol="tcp\|udp"}` | counter | Total L4 proxy connection, forwarding, or concurrency-cap errors, including TCP connections that `axle pangolin` closes because matching them against the regexes of the routers takes too much work. |
| `axle_tls_handshakes_total{result="ok\|error"}` | counter | Completed and failed TLS/QUIC handshakes (emitted when TLS/QUIC is active). |
| `axle_tls_policy_rejections_total` | counter | Requests rejected with `421` due to stale mTLS policy or SNI/Host mismatch. |
| `axle_acme_orders_total{result="ok\|error"}` | counter | ACME v2 certificate issuance outcomes (emitted when ACME manager is active). |
| `axle_acme_certs_loaded` | gauge | Number of active non-expired TLS certificates loaded in the ACME manager. |
| `axle_acme_cert_expiry_min_seconds` | gauge | Minimum remaining TTL in seconds across active loaded TLS certificates. |
| `axle_controller_reconciles_total{controller="k8s\|pangolin",result="ok\|error"}` | counter | Control-plane reconciliation cycles by outcome (`axle kube` / `axle pangolin`). |
| `axle_controller_last_sync_timestamp_seconds{controller="k8s\|pangolin"}` | gauge | Unix timestamp of the last successful control-plane sync. |
| `axle_controller_resource_unreadable{resource="services\|secrets\|configmaps\|…"}` | gauge | `1` if the last attempt of `axle kube` to read this kind of Kubernetes object failed, for example without permission. What was read before stays in use meanwhile, also CAs, `ReferenceGrant`s and labels that have changed since. `0` if it can be read or does not exist in the cluster. One series for each kind that is watched, by its plural name. With `--tls-secret-namespaces`, there is one of `secrets` for each of the namespaces, with the label `namespace`. |
| `axle_request_duration_seconds` | histogram | End-to-end gateway request latency histogram (configurable via `metrics.latency_buckets`; defaults to 1ms through 1000ms + `+Inf`). |
| `axle_endpoint_requests_total{endpoint="...",class="..."}` | counter | Per-endpoint request breakdown by status class. |
| `axle_endpoint_duration_seconds_sum{endpoint="..."}` | counter | Per-endpoint cumulative latency in seconds (kept for dashboard compatibility). |
| `axle_endpoint_request_duration_seconds{endpoint="..."}` | histogram | Per-endpoint gateway request latency histogram (`_bucket` with `le`, `_sum`, `_count`) using `metrics.latency_buckets`. |
| `axle_backend_request_duration_seconds{endpoint="...",backend="..."}` | histogram | Per-endpoint and per-backend upstream call latency histogram (`backend` = index, `"mirror"`, `"mirror-N"`, or `"fallback-N"`; `_bucket` with `le`, `_sum`, `_count`). |
| `axle_backend_host_healthy{endpoint="...",backend="...",host="..."}` | gauge | Per-host upstream health (`1` = healthy and active, `0` = unhealthy or ejected). |

When `cluster.enabled: true`, `/__metrics` also emits cluster-specific Prometheus series (`axle_cluster_redis_up`, `axle_cluster_redis_errors_total`, `axle_cluster_redis_latency_seconds`, `axle_cluster_fallback_total`, `axle_cache_l2_hits_total`, and `axle_cluster_events_dropped_total`). See [Section 14.4](#144-metrics) for details and cache hit-ratio notes. When running `axle pangolin --traefik-metrics`, `/__metrics` additionally exports Traefik v3 compatible series (`traefik_entrypoint_requests_total`, `traefik_router_requests_total`, `traefik_service_requests_total`, `traefik_router_request_duration_seconds`, `traefik_open_connections`, `traefik_config_reloads_total`, `traefik_config_last_reload_success`, `traefik_tls_certs_not_after`) plus `axle_traefik_metrics_overflow_total` to surface label-cardinality cap drops.

#### `metrics` Configuration

```yaml
metrics:
  latency_buckets: [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5]
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `latency_buckets` | `f64[]` | No | `[0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0]` | Custom upper bounds (in seconds) applied to global, per-endpoint, and per-backend latency histograms. Values must be finite, `>= 1e-6`, strictly increasing, and at most 64 entries. Changing this field requires a restart (warned on `SIGHUP`). |

---

## 12. Complete Configuration Examples

### 12.1 Production BFF, Public, Upload, & Streaming Gateway

```yaml
version: 1
name: axle-prod

server:
  listen: "0.0.0.0:8443"
  admin_listen: "127.0.0.1:9090"
  timeout: "3s"
  max_body_bytes: 2097152 # 2 MiB
  pool_max_idle_per_host: 128
  pool_idle_timeout: "90s"
  tcp_nodelay: true
  metrics_enabled: true
  health_enabled: true
  shutdown_timeout: "15s"
  access_log: true
  request_id_header: "X-Request-Id"
  trusted_proxies:
    - "10.0.0.0/8"
    - "127.0.0.1/32"
  compression:
    enabled: true
    min_bytes: 1024
    gzip: true
    brotli: true
  tls:
    cert_path: "${TLS_CERT_PATH:-/etc/axle/tls.crt}"
    key_path: "${TLS_KEY_PATH:-/etc/axle/tls.key}"

logging:
  level: "info"
  format: "json"

# Global defaults (inherited by all endpoints unless overridden or disabled)
cors:
  allow_origins: ["https://app.example.com"]
  allow_methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
  allow_headers: ["Authorization", "Content-Type", "X-API-Key"]
  expose_headers: ["X-Request-Id", "X-Axle-Cache"]
  allow_credentials: true
  max_age: "12h"

rate_limit:
  per_second: 200
  burst: 400
  strategy: "ip"

auth:
  jwt:
    jwks_url: "${JWKS_URL:-https://auth.example.com/.well-known/jwks.json}"
    jwks_refresh_interval: "5m"
    algorithm: "RS256"
    issuer: "https://auth.example.com"
    audience: ["axle-api"]
    propagate_claims:
      sub: "X-User-Id"
      role: "X-User-Role"

input_headers: ["Accept", "Accept-Language", "X-Request-Id"]
input_query_strings: ["lang"]
response_headers:
  X-Gateway: "axle"
  X-Content-Type-Options: "nosniff"

endpoints:
  # 1. BFF Aggregation: inherits global auth/cors/rate_limit with nested mapping and fallback
  - path: "/v1/dashboard/{id}"
    method: "GET"
    timeout: "2s"
    input_query_strings: ["lang", "limit"]
    backends:
      - hosts:
          - "http://users-1.internal:8080"
          - "http://users-2.internal:8080"
        url_pattern: "/api/users/{id}"
        group: "profile"
        target: "data"
        retries: 1
        retry_backoff: "20ms"
        allow: ["id", "name", "email", "address.city"]
        mapping:
          email: "contact.email"
          address.city: "city"
        extra_headers:
          X-Internal-Source: "axle"
        circuit_breaker:
          max_errors: 5
          timeout: "30s"

      - hosts: ["http://orders.internal:8080"]
        url_pattern: "/orders?user_id={id}"
        group: "orders"
        is_collection: true
        deny: ["collection.internal_cost"]
        fallback:
          collection: []
          degraded: true

  # 2. Public cached endpoint: disables global auth, sets tighter rate limit and TTL cache
  - path: "/v1/public/catalog"
    method: "GET"
    cache_ttl: "15s"
    auth:
      disabled: true
    rate_limit:
      per_second: 50
      burst: 100
      strategy: "ip"
    cors:
      allow_origins: ["*"]
    backends:
      - hosts: ["http://catalog.internal:8080"]
        url_pattern: "/catalog"

  # 3. Streaming upload endpoint: larger max_body_bytes, longer timeout, API key auth
  - path: "/v1/files/upload"
    method: "POST"
    timeout: "30s"
    max_body_bytes: 52428800 # 50 MiB
    output_encoding: "no-op"
    compression:
      enabled: false
    auth:
      api_key:
        header: "X-API-Key"
        keys: ["${UPLOAD_API_KEY}"]
    input_headers: ["Content-Type", "X-File-Name"]
    backends:
      - hosts: ["http://storage.internal:9000"]
        url_pattern: "/upload"

  # 4. Realtime WebSocket / gRPC / SSE streaming pass-through
  - path: "/v1/realtime/{*rest}"
    method: "ANY"
    timeout: "1h"
    output_encoding: "no-op"
    cors:
      disabled: true
    input_headers: ["*"]
    input_query_strings: ["*"]
    backends:
      - hosts: ["http://realtime.internal:9001"]
        url_pattern: "/{rest}"
```

### 12.2 DNS Discovery, Upstream mTLS, Health Checks, Outlier Detection, & gRPC over h2c

```yaml
version: 1
name: axle-mesh

server:
  listen: "0.0.0.0:8080"
  admin_listen: "127.0.0.1:9090"
  timeout: "5s"
  cache_max_bytes: 67108864        # 64 MiB per endpoint
  cache_total_max_bytes: 268435456 # 256 MiB across all endpoints

logging:
  level: "info"
  format: "json"

endpoints:
  # 1. HTTPS upstream discovered via DNS with custom CA + mTLS, active health checks, and outlier detection
  - path: "/v1/payments/{id}"
    method: "GET"
    timeout: "3s"
    output_encoding: "json"
    backends:
      - discovery:
          dns: "payments.service.internal"
          port: 8443
          scheme: "https"
          refresh_interval: "15s"
        url_pattern: "/api/payments/{id}"
        host_header: "payments.service.internal"
        retries: 1
        retry_backoff: "25ms"
        tls:
          ca_file: "${UPSTREAM_CA_FILE:-/etc/axle/ca.pem}"
          client_cert_file: "${UPSTREAM_CLIENT_CERT:-/etc/axle/client.crt}"
          client_key_file: "${UPSTREAM_CLIENT_KEY:-/etc/axle/client.key}"
          server_name: "payments.service.internal"
        health_check:
          path: "/healthz"
          interval: "10s"
          timeout: "2s"
          healthy_threshold: 2
          unhealthy_threshold: 3
          expected_status: 200
        outlier_detection:
          consecutive_failures: 3
          base_ejection_time: "30s"
          max_ejection_time: "300s"
          ejection_decay: "60s"

  # 2. Bidirectional / client-streaming gRPC over plain-HTTP h2c
  - path: "/grpc/{*method}"
    method: "POST"
    timeout: "60s"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["http://grpc-backend.internal:50051"]
        url_pattern: "/{method}"
        http2_only: true
        preserve_host: true
```

---

## 13. Deploying to Kubernetes

The [deploy/k8s/](./deploy/k8s/) directory provides plain Kubernetes manifests together with a `kustomization.yaml`:

| File | Purpose |
| --- | --- |
| `deployment.yaml` | 2-replica `Deployment`, `RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`), host & zone topology spread, hardened non-root UID `65532` read-only container, `admin:9090` probes, Prometheus scrape annotations, and `preStop.sleep`. |
| `configmap.yaml` | Production-oriented `axle.yaml` (`listen: 0.0.0.0:8080`, `admin_listen: 0.0.0.0:9090`, JSON logs, bounded cache budgets, timeouts, and placeholder `trusted_proxies` CIDR). |
| `secret.example.yaml` | Placeholder template for `JWT_SECRET` and `INTERNAL_API_KEY` (excluded from `kustomization.yaml`; never commit real secrets). |
| `service.yaml` | `ClusterIP` Service exposing only public HTTP (`80 -> 8080`); keeps admin port `9090` off the public Service. |
| `hpa.yaml` | `HorizontalPodAutoscaler` (`autoscaling/v2`), `minReplicas: 2`, `maxReplicas: 10`, target CPU `70%`. |
| `pdb.yaml` | `PodDisruptionBudget` (`policy/v1`), `minAvailable: 1`. |
| `networkpolicy.yaml` | Allows ingress on `8080` only from pods labelled `app.kubernetes.io/name: ingress-nginx` in the namespace `ingress-nginx`, and on `9090` only from Prometheus pods in the namespace `monitoring`. Egress is only allowed to DNS and to pods labelled `axle.io/upstream: "true"`. |
| `kustomization.yaml` | Bundles all manifests except `secret.example.yaml` and pins the `ghcr.io/harismawan/axle` image tag. |

### Cluster Prerequisites

- **Kubernetes >= 1.30**: Required because `deployment.yaml` uses the native `lifecycle.preStop.sleep` action (`seconds: 5`) for graceful endpoint deregistration without a shell in the distroless image. On older clusters, remove `preStop.sleep` or switch to a sidecar/mesh drain delay.
- **Ingress / CNI**: Update `server.trusted_proxies` in `configmap.yaml` to match your ingress controller CIDR, and ensure your CNI enforces `NetworkPolicy` (adjust the monitoring namespace label in `networkpolicy.yaml` if needed).
- **Labels of backends**: Pods that Axle has to reach (backends, Redis, an OpenTelemetry collector) need the label `axle.io/upstream: "true"`, or `networkpolicy.yaml` blocks the connections. Destinations outside of the cluster need a rule of their own there.
- **Metrics Server**: Required for `hpa.yaml` CPU utilization scaling.

### Secrets & Initial Deploy

Create `axle-secrets` out-of-band (or via External Secrets / Sealed Secrets), customize `deploy/k8s/configmap.yaml` and `deploy/k8s/kustomization.yaml`, then apply:

```bash
kubectl create secret generic axle-secrets \
  --from-literal=jwt_secret="replace-with-at-least-32-byte-random-secret" \
  --from-literal=internal_api_key="replace-with-internal-api-key"

kubectl apply -k deploy/k8s
```

### Graceful Shutdown & Resource Rationale

- **Graceful shutdown**: On pod termination, Kubernetes runs `preStop.sleep` (`5s`) while removing the pod IP from `EndpointSlice`s, then sends `SIGTERM`. Axle drains active connections for up to `server.shutdown_timeout` (`15s`), fitting comfortably inside `terminationGracePeriodSeconds: 30`.
- **Resources (`requests: 250m / 128Mi`, `limits: 2000m / 512Mi`)**: Axle's baseline RSS is ~55 MiB and `configmap.yaml` bounds total response cache memory to `128 MiB`, leaving headroom for in-flight buffers and `mimalloc` arenas inside `512Mi`. A `250m` CPU request keeps bin-packing efficient while `2000m` allows burst throughput before HPA scales out at `70%` CPU.

### Reloading Configuration in Kubernetes

Updating a Kubernetes `ConfigMap` does **not** automatically reload Axle (no `SIGHUP` is sent by kubelet). Two recommended approaches:

1. **Preferred — Kustomize `configMapGenerator` overlay**: Generating `axle-config` from a file produces a content-hashed ConfigMap name, automatically triggering a zero-downtime `RollingUpdate` (`maxUnavailable: 0`) whenever `axle.yaml` changes:
   ```yaml
   apiVersion: kustomize.config.k8s.io/v1beta1
   kind: Kustomization
   namespace: axle
   resources:
     - ../../deploy/k8s
   images:
     - name: ghcr.io/harismawan/axle
       newTag: "0.1.0"
   configMapGenerator:
     - name: axle-config
       behavior: replace
       files:
         - axle.yaml
   ```
2. **Manual rollout restart**: After editing `axle-config` in place, trigger a rolling restart:
   ```bash
   kubectl rollout restart deployment/axle
   ```

### 13.1 Embedded Kubernetes Ingress & Gateway API Controller (`axle kube`)

Axle includes a zero-dependency pure-Rust Kubernetes control plane (enabled by default via the `k8s` Cargo feature; disable both `k8s` and `pangolin` with `--no-default-features` for minimal standalone YAML/static/L4 builds) that watches Kubernetes resources directly over `hyper-rustls` + `aws-lc-rs` and hot-swaps Axle's `ArcSwap<GatewayState>` and SNI `TlsAcceptorHolder` with zero downtime:

```bash
axle kube \
  --mode=auto \
  --listen=0.0.0.0:8443 \
  --http-listen=0.0.0.0:8080 \
  --admin-listen=0.0.0.0:9090 \
  --https-redirect \
  --controller-name=axle.io/gateway-controller \
  --ingress-class=axle
```

Supported Kubernetes resources:
- **Core / Discovery**: `Service`, `EndpointSlice` (direct Pod IP:port routing bypassing `kube-proxy`, with `appProtocol: https|h2c|grpc` detection), `Secret` (`type=kubernetes.io/tls` live SNI hot-swap with per-Secret fault isolation), `ConfigMap` (CAs in `ca.crt`), and `Namespace` (labels for `Selector`).
- **Ingress (`networking.k8s.io/v1`)**: `IngressClass`, `Ingress` (`Exact`, `Prefix`, `ImplementationSpecific`, `defaultBackend` for the hosts of the same Ingress, `spec.tls`, and `axle.io/*` annotations: `timeout` and `max-body-bytes` (binary suffixes `b`/`k`/`m`/`g`/`t`, e.g. `50m`, `10g`), `rate-limit-rps`, `rate-limit-burst`, `rate-limit-strategy`, `strip-prefix`, `add-prefix`, `retries`, `cors-allow-origins`, `backend-protocol`, `preserve-host`, `backend-ca-secret` and `backend-server-name` to verify backends over TLS). With an invalid `rate-limit-*` or `backend-*` annotation, all paths of the Ingress answer with a `503`.
- **Controller Server Limits**: Configure controller-wide defaults with `--default-timeout <DURATION>`, `--connect-timeout <DURATION>` (defaults to `--default-timeout`), `--max-body-bytes <SIZE>`, `--idle-timeout <DURATION>` (also governs upgraded WebSocket tunnel idle timeouts), `--write-timeout <DURATION>`, and `--max-connections <N>` (default `10000`).
- **Gateway API (`gateway.networking.k8s.io/v1` + `v1beta1`)**: `GatewayClass`, `Gateway` (listener isolation: only the routes of the most specific listener hostname answer, on both protocols; `allowedRoutes.namespaces` with `All`, `Same` and `Selector`, TLS `certificateRefs`, client certificates by `spec.tls.frontend`), `HTTPRoute` (hostname intersection, `PathPrefix`/`Exact`, `method`, exact `headers` and `queryParams` matching with Gateway API precedence, weighted `backendRefs` whose shares do not depend on Pod counts or readiness, `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect`, `URLRewrite`, `RequestMirror` fractional traffic shadowing, `timeouts`), `GRPCRoute` (exact `service`/`method` and service-prefix routing over HTTP/2 `h2c`/`https`, exact `headers` matching, header modifiers, `RequestMirror`, and `GRPCRoute.status`), `BackendTLSPolicy` (hostname, CAs from ConfigMaps or Secrets, or public ones), and fail-closed cross-namespace `ReferenceGrant`.
- **Isolation between namespaces**: Hostnames of a Gateway belong to it, so Ingresses of other namespaces cannot add paths or certificates to them (`--allow-ingress-on-gateway-hosts` allows it). Whoever can create or edit a Gateway is trusted with all hostnames; `--gateway-namespaces <NS,...>` limits where Gateways are used. `Gateway` listeners are only programmed on ports that reach Axle (`--gateway-http-ports`, `--gateway-https-ports`). An Ingress `defaultBackend` for all hosts must be selected with `--default-backend-ingress <NS/NAME>`. Objects are limited in size, and namespaces by `--max-namespace-bytes` and `--max-namespace-routes`. See [Who owns a hostname](./deploy/k8s/README.md#who-owns-a-hostname), [Gateway listener ports](./deploy/k8s/README.md#gateway-listener-ports), [Client certificates](./deploy/k8s/README.md#client-certificates), [TLS to backends](./deploy/k8s/README.md#tls-to-backends) and [Limits](./deploy/k8s/README.md#limits).
- **High Availability**: `coordination.k8s.io/v1` `Lease` leader election ensures active-active traffic serving across replicas while only the leader patches `.status` (`Ingress`, `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `BackendTLSPolicy`).

Ready-to-apply controller manifests live in [`deploy/k8s/controller/`](deploy/k8s/controller/) (`namespace.yaml`, `rbac.yaml`, `ingressclass.yaml`, `gatewayclass.yaml`, `deployment.yaml`, `pdb.yaml`, `networkpolicy.yaml`, `kustomization.yaml`; also `networkpolicy-cilium.yaml` for Cilium, and `rbac-single-namespace.yaml` and `rbac-secrets-in-namespace.yaml` for [fewer permissions](./deploy/k8s/README.md#fewer-permissions) with `--namespace` or `--tls-secret-namespaces`) — see [deploy/k8s/README.md](./deploy/k8s/README.md) for all `axle kube` flags and deployment details.

> **Standalone Opt-Out:** If you only deploy Axle as a standalone YAML/static/L4 gateway without Kubernetes or Pangolin, install the opt-out flavor via `install.sh --standalone` (alias `--no-k8s` or `AXLE_NO_K8S=1`), pull `ghcr.io/harismawan/axle:<version>-standalone`, or compile with `cargo build --release --no-default-features`.

---

## 14. `cluster`

Opt-in Redis/Valkey-backed cluster mode for sharing runtime state across multiple Axle replicas:

- Distributed **rate limiting** (`global`, `ip`, `header`, `api_key`, and `jwt_claim` strategies, in `exact` or `batched` mode; `local` opts a limiter out).
- Shared L2 **response cache** behind each pod's in-memory L1 cache.
- Shared L2 **OAuth2 token introspection cache** behind each pod's in-memory L1 cache.
- Cross-pod **circuit breaker** `OPEN`/`CLOSE` propagation.
- Cross-pod **host health / outlier ejection** propagation with a blast-radius cap.

When the `cluster:` block is omitted or `cluster.enabled: false`, Axle constructs no Redis client, spawns no cluster background tasks, emits no cluster metrics, and keeps the local synchronous fast path untouched.

Cluster mode v1 targets a single Redis-compatible endpoint (including managed single-endpoint services such as ElastiCache non-cluster mode, Memorystore, or Upstash). Redis Cluster sharding and Sentinel are not supported in v1, though Redis keys already use `{id}` hash tags to avoid key-layout migrations later. Axle asks each server that it connects to for its role (`HELLO`, Redis 6.2 or later): it does not use a **read-only replica**, says so in the log, and falls back to local state. A **node of a Redis Cluster** is used with a warning, and works only if it has all slots: the state of keys on other nodes stays local. Prometheus metrics remain per pod and are aggregated by Prometheus; config distribution remains per pod (`axle.yaml`).

### 14.1 Configuration Reference

```yaml
cluster:
  enabled: true
  redis:
    url: "${AXLE_REDIS_URL}"             # redis:// or rediss:// (TLS via rustls)
    username: "${AXLE_REDIS_USER:-}"     # optional Redis ACL username
    password: "${AXLE_REDIS_PASSWORD:-}" # optional Redis password
    # ca_file: "/etc/axle/tls/redis-ca.pem" # private CA of a rediss:// server
    key_prefix: "axle:"
    timeout: "50ms"
    pool_size: 8
  rate_limit:
    enabled: true
    mode: "exact"                        # "exact" (default) | "batched" | "local"
    max_batch: 16
    settle_interval: "50ms"
  cache:
    enabled: true
    max_entry_bytes: 1048576             # 1 MiB
  introspection:
    enabled: true
  circuit_breaker:
    enabled: true
  health:
    enabled: true
    max_remote_ejection_percent: 50
```

#### Top-Level `cluster`

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | No | `false` | Enables cluster mode. When `false`, no Redis client is constructed and all other fields under `cluster` are ignored during validation. |
| `redis` | `ClusterRedisConfig` | When `enabled: true` | see below | Redis connection, credentials, namespace prefix, timeout, and pool size. |
| `rate_limit` | `ClusterRateLimitConfig` | No | `enabled: true`, `mode: "exact"` | Distributed rate-limiting settings. |
| `cache` | `ClusterCacheConfig` | No | `enabled: true`, `max_entry_bytes: 1048576` | Shared L2 response cache settings. |
| `introspection` | `ClusterToggle` | No | `enabled: true` | Shared L2 OAuth2 introspection cache toggle (`enabled: bool`). |
| `circuit_breaker` | `ClusterToggle` | No | `enabled: true` | Cross-pod circuit breaker propagation toggle (`enabled: bool`). |
| `health` | `ClusterHealthConfig` | No | `enabled: true`, `max_remote_ejection_percent: 50` | Cross-pod host health and outlier ejection propagation settings. |

#### `cluster.redis`

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `url` | `string` | **Yes** (when `cluster.enabled: true`) | `""` | Redis connection URI starting with `redis://` or `rediss://` (TLS via pure-Rust `rustls`; no OpenSSL). Embedded `userinfo@` is redacted from debug output and logs. |
| `username` | `string` | No | `null` | Optional Redis ACL username. Empty strings (e.g. `${AXLE_REDIS_USER:-}`) deserialize as unset. |
| `password` | `string` | No | `null` | Optional Redis password. Empty strings deserialize as unset; redacted from debug output and logs. |
| `key_prefix` | `string` | No | `"axle:"` | Namespace prefix prepended to all Redis keys and the pub/sub channel (`<key_prefix>events`), allowing multiple gateways to share one Redis instance. |
| `ca_file` | `string` | No | `null` | PEM file with the CAs that sign the certificate of Redis, instead of the public ones. Needs a `rediss://` URL without `#insecure`. An unreadable file, or one without a valid certificate, fails startup and reloads. The file is read again on `SIGHUP`, and a new content replaces the connections. |
| `timeout` | `duration` | No | `"50ms"` | Longest time that a request waits for one answer of Redis, including a connection if there is none. Must be `> 0`. Opening a connection may take longer than that (at least `500ms`, or `2s` with TLS), but goes on in the background, and requests use local state until it is there. |
| `pool_size` | `usize` | No | `8` | Number of multiplexed Redis connections maintained by the client pool. Must be `>= 1`. The response cache has up to half as many of its own, and events one more. |

#### `cluster.rate_limit`

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | No | `true` | Enables distributed rate limiting across replicas when `cluster.enabled: true`. |
| `mode` | `"exact" \| "batched" \| "local"` | No | `"exact"` | Cluster synchronization mode (`exact` = atomic Redis Lua GCRA per request; `batched` = local GCRA admission with async pipelined settling; `local` = per-node limits without Redis). Overridable via `rate_limit.cluster_mode` (on global `rate_limit` or `endpoints[].rate_limit`). |
| `max_batch` | `u32` | No | `16` | Maximum unreported local admissions per key in `batched` mode before waking the background settle task immediately. Must be `>= 1`. |
| `settle_interval` | `duration` | No | `"50ms"` | Background flush interval for unreported counts in `batched` mode. Must be `> 0`. |

#### `cluster.cache`

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | No | `true` | Enables the shared L2 response cache when `cluster.enabled: true`. |
| `max_entry_bytes` | `usize` | No | `1048576` (1 MiB) | Maximum uncompressed response body size (bytes) eligible for L2 storage. Larger responses stay L1-only. No response over 2 MiB is cached at all, so more has no effect. Must be `> 0`. |

#### `cluster.introspection` & `cluster.circuit_breaker`

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `introspection.enabled` | `bool` | No | `true` | Enables the shared L2 OAuth2 introspection cache when `cluster.enabled: true`. |
| `circuit_breaker.enabled` | `bool` | No | `true` | Enables cross-pod circuit breaker state propagation when `cluster.enabled: true`. |

#### `cluster.health`

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `enabled` | `bool` | No | `true` | Enables cross-pod active health and passive outlier ejection propagation when `cluster.enabled: true`. |
| `max_remote_ejection_percent` | `u8` | No | `50` | Maximum percentage (`0..=100`) of a backend's hosts that may remain unavailable as a result of remote ejection signals. Prevents one pod with a localized network failure from ejecting every host cluster-wide; local health decisions are unaffected. |

Validation and reload notes:
- `axle check` reads `cluster.redis.ca_file` and validates all `cluster` fields (URI scheme/syntax, positive timeouts/intervals, `pool_size >= 1`, `max_batch >= 1`, `max_entry_bytes > 0`, `max_remote_ejection_percent <= 100`) without connecting to Redis.
- All shared keys and event IDs are derived from deterministic config fingerprints (128-bit truncated SHA-256 hex inside `{id}` hash tags), so pods with identical config share state and pods running different configs during a rolling deploy do not collide.
- On `SIGHUP`, an unchanged `cluster` block reuses the existing `ClusterHandle`; changing any field under `cluster` builds a new handle and swaps it in atomically.

### 14.2 Shared Components & Semantics

#### Rate Limiting (`exact`, `batched`, and `local`)

Every rate-limit rule (`global` or per-endpoint) derives a stable scope hash from `(method, path or "__global__", per_second, burst, strategy)`. For `strategy: ip`, IPv4 addresses and IPv4-mapped IPv6 addresses use the IPv4 key, IPv6 addresses use their `/64` prefix, and saturated per-IP tables settle their shared overflow bucket under `:overflow`.

- **`exact` (default)**:
  - Runs an atomic Lua GCRA script in Redis using Redis `TIME`, with an expiry for each key, on every rate-limited request. Intervals are exact to the nanosecond, like those of the local limiter. For limits that divide 2,000,000 per second, such as 100, 1000 or 5000, the script takes Redis least; for others, such as 300, about 0.8 microseconds more in our benchmark.
  - Adds one Redis round-trip per rate-limited request, which ends with `cluster.redis.timeout` or the `timeout` of the endpoint at the latest.
  - Enforces the exact configured `per_second` and `burst` cluster-wide while Redis is reachable.
- **`local`**: keeps the limiter per node and never contacts Redis. Use it as a `cluster_mode` override to exempt single limiters, or as the global mode with `cluster_mode: "exact"` on the ones to share.
- **`batched` (opt-in globally via `cluster.rate_limit.mode: "batched"` or via `rate_limit.cluster_mode: "batched"` on global `rate_limit` or `endpoints[].rate_limit`)**:
  - Decides synchronously against the pod's local GCRA bucket without awaiting Redis on the request path (across `global`, `ip`, `header`, `api_key`, and `jwt_claim` strategies).
  - Counts admitted-but-unreported requests per key along with the relative age since the earliest unreported admission; rejections (`429`) are never counted or sent to Redis.
  - A background settle task wakes every `settle_interval` (default `50ms`) or immediately when a key reaches `max_batch` (default `16`), drains unreported counts, and pipelines Lua GCRA updates to Redis in bounded chunks (up to 256 keys per pipeline). For idle Redis keys, Lua anchors TAT at `now - earliest_age` (never earlier than an existing TAT), and each local bucket advances monotonically relative to the settle send time (`tat = max(local_tat, send_time + shared_debt)`) so consumption by sibling pods is reflected locally without RTT or idle-settle push-forward. If Redis does not answer for one chunk, its counts are lost, as Redis may have applied them, but the other chunks are still sent.
  - **Error direction**: over-admission only — anchoring idle keys to `now - earliest_age` and applying debt relative to settle send time ensures a pod never wrongly rejects while quota remains (when multiple pods concurrently start from an idle key and a later-admitting pod settles before an earlier-admitting pod, Redis preserves the existing TAT rather than rewinding it, which can shift refill by at most the gap between those pods' first admissions within one `settle_interval`).
  - **Over-admission bound**: over a window of duration `T`, total admitted requests per key across `P` replicas are bounded roughly by:
    ```text
    Admitted(T) <= B + floor(R * T) + P * (max(M, k_rtt) + k_rtt)
    ```
    where `B` is `burst`, `R` is `per_second`, `M` is `max_batch`, and `k_rtt` is the number of requests a single replica admits during one settle round-trip to Redis.
  - **Measured example**: in a localhost multi-instance test (`per_second: 10`, `burst: 10`, `max_batch: 4`, `settle_interval: 50ms`, `P = 3` replicas, 300 requests over `T = 1s`, exact quota `20`), Axle admitted `21` requests across repeated runs against an asserted upper bound of `32`.

#### Response Cache (L2)

- Lookup flow: L1 in-memory hit stays on the unchanged zero-copy path. On an L1 miss, the singleflight leader checks Redis L2 (`<key_prefix>rc:{<id>}:<sha256(cache_key)>`). On a fresh L2 hit, Axle populates L1, serves `X-Axle-Cache: HIT`, and releases coalesced followers. On an L2 miss, Axle fetches upstream, writes L1, and asynchronously writes L2 (fire-and-forget, never blocking the response) if the uncompressed body is `<= cluster.cache.max_entry_bytes`.
- **Separate from everything else**: responses have their own connections and their own fallback, so that large ones do not keep rate limits, introspection results and events from Redis. Each pod has at most 16 MiB of writes on the way (128 MiB for lookups, which count with `max_entry_bytes`). Beyond that, a response is not written, or a lookup counts as a miss, and `axle_cluster_fallback_total{component="cache"}` goes up. Larger values than `max_entry_bytes` (and 64 KiB for headers) are never read.
- **Versioning**: L2 values use a versioned binary encoding (status, headers, uncompressed body, expiry/SWR deadlines; compressed variants remain computed lazily per pod). Keys include both the endpoint config fingerprint and the Axle build version (`CARGO_PKG_VERSION`), so pods with different configs or versions never poison each other; the trade-off is that L2 starts cold after each Axle release.
- **Stale-while-revalidate & singleflight**: L2 entries past `expires_at` but before `stale_until` populate L1 and serve `X-Axle-Cache: STALE` with the existing background refresh. Singleflight remains per pod (at most `N` concurrent upstream fetches per key across `N` replicas).
- Cluster mode does not change cacheability rules: authenticated endpoints, `input_headers: ["*"]`, `Set-Cookie`, and `Cache-Control: no-store`/`private` responses remain uncacheable.

#### OAuth2 Introspection Cache (L2)

- Uses the same L1 -> L2 -> IdP lookup flow, keyed by `<key_prefix>ic:{<id>}:<sha256(token)>` where `id` hashes the URL, the client and its secret, `token_type_hint`, `cache_ttl` and `negative_cache_ttl`.
- **Only endpoints with the same `cache_ttl` and `negative_cache_ttl` share results**, so no result is ever used for longer than the `cache_ttl` of the endpoint that uses it, also if others allow more. The same holds after a reload with other values.
- Stores only `{active, claims}` JSON (with empty claims for inactive entries) and reads remaining TTL atomically via pipelined `GETRANGE` + `PTTL` (no cross-pod wall-clock comparison). Effective TTL remains capped by the token's `exp`.
- `auth.introspection.cache_ttl` cannot be `0s` (rejected by config validation). Setting `negative_cache_ttl: "0s"` disables negative caching entirely, including L2 reads for inactive tokens.
- The introspection IdP circuit breaker stays local to each pod and still fails closed with `503 Service Unavailable`.

#### Circuit Breaker Propagation

- When a pod's backend circuit breaker transitions `Closed -> Open`, it sets a Redis OPEN marker (`<key_prefix>cb:{<id>}`) with `PX = timeout` and publishes a `cb_open` event with relative `timeout_ms` on `<key_prefix>events`.
- **A pod follows it only if its own requests do not show the opposite.** A pod that has lost its route to a backend, but not to Redis, would otherwise keep the circuit open on all of them:
  - If the last request of the receiving pod to this backend succeeded, and that was within two `timeout`s (at least 2 seconds), its circuit stays closed. For as long as the news counts, a single failure of its own opens it, instead of `max_errors`, and a success ends the suspicion. Axle logs once a minute that it does not follow another pod.
  - Otherwise, so if it had no request for a while or the last one failed, it opens for that duration.
  - A circuit that is already open keeps its own timer, so that others cannot extend it.
- When a half-open probe succeeds and closes the breaker, the pod publishes `cb_close` and deletes the OPEN marker. Pods that were only open because of others close early. One that was opened by its own failures lets a single request try the backend at once.
- Newly started pods (or pods registering a breaker after reload) check `PTTL` on the OPEN marker once and inherit any remaining open duration rather than starting fresh against a known-dead backend.
- Each pod still executes its own half-open probe when its open timer expires (at most `N` probes per timeout window across `N` pods).

> **What remains:** a pod without recent requests to a backend cannot tell who is right. If another one has a fault of its own, such a pod can answer with the `response_code` of the breaker for up to one `timeout`, until a request of its own succeeds. If it is more important that this never happens than that a failure is noticed quickly everywhere, set `cluster.circuit_breaker.enabled: false`.

#### Host Health & Outlier Ejection Propagation

- Remote ejections are tracked in a dedicated per-host slot (`remote_ejected_until_ms`) separate from local health/outlier state. A single local request succeeding (`record_passive_success`) clears only local ejection and does not cancel an active remote ejection.
- **Passive outlier ejection**: publishes `host_eject` with relative `for_ms`. Receivers cap the remote duration at `outlier_detection.base_ejection_time` (or `30s` if outlier detection is not configured); exponential backoff remains local.
- **Active health checks**: when a pod marks a host unhealthy, it publishes `host_down` with `for_ms = max(interval, unhealthy_interval) * healthy_threshold + timeout` and re-publishes on every failed probe while the host stays unhealthy. Receivers cap it like an outlier ejection, or at the same formula applied to their own config when that is longer, so slow probes do not let a down host return between them. When the host recovers, it publishes `host_up` and receivers clear the remote ejection. Because every remote ejection is time-bounded, a lost `host_up` event cannot leave a host stuck permanently.
- **Blast-radius cap**: a receiver ignores a remote ejection if applying it would leave more than `cluster.health.max_remote_ejection_percent` (default `50%`) of that backend's hosts unavailable in the receiver's view. Local active/passive decisions are unaffected by this cap.
- Event delivery is non-blocking and best-effort (bounded 1,024-event outbound queue); missed pub/sub messages only delay convergence.

### 14.3 Failure Behavior (Redis Unreachable or Slow)

Axle never lets a Redis outage hang requests or take down the gateway. No request waits longer than `cluster.redis.timeout` (default `50ms`) for one answer, whether Redis is slow or cannot be connected, and all go through an availability tracker, of which the response cache has its own:

- After **3 consecutive** Redis errors or timeouts, the tracker trips to fallback mode, sets `axle_cluster_redis_up` to `0`, emits a `WARN` log, and skips Redis calls without waiting for `timeout`.
- If there is no connection yet, for example at startup, requests wait for one within the same time. Once it has taken longer than that, they do not wait at all.
- While tripped, the tracker allows a single recovery probe by a background task, never by a request, on an exponential backoff starting at `1s` and doubling up to `30s` (while a background connectivity task probes every `5s` when healthy and follows the tracker's backoff when down). Another one uses each connection every `10s`, so that Redis, a firewall or a load balancer does not close it for being idle.
- An error of the server itself, such as `READONLY` or `LOADING`, replaces a connection only if it is older than 10 seconds, as another one leads to the same server unless there was a failover. `MOVED`, for a key on another node of a Redis Cluster, does not count as a failure of Redis.
- On the first successful Redis call, the tracker resets, sets `axle_cluster_redis_up` to `1`, emits an `INFO` recovery log, and resumes shared state.

| Component | Fallback Behavior When Redis Is Unreachable or Slow |
| --- | --- |
| Rate limit | `batched`: local buckets keep deciding and background settles are skipped (enforces per-pod limit). `exact`: falls back to the local limiter with the configured values. Fail-open relative to the cluster-wide limit. |
| Response cache | L1 in-memory cache only (L2 reads/writes bypassed). |
| Introspection cache | L1 in-memory cache only; calls to the OAuth2 introspection endpoint remain governed by the local fail-closed circuit breaker (`503` on IdP failure). |
| Circuit breaker / Host health | Local per-pod decisions only; outbound pub/sub events are skipped or dropped when Redis is unavailable. |

### 14.4 Metrics

The following Prometheus metrics are appended to `GET /__metrics` only when `cluster.enabled: true` (when disabled, `/__metrics` output is unchanged):

| Metric | Type | Description |
| --- | --- | --- |
| `axle_cluster_redis_up` | gauge | Current cluster Redis availability (`1` = up, `0` = down/fallback), without that of the response cache: see `axle_cluster_fallback_total{component="cache"}` for it. |
| `axle_cluster_redis_errors_total{op="..."}` | counter | Total Redis command errors and timeouts by operation (`ping`, `gcra`, `get`, `set_px`, `del`, `pttl`, `publish`, `subscribe`). Emitted once at least one error has occurred. |
| `axle_cluster_redis_latency_seconds` | histogram | Cluster Redis command latency histogram (`_bucket`, `_sum`, `_count`) using `metrics.latency_buckets`. |
| `axle_cluster_fallback_total{component="..."}` | counter | Total operations that fell back to local state by component (`rate_limit`, `cache`, `introspection`). Emitted once at least one fallback has occurred. |
| `axle_cache_l2_hits_total` | counter | Total L2 shared response cache hits. |
| `axle_cluster_events_dropped_total` | counter | Total outbound cluster pub/sub events dropped because the bounded 1,024-item publish queue was full. |

> **Response cache hit-ratio note**: A fresh L2 response-cache hit increments `axle_cache_requests_total{result="miss"}` (for the initial L1 miss), `axle_cache_requests_total{result="hit"}`, **and** `axle_cache_l2_hits_total`. Dashboards computing cache hit ratios when cluster caching is enabled should account for this so L2 hits are not double-counted in the denominator:
> - Total non-stale cache lookups: `hit + miss - l2_hits`
> - Combined L1 + L2 hit ratio: `hit / (hit + miss - l2_hits)`
> - L1-only hit ratio: `(hit - l2_hits) / (hit + miss - l2_hits)`

### 14.5 Security

- **Transport encryption and authentication**: Use `rediss://` (TLS via `rustls`) together with Redis ACL `username` and `password` (supplied via environment variables such as `${AXLE_REDIS_USER}` and `${AXLE_REDIS_PASSWORD}`). If `cluster.redis.url` uses plaintext `redis://` against a non-loopback host, Axle logs a startup `WARN` (it warns rather than rejecting startup). For a server with a certificate of a private CA, set `cluster.redis.ca_file` instead of adding `#insecure` to the URL, which turns off verification.
- **Redis ACL**: Axle uses `EVALSHA`, `SCRIPT LOAD`, `TIME`, `GET`, `GETRANGE`, `SET`, `DEL`, `PTTL`, `PING`, `PUBLISH`, `SUBSCRIBE`, and `HELLO` and `CLIENT SETINFO` if they are allowed. The keys and the channel start with `key_prefix`.
- **Credential redaction**: Embedded URI userinfo (`redis://user:pass@host`) and `cluster.redis.password` are redacted from debug output, validation errors, and startup logs.
- **Data stored in Redis**: Redis holds cached HTTP response bodies/headers and OAuth2 introspection claims (`active` + claim JSON). Treat Redis as trusted infrastructure with the same network isolation, encryption, and access controls as Axle itself.
- **No raw bearer tokens**: Raw bearer tokens are never written to Redis keys or values. Introspection cache keys use the SHA-256 hash of the token.
- **Unchanged cacheability boundary**: Enabling cluster mode does not widen what gets cached — authenticated routes, `input_headers: ["*"]`, `Set-Cookie`, and `Cache-Control: no-store`/`private` responses remain uncacheable.

### 14.6 Different Versions on One Redis

During a rolling upgrade, old and new pods use the same Redis. Keys and events of version 0.2.0 keep their format, except for introspection results:

| Component | Until all pods have the new version |
| --- | --- |
| Rate limits | Shared by all. Old pods round what new ones have counted to 0.25 microseconds. |
| Response cache | Not shared between versions, as with every release. |
| Introspection results | Not shared, as the new keys contain both TTLs. So new pods ask the introspection endpoint once more for each token, and never see old results. Old pods go on accepting revoked tokens for as long as the longest `cache_ttl` of any endpoint allows. |
| Circuit breakers | Events are understood by all. Old pods still follow every one of them, so one with a fault of its own can open the circuit on them, but not on new ones. |
| Host health | Shared by all. |

### 14.7 Pros / Cons

#### Pros

- **Config-accurate rate limits across replicas**: `per_second: 100` enforces 100 req/s cluster-wide instead of roughly `100 * N` across `N` pods.
- **Fewer upstream and introspection calls**: Shared L2 response and OAuth2 introspection caches avoid duplicating misses across every replica.
- **Faster failure isolation across pods**: Circuit breaker opens and host ejections propagate across replicas instead of every pod independently rediscovering a failing upstream.
- **Warm L2 cache for new pods**: Newly scaled or restarted pods benefit immediately from L2 entries populated by peer pods (within the same Axle release; because L2 keys include the Axle version, L2 starts cold after each release).

#### Cons

- **New operational dependency**: Redis/Valkey must be deployed, monitored, backed up/sized for memory, and secured alongside Axle.
- **Extra network hop on the hot path**: Every L1 cache miss and every rate-limited request in the default `exact` mode incurs a Redis round-trip, and Redis load grows directly with rate-limited RPS.
- **Bounded over-admission in `batched` mode**: Opting into `batched` removes Redis from the request path, at the cost of bounded over-admission per key (though it never wrongly rejects requests while cluster quota remains).
- **Per-pod fallback during Redis outages**: If Redis becomes unreachable, rate limits revert to per-pod limits, L2 caches fall back to L1-only, and circuit breakers/host health remain local until Redis recovers.
- **Sensitive data outside the pod**: Cached response payloads and introspection claims live in Redis rather than solely in gateway process memory.
- **Single-instance Redis throughput ceiling**: At very high RPS, a single Redis endpoint can become the throughput bottleneck (Redis Cluster sharding and Sentinel are not supported in v1).

### 14.8 When to Use / When Not to Use

**Use cluster mode when:**
- You run multiple Axle replicas (e.g. Kubernetes HPA) and need rate limits in `axle.yaml` to match cluster-wide quotas rather than scaling with replica count.
- Upstreams or OAuth2 introspection IdPs are sensitive to `N`-times miss amplification across replicas and benefit from shared L2 caching.
- You want faster cluster-wide convergence when an upstream host or backend starts failing.
- You can use component toggles (`cluster.rate_limit.enabled`, `cluster.cache.enabled`, `cluster.introspection.enabled`, `cluster.circuit_breaker.enabled`, `cluster.health.enabled`) to enable only the shared behaviors you need, and per-endpoint `rate_limit.cluster_mode: "batched"` on ultra-high-RPS routes where latency matters more than strict exactness.

**Do not use cluster mode when:**
- You run a single Axle instance, or per-pod rate limits and per-pod caches are acceptable for your workload.
- Avoiding any external runtime dependency ("stateless, zero-dependency gateway") is a hard operational requirement.
- Compliance or threat-model constraints prohibit storing cached response bodies or OAuth2 introspection claims in an external in-memory store (or disable `cluster.cache` / `cluster.introspection` while keeping other toggles enabled).
- Your rate-limited traffic exceeds what a single Redis/Valkey endpoint can handle and `batched` over-admission bounds are not acceptable.

---

## 15. `l4` (Standalone TCP/UDP Proxy)

Standalone Layer 4 TCP and UDP proxying is available in both full and `-standalone` builds and reconciles live on `SIGHUP`. TCP listeners support automatic multi-server connect failover (up to 4 backends with 5s passive failure cooldown) and graceful connection draining on shutdown or listener removal:

```yaml
l4:
  max_tcp_connections: 4096      # global TCP cap across all L4 listeners (restart required on change)
  max_udp_sessions: 1024         # global UDP NAT session cap (restart required on change)
  max_udp_sessions_per_port: 512 # per-port UDP NAT session cap (clamped to max_udp_sessions)
  tcp_drain_timeout: "5s"        # grace period for active TCP tunnels on shutdown/removal (live-reloaded)
  tcp:
    - listen: "0.0.0.0:5432"
      backends: ["10.0.0.10:5432", "10.0.0.11:5432"]
      proxy_protocol: "v2" # optional: "v1" | "v2" (outbound PROXY protocol)
      sticky_ip: true
  udp:
    - listen: "0.0.0.0:51820"
      backends: ["10.0.0.20:51820"]
      sticky_ip: true
```

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `l4.max_tcp_connections` | `usize` | No | `4096` | Global concurrent TCP connection cap across all L4 TCP listeners (`1..=1000000`; restart required if changed on `SIGHUP`). |
| `l4.max_udp_sessions` | `usize` | No | `1024` | Global concurrent UDP NAT session cap across all L4 UDP listeners (`1..=1000000`; restart required if changed on `SIGHUP`). |
| `l4.max_udp_sessions_per_port` | `usize` | No | `512` | Per-port concurrent UDP NAT session cap (`1..=1000000`, clamped at runtime to `max_udp_sessions`; applied to newly started UDP listeners). |
| `l4.tcp_drain_timeout` | `duration` | No | `"5s"` | Grace period (`0s..=300s`) allowing active L4 TCP tunnels to finish cleanly after listener removal or shutdown (`0s` closes immediately; live-reloaded on `SIGHUP`). |
| `l4.tcp[].listen` | `string` (`ip:port`) | **Yes** | — | TCP listen address (`port > 0`, must not overlap `server.listen`, `server.http_listen`, `server.admin_listen`, or another `l4.tcp` entry). |
| `l4.tcp[].backends` | `string[]` (`host:port`) | **Yes** | — | Non-empty list of upstream `host:port` targets (automatic connect failover + passive 5s ejection cooldown when multiple backends are configured). |
| `l4.tcp[].proxy_protocol` | `"v1" \| "v2"` | No | `null` | Optional outbound HAProxy PROXY protocol header prepended to upstream TCP connections. |
| `l4.tcp[].sticky_ip` | `bool` | No | `false` | Pins client IPs consistently to the same backend target. |
| `l4.udp[].listen` | `string` (`ip:port`) | **Yes** | — | UDP listen address (`port > 0`, must not overlap another `l4.udp` entry or `server.listen` when HTTP/3 is enabled). |
| `l4.udp[].backends` | `string[]` (`host:port`) | **Yes** | — | Non-empty list of upstream `host:port` targets. |
| `l4.udp[].sticky_ip` | `bool` | No | `false` | Pins client IPs consistently to the same backend target. |
