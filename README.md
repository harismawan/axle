# Axle

High-performance, stateless, YAML-configured API Gateway built in Rust.

## Design Principles

- **Stateless by default**: Single declarative YAML file (`axle.yaml`) with `${ENV_VAR:-default}` interpolation and zero-downtime `SIGHUP` hot-reload (`ArcSwap`). No database or control plane needed.
- **Performance-first HTTP stack**: Built directly on `hyper 1.x` + `tokio` multi-threaded runtime + `matchit` zero-allocation radix-tree router.
- **Pre-compiled hot path**: At startup, routes, URL templates, nested `allow`/`deny` prefix trees, `mapping` paths, header filters, CORS headers, JWT/JWKS validators, trusted proxy CIDRs, rate limiters, and circuit breakers are compiled into immutable in-memory structures.
- **True zero-copy streaming pass-through (`output_encoding: no-op`)**: Streams both request and response frames chunk-by-chunk directly without buffering (enforcing `max_body_bytes` incrementally, preserving HTTP/2 trailers for gRPC, SSE streams, large uploads/downloads, and full-duplex WebSocket upgrades). Retries apply only when the request body is not streamed (e.g. `GET`/`HEAD` or empty body).
- **BFF Aggregation (`output_encoding: json`)**: Concurrent fan-out to multiple upstream services with `group`, `target`, `is_collection`, nested `allow`/`deny`/`mapping`, graceful degradation (`on_error: ignore`), and static `fallback` JSON.
- **Production-ready resilience, security & observability**:
  - Lock-free atomic **Circuit Breaker** per backend (`Closed -> Open -> HalfOpen`)
  - Lock-free round-robin **Load Balancing** with **retry & automatic multi-host failover** (`retries`, `retry_backoff`)
  - Sharded **Token Bucket Rate Limiter** (`global` or per-`ip`) with **Trusted Proxies** (`X-Forwarded-For` CIDR validation)
  - Stateless **JWT** (`HS*`/`RS*`/`ES*`), **JWKS auto-refresh** (`jwks_url`), claim-to-header propagation, and **API Key** auth
  - **Response Compression** (`br` / `gzip`) with `Accept-Encoding` negotiation
  - **TLS Termination** (HTTPS + HTTP/2 ALPN via pure-Rust `rustls`)
  - Auto **`X-Request-Id`** correlation header & optional structured `access_log`
  - Optional in-memory **TTL Response Cache** (zero-copy `Bytes` clone)
  - Built-in `/__health` and lock-free Prometheus `/__metrics` (global + per-endpoint labels)
  - Graceful shutdown with active connection draining (`SIGINT`/`SIGTERM`)

## Quick Start

### 1. Validate Configuration (`axle check`)

The sample `axle.yaml` requires `JWT_SECRET` (at least 32 bytes for HS256) and `INTERNAL_API_KEY` (non-empty) to be set in the environment:

```bash
export JWT_SECRET="change-me-to-a-32-byte-or-longer-secret-key"
export INTERNAL_API_KEY="change-me-to-an-api-key"
cargo run --release -- check -c axle.yaml
```

### 2. Run Gateway (`axle run`)

```bash
cargo run --release -- run -c axle.yaml
```

### 3. Zero-Downtime Config Reload (Unix)

Edit `axle.yaml` (or rotate TLS cert/key files on disk) and send `SIGHUP` — Axle validates the new YAML, reloads TLS certificates for new connections, and swaps routes atomically without dropping active connections. Changes to listener/socket fields (`server.listen`, `server.admin_listen`, `server.max_connections`, connection timeouts, etc.) log a warning and require a restart; in-memory rate-limiter, circuit-breaker, and response-cache state resets on reload:

```bash
kill -HUP $(pidof axle)
```

### 4. Test Endpoints

```bash
# Health check
curl http://127.0.0.1:8080/__health

# Prometheus metrics (global + per-endpoint)
curl http://127.0.0.1:8080/__metrics

# BFF Fan-Out & Aggregation
curl http://127.0.0.1:8080/v1/users/1/summary

# Zero-copy streaming pass-through
curl http://127.0.0.1:8080/v1/proxy/posts/1
```

## YAML Configuration Reference

See [USAGE.md](./USAGE.md) for the complete reference of every configuration option, override rules, transformation pipeline, and examples, or [axle.yaml](./axle.yaml) for a ready-to-run config.

| Section / Field | Description |
| --- | --- |
| `server.listen` | Bind address (`ip:port`), default `0.0.0.0:8080` |
| `server.admin_listen` | Optional dedicated bind address (`ip:port`) serving `/__health` and `/__metrics` exclusively (isolated from public listener) |
| `server.timeout` | Default request/connect/body timeout (e.g. `3s`) |
| `server.header_read_timeout` | Timeout for reading HTTP/1.1 headers & pre-first-request idle sockets (default `10s`) |
| `server.tls_handshake_timeout` | Timeout for incoming TLS handshakes (default `10s`) |
| `server.http2_keep_alive_interval` | Interval for HTTP/2 PING keep-alive frames (default `30s`) |
| `server.http2_keep_alive_timeout` | Timeout waiting for HTTP/2 PING ACK (default `10s`) |
| `server.idle_timeout` | Idle timeout closing keep-alive HTTP/1.1 & HTTP/2 connections with no active streams (default `60s`) |
| `server.max_connections` | Max concurrent client TCP connections (default `10000`) |
| `server.cache_max_bytes` | Default per-endpoint response cache byte budget (default `64 MiB`; per-entry cap is `min(2 MiB, effective_cap / 4)`) |
| `server.cache_total_max_bytes` | Gateway-wide total response cache byte budget shared across all cached endpoints (default `256 MiB`) |
| `server.max_body_bytes` | Max request & buffered upstream response size in bytes |
| `server.pool_max_idle_per_host` | Upstream HTTP keep-alive pool size per host |
| `server.trusted_proxies` | Trusted proxy IPs/CIDRs allowed to supply `X-Forwarded-For` / `X-Real-IP` |
| `server.compression` | Response compression (`enabled`, `min_bytes`, `gzip`, `brotli`) |
| `server.tls` | Optional TLS termination (`cert_path`, `key_path`) with HTTP/2 ALPN |
| `server.request_id_header` | Correlation ID header name (default `X-Request-Id`) |
| `server.access_log` | Enable structured per-request access logs (`true`/`false`) |
| `cors` | Global default CORS policy (overridable or `disabled: true` per endpoint) |
| `rate_limit` | Global default token bucket (`per_second`, `burst`, `strategy: global\|ip`; overridable or `disabled: true` per endpoint) |
| `auth` | Global default `api_key`/`jwt` auth (overridable or `disabled: true` per endpoint) |
| `input_headers` / `input_query_strings` | Global default forwarded headers/query strings (overridable per endpoint) |
| `response_headers` | Global default static response headers (merged with endpoint `response_headers`) |
| `endpoints[].path` | Route pattern supporting `{param}` and `{*wildcard}` |
| `endpoints[].method` | `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, or `ANY` |
| `endpoints[].timeout` / `max_body_bytes` / `access_log` | Per-endpoint overrides for global `server.*` defaults |
| `endpoints[].compression` / `cors` | Per-endpoint overrides (supports `enabled: false` / `disabled: true`) |
| `endpoints[].output_encoding` | `json` (fan-out/aggregate) or `no-op` (streaming/WS/gRPC passthrough) |
| `endpoints[].cache_ttl` | Optional stateless in-memory TTL cache for `GET`/`HEAD` |
| `endpoints[].auth` / `rate_limit` | Per-endpoint overrides (supports `disabled: true` to bypass global defaults) |
| `backends[].hosts` | Upstream base URLs (`http://` or `https://`), round-robin load balanced (mutually exclusive with `discovery`) |
| `backends[].discovery` | DNS-based A/AAAA host discovery (`dns`, `port`, `scheme`, `refresh_interval`); swaps hosts lock-free via `ArcSwap`, keeps last good set on failure, returns `503` if initial resolution fails, defaults TLS `server_name` to `discovery.dns` when `scheme: https`, and works with `health_check`/`outlier_detection` |
| `backends[].url_pattern` | Upstream path/query template with `{param}` substitution |
| `backends[].retries` / `retry_backoff` | Retry & failover count across `hosts` with exponential backoff |
| `backends[].group` | Nest backend JSON under a top-level key |
| `backends[].target` | Extract nested dot-separated field (e.g. `data.user`) |
| `backends[].is_collection` | Wrap JSON array into `{"collection": [...]}` |
| `backends[].allow` / `deny` | Filter JSON fields with dot-notation support including arrays of objects (e.g. `address.city`, `items.secret`; mutually exclusive) |
| `backends[].mapping` | Rename/move JSON keys with dot-notation support (`email: contact.email`, `address.city: city`, `address.geo.lat: location.lat`) |
| `backends[].on_error` | `fail` (default) or `ignore` (partial response degradation) |
| `backends[].fallback` | Static JSON value returned when this backend fails |
| `backends[].circuit_breaker` | Per-backend lock-free circuit breaker (`max_errors`, `timeout`) |
| `backends[].http2_only` | Enable prior-knowledge HTTP/2 (h2c on `http://` upstreams, HTTP/2-only on `https://`) for gRPC/HTTP/2 backends |
| `backends[].tls` | Optional per-backend upstream TLS / mTLS (`ca_file`, `client_cert_file`, `client_key_file`, `server_name`, `insecure_skip_verify`) |
| `backends[].host_header` / `preserve_host` | Override upstream `Host` header with a fixed value or forward the client's `Host` (mutually exclusive; default derives `Host` from upstream URL) |
| `backends[].health_check` | Active background HTTP health probing per host (`path`, `interval`, `timeout`, `healthy_threshold`, `unhealthy_threshold`, `expected_status`); exposed via `axle_backend_host_healthy` in `/__metrics` |
| `backends[].outlier_detection` | Passive host ejection on consecutive connect/timeout/5xx errors (`consecutive_failures`, `base_ejection_time`, `max_ejection_time`, optional `ejection_decay`) with exponential backoff and gradual decay; fails open if all hosts are unhealthy |

## Tests & Local Benchmark

```bash
# Run full integration test suite
cargo test

# Run release-mode local throughput benchmark
cargo test --release --test integration_test bench_local_throughput -- --ignored --nocapture
```
