# Axle

[![CI](https://github.com/harismawan/axle/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/harismawan/axle/actions/workflows/ci.yml)
[![Release](https://github.com/harismawan/axle/actions/workflows/release.yml/badge.svg)](https://github.com/harismawan/axle/actions/workflows/release.yml)
[![GitHub release](https://img.shields.io/github/v/release/harismawan/axle?sort=semver)](https://github.com/harismawan/axle/releases)
[![Container image](https://img.shields.io/badge/ghcr.io-harismawan%2Faxle-blue?logo=docker)](https://github.com/harismawan/axle/pkgs/container/axle)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

High-performance, stateless, YAML-configured API Gateway built in Rust.

## Design Principles

- **Stateless by default**: Single declarative YAML file (`axle.yaml`) with `${ENV_VAR:-default}` interpolation and zero-downtime `SIGHUP` hot-reload (`ArcSwap`). No database or control plane needed; opt-in Redis/Valkey-backed `cluster` mode is available when multiple replicas need shared state, with zero overhead when disabled.
- **Performance-first HTTP stack**: Built directly on `hyper 1.x` + `tokio` multi-threaded runtime + `matchit` zero-allocation radix-tree router.
- **Pre-compiled hot path**: At startup, routes, URL templates, nested `allow`/`deny` prefix trees, `mapping` paths, header filters, CORS headers, JWT/JWKS validators, trusted proxy CIDRs, rate limiters, and circuit breakers are compiled into immutable in-memory structures.
- **True zero-copy streaming pass-through (`output_encoding: no-op`)**: Streams both request and response frames chunk-by-chunk directly without buffering (enforcing `max_body_bytes` incrementally, preserving HTTP/2 trailers for gRPC, SSE streams, large uploads/downloads, and full-duplex WebSocket upgrades). Retries apply only when the request body is not streamed (e.g. `GET`/`HEAD` or empty body).
- **BFF Aggregation (`output_encoding: json`)**: Concurrent fan-out to multiple upstream services with `group`, `target`, `is_collection`, nested `allow`/`deny`/`mapping`, graceful degradation (`on_error: ignore`), and static `fallback` JSON.
- **Production-ready resilience, security & observability**:
  - Lock-free atomic **Circuit Breaker** per backend (`Closed -> Open -> HalfOpen`)
  - Lock-free round-robin **Load Balancing** with **retry & automatic multi-host failover** (`retries`, `retry_backoff`)
  - Sharded **Token Bucket Rate Limiter** (`global` or per-`ip`) with **Trusted Proxies** (`X-Forwarded-For` CIDR validation)
  - Stateless **JWT** (`HS*`/`RS*`/`ES*`), **JWKS auto-refresh** (`jwks_url`), **OAuth2 RFC 7662 token introspection** (`auth.introspection` with SHA-256 bounded cache, singleflight miss coalescing, and fail-closed `503` circuit breaker), per-route claim-based **authorization** (`endpoints[].authorization` for scopes/roles with nested claim paths and RFC 6750 `insufficient_scope`), claim-to-header propagation, and **API Key** auth
  - **Response Compression** (`br` / `gzip`) with `Accept-Encoding` negotiation
  - **TLS & Listener mTLS** (HTTPS + HTTP/2 ALPN via pure-Rust `rustls`, optional/required client certificate verification with CA/CRL rotation on `SIGHUP`, per-route `auth.mtls` Subject/SAN allowlists, and verified `X-Client-Cert-Subject`/`X-Client-Cert-SAN` propagation)
  - Auto **`X-Request-Id`** correlation header & optional structured `access_log`
  - Optional in-memory **TTL Response Cache** (zero-copy `Bytes` clone, per-key singleflight stampede protection with `X-Axle-Cache: HIT | MISS | COALESCED | STALE`, and optional `cache_stale_while_revalidate` background refresh)
  - Built-in `/__health`, lock-free sharded Prometheus `/__metrics` (global, per-endpoint, and per-backend latency histograms with configurable `metrics.latency_buckets`), and optional OpenTelemetry **OTLP distributed tracing** (`grpc` / `http`, W3C `traceparent` propagation, parent-based ratio sampling)
  - Opt-in Redis/Valkey **Cluster Mode** (`cluster`: exact or async-batched distributed rate limiting, shared L2 response and OAuth2 introspection caches, cross-pod circuit breaker and host health/outlier propagation, bounded timeouts with automatic local fallback)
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

Edit `axle.yaml` (or rotate TLS cert/key files on disk) and send `SIGHUP` — Axle validates the new YAML, reloads TLS certificates for new connections, and swaps routes atomically without dropping active connections. Unchanged stateful components (rate limiters, circuit breakers, JWKS caches, host health/outlier pools, response caches, cluster handles, and upstream connection pools) are preserved across reload while only changed components are reset (logged at `INFO`). Changes to listener/socket fields (`server.listen`, `server.admin_listen`, `server.max_connections`, connection timeouts, etc.) log a warning and require a restart:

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
| `server.listen` | Public TCP bind address (`ip:port`), default `0.0.0.0:8080` |
| `server.admin_listen` | Optional dedicated bind address (`ip:port`) serving `/__health` and `/__metrics` exclusively |
| `server.timeout` | Default request, backend, and upstream connect timeout (default `3s`) |
| `server.max_body_bytes` | Max incoming request and buffered upstream response size in bytes (default `4 MiB`) |
| `server.pool_max_idle_per_host` | Max idle keep-alive connections per upstream host (default `128`) |
| `server.pool_idle_timeout` | Idle timeout before closing pooled upstream connections (default `90s`) |
| `server.tcp_nodelay` | Enable `TCP_NODELAY` on server and upstream sockets (default `true`) |
| `server.metrics_enabled` | Enable Prometheus `GET /__metrics` endpoint (default `true`) |
| `server.health_enabled` | Enable `GET /__health` endpoint (default `true`) |
| `server.shutdown_timeout` | Max connection draining duration on `SIGINT`/`SIGTERM` (default `10s`) |
| `server.trusted_proxies` | Trusted proxy IPs/CIDRs allowed to supply `X-Forwarded-For` / `X-Real-IP` |
| `server.tls` | Optional TLS termination (`cert_path`, `key_path`) with HTTP/2 ALPN |
| `server.compression` | Response compression (`enabled`, `min_bytes`, `gzip`, `brotli`) |
| `server.access_log` | Enable structured per-request access logs (default `false`) |
| `server.request_id_header` | Correlation ID header name (default `X-Request-Id`) |
| `server.header_read_timeout` | Timeout for reading HTTP/1.1 headers and pre-first-request idle sockets (default `10s`) |
| `server.tls_handshake_timeout` | Timeout for incoming TLS handshakes (default `10s`) |
| `server.http2_keep_alive_interval` | Interval for HTTP/2 PING keep-alive frames (default `30s`) |
| `server.http2_keep_alive_timeout` | Timeout waiting for HTTP/2 PING ACK (default `10s`) |
| `server.idle_timeout` | Idle timeout closing keep-alive HTTP/1.1 & HTTP/2 connections with no active streams (default `60s`) |
| `server.write_timeout` | Timeout before closing a stalled HTTP/1.1 reader or resetting (`RST_STREAM`) a stalled HTTP/2 stream (default `60s`) |
| `server.max_connections` | Max concurrent client TCP connections (default `10000`) |
| `server.cache_max_bytes` | Default per-endpoint response cache byte budget (default `64 MiB`) |
| `server.cache_total_max_bytes` | Gateway-wide total response cache byte budget shared across all cached endpoints (default `256 MiB`) |
| `cluster` | Opt-in Redis/Valkey cluster mode (`enabled`, `redis`, `rate_limit`, `cache`, `introspection`, `circuit_breaker`, `health`; see [USAGE.md Section 14](./USAGE.md#14-cluster)) |
| `cors` | Global default CORS policy (overridable or `disabled: true` per endpoint) |
| `rate_limit` | Global default rate limiter (`per_second`, `burst`, `strategy: global\|ip`, `overflow_multiplier`, optional `cluster_mode: exact\|batched`; overridable or `disabled: true` per endpoint) |
| `auth` | Global default `api_key`/`jwt` auth (overridable or `disabled: true` per endpoint) |
| `input_headers` / `input_query_strings` | Global default forwarded headers/query strings (overridable per endpoint) |
| `response_headers` | Global default static response headers (merged with endpoint `response_headers`) |
| `endpoints[].path` | Route pattern supporting `{param}` and `{*wildcard}` |
| `endpoints[].method` | `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, or `ANY` |
| `endpoints[].timeout` / `max_body_bytes` / `access_log` | Per-endpoint overrides for global `server.*` defaults |
| `endpoints[].compression` / `cors` | Per-endpoint overrides (supports `enabled: false` / `disabled: true`) |
| `endpoints[].output_encoding` | `json` (fan-out/aggregate) or `no-op` (streaming/WS/gRPC passthrough) |
| `endpoints[].cache_ttl` / `cache_max_bytes` | Optional stateless in-memory TTL cache for `GET`/`HEAD` and per-endpoint byte budget override |
| `endpoints[].auth` / `rate_limit` | Per-endpoint overrides (supports `disabled: true` to bypass global defaults) |
| `backends[].hosts` | Static upstream base URLs (`http://` or `https://`), round-robin load balanced (mutually exclusive with `discovery`) |
| `backends[].discovery` | Background DNS A/AAAA host discovery (`dns`, `port`, `scheme`, `refresh_interval`; defaults TLS `server_name` to `dns` for `https`) |
| `backends[].url_pattern` | Upstream path/query template with `{param}` substitution (all params validated against route `path`) |
| `backends[].method` | Override HTTP method sent to this backend (defaults to incoming request method) |
| `backends[].timeout` | Per-backend attempt timeout override (inherits `endpoints[].timeout`) |
| `backends[].group` | Nest backend JSON under a top-level key |
| `backends[].target` | Extract nested dot-separated field (e.g. `data.user`) |
| `backends[].is_collection` | Wrap JSON array into `{"collection": [...]}` |
| `backends[].allow` | Whitelist JSON fields with dot-notation support (mutually exclusive with `deny`) |
| `backends[].deny` | Blacklist JSON fields with dot-notation support (mutually exclusive with `allow`) |
| `backends[].mapping` | Rename/move JSON keys with dot-notation support (`email: contact.email`, `address.city: city`) |
| `backends[].extra_headers` | Static headers always injected on requests to this backend (overrides client values) |
| `backends[].on_error` | `fail` (default) or `ignore` (partial response degradation) |
| `backends[].fallback` | Static JSON value returned when this backend fails (`json` mode) |
| `backends[].retries` | Retry/failover count across hosts on connect/timeout/`5xx` (non-streamed bodies only in `no-op`) |
| `backends[].retry_backoff` | Base exponential retry delay (default `50ms`; `0ms` for instant failover) |
| `backends[].retry_non_idempotent` | Allow retrying `POST`/`PATCH` requests (default `false`) |
| `backends[].circuit_breaker` | Per-backend lock-free circuit breaker (`max_errors`, `timeout`) |
| `backends[].http2_only` | Enable prior-knowledge HTTP/2 (h2c on `http://` upstreams, HTTP/2-only on `https://`) for gRPC/HTTP/2 |
| `backends[].tls` | Per-backend upstream TLS/mTLS (`ca_file`, `client_cert_file`, `client_key_file`, `server_name`, `insecure_skip_verify`) |
| `backends[].host_header` | Send a fixed `Host` header to upstream (mutually exclusive with `preserve_host`) |
| `backends[].preserve_host` | Forward the incoming client `Host` header to upstream (mutually exclusive with `host_header`) |
| `backends[].health_check` | Concurrent background HTTP health probes (`path`, `interval`, `timeout`, `healthy_threshold`, `unhealthy_threshold`, `expected_status`) |
| `backends[].outlier_detection` | Passive host ejection with exponential backoff and gradual decay (`consecutive_failures`, `base_ejection_time`, `max_ejection_time`, `ejection_decay`) |

## Tests & Local Benchmark

```bash
# Run full integration test suite
cargo test

# Run release-mode local throughput benchmark
cargo test --release --test integration_test bench_local_throughput -- --ignored --nocapture

# Run pinned CPU-time-per-request A/B harness (gateway cores 0-1, upstreams 2-3, oha 4-7)
scripts/cpu_per_request.sh base=/path/to/axle-base cand=/path/to/axle-cand

# Run throughput/latency scenarios (CLUSTER_MODE=off|exact|batched, REDIS_URL, AXLE_BIN)
scripts/perf_test.sh
```

See [PERFORMANCE.md](./PERFORMANCE.md) for benchmark results, including the cost of cluster mode.

## Container Image & Releasing

### Running with Docker

Pre-built multi-arch (`linux/amd64`, `linux/arm64`) distroless images are published to `ghcr.io/harismawan/axle` and run as non-root UID `65532`:

```bash
docker run --rm \
  -p 8080:8080 -p 9090:9090 \
  -e JWT_SECRET="change-me-to-a-32-byte-or-longer-secret-key" \
  -e INTERNAL_API_KEY="change-me-to-an-api-key" \
  -v "$(pwd)/axle.yaml:/etc/axle/axle.yaml:ro" \
  ghcr.io/harismawan/axle:0.1.0
```

The image uses `gcr.io/distroless/cc-debian13:nonroot` (no shell or `curl`) and intentionally omits a Docker `HEALTHCHECK` because Kubernetes probes `/__health` natively via `httpGet` on `admin:9090` and hardcoding a single port would conflict between default `server.listen` (`8080`) and `server.admin_listen` (`9090`).

### Cutting a Release

Releases are triggered automatically by pushing a semver tag (`vX.Y.Z` or `vX.Y.Z-rc.1`) to `main`:

1. Bump `version` in `Cargo.toml` and refresh `Cargo.lock` (`cargo check`).
2. Move entries in `CHANGELOG.md` from `## [Unreleased]` into a new `## [X.Y.Z] - YYYY-MM-DD` section.
3. Commit and merge to `main`.
4. Tag and push the release commit:
   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```

The `Release` workflow verifies the tag matches `Cargo.toml` and `CHANGELOG.md`, runs the full CI suite, builds native `linux/amd64` and `linux/arm64` images with provenance and SBOM attestations, publishes the merged manifest list (`X.Y.Z`, `X.Y`, `X`, `sha-<short>`, plus `latest` for non-prereleases) to `ghcr.io/harismawan/axle`, signs the index digest keyless with Cosign, and creates a GitHub Release using the matching `CHANGELOG.md` section.

> Note: When pushing the very first release to GHCR, GitHub may create the `ghcr.io/harismawan/axle` package with **private** visibility by default. Switch it to **public** once under Package Settings on GitHub so unauthenticated pulls work.

## Deploying to Kubernetes

Production-ready manifests live in [deploy/k8s/](./deploy/k8s/) (`deployment.yaml`, `configmap.yaml`, `service.yaml`, `hpa.yaml`, `pdb.yaml`, `networkpolicy.yaml`, `kustomization.yaml`, plus `secret.example.yaml`).

Prerequisites:
- **Kubernetes >= 1.30** (required for the shell-less native `lifecycle.preStop.sleep` hook used with the distroless image).
- A CNI plugin that enforces `NetworkPolicy` (e.g., Cilium or Calico) and `metrics-server` for the `HorizontalPodAutoscaler`.

Quick deploy:

```bash
# 1. Create the required Secret out-of-band (never commit real secrets)
kubectl create secret generic axle-secrets \
  --from-literal=jwt_secret="replace-with-at-least-32-byte-random-secret" \
  --from-literal=internal_api_key="replace-with-internal-api-key"

# 2. Customize image tag, namespace, trusted_proxies CIDR, and endpoints in deploy/k8s/, then apply
kubectl apply -k deploy/k8s
```

Key design notes:
- **Admin isolation**: `server.admin_listen: 0.0.0.0:9090` serves `/__health` (startup/readiness/liveness probes) and `/__metrics` (Prometheus scrape annotations). The public `Service` exposes only port `80 -> 8080`, and `NetworkPolicy` restricts port `9090` to the `monitoring` namespace.
- **Hardened runtime**: non-root UID `65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, topology spread across hosts and zones, HPA (2-10 replicas at 70% CPU), and PDB (`minAvailable: 1`).
- **Config updates**: Editing `axle-config` does not automatically reload running pods. Prefer a Kustomize overlay using `configMapGenerator` (hashed ConfigMap name triggers automatic zero-downtime rolling updates), or run `kubectl rollout restart deployment/axle`.

See [USAGE.md Section 13](./USAGE.md#13-deploying-to-kubernetes) for detailed resource rationale, probe tuning, and Kustomize overlay guidance.

## License

Axle is licensed under the [MIT License](./LICENSE).
