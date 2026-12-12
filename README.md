# Axle

[![CI](https://github.com/harismawan/axle/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/harismawan/axle/actions/workflows/ci.yml)
[![Release](https://github.com/harismawan/axle/actions/workflows/release.yml/badge.svg)](https://github.com/harismawan/axle/actions/workflows/release.yml)
[![GitHub release](https://img.shields.io/github/v/release/harismawan/axle?sort=semver)](https://github.com/harismawan/axle/releases)
[![Container image](https://img.shields.io/badge/ghcr.io-harismawan%2Faxle-blue?logo=docker)](https://github.com/harismawan/axle/pkgs/container/axle)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

High-performance, stateless API Gateway and embedded Kubernetes Ingress & Gateway API controller built in Rust.

## Architecture

![Axle Architecture](./docs/images/architecture.svg)

Axle compiles declarative YAML (`axle.yaml`) or live Kubernetes resources (`axle kube`) into an immutable routing, middleware, and SNI TLS snapshot swapped atomically via `ArcSwap` — keeping the hot data plane lock-free and zero-copy for streaming passthrough (`no-op`), while supporting concurrent multi-backend BFF aggregation (`json`) and optional Redis/Valkey cluster state.

## Design Principles

- **Stateless by default**: Run from a single declarative YAML file (`axle.yaml`, with `${ENV_VAR:-default}` interpolation and zero-downtime `SIGHUP` hot-reload via `ArcSwap`), or run natively inside Kubernetes (`axle kube`) watching `Ingress` and Gateway API resources directly with zero external CRDs/controllers required. Opt-in Redis/Valkey-backed `cluster` mode is available when multiple replicas need shared state, with zero overhead when disabled.
- **Embedded Kubernetes Ingress & Gateway API Engine (`axle kube`)**: Pure-Rust Kubernetes API client (zero extra external crate dependencies) supporting `networking.k8s.io/v1` `Ingress`/`IngressClass` and `gateway.networking.k8s.io/v1` `GatewayClass`/`Gateway`/`HTTPRoute`/`GRPCRoute` (+ `v1beta1` `ReferenceGrant`), direct Pod IP routing via `EndpointSlice`, multi-certificate SNI TLS from K8s `Secret`s, active-active `ArcSwap` hot-swap, and `coordination.k8s.io/v1` `Lease` leader election for status writes. Opt-out at build/install time via `--no-default-features` / `--no-k8s` (`-standalone` flavor) when only the YAML gateway is needed.
- **Performance-first HTTP stack**: Built directly on `hyper 1.x` + `tokio` multi-threaded runtime + `matchit` zero-allocation radix-tree router, with exact/template/longest-prefix routing, header & query-parameter route matching, and single-allocation stack-buffered URI & redirect assembly.
- **Pre-compiled hot path**: At startup (and on every `SIGHUP` or Kubernetes reconciliation), routes, URL templates, nested `allow`/`deny` prefix trees, `mapping` paths, header filters, CORS headers, JWT/JWKS validators, trusted proxy CIDRs, rate limiters, and circuit breakers are compiled into immutable in-memory structures.
- **True zero-copy streaming pass-through (`output_encoding: no-op`)**: Streams both request and response frames chunk-by-chunk directly without buffering (enforcing `max_body_bytes` incrementally, preserving HTTP/2 trailers for gRPC, SSE streams, large uploads/downloads, and full-duplex WebSocket upgrades). Retries apply only when the request body is not streamed (e.g. `GET`/`HEAD` or empty body).
- **BFF Aggregation (`output_encoding: json`)**: Concurrent fan-out to multiple upstream services with `group`, `target`, `is_collection`, nested `allow`/`deny`/`mapping`, graceful degradation (`on_error: ignore`), and static `fallback` JSON.
- **Production-ready resilience, security & observability**:
  - Lock-free atomic **Circuit Breaker** per backend (`Closed -> Open -> HalfOpen`)
  - Lock-free smooth weighted round-robin & least-connections **Load Balancing** with **retry, retry budgets & automatic multi-host failover** (`retries`, `retry_backoff`, `retry_on_status`, `retry_budget`)
  - **Traffic Mirroring** (`endpoints[].mirror` / Gateway API `RequestMirror`): bounded fire-and-forget shadow traffic with deterministic fractional sampling and isolated errors/timeouts
  - Sharded lock-free GCRA **Rate Limiter** (`global`, `ip`, `header`, `api_key`, `jwt_claim`) with **Trusted Proxies** (`X-Forwarded-For` CIDR validation) and fail-closed **HAProxy PROXY protocol v1/v2**
  - Stateless **JWT** (`HS*`/`RS*`/`ES*`), **JWKS auto-refresh** (`jwks_url`), **OAuth2 RFC 7662 token introspection** (`auth.introspection` with SHA-256 bounded cache, singleflight miss coalescing, and fail-closed `503` circuit breaker), per-route claim-based **authorization** (`endpoints[].authorization` for scopes/roles with nested claim paths and RFC 6750 `insufficient_scope`), claim-to-header propagation, and **API Key** auth
  - **Response Compression** (`br` / `gzip`) with `Accept-Encoding` negotiation
  - **Multi-cert SNI TLS, Dual HTTP+HTTPS Listeners & mTLS** (HTTPS + HTTP/2 ALPN via pure-Rust `rustls`, exact/wildcard/default SNI certificate selection, `server.http_listen` + automatic `https_redirect` with ACME exclusion, Gateway API `RequestRedirect`, optional/required client certificate verification with CA/CRL rotation on `SIGHUP`, per-route `auth.mtls` Subject/SAN allowlists, and verified `X-Client-Cert-Subject`/`X-Client-Cert-SAN` propagation)
  - Auto **`X-Request-Id`** correlation header & optional structured `access_log`
  - Optional in-memory **TTL Response Cache** (zero-copy `Bytes` clone, per-key singleflight stampede protection with `X-Axle-Cache: HIT | MISS | COALESCED | STALE`, and optional `cache_stale_while_revalidate` background refresh)
  - Built-in `/__health`, `/__ready`, lock-free sharded Prometheus `/__metrics` (global, per-endpoint, and per-backend latency histograms with configurable `metrics.latency_buckets`), and optional OpenTelemetry **OTLP distributed tracing** (`grpc` / `http`, W3C `traceparent` propagation, parent-based ratio sampling)
  - Opt-in Redis/Valkey **Cluster Mode** (`cluster`: exact or async-batched distributed rate limiting, shared L2 response and OAuth2 introspection caches, cross-pod circuit breaker and host health/outlier propagation, bounded timeouts with automatic local fallback)
  - Graceful shutdown with active connection draining (`SIGINT`/`SIGTERM`)

## Installation

### Prebuilt Binary (Linux & macOS)

Install the latest release (automatically detects OS/arch and verifies SHA-256 checksums):

```sh
curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sh

# Standalone opt-out flavor (smaller binary compiled without `axle kube` / K8s controller):
curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sh -s -- --no-k8s
```

Supported prebuilt targets (both full and `-standalone` flavors): `x86_64-unknown-linux-musl` (static), `aarch64-unknown-linux-musl` (static), `aarch64-apple-darwin`, and `x86_64-apple-darwin`. Container images are published to `ghcr.io/harismawan/axle:<version>` (full, with `axle kube`) and `ghcr.io/harismawan/axle:<version>-standalone` (no-k8s).

### From Source

```bash
# Default (includes Kubernetes Ingress & Gateway API controller `axle kube`)
cargo build --release

# Standalone opt-out (YAML API gateway only, excludes `src/k8s/*`)
cargo build --release --no-default-features
```

## Quick Start

### 1. Validate Configuration (`axle check`)

The sample `axle.yaml` requires `JWT_SECRET` (at least 32 bytes for HS256) and `INTERNAL_API_KEY` (non-empty) to be set in the environment:

```bash
export JWT_SECRET="change-me-to-a-32-byte-or-longer-secret-key"
export INTERNAL_API_KEY="change-me-to-an-api-key"
axle check -c axle.yaml
```

### 2. Run Gateway (`axle run`)

```bash
axle run -c axle.yaml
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

## Kubernetes Ingress & Gateway API Controller (`axle kube`)

Axle ships with an embedded, zero-external-dependency Kubernetes control plane enabled by default (`k8s` Cargo feature). Every replica watches Kubernetes resources directly, compiles them into an immutable `CompiledGateway` + SNI TLS map, and swaps them atomically via `ArcSwap` without dropping active connections. Status writes (`Ingress.status`, `Gateway.status`, `HTTPRoute.status`, `GRPCRoute.status`) are coordinated via `coordination.k8s.io/v1` `Lease` leader election.

### Supported Kubernetes Resources

| API Group | Resources | Capabilities |
| --- | --- | --- |
| `networking.k8s.io/v1` | `Ingress`, `IngressClass` | `Exact` / `Prefix` / `ImplementationSpecific` paths, `defaultBackend`, multi-host TLS `Secret` SNI termination, `axle.io/*` annotations (`timeout`, `max-body-bytes`, `backend-protocol`, `preserve-host`, `retries`, `strip-prefix`, `add-prefix`, `rate-limit-rps`, `rate-limit-burst`, `rate-limit-strategy`, `cors-allow-origins`) |
| `gateway.networking.k8s.io/v1` | `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute` | Multi-listener HTTP/HTTPS + SNI TLS, `allowedRoutes.kinds` & `namespaces`, weighted canary `backendRefs`, `Exact` / `PathPrefix` path matching, header & query-parameter matching with Gateway API precedence, `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect`, `URLRewrite`, `RequestMirror` fractional shadowing, `timeouts`, HTTP/2 `h2c`/`https` gRPC routing with trailer preservation |
| `gateway.networking.k8s.io/v1beta1` | `ReferenceGrant` | Fail-closed cross-namespace authorization for backend `Service`s (including mirror targets) and TLS `Secret`s |
| `v1` / `discovery.k8s.io/v1` / `coordination.k8s.io/v1` | `Service`, `EndpointSlice`, `Secret`, `Lease` | Direct Pod IP routing from ready `EndpointSlice` endpoints, automatic `https`/`h2c` detection (`appProtocol` / port name), in-memory PEM TLS rotation, leader-elected status publishing |

Missing Gateway API CRDs (HTTP `404`) are handled gracefully in `--mode=auto` (with periodic re-probing if CRDs are installed later).

### Quick Start (`axle kube`)

```bash
# Run locally against your current kubeconfig ($KUBECONFIG or ~/.kube/config)
axle kube \
  --mode=auto \
  --listen=0.0.0.0:8443 \
  --http-listen=0.0.0.0:8080 \
  --admin-listen=0.0.0.0:9090 \
  --https-redirect \
  --controller-name=axle.io/gateway-controller \
  --ingress-class=axle
```

Key flags (`axle kube --help` for the full list):
- `--mode <auto|ingress|gateway>`: Watch both Ingress + Gateway API (`auto`, default), only `Ingress`, or only Gateway API.
- `--listen` / `--tls` / `--http-listen` / `--https-redirect`: Serve TLS SNI on `--listen` with optional plain-HTTP listener and automatic `308` HTTP-to-HTTPS redirects (`/.well-known/acme-challenge/` excluded).
- `--controller-name` / `--ingress-class`: Match `GatewayClass.spec.controllerName` (`axle.io/gateway-controller`) and `IngressClass.metadata.name` (`axle`).
- `--namespace <NS>`: Restrict watching to a single namespace (defaults to cluster-wide).
- `--proxy-protocol` / `--trusted-proxies` / `--proxy-protocol-trusted-proxies`: Enable fail-closed HAProxy PROXY protocol v1/v2 and trusted `X-Forwarded-For` CIDRs behind cloud NLBs.
- `--default-timeout` / `--connect-timeout` / `--max-body-bytes` / `--idle-timeout` / `--write-timeout`: Configure controller-wide default upstream timeout (default `3s`), upstream TCP connect timeout (defaults to `--default-timeout`), max request body size (binary units e.g. `10m`, `50Mi`, `10g`, default `4Mi`, overridable per Ingress rule via `axle.io/max-body-bytes`), keep-alive/WebSocket idle timeout (default `60s`), and slow-reader response write timeout (default `60s`).
- `--publish-address` / `--no-leader-election` / `--lease-namespace` / `--lease-name`: Control status address publishing and `Lease` leader election.

> Need a smaller binary without the Kubernetes control plane? Use the standalone opt-out flavor (`install.sh --no-k8s`, `cargo build --release --no-default-features`, or `ghcr.io/harismawan/axle:<version>-standalone`).

## Configuration

Axle's standalone YAML mode is configured with a single file. [USAGE.md](./USAGE.md) is the complete reference: every option with its type, default, and override rules, plus full examples. [axle.yaml](./axle.yaml) is a ready-to-run config.

| Section | What it configures |
| --- | --- |
| [Root fields](./USAGE.md#3-global-config-structure-root) | Global defaults (`input_headers`, `input_query_strings`, `request_headers`, `remove_request_headers`, `response_headers`, `set_response_headers`, `remove_response_headers`), `default_backend` catch-all, `metrics`, and the overall file layout |
| [`server`](./USAGE.md#4-server) | Listeners (`listen`, `http_listen`, `admin_listen`), `https_redirect`, timeouts (`timeout`, `connect_timeout`), upstream TCP/HTTP2 keepalive, connection limits, multi-cert SNI TLS/mTLS, HAProxy `proxy_protocol`, compression, trusted proxies, cache budgets, `/__health` & `/__ready` |
| [`logging`](./USAGE.md#5-logging) / [`tracing`](./USAGE.md#51-tracing-opentelemetry) | Log level and format; OpenTelemetry OTLP tracing |
| [`cors`](./USAGE.md#6-cors) | Global CORS policy, overridable per endpoint |
| [`rate_limit`](./USAGE.md#7-rate_limit) | Lock-free GCRA rate limiter (`global`, `ip`, `header`, `api_key`, `jwt_claim`), overridable per endpoint |
| [`auth`](./USAGE.md#8-auth) | API key, JWT/JWKS, OAuth2 introspection, mTLS, overridable per endpoint |
| [`endpoints[]`](./USAGE.md#9-endpoints) | Routes (host/subdomain routing, `path_type: template\|exact\|prefix`, `match_headers`, `match_query_params`), `redirect`, traffic `mirror`, output encoding, header manipulation, caching, authorization, per-endpoint overrides |
| [`endpoints[].backends[]`](./USAGE.md#10-endpointsbackends) | Static/weighted hosts, `round_robin`/`least_connections` LB, DNS discovery, optional `url_pattern` & `strip_prefix`/`add_prefix`, HTTP/2 (`http2_only`), JSON transforms, retries (`retry_on_status`, `retry_budget`), circuit breakers, health checks |
| [`cluster`](./USAGE.md#14-cluster) | Optional Redis-backed cluster mode that shares state across replicas |

Values support `${ENV_VAR:-default}` interpolation ([details](./USAGE.md#2-environment-variable-interpolation)).

## Performance

![Throughput Comparison — Axle vs NGINX, Kong, Traefik, KrakenD & Tyk](./docs/images/benchmark-throughput.svg)

Pinned 2-core comparison (`oha -c 100`, 3 interleaved rounds, 100% HTTP 200; median **req/s** with **p99 ms** in parentheses):

| Scenario | Axle 0.1.2 | NGINX 1.31 | Kong 3.9 | Traefik 3.8 | KrakenD 2.13 | Tyk 5.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 Passthrough (2-UP LB) | 102,743 *(1.66)* | **161,247** *(0.99)* | 63,826 *(3.21)* | 47,551 *(7.94)* | 32,551 *(8.03)* | 20,160 *(14.89)* |
| Gzip Compression (~4 KiB) | **62,577** *(2.31)* | 37,716 *(3.41)* | 46,530 *(4.28)* | 33,989 *(9.33)* | *EE only* | *N/A* |
| TLS + HTTP/2 Passthrough | **74,417** *(2.19)* | 59,681 *(2.57)* | 45,422 *(5.73)* | 27,858 *(10.58)* | 21,812 *(10.31)* | 13,309 *(17.77)* |
| Per-IP / Local Rate Limit | 106,590 *(1.38)* | **169,779** *(0.90)* | 27,475 *(15.64)* | 45,671 *(8.52)* | 32,129 *(8.31)* | 18,037 *(15.52)* |
| Response Cache Hit | **267,092** *(0.63)* | 113,863 *(1.22)* | 61,629 *(5.29)* | *N/A* | *N/A* | 37,324 *(8.16)* |
| JSON Transform (single backend) | **92,274** *(1.60)* | *N/A* | *N/A* | *N/A* | 41,228 *(7.65)* | *N/A* |
| 2-Backend Parallel Fan-Out | **57,807** *(2.75)* | *N/A* | *N/A* | *N/A* | 21,035 *(11.19)* | *N/A* |
| JWT HS256 Auth + Passthrough | **94,213** *(1.57)* | *N/A* | 33,397 *(8.61)* | *N/A* | 18,733 *(12.40)* | 12,895 *(21.10)* |
| High-Route Table (500 routes) | 106,018 *(1.50)* | **174,104** *(0.86)* | 78,877 *(2.62)* | 34,730 *(9.24)* | 32,887 *(8.16)* | 16,403 *(18.42)* |
| **Memory RSS (500 routes)** | **36.5 MiB** | 43.0 MiB | 348.6 MiB | 157.1 MiB | 87.4 MiB | 127.1 MiB |

See [PERFORMANCE.md](./PERFORMANCE.md) for full methodology, CPU time per request (`µs/req`), cluster-mode overhead, and reproduction steps.

## Tests & Local Benchmark

```bash
# Run full test suite (default k8s-enabled build, including K8s controller & translator tests)
cargo test

# Verify standalone opt-out build (without k8s feature)
cargo test --no-default-features --lib --bin axle

# Run release-mode local throughput benchmark
cargo test --release --test integration_test bench_local_throughput -- --ignored --nocapture

# Run pinned CPU-time-per-request A/B harness (SCENARIOS=core|k8s|all; gateway cores 0-1, upstreams 2-3, oha 4-7)
SCENARIOS=all scripts/cpu_per_request.sh base=/path/to/axle-base cand=/path/to/axle-cand

# Run all 18 throughput/latency scenarios including Ingress, Gateway API, gRPC h2c, TLS SNI HTTP/2 & traffic mirroring
scripts/perf_test.sh

# Run pinned 6-way comparison (Axle vs NGINX, Traefik, Kong, KrakenD & Tyk)
scripts/bench_compare.sh
```

See [PERFORMANCE.md](./PERFORMANCE.md) for benchmark results, including cross-gateway comparisons and the cost of cluster mode.

## Container Image & Releasing

### Running with Docker

Pre-built multi-arch (`linux/amd64`, `linux/arm64`) distroless images are published to `ghcr.io/harismawan/axle` in two flavors and run as non-root UID `65532`:
- `ghcr.io/harismawan/axle:<version>` — full build including `axle kube` (default)
- `ghcr.io/harismawan/axle:<version>-standalone` — standalone YAML API gateway built with `ENABLE_K8S=false` (`--no-default-features`)

```bash
docker run --rm \
  -p 8080:8080 -p 9090:9090 \
  -e JWT_SECRET="change-me-to-a-32-byte-or-longer-secret-key" \
  -e INTERNAL_API_KEY="change-me-to-an-api-key" \
  -v "$(pwd)/axle.yaml:/etc/axle/axle.yaml:ro" \
  ghcr.io/harismawan/axle:latest-standalone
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

The `Release` workflow verifies the tag matches `Cargo.toml` and `CHANGELOG.md`, runs the full CI suite (both default and `--no-default-features`), builds prebuilt release binaries for both full and `-standalone` flavors (`linux/x86_64` static musl, `linux/arm64` static musl, `macos/arm64`, `macos/x86_64`) with `checksums.txt`, builds native `linux/amd64` and `linux/arm64` container images for both flavors with provenance and SBOM attestations, publishes the merged manifest lists (`X.Y.Z`, `X.Y`, `X`, `sha-<short>`, `latest` and their `-standalone` counterparts) to `ghcr.io/harismawan/axle`, signs the index digests keyless with Cosign, and creates a GitHub Release with the attached binaries and matching `CHANGELOG.md` section.

> Note: When pushing the very first release to GHCR, GitHub may create the `ghcr.io/harismawan/axle` package with **private** visibility by default. Switch it to **public** once under Package Settings on GitHub so unauthenticated pulls work.

## Deploying to Kubernetes

Axle supports two Kubernetes deployment topologies depending on whether you want dynamic Ingress/Gateway API reconciliation or a static YAML API Gateway:

### Option A: Embedded Ingress & Gateway API Controller (`deploy/k8s/controller/`)

Kustomize-ready manifests live in [deploy/k8s/controller/](./deploy/k8s/controller/) (`namespace.yaml`, `rbac.yaml`, `classes.yaml`, `deployment.yaml`, `pdb.yaml`, `kustomization.yaml`). They deploy a 2-replica active-active `axle-controller` in `axle-system` with least-privilege RBAC (`Ingress`, `IngressClass`, `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `ReferenceGrant`, `Service`, `EndpointSlice`, `Secret`, `Lease`), `PodDisruptionBudget`, `LoadBalancer` Service (`80 -> 8080`, `443 -> 8443`), and pre-registered `GatewayClass` (`axle.io/gateway-controller`) and `IngressClass` (`axle`).

```bash
# Optional: install Gateway API CRDs first if using Gateway / HTTPRoute / GRPCRoute
# kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml

# Deploy Axle controller (uses ghcr.io/harismawan/axle full image)
kubectl apply -k deploy/k8s/controller
```

Example `Gateway` + `HTTPRoute` using Axle:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: public-gw
spec:
  gatewayClassName: axle
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      hostname: "api.example.com"
      tls:
        mode: Terminate
        certificateRefs:
          - name: api-tls-secret
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: orders-route
spec:
  parentRefs:
    - name: public-gw
  hostnames: ["api.example.com"]
  rules:
    - matches:
        - path: { type: PathPrefix, value: /v1/orders }
          headers: [{ name: x-canary, value: "true" }]
      backendRefs:
        - name: orders-canary
          port: 8080
          weight: 20
        - name: orders-stable
          port: 8080
          weight: 80
```

Or attach standard Kubernetes `Ingress` resources with `spec.ingressClassName: axle`.

### Option B: Standalone YAML API Gateway (`deploy/k8s/`)

Production-ready manifests for static `axle.yaml` deployments (compatible with the smaller `-standalone` image) live in [deploy/k8s/](./deploy/k8s/) (`deployment.yaml`, `configmap.yaml`, `service.yaml`, `hpa.yaml`, `pdb.yaml`, `networkpolicy.yaml`, `kustomization.yaml`, plus `secret.example.yaml`).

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
- **Admin isolation**: `server.admin_listen: 0.0.0.0:9090` serves `/__health` (startup/liveness probes), `/__ready` (readiness probe returning `503` when draining or awaiting DNS discovery), and `/__metrics` (Prometheus scrape annotations). The public `Service` exposes only port `80 -> 8080`, and `NetworkPolicy` restricts port `9090` to the `monitoring` namespace.
- **Hardened runtime**: non-root UID `65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, topology spread across hosts and zones, HPA (2-10 replicas at 70% CPU), and PDB (`minAvailable: 1`).
- **Config updates**: Editing `axle-config` does not automatically reload running pods. Prefer a Kustomize overlay using `configMapGenerator` (hashed ConfigMap name triggers automatic zero-downtime rolling updates), or run `kubectl rollout restart deployment/axle`.

See [USAGE.md Section 13](./USAGE.md#13-deploying-to-kubernetes) for detailed resource rationale, probe tuning, and Kustomize overlay guidance.

## License

Axle is licensed under the [MIT License](./LICENSE).
