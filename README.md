# Axle

[![CI](https://github.com/harismawan/axle/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/harismawan/axle/actions/workflows/ci.yml)
[![Release](https://github.com/harismawan/axle/actions/workflows/release.yml/badge.svg)](https://github.com/harismawan/axle/actions/workflows/release.yml)
[![GitHub release](https://img.shields.io/github/v/release/harismawan/axle?sort=semver)](https://github.com/harismawan/axle/releases)
[![Container image](https://img.shields.io/badge/ghcr.io-harismawan%2Faxle-blue?logo=docker)](https://github.com/harismawan/axle/pkgs/container/axle)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

High-performance, stateless reverse proxy, API gateway, static/SPA server, and L4 TCP/UDP proxy in Rust — with HTTP/1.1, HTTP/2, HTTP/3 (QUIC), post-quantum TLS 1.3 (`aws-lc-rs`), an embedded Kubernetes Ingress & Gateway API controller (`axle kube`), and a drop-in Pangolin DMZ Traefik replacement (`axle pangolin`).

## Architecture

![Axle Architecture](./docs/images/architecture.svg)

Axle compiles declarative YAML (`axle.yaml`), live Kubernetes resources (`axle kube`), or Pangolin/Traefik configs (`axle pangolin`) into an immutable routing, middleware, and SNI TLS/QUIC snapshot swapped atomically via `ArcSwap` on a thread-per-core `SO_REUSEPORT` data plane.

## Performance

![Throughput Comparison — Axle vs NGINX, Kong, Traefik, KrakenD & Tyk](./docs/images/benchmark-throughput.svg)

Full 6-way benchmark tables (throughput, p99 latency, CPU/req, RSS, cluster overhead) and reproduction steps: [PERFORMANCE.md](./PERFORMANCE.md).

## Design Principles

- **Lock-free, pre-compiled hot path** — Routes, templates, filters, auth validators, TLS SNI maps, and circuit breakers compile into immutable structures swapped via `ArcSwap`.
- **Zero-copy streaming by default (`no-op`)** — Streams HTTP/1.1, HTTP/2 (gRPC trailers, RFC 8441 WebSocket), HTTP/3, SSE, static/SPA files, and L4 TCP/UDP without buffering.
- **Built-in BFF aggregation (`json`)** — Concurrent multi-backend fan-out with nested `allow`/`deny`/`mapping`, graceful `on_error: ignore`, and static `fallback`.
- **Stateless first, cluster optional** — Single binary with `SIGHUP` hot-reload; opt-in Redis/Valkey cluster mode adds zero overhead when disabled.
- **Secure by default** — Pure-Rust `rustls` + `aws-lc-rs` TLS 1.3/mTLS, fail-closed PROXY protocol/auth/SNI/regex guards, and non-root distroless images.
- **Modular control planes** — Default builds include `k8s` + `pangolin`; opt out with `--standalone` / `--no-default-features` for a minimal YAML/static/L4 gateway.

## Installation

```sh
# Full binary (YAML gateway + axle kube + axle pangolin; SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sh

# Standalone flavor (omits both k8s and pangolin control planes)
curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sh -s -- --standalone
```

Prebuilt targets: `linux/x86_64` & `linux/arm64` (static musl), `macos/arm64`, `macos/x86_64`. Multi-arch distroless images: `ghcr.io/harismawan/axle:<version>` (full) and `<version>-standalone`.

From source (Rust MSRV `1.100`):

```bash
cargo build --release                      # Full (default = ["k8s", "pangolin"])
cargo build --release --no-default-features # Standalone YAML/Static/L4 only
```

## Quick Start

```bash
export JWT_SECRET="change-me-to-a-32-byte-or-longer-secret-key"
export INTERNAL_API_KEY="change-me-to-an-api-key"

axle check -c axle.yaml   # Validate config
axle run -c axle.yaml     # Start gateway (send SIGHUP for zero-downtime reload)
```

Or run with Docker:

```bash
docker run --rm -p 8080:8080 -p 9090:9090 \
  -e JWT_SECRET="change-me-to-a-32-byte-or-longer-secret-key" \
  -e INTERNAL_API_KEY="change-me-to-an-api-key" \
  -v "$(pwd)/axle.yaml:/etc/axle/axle.yaml:ro" \
  ghcr.io/harismawan/axle:latest-standalone
```

## Documentation

| Guide | Covers |
| --- | --- |
| [USAGE.md](./USAGE.md) & [axle.yaml](./axle.yaml) | Complete YAML reference: routing, BFF transforms, static/SPA serving, L4 TCP/UDP, HTTP/3, TLS/mTLS, auth, GCRA rate limiting, retries, circuit breakers, Redis cluster mode, Prometheus & OpenTelemetry |
| [schema/axle.schema.json](./schema/axle.schema.json) | JSON Schema for `axle.yaml` (types, defaults, enums, field docs) for editors and config tooling |
| [deploy/k8s/README.md](./deploy/k8s/README.md) | Embedded Kubernetes `Ingress` & Gateway API controller (`axle kube`), CLI flags, Kustomize manifests, and standalone K8s deployment |
| [deploy/pangolin/README.md](./deploy/pangolin/README.md) | Drop-in Traefik replacement for Pangolin DMZ (`axle pangolin`): Badger SSO, CrowdSec WAF, GeoBlock, ACME v2, L4 TCP/UDP, Traefik REST API, and Docker Compose migration |
| [PERFORMANCE.md](./PERFORMANCE.md) | 6-way gateway benchmarks, cluster overhead analysis, and pinned reproduction scripts |
| [docs/RELEASING.md](./docs/RELEASING.md) | Distroless image flavors, Cosign verification, and release tagging workflow |
| [CHANGELOG.md](./CHANGELOG.md) | Release history and unreleased changes |

## Tests & Local Benchmarks

```bash
cargo test                                         # Full suite (k8s + pangolin)
cargo test --no-default-features --lib --bin axle  # Standalone build verification
scripts/perf_test.sh                               # All 31 pure-Rust scenarios (0-30)
scripts/bench_compare.sh                           # Pinned 6-way gateway comparison
SCENARIOS=all scripts/cpu_per_request.sh base=/path/to/base cand=/path/to/cand
```

## License

Axle is licensed under the [MIT License](./LICENSE).
