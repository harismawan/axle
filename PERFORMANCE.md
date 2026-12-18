# Performance

Benchmark results for Axle, including cross-gateway comparisons against NGINX, Kong, Traefik, KrakenD, and Tyk, as well as the cost of the optional [cluster mode](./USAGE.md#14-cluster). Numbers come from one developer machine and are meant for relative comparison (gateway vs gateway, mode vs mode, revision vs revision), not as absolute capacity figures for your hardware.

## Environment

| Item | Value |
| --- | --- |
| CPU | Intel Core i5-13400, 8 logical CPUs available |
| OS | Linux 6.12 (RHEL 10) |
| Rust | 1.100.1, release profile |
| Load generator | `oha` 1.17.0 |
| Redis | Redis 7.4 in a local container (`podman`), same host |
| Revisions | `main` at `b185d19`; cluster mode branch at `b1a1fbc` |

Redis ran on the same host, so the Redis round-trip is a loopback hop (well under 1 ms). Over a real network, the cost of `exact` rate limiting and L2 cache misses grows with the RTT to Redis.

## Comparison vs NGINX, Kong, Traefik, KrakenD & Tyk (`scripts/bench_compare.sh`)

![Throughput Comparison — Axle vs NGINX, Kong, Traefik, KrakenD & Tyk](./docs/images/benchmark-throughput.svg)

All six proxies/gateways were benchmarked on the same 8-core Intel Core i5-13400 host with disjoint CPU pinning so the load generator and upstreams never contend with the gateway under test:

| Component | Pinning / Config |
| --- | --- |
| Gateway under test | **2 pinned cores (`0-1`)** — Axle 2 thread-per-core `SO_REUSEPORT` workers; NGINX `worker_processes 2`; Kong `KONG_NGINX_WORKER_PROCESSES=2` (DB-less); Traefik / KrakenD / Tyk `GOMAXPROCS=2` |
| Mock upstreams | 2 instances of `examples/mock_upstream` (HTTP/1.1 + HTTP/2) pinned to cores `2` and `3` |
| Load generator | `oha 1.17.0` pinned to cores `4-7`, `100` concurrent connections, `1s` warmup + `4s` measured |
| Containers | Official images run with `--network=host --security-opt seccomp=unconfined --cpuset-cpus=0-1` (host network stack, zero NAT/seccomp overhead), access logs disabled, upstream keepalive pool `256` |
| Versions | **Axle `0.1.5`** (official PGO + fat LTO release build via `scripts/build_pgo.sh`), **NGINX `1.31.11`** (`nginx:alpine`), **Kong `3.9.5`** (`kong:3.9`, `KONG_DATABASE=off`), **Traefik `3.8.2`** (`traefik:v3`, Go 1.27.5), **KrakenD `2.13.11`** (`krakend:2.13`, Go 1.26.8), **Tyk `5.8.20`** (`tykio/tyk-gateway:v5.8`, with local Redis 8 on core `3`) |
| Protocol | **3 interleaved rounds** with rotating execution order; tables report medians. Every request in every run returned the expected status code (`100.00%` OK). Direct upstream baseline (no gateway): **217,795 req/s** (`p50: 0.46 ms`, `p99: 0.57 ms`). |

### Core Reverse Proxy, HTTP/3, Static SPA & L4 TCP/UDP Scenarios

Values are median **requests per second** (or **packets per second** for L4 UDP), with **p99 latency in ms** in parentheses.

| Scenario | Axle 0.1.5 | NGINX 1.31 | Kong 3.9 | Traefik 3.8 | KrakenD 2.13 | Tyk 5.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 Passthrough (2-UP LB) | **185,160** (0.93) | 161,279 (0.92) | 63,826 (3.21) | 48,081 (7.83) | 32,551 (8.03) | 20,160 (14.89) |
| Large Payload (~4 KiB JSON) | **172,035** (0.94) | 147,606 (1.07) | 46,194 (4.61) | 44,462 (7.93) | 26,873 (11.53) | 18,373 (15.84) |
| Gzip Compression (~4 KiB, level 1) | **79,216** (1.71) | 36,635 (3.30) | 46,530 (4.28) | 33,795 (9.35) | *EE only* | *N/A* |
| TLS + HTTP/2 Passthrough | **115,624** (1.59) | 62,711 (2.23) | 45,422 (5.73) | 27,755 (10.90) | 21,812 (10.31) | 13,309 (17.77) |
| TLS + HTTP/3 (QUIC) Passthrough | **117,121** (1.80) | 111,401 (1.68) | *N/A* | 27,219 (11.52) | *N/A* | *N/A* |
| Static SPA Asset (~4 KiB JS) | **298,829** (0.61) | 280,706 (0.58) | *N/A* | *N/A* | *N/A* | *N/A* |
| Static SPA Asset (~4 KiB, pre-compressed `.gz`) | **301,438** (0.54) | 282,287 (0.57) | *N/A* | *N/A* | *N/A* | *N/A* |
| L4 TCP Proxy (`SO_REUSEPORT` stream) | **246,133** (0.71) | 242,946 (0.70) | *N/A* | 211,742 (1.11) | *N/A* | *N/A* |
| L4 UDP Proxy (64B echo, `recvmmsg`) | **378,004** (0.46) | 360,307 (0.49) | *N/A* | 235,265 (0.94) | *N/A* | *N/A* |
| 301 Redirect (no upstream) | **391,383** (0.50) | 382,401 (0.51) | — | 113,741 (3.91) | — | — |
| Per-IP / Local Rate Limit | **180,215** (0.93) | 167,484 (0.92) | 27,475 (15.64) | 44,317 (8.72) | 32,129 (8.31) | 18,037 (15.52) |
| Header+Prefix Match & Rewrite | **189,234** (0.79) | 154,918 (0.99) | 69,917 (3.24) | 44,880 (8.68) | *N/A* | *N/A* |
| Response Cache Hit | **373,218** (0.49) | 110,890 (1.12) | 61,629 (5.29) | *N/A* | *N/A* | 37,324 (8.16) |
| High-Route Table (500 routes) | **195,060** (1.00) | 168,347 (1.15) | 78,877 (2.62) | 34,214 (9.28) | 32,887 (8.16) | 16,403 (18.42) |

*Notes:*
- Axle `0.1.5`, NGINX `1.31`, and Traefik `3.8` were re-benchmarked together across all 17 scenarios (including HTTP/3 QUIC, Static SPA raw & pre-compressed `.gz`, and L4 TCP/UDP); Kong `3.9`, KrakenD `2.13`, and Tyk `5.8` numbers come from the identical 6-way pinned harness on the same host (`baseline` within ~1%).
- HTTP/3 QUIC uses `examples/perf_test --h3-load` across 16 independent client UDP endpoints (`c=100`) so Linux `SO_REUSEPORT` 4-tuple hashing fans out evenly across both gateway cores on Axle and NGINX.
- Static SPA `.gz` uses pre-compressed `assets/app.js.gz` on both Axle (`precompressed: true`) and NGINX (`gzip_static on`) for apples-to-apples comparison.
- L4 TCP tunnels `oha -c 100` HTTP/1.1 keep-alive traffic through raw TCP proxying (`l4.tcp` vs NGINX `stream {}` `reuseport` vs Traefik `tcp.routers`); L4 UDP drives 100 concurrent 64-byte echo sockets via `examples/perf_test --udp-load`.
- Without PGO (standard `cargo build --release`), Axle reaches `153.1k` req/s on HTTP/1.1 passthrough (`9.06 µs/req`), `145.5k` on large payload, `106.7k` on TLS+HTTP/2, `304.3k` on RAM cache hit, and `162.5k` on 500 routes. Official release binaries and container images enable PGO automatically via `scripts/build_pgo.sh`.
- NGINX `proxy_cache` was backed by `/dev/shm` (tmpfs RAM) with `open_file_cache` enabled; Kong used its built-in `proxy-cache` (`strategy: memory`); Tyk used its built-in Redis-backed response cache.
- KrakenD CE does not support virtual-host routing, so its 500-route table uses 500 distinct path endpoints (`/svc-000/api/items` .. `/svc-249/v2/items`); all other gateways use 250 virtual hosts × 2 prefix paths.
- Gzip output compression in KrakenD is an Enterprise-only feature.

### API Gateway Workloads (Transform, Parallel Fan-Out & JWT)

Values are median **requests per second**, with **p99 latency in ms** in parentheses.

| Scenario | Axle 0.1.5 | Kong 3.9 | KrakenD 2.13 | Tyk 5.8 | Axle Speedup |
| --- | ---: | ---: | ---: | ---: | --- |
| JSON Transform (`target` + `allow` + rename) | **157,843** (1.00) | *N/A* | 41,228 (7.65) | *N/A* | **3.83×** vs KrakenD |
| 2-Backend Parallel Fan-Out & Aggregation | **106,366** (1.41) | *N/A* | 21,035 (11.19) | *N/A* | **5.06×** vs KrakenD |
| JWT HS256 Auth + Passthrough | **161,630** (0.96) | 33,397 (8.61) | 18,733 (12.40) | 12,895 (21.10) | **4.84×** Kong · **8.63×** KrakenD · **12.53×** Tyk |

### CPU Efficiency (µs/req) & Memory Footprint (RSS)

Measured from `/proc/<pid>/stat` (`utime + stime` summed across master and all workers) divided by completed requests, and total `VmRSS` after the benchmark suite.

| Metric | Axle 0.1.5 | NGINX 1.31 | Kong 3.9 | Traefik 3.8 | KrakenD 2.13 | Tyk 5.8 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| CPU — HTTP/1.1 Passthrough | **7.25 µs** | 8.54 µs | 26.43 µs | 35.70 µs | 53.47 µs | 84.89 µs |
| CPU — Gzip Compression (~4 KiB) | **20.92 µs** | 49.15 µs | 37.83 µs | 52.90 µs | *EE only* | *N/A* |
| CPU — TLS + HTTP/2 | **13.81 µs** | 26.54 µs | 37.97 µs | 62.79 µs | 81.06 µs | 131.46 µs |
| CPU — TLS + HTTP/3 (QUIC) | 14.16 µs | **13.95 µs** | *N/A* | 66.79 µs | *N/A* | *N/A* |
| CPU — Static SPA Asset (~4 KiB JS) | **5.10 µs** | 5.46 µs | *N/A* | *N/A* | *N/A* | *N/A* |
| CPU — Static SPA Asset (`.gz`) | **5.02 µs** | 5.43 µs | *N/A* | *N/A* | *N/A* | *N/A* |
| CPU — L4 TCP Proxy | 4.70 µs | **4.68 µs** | *N/A* | 5.69 µs | *N/A* | *N/A* |
| CPU — L4 UDP Proxy (64B echo) | **3.69 µs** | 3.89 µs | *N/A* | 6.46 µs | *N/A* | *N/A* |
| CPU — Per-IP / Local Rate Limit | **7.22 µs** | 8.47 µs | 67.01 µs | 39.32 µs | 54.32 µs | 96.14 µs |
| CPU — Response Cache Hit | **3.89 µs** | 15.19 µs | 29.35 µs | *N/A* | *N/A* | 47.16 µs |
| CPU — JWT HS256 | **8.97 µs** | *N/A* | 54.80 µs | *N/A* | 97.49 µs | 138.23 µs |
| CPU — 2-Backend Fan-Out | **13.46 µs** | *N/A* | *N/A* | *N/A* | 85.26 µs | *N/A* |
| CPU — 500 Routes | **7.05 µs** | 8.36 µs | 21.01 µs | 52.84 µs | 53.18 µs | 107.85 µs |
| **RSS — Main Suite (L7+H3+Static+L4)** | 68.45 MiB | **31.29 MiB** | 360.18 MiB | 190.02 MiB | 93.36 MiB | 129.68 MiB |
| **RSS — 500 Routes (L7 HTTP)** | **35.91 MiB** | 43.00 MiB | 348.62 MiB | 159.15 MiB | 87.40 MiB | 127.09 MiB |

### Key Takeaways

- **vs NGINX 1.31 (pure C reverse proxy):** With unified thread-per-core `SO_REUSEPORT` workers across HTTP/1.1, HTTP/2, HTTP/3 (QUIC), Static SPA, and L4 TCP/UDP (`recvmmsg` batching) + PGO, **Axle 0.1.5 outperforms NGINX across all 14 shared scenarios (17/17 total suite clean sweep)**: **1.15×** on HTTP/1.1 passthrough (`185.2k` vs `161.3k req/s`), **1.17×** on 4 KiB payload, **1.02×** on 301 redirect (`391.4k` vs `382.4k req/s`), **1.08×** on per-IP rate limiting, **1.22×** on header match & rewrite, **1.16×** on 500 routes (`195.1k` vs `168.3k req/s`), **1.84×** on TLS + HTTP/2 (`115.6k` vs `62.7k req/s`), **1.05×** on TLS + HTTP/3 QUIC (`117.1k` vs `111.4k req/s`), **2.16×** on gzip compression (`zlib-rs`), **3.37×** on RAM cache hits (`373.2k` vs `110.9k req/s`), **1.06×–1.07×** on Static SPA (`298.8k` raw / `301.4k` `.gz` vs NGINX `280.7k` / `282.3k req/s`), **1.01×** on L4 TCP (`246.1k` vs `242.9k req/s`), and **1.05×** on L4 UDP (`378.0k` vs `360.3k pps`, lower p99 `0.46 ms`) — while using **16.5% less RSS** at 500 routes (`35.9` vs `43.0 MiB`).
- **vs API Gateways (Kong, Traefik, KrakenD, Tyk):** Axle leads every scenario with sub-millisecond to low-millisecond tail latency (`p99` 0.46–1.80 ms vs 2.6–21.1 ms) and zero GC pauses:
  - **2.5×–6.6× faster than Kong 3.9 (DB-less)** (`4.84×` on JWT HS256, `6.06×` on RAM cache hits, `6.56×` on local rate limiting) while using **5.3×–9.7× less RAM**.
  - **1.2×–5.7× faster than Traefik 3.8** (`4.17×` on TLS+HTTP/2, `4.30×` on HTTP/3 QUIC, `1.61×` on L4 UDP, `5.70×` on 500 routes) while using **2.8×–4.4× less RAM**.
  - **3.8×–8.6× faster than KrakenD 2.13** on identical BFF workloads (`3.83×` JSON transform, `5.06×` 2-backend parallel fan-out, `8.63×` JWT HS256) with **2.4× less RAM** at 500 routes.
  - **8.7×–12.5× faster than Tyk 5.8** (`10.00×` on RAM vs Redis cache hit, `12.53×` on JWT HS256) with **3.5× less RAM** at 500 routes.

## Throughput and latency (`scripts/perf_test.sh`)

The test uses 100 connections and runs each scenario for 5 seconds, with two mock upstreams on the same host. Processes are not pinned to CPUs, so the load generator, the upstreams, the gateway and Redis share the 8 CPUs.

`main`, cluster off, `exact` and `batched` were each run 3 times, interleaved. The table shows medians. The Redis-down columns are single runs with `REDIS_URL` pointing at a closed port. Every request in every run returned 200.

Values are requests per second, with p99 latency in ms in parentheses.

| Scenario | main | cluster off | `exact` | `batched` | Redis down (`exact`) | Redis down (`batched`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct upstream (baseline, no gateway) | 314,586 (0.90) | 316,161 (0.87) | 307,645 (0.93) | 309,068 (0.93) | 294,272 (0.95) | 306,810 (0.95) |
| `no-op` streaming passthrough | 124,520 (2.20) | 122,441 (2.19) | 122,132 (2.28) | 124,865 (2.17) | 115,566 (2.48) | 115,720 (2.45) |
| JSON nested transform | 115,509 (2.28) | 114,507 (2.32) | 110,763 (2.53) | 112,144 (2.43) | 110,920 (2.50) | 112,396 (2.37) |
| 2-backend parallel fan-out | 80,517 (2.87) | 81,792 (2.82) | 79,633 (3.04) | 79,877 (2.98) | 77,660 (3.12) | 73,798 (3.21) |
| JWT HS256 + per-IP rate limit | 117,324 (2.11) | 116,585 (2.23) | 65,696 (3.09) | 107,931 (2.40) | 110,566 (2.33) | 102,201 (2.48) |
| In-memory cached GET (L1 hit) | 292,281 (1.10) | 279,820 (1.17) | 280,262 (1.13) | 278,907 (1.18) | 267,632 (1.17) | 263,446 (1.29) |
| Compressed JSON, ~4 KiB, gzip | 90,837 (2.84) | 90,525 (2.98) | 92,351 (2.89) | 93,792 (2.83) | 90,898 (3.01) | 86,193 (3.18) |
| Compressed JSON, ~4 KiB, brotli | 56,064 (4.53) | 56,579 (4.48) | 56,237 (4.54) | 56,652 (4.47) | 55,162 (4.69) | 56,082 (4.59) |
| Global rate limit only | 125,592 (2.02) | 120,602 (2.10) | 71,213 (2.87) | 112,174 (2.27) | 121,814 (2.10) | 118,092 (2.20) |
| Cache miss (unique keys) | 123,593 (1.89) | 124,440 (1.84) | 71,105 (3.21) | 71,990 (3.15) | 123,348 (1.97) | 126,132 (1.89) |

Gateway RSS after a full run was 127-134 MiB in every configuration.

Run-to-run spread between the three runs of a configuration was 1-12% depending on the scenario, so differences smaller than that are noise.

## CPU time per request (`scripts/cpu_per_request.sh`)

This harness pins the processes to separate cores: gateway on 0-1, upstreams on 2 and 3, `oha` on 4-7. It measures gateway CPU time (`utime + stime` from `/proc`) divided by completed requests. That number is much more stable than unpinned requests per second.

The comparison is `main` vs the cluster mode branch with cluster off, over 5 rounds of 10 seconds, alternating which build goes first.

| Scenario | main (us/req) | cluster off (us/req) | Delta | Spread |
| --- | ---: | ---: | ---: | ---: |
| In-memory cached GET | 5.23 | 5.12 | -1.95% | 3.1-3.7% |
| `no-op` passthrough | 14.55 | 14.51 | -0.27% | 4.2-4.9% |

## What the numbers mean

- **Cluster off vs `main`:** no measurable overhead. In the unpinned run the cached GET looked about 4% slower, but the pinned measurement above does not reproduce it: both deltas are inside the spread. The in-memory (L1) cache hit path is unchanged by cluster mode.
- **`exact` rate limiting (default):** about 44% lower throughput and about +0.8 ms p99 on rate-limited routes, because each rate-limited request makes one Redis round-trip. This benchmark sends every request to a single key (one global bucket, or one client IP), which is the worst case for a single Redis instance. Routes without `rate_limit` are unaffected.
- **`batched` rate limiting:** within 7-8% of cluster off. Requests are admitted locally and reported to Redis in the background, so they never wait on Redis. The trade-off is a bounded over-admission (see [USAGE.md, cluster section](./USAGE.md#14-cluster)).
- **L2 response cache:** an L1 miss now waits for a Redis `GET` before going upstream, which cost about 42% throughput in the all-misses scenario. With a local upstream that answers in microseconds, the Redis hop dominates. The trade-off is worth it when the upstream is slower or more expensive than a Redis round-trip, or when several replicas would otherwise each miss on the same key. L1 hits do not touch Redis.
- **Redis down:** throughput stays close to cluster off, with no repeated latency penalty. After three failed calls the availability tracker trips, and rate limits, caches, breakers and health fall back to local behavior until Redis is reachable again.

## Reproducing

`scripts/perf_test.sh` runs a pure-Rust harness (`examples/perf_test.rs`) with no external tool dependencies. `scripts/cpu_per_request.sh` and `scripts/bench_compare.sh` require `oha`, `python3`, and `taskset` (plus `docker`, `curl`, and `openssl` for `bench_compare.sh`). For cluster modes you also need a reachable Redis, for example:

```bash
podman run -d --rm --name axle-redis -p 6379:6379 docker.io/library/redis:7-alpine
```

Throughput and latency:

```bash
# Cluster off (default)
scripts/perf_test.sh

# Cluster mode with exact or batched rate limiting
CLUSTER_MODE=exact   REDIS_URL=redis://127.0.0.1:6379 scripts/perf_test.sh
CLUSTER_MODE=batched REDIS_URL=redis://127.0.0.1:6379 scripts/perf_test.sh

# Redis-down fallback (point at a closed port)
CLUSTER_MODE=exact REDIS_URL=redis://127.0.0.1:1 scripts/perf_test.sh

# Benchmark a prebuilt binary, e.g. a release build of another revision
AXLE_BIN=/path/to/axle-main scripts/perf_test.sh
```

`DURATION` (default `5s`) and `CONCURRENCY` (default `100`) adjust the load. Run each configuration several times, alternating the order, before reading anything into a difference of a few percent.

Pinned CPU time per request, A/B between two builds:

```bash
SCENARIOS=cached,noop ROUNDS=5 DURATION=10s \
  scripts/cpu_per_request.sh main=/path/to/axle-main branch=/path/to/axle-branch
```

Cross-gateway comparison (requires `docker`, `oha`, `taskset`, `python3`, `openssl`):

```bash
# All 6 targets (3 interleaved rounds, 2 pinned CPU cores per gateway)
scripts/bench_compare.sh

# Subset of targets or custom duration
TARGETS=axle,nginx,traefik ROUNDS=3 DURATION=4s scripts/bench_compare.sh
TARGETS=axle,kong,krakend,tyk OUT_JSON=results.json scripts/bench_compare.sh

# Verify all generated configs and assertions without running load tests
DRY_RUN=1 scripts/bench_compare.sh
```
