# Performance

Benchmark results for Axle, including the cost of the optional [cluster mode](./USAGE.md#14-cluster). Numbers come from one developer machine and are meant for relative comparison (mode vs mode, revision vs revision), not as absolute capacity figures for your hardware.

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

Requirements: `oha`, `python3`, and `taskset` (for the pinned harness). For cluster modes you also need a reachable Redis, for example:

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
