# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Opt-in Redis/Valkey-backed cluster mode (`cluster` config block, disabled by default with zero hot-path overhead): distributed GCRA rate limiting (`exact` default via atomic Redis Lua script and opt-in `batched` mode with async pipelined settling, overridable via `rate_limit.cluster_mode` on global or per-endpoint rules), shared L2 response cache (versioned binary codec keyed by endpoint fingerprint and Axle version, `max_entry_bytes` cap) and L2 OAuth2 token introspection cache (SHA-256 token hash keys, never storing raw bearer tokens), cross-pod circuit breaker `OPEN`/`CLOSE` and host health/outlier ejection propagation with `max_remote_ejection_percent` blast-radius cap, per-command timeouts with availability-tracker backoff and automatic local fallback, `SIGHUP` handle carryover, pure-Rust `rustls` TLS (`rediss://`), and cluster Prometheus metrics (`axle_cluster_*`, `axle_cache_l2_hits_total`).
- Cache stampede protection: per-cache singleflight request coalescing for cacheable `GET`/`HEAD` misses (`X-Axle-Cache: COALESCED`, `axle_cache_coalesced_total` metric, bounded distinct in-flight keys, uncoalesced fallback for non-cacheable leader responses, automatic leader-disconnect/timeout takeover) and optional stale-while-revalidate (`server.cache_stale_while_revalidate` / `endpoints[].cache_stale_while_revalidate`, `X-Axle-Cache: STALE`, `axle_cache_requests_total{result="stale"}`, single background refresh cancelled on `GatewayState` drop).
- OAuth2 RFC 7662 token introspection (`auth.introspection`, mutually exclusive with `auth.jwt` on the same block) supporting `basic`/`post` client authentication, SHA-256 keyed bounded caching bounded by token `exp`, negative caching, singleflight concurrent miss coalescing, circuit breaker + timeout fail-closed (`503`) protection, SIGHUP cache carryover, and seamless integration with `propagate_claims` and `endpoints[].authorization`.
- Per-route claim-based authorization (`endpoints[].authorization`: `scopes_all`, `scopes_any`, `roles_all`, `roles_any`, dot-path `roles_claim`, `scope_claim` with automatic `scp` fallback) working seamlessly with inherited global `auth`, returning `403 Forbidden` (with RFC 6750 `WWW-Authenticate: Bearer error="insufficient_scope"` on scope failures) while keeping lazy zero-alloc JWT decoding when unused.
- Listener-side mTLS client certificate verification (`server.tls.client_auth` with `mode: none|optional|required`, `ca_file`, optional `crl_file`, and zero-downtime CA/CRL rotation on `SIGHUP`), per-route `auth.mtls` (`required`, `allowed_subjects`, `allowed_sans` returning `403`), and verified `X-Client-Cert-Subject` / `X-Client-Cert-SAN` propagation upstream while always stripping client-supplied copies.
- OpenTelemetry distributed tracing (`tracing` config block) via `tracing-opentelemetry` + `opentelemetry-otlp` (`grpc` and `http/protobuf` with pure-Rust `ring` TLS), emitting server spans (method, route template, status, post-`trusted_proxies` client IP, request ID) and per-backend attempt child spans (host, retry attempt, outcome), W3C `traceparent`/`tracestate` propagation gated by `tracing.trust_incoming_trace` (default `false`), parent-based ratio sampling, batch export with flush on graceful shutdown, and zero hot-path overhead when disabled.
- Per-endpoint (`axle_endpoint_request_duration_seconds`) and per-endpoint+backend (`axle_backend_request_duration_seconds`) lock-free sharded Prometheus latency histograms with configurable `metrics.latency_buckets`, preserving all existing metric names for dashboard compatibility.
- Selective state preservation on `SIGHUP` reload: unchanged rate limiters, circuit breakers, JWKS caches, host health/outlier pools (and their background tasks), response caches (with exact global cache budget release on drop), and upstream HTTP/TLS connection pools are carried over across reload while only changed components are reset and logged.
- Dedicated operational listener (`server.admin_listen`) isolating `/__health` and `/__metrics` from the public port, with startup listener capture so SIGHUP reloads never orphan operational probes (PR #2).
- Hard memory bounds for per-IP rate limiting (`100,000` bucket cap, IPv6 `/64` prefix grouping, lock-free shared overflow bucket with configurable `rate_limit.overflow_multiplier` and 10s rate-limited saturation warning) and response caching (`server.cache_max_bytes`, `server.cache_total_max_bytes`) (PR #2, PR #4).
- True request-body streaming in `output_encoding: no-op` with incremental `max_body_bytes` enforcement and gRPC bidi/client streaming over `h2c` (`backends[].http2_only`, `TE: trailers` forwarding) (PR #3).
- Per-backend upstream TLS/mTLS (`backends[].tls`), `Host` header overrides (`host_header` / `preserve_host`), active background HTTP health checks (`backends[].health_check`), passive outlier detection (`backends[].outlier_detection`), and background DNS A/AAAA host discovery (`backends[].discovery`) (PR #3).
- Slow-reader protection via `server.write_timeout`: hard-closes stalled HTTP/1.1 readers and resets individual stalled HTTP/2 streams (`RST_STREAM(CANCEL)`) while leaving quiet `Poll::Pending` streams (e.g., SSE) and healthy sibling streams untouched (PR #4).
- Zero-downtime TLS certificate rotation on `SIGHUP` with warnings for restart-only `server.*` fields, plus JWKS failure cooldown, stale-key fallback, and unknown-`kid` refresh (PR #2).
- Pinned CPU-time-per-request A/B benchmark harness (`scripts/cpu_per_request.sh`) (PR #5).
- GitHub Actions CI, `cargo-deny` / RustSec checks, digest-pinned distroless container image, multi-arch Cosign-signed GHCR release workflow, and production Kubernetes manifests (`deploy/k8s/`).

### Changed
- Translated `USAGE.md` completely to English, added dedicated sub-tables for nested backend config blocks, and synced `README.md` with current behavior (PR #3).
- Updated `serde_json` to `1.0.157` (resolving RUSTSEC-2026-0649 and RUSTSEC-2026-0650) and constrained `hyper` to `~1.13` to guard HTTP/2 stream executor pairing (PR #4).

### Fixed
- Hardened proxy security: stripped client-spoofable forwarding and JWT claim headers, added cache isolation and `Set-Cookie`/`Cache-Control` response rules, rejected path traversal and semicolon/query injection in route params, and enforced connection/header/idle/TLS timeouts and `server.max_connections` (PR #1).
- Fixed circuit breaker bugs: client disconnects and aborted uploads no longer trip breakers or outlier detection; packed state, generation, and timestamp/error count into one `AtomicU64` so half-open transitions admit strictly one probe and stale outcomes cannot close an open breaker or restart its timer (PR #1, PR #3, PR #4).
- Fixed HTTP semantics (`HEAD` fallback to `GET` preserving upstream `Content-Length`, `Vary: Accept-Encoding`, `Connection`-nominated hop-by-hop stripping, and `in_flight` metric recovery on disconnect) (PR #2, PR #3).

### Performance
- Replaced global rate limiter `Mutex` with a cache-aligned lock-free atomic GCRA bucket (PR #4).
- Offloaded large response compression (`>= 64 KiB`) to `spawn_blocking`, switched request-path state loads to `ArcSwap::load` guards, and short-circuited fatal fan-out errors (PR #2, PR #3).
- Reduced request-path CPU overhead by using stack-allocated `tokio::select!` for 2-backend fan-out, eliding redundant inner timers when bounded by `endpoint_deadline`, pre-formatting connection peer IP headers, avoiding static JWT `DecodingKey` clones, pre-reserving upstream `HeaderMap` capacity, and dropping dead clock reads (PR #5).
