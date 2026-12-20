# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **High-impact proxy & static file capabilities**:
  - **HTTP Byte Range (`static_files`)**: Added RFC 9110 single-range byte serving (`Accept-Ranges: bytes` on uncompressed representations, `Range`, `If-Range` with strong ETag or exact `Last-Modified`, `206 Partial Content`, `416 Range Not Satisfiable` with `Cache-Control: no-store`) across zero-copy in-memory cached hits (including synchronous `try_serve_hot_hit`) and `> 4 MiB` streamed disk files (via `AsyncSeek`), bypassing precompressed sidecars and on-the-fly compression when serving partial ranges.
  - **L4 TCP resilience & configurable caps (`l4`)**: Added multi-server TCP connect failover (up to 4 backends with 15s aggregate budget and lock-free-fast-path 5s passive failure cooldown across standalone, multi-router, and HTTPS SNI passthrough paths), bounded graceful TCP tunnel draining on listener removal/shutdown (dropping listening sockets immediately for fast rebind), and configurable `l4.max_tcp_connections`, `l4.max_udp_sessions`, `l4.max_udp_sessions_per_port`, and `l4.tcp_drain_timeout` (with `SIGHUP` live updates and restart warnings).
  - **RFC 9111 HTTP Response Cache compliance**: Added fail-closed upstream `Cache-Control: s-maxage` / `max-age` freshness clamping (subtracting incoming `Age`, with `s-maxage` precedence over `max-age`), `must-revalidate`/`proxy-revalidate`/`s-maxage` SWR suppression, RFC 9111 `Age` response header emission preserved across L2 Redis nodes (version 3 L2 entry codec), and RFC 9111 §3.5 `Authorization` shared-cache isolation (`X-Axle-Cache: BYPASS` unless origin explicitly authorizes shared caching).
  - **Small-body `no-op` retries & open-circuit-breaker failover pre-check**: Pre-buffered small retry-eligible `no-op` request bodies (`Content-Length <= 64 KiB`, excluding `Expect: 100-continue` and unbounded gRPC streams) so retries and `fast_http1` replay work cleanly, and added lock-free `CircuitBreaker::is_open_blocking()` pre-checks in `fallback_backends` routing to fail over immediately while still admitting half-open recovery probes once cooldown expires.
- **Observability & tracing parity**:
  - Added OpenTelemetry OTLP tracing CLI flags (`--tracing-enabled`, `--tracing-endpoint`, `--tracing-protocol`, `--tracing-service-name`, `--tracing-sample-ratio`, `--tracing-trust-incoming`) to both `axle kube` and `axle pangolin` (wired into `GatewayConfig.tracing` and Pangolin `/api/overview`).
  - Added lock-free Prometheus metrics for L4 TCP/UDP (`axle_l4_connections_total`, `axle_l4_active_connections`, `axle_l4_udp_sessions_active`, `axle_l4_errors_total`), TLS/QUIC handshakes & policy rejections (`axle_tls_handshakes_total`, `axle_tls_policy_rejections_total`), ACME orders & certificate expiry (`axle_acme_orders_total`, `axle_acme_certs_loaded`, `axle_acme_cert_expiry_min_seconds`), control-plane reconciliation (`axle_controller_reconciles_total`, `axle_controller_last_sync_timestamp_seconds`), and `TraefikMetrics` cardinality saturation (`axle_traefik_metrics_overflow_total`).
  - Added lock-free atomic `LogThrottle` warning rate-limiting (with `suppressed` counts) across `TokenIntrospector`, `forwardAuth`, `Badger`, `CrowdSec` LAPI/AppSec, and `TraefikMetrics` overflow paths to prevent log storms during upstream auth/WAF outages.
- **CI/CD, supply-chain & maintainability hardening**:
  - Enforced the pure-Rust crypto ban (`ring`, `openssl`, `openssl-sys`, `native-tls`) across all 5 supported targets with `all-features = true` in `deny.toml`.
  - Added `--verify-sig` (`AXLE_VERIFY_SIG=1`) keyless Cosign Sigstore bundle verification (pinned to exact `refs/tags/<TAG>`) to `install.sh`, expanded `ci.yml` to run single-feature & standalone integration test matrices, checked-in `axle.yaml`/`deploy/k8s/configmap.yaml` validation, and `scripts/*.sh` syntax checks, and hardened `release.yml` to verify version pins across `Dockerfile` and all K8s/Compose manifests while gating floating major/minor container tags on non-prereleases.
  - Polished K8s controller manifests (`fsGroup: 65532`, `Service` labels, `kustomization.yaml` image pin, probe cleanup), Pangolin Compose access-log mount guidance, and `scripts/build_pgo.sh`; consolidated `CachePadded<T>`, moved `regex_engine` out of `src/pangolin/` to `src/lib/regex_engine.rs`, replaced magic backend metric indices with typed `BackendSlot`, removed `.unwrap()` calls in `src/acme/dns.rs`, and routed post-init fatal CLI errors through `tracing::error!`.

### Performance
- **Hot-path hashing, allocation, and syscall reductions**:
  - Added a zero-dependency per-instance randomly-seeded 64-bit fast hasher (`SeededFastBuildHasher` / `FastShardedMap`): replaced outer SipHash shard selection in `ShardedMap` (eliminating double SipHash on every lookup while keeping `RandomState` inside shards by default for untrusted keys), and upgraded immutable/operator-bounded lookup tables (`RouterTable`, `MethodRouter`, `PrefixMap`, `TemplateRouter`, `TraefikProtocolIndex`, `Metrics`, `TraefikMetrics`, `IntrospectionCache`, and `StaticMemoryCache`) to word-at-a-time seeded 64-bit hashing.
  - Added synchronous `CompiledStaticFiles::try_serve_hot_hit` (bypassing `Box::pin` Future heap allocation on warm hits) and eliminated per-hit `PathBuf`/`SmallVec` clones, duplicate `entries.get_fresh` lookups, and repeated `ETag`/`Last-Modified`/`Content-Type`/`Content-Length` formatting on warm `StaticFiles` cache hits (`Arc<CachedRouteEntry>` + precomputed headers and memoized compressed `Content-Length`).
  - Enabled the lock-free `fast_http1` transport when OpenTelemetry `tracing.enabled: true` via zero-`HeaderMap` W3C `TraceHeaders` extraction (`extract_span_trace_headers`), preserving full span attributes and retry drop semantics.
  - Added an inline small-body fast path (`0 < Content-Length <= 64 KiB`, zero-copy single-chunk + lazy total slowloris deadline) in HTTP/3 (`handle_h3_stream`), avoiding per-request `mpsc::channel` + `tokio::spawn` overhead and unlocking `fast_http1` for small HTTP/3 `POST`/`PUT`/`PATCH` requests.
  - Eliminated redundant per-accept `getsockname()` (`stream.local_addr()`) syscalls unless Pangolin wildcard HTTPS TCP passthrough is active, and reused request arrival `Instant` via `tokio::time::Instant::from_std` when initializing L7 endpoint deadlines.

### Security & Fixed
- **Data-plane, HTTP/3, and timeout hardening**:
  - Fixed `FastH1Pool` to sweep expired sockets across retired host buckets (periodic across multi-host pools + capacity-triggered) and fall back to LRU host-bucket eviction at `MAX_POOLED_HOSTS`, preventing FD/buffer leaks and permanent pooling stalls across rolling K8s/DNS deployments.
  - Added race-free `idle_sleeping` + `Notify` wakeup on `ConnActivity::begin_request` so `server.write_timeout` and HTTP/2 per-stream slow-reader `RST_STREAM` fire promptly even after a keep-alive connection transitions into a long `idle_timeout` sleep.
  - Dynamically gated operational endpoints (`/__health`, `/__ready`, `/__metrics`) against `state.config.active_mtls_required` (plain HTTP), `state.config.listener_mtls_policy_hash` (standalone TLS), and `state.per_host_tls` SNI/Host policy verification (Pangolin TLS), returning `421 Misdirected Request` on stale/revoked keep-alive or domain-fronted TLS sessions, and stamped accepted TCP TLS connections with `default_mtls_policy_hash_for_config` to prevent false `421`s during default TLS policy upgrades.
  - Narrowed HTTP/3 gRPC chunk-timeout exemption to streaming requests without a declared `Content-Length` while keeping bounded trailer reads, validated incoming HTTP/3 request trailers and stripped RFC 9114 forbidden headers from response trailers (sending `H3_INTERNAL_ERROR` on `send_trailers` write errors), and switched HTTP/3 streaming writes to `timeout_fast`.
- **Auth, WAF, TLS, and ACME security hardening**:
  - Gated `forwardAuth.trustForwardHeader: true` on `is_l7_trusted` (`trusted_proxies`), stripping untrusted `X-Real-IP`/`Forwarded`/`X-Forwarded-Port`/`X-Forwarded-Prefix` and `Connection`-nominated hop-by-hop headers in both default and `authRequestHeaders` modes, always deriving `X-Forwarded-Method` and `X-Forwarded-Uri` from the actual incoming request, and failing closed on unsupported `forwardAuth.tls` pinning fields (`ca`/`cert`/`key`).
  - Dropped `arc_swap::Guard` before `.await` in `JwksCache::resolve_key`, switched post-lock reload to `load_full()`, and returned early on fresh-snapshot cooldown to block unauthenticated unknown-`kid` mutex contention floods.
  - Prevented local request deadline expiration in `CompiledCrowdSec::check_lapi` from tripping global `lapi_backoff_until`.
  - Redacted `PemCertEntry` `key_pem` in `Debug` with volatile `Drop` zeroization, zeroized private-key file reads across upstream mTLS, TLS file stamps, ACME/Pangolin key files, and Traefik `acme.json` imports (`read_bounded_private_key_file` / `ZeroizingBytes`), atomically published `account.key` via `0600` temp-file `sync_all` + `hard_link` under an `O_NOFOLLOW` Unix advisory `flock` with `spawn_blocking` ACME initialization, and redacted URL userinfo across `Debug` impls (`CrowdSecConfig`, `TraefikForwardAuth`, backends), validation errors, and CrowdSec logs.
  - Hardened TLS/mTLS & auth edges: failed closed on corrupt explicitly-configured optional mTLS CAs, unsupported `curvePreferences`, and ACME `TlsAcceptor` rebuild failures; folded default TLS policy into both default and per-host `PerHostTlsConfig` policy hashes without inheriting default mTLS over explicit empty-CA overrides; filtered `acme-tls/1` from raw TCP TLS ALPN; tightened `CompiledDigestAuth` to exact lowercase MAC verification and constant-time full user scan; and canonicalized IPv4-mapped IPv6 addresses in `TrustedProxies::resolve_client_ip`.
- **Control plane (`pangolin`, `k8s`), Redis cluster & observability fixes**:
  - Pangolin: failed closed on HTTP routers targeting unmatched/internal `entryPoints` (with case-insensitive matching), made `CompiledRedirect::is_scheme_only_self_redirect` port-aware (preserving explicit `:443`/`:80` redirects from non-default ports while retaining resolvable service backends for self-scheme fallthrough), prevented remote `@http` `rateLimit` from weakening `@file` limits or hijacking `@file` keying strategies (clamping effective bursts and failing closed on overflow), and offloaded `GatewayState::from_pangolin` to `spawn_blocking` with `load_full()` (never holding `arc_swap::Guard` across `.await`).
  - Kubernetes: fixed `ReferenceGrant` `watch_loop` to wrap `v1beta1` → `v1` CRD upgrades immediately without wiping grants for 60s (resetting `not_found_in_cycle` on transient errors), implemented Gateway API `ReplacePrefixMatch` `/` and trailing-slash segment-boundary semantics on `URLRewrite`, preserved multi-valued `ResponseHeaderModifier.add` headers (e.g. multiple `Set-Cookie`) while rejecting duplicate header modifier filters as `IncompatibleFilters`, cleaned up stale Axle `status.parents` on detached routes, and dropped `_stop_guard` before awaiting `leader_task` on early server startup errors.
  - Cluster & observability: included `client_secret` hash, `client_auth`, and `token_type_hint` in `ClusterIntrospectionCache` L2 keys; included `listener_protocol`, `match_headers`, `match_query_params`, `fallback_backends`, `http1_only`, `replace_prefix`, and extra headers in `EndpointCacheFingerprint`; bounded `KeyHash` in `RateLimiter::admit_exact_identity`; fixed off-by-one `extra_mirrors` Prometheus `backend="mirror-1"` label alignment; dropped OpenTelemetry `attempt_span` before all retry backoff sleeps (including body-read retries); gated mirror latency timing on `metrics_enabled` and stripped untrusted `traceparent`/`tracestate` on mirrors; aborted `spawn_sighup_reloader` on shutdown and feature-gated `axle --help` subcommand output.

## [0.2.0] - 2026-12-18

### Added
- **Full Pangolin / Traefik v3 parity (#42)**:
  - Native HTTP middlewares: `basicAuth`, `digestAuth`, `forwardAuth`, `ipAllowList`/`ipWhiteList`, `inFlightReq`, `buffering`, `errors`, `compress`, `circuitBreaker`, `retry`, `redirectRegex`, `stripPrefixRegex`, `replacePath`, `contentType`, plus `--web-middlewares`, `--websecure-middlewares`, and `--allow-encoded-slash`.
  - Services & transports: `weighted`, `mirroring`, and `failover` services, active `healthCheck`, `serversTransport` (`rootCAs`, mTLS `certificates`, `disableHTTP2`, `forwardingTimeouts`), and inbound `--proxy-protocol`.
  - L4 TCP/UDP parity: `HostSNI`/`HostSNIRegexp`/`ClientIP` routing, TLS passthrough & termination with per-route `tls.options`, TCP `ipAllowList`/`inFlightConn`, L4 access logs, `--l4-bind-ip`, and custom `--tcp-entrypoint`/`--udp-entrypoint`.
  - ACME v2 & security integrations: TLS-ALPN-01 (`--acme-challenge`), per-resolver challenges (`--acme-resolver`), EAB, 7 native DNS-01 providers (`cloudflare`, `digitalocean`, `porkbun`, `hetzner`, `duckdns`, `desec`, `route53`) + `webhook`, `--acme-export-traefik-json`, `tls.certificates`/`tls.stores`, CrowdSec `stream` mode + Turnstile/hCaptcha/reCAPTCHA challenges, native GeoBlock MaxMind DB v2 (`.mmdb`) middleware, read-only Traefik v3 REST API (`--traefik-api`), `--ping-on-web`, and `--traefik-metrics`.

### Security & Fixed
- **Breaking default change (`axle pangolin`)**: Upstream HTTPS certificate verification is now enabled by default (`insecure_skip_verify = false`). Pass `--insecure-skip-verify` to opt out globally or configure per-service `serversTransport` (`rootCAs` / `insecureSkipVerify`).
- **Hardened middleware, proxy, and control-plane security (#46)**:
  - Stripped spoofable gateway identity and claim headers before auth/Badger via a zero-hash single-pass scan; separated Cloudflare-only vs explicit `trust_ip` in Badger; hardened `basicAuth` (constant-time full scan, matching-cost dummy hash, 4 KiB password cap, blocking semaphore returning `503` + `Retry-After`), `digestAuth` (enforced `qop="auth"`, 128-bit CSPRNG salt, RFC 7616 sliding-window min-heap replay protection), `errors` (per-process CSPRNG recursion guard), and JWT (`propagate_claims` header blocklist, bounded stale JWKS age).
  - Private-key zeroization (`ZeroizingBytes`) + Unix `0o077` warnings; fail-closed TCP TLS acceptor, invalid `redirectRegex`/`replacePathRegex`, `circuitBreaker` `1xx`, and unsupported regex alphanumeric escapes; 4-valued Kleene `matches_host_only`; quote-aware `sanitize_router_rule` and two-pass `redact_url_secrets`.
  - Graceful spill to `ProxyBody::PrefixedStream`/`FastHttp1Stream` on oversized optional compression/autoDetect responses (reading `Content-Length` before stripping); HTTP/3 empty `DATA` frame cap & upstream idle timeout; H1 `1xx` cap & typed deterministic framing errors; supervised `http3`/`admin` tasks; stricter config validation (`socket_addrs_overlap`, `compression.default_encoding`, `http3_advertised_port`, `cache_max_bytes`, 32 MiB config file cap).
  - K8s: `LeaseObjectMeta` (avoiding `managedFields` retention/cloning on watched resources), `Secret` zeroization on `Drop`, deferred hostnameless SAN SNI extraction, H2 keepalive PINGs + `410` exponential backoff, and `spawn_blocking` reconcile/reload.
  - ACME & Redis: Route53 public-zone filtering (`maxitems=100`, skip private VPC zones), REST DNS fast-fail on 401/403/429/5xx, 3-attempt `badNonce` retry, per-order backoff + `accountDoesNotExist` recovery, symlink-safe `import_traefik_acme_json`, anchored batched GCRA age (#44), per-slot `consecutive_timeouts` Redis eviction, and subscriber backoff.
  - CI/packaging: `rust-version = "1.100"`, `--locked` + single-feature `k8s`/`pangolin` clippy checks, keyless Cosign signing for `checksums.txt` (`checksums.txt.sigstore.json`), PSA `restricted` K8s controller namespace, and Compose resource limits.

### Performance
- **Lock-free hot-path & memory optimizations (#43, #46)**: Replaced global TLS policy `Mutex` with lock-free `ArcSwap`, switched `holder.load()` to `load_full()` across `.await`, added `MethodMap<T>`, `PrefixMap::max_prefix_len` pruning, FNV-1a Traefik exact-host index, O(1) `VecDeque` `FastH1Pool` expiry reusing `conn.idle_since`, contiguous sharded metric buckets, 16-shard seeded CrowdSec LAPI cache, zero-alloc streaming `SimpleRegex::is_match`, zero-copy MMDB lookups, thread-local UDP scratch buffer, single-blocking small static reads, and shared utility deduplication.

## [0.1.6] - 2026-12-17

### Security & Fixed
- **Hardened proxy data plane, controllers, and runtime panic resilience (#32)**:
  - HTTP/3: clamped field section size to 192 KiB to avoid `HeaderMap` growth panics, single-pass header validation, `timeout_fast` empty-body probe, and `RESET_STREAM` on write timeout.
  - L7/L4 & TLS: fail-closed `HeaderMap` writes, `fast_http1` multi-socket stale retry and `408` non-pooling, bounded semaphores/workers, and strict proxy/mTLS/reload isolation.
  - Middleware: capped Badger response headers, clamped CrowdSec TTL and isolated AppSec headers, atomic compression fallback, and safe timer intervals.
  - Control planes & infra: K8s SSRF/loopback guard with opt-in `--allow-loopback-endpoints` flag, fallible reconciler spawn, saturating leader transitions, Pangolin regex/rule bounds, `aws-lc-rs` ACME crypto, hardened RBAC/NetworkPolicy, and HTTPS-enforced `install.sh` (requiring `AXLE_ALLOW_INSECURE_HTTP=1` for cleartext URLs).

### Changed
- **Build, test, and CI optimizations (zero release runtime impact)**:
  - Configured `[profile.dev]` with `debug = "line-tables-only"` for `axle` and `debug = false` for dependencies, cutting `target/` disk footprint by ~60%.
  - Consolidated 6 in-process integration test binaries into `tests/suite/main.rs` with a layout guard (`every_integration_test_file_is_built_once`), child-process isolation for `rediss_insecure_connects_without_prior_crypto_init`, and `interpolate_env_with` / `GatewayConfig::from_yaml_str_with_env` lookup helpers to remove process-global env mutation in tests.
  - Switched dev-dependency `rcgen` to `aws_lc_rs` so `ring` is no longer compiled on Linux/macOS targets.
  - Added `[profile.ci-release]` (thin LTO, 16 codegen units) and `CARGO_INCREMENTAL=0` for faster PR CI validation, and improved `Dockerfile` dependency layer sharing across full/standalone/PGO builds while preserving full fat-LTO + LLVM PGO releases.

## [0.1.5] - 2026-12-13

### Added
- **Built-in static file & SPA server (`endpoints[].static_files`, `src/proxy/l7/static_files.rs`)**:
  - Zero-dependency static file and Single-Page Application (SPA) serving available in both full and `-standalone` builds, replacing `nginx:alpine` in frontend containers (`298.8k req/s` raw / `301.4k req/s` pre-compressed `.gz` on 2 cores — beating NGINX 1.31 `gzip_static` by `+6.8%`).
  - Zero-allocation clean-path hot lookup (`fast_validate_clean_subpath`), zero-allocation `CompiledCompression::should_compress_static`, pre-computed `Content-Length` `HeaderValue`, strict path normalization, percent-decoding, dotfile blocking (`allow_hidden: false`, enforced on both URL segments and canonicalized intra-root symlink targets), symlink root containment (`canonicalize` + `strip_prefix`), and Unix `O_NOFOLLOW | O_NONBLOCK` + open-FD `/proc/self/fd` containment verification against TOCTOU and FIFO hangs.
  - Directory index (`index: "index.html"`), SPA fallback (`spa_fallback: "index.html"`, never triggered on hidden paths or missing files under `immutable_prefixes`), and split `cache_control` vs `immutable_cache_control` via `immutable_prefixes` and `immutable_extensions`.
  - Strong/weak `ETag`, RFC 7231 `Last-Modified`, quote-aware `If-None-Match` and `If-Modified-Since` → `304 Not Modified`, `HEAD` support, and `405 Method Not Allowed` (`Allow: GET, HEAD`).
  - Ordered `Accept-Encoding` pre-compressed `.br`/`.gz` sidecar serving (`precompressed: true`) with sub-second freshness validation and graceful uncompressed fallback, plus `CompiledCompression` integration with coalesced (`tokio::sync::OnceCell`) memoized gzip/brotli variants strictly accounted inside the bounded `max_memory_cache_bytes` cache (with 1s stat-revalidated route caching for hot in-memory assets and rotating-shard eviction).
  - Direct 64 KiB chunked streaming (`StaticFileStream`) for large static files (`> 4 MiB`) with exact `SizeHint` and mid-stream truncation error reporting.
- **Standalone YAML L4 TCP/UDP proxying (`l4.tcp` / `l4.udp`) & unified thread-per-core `SO_REUSEPORT` scaling (`src/proxy/l4/`)**:
  - Unlocked `src/proxy/l4/` for standalone (`--no-default-features`) builds with full YAML configuration (`l4.tcp` with optional outbound PROXY protocol `v1`/`v2`, `l4.udp`, `sticky_ip`) and live `SIGHUP` reconciliation via `StandaloneL4Guard`.
  - Unified L4 TCP/UDP onto `run_server_thread_per_core`'s existing `axle-worker-*` runtimes (with a lazy fallback pool for dynamic Pangolin usage), zero-`clock_gettime` `AtomicBool` TCP idle tracking + 32 KiB bidirectional copy buffers (`246.1k req/s`), and Linux `recvmmsg` batched UDP forwarding + non-blocking drain loops (`378.0k pps` — beating NGINX `stream` on both TCP and UDP).
- **Thread-per-core `SO_REUSEPORT` HTTP/3 (QUIC) scaling (`src/lib/http3.rs`, `src/lib/server.rs`)**:
  - Moved HTTP/3 QUIC listeners inside each Linux worker's `current_thread` runtime with per-worker `SO_REUSEPORT` 2 MiB UDP sockets, coordinated `SharedQuicServerConfig` (`token_key` parity across all workers and TLS rotations), `timeout_fast` zero-timer-wheel hot path, single `Arc<H3ConnCtx>`, lazy idle tracking, in-place forbidden header removal, single-poll `ProxyBody::Full` writes, and HTTP/3 PGO training (`117.1k req/s`, beating NGINX 1.31 by `+5.1%` and `4.3×` faster than Traefik 3.8).
- **Expanded PGO training & benchmark suite (`scripts/build_pgo.sh`, `scripts/bench_compare.sh`, `examples/perf_test.rs`)**:
  - Added Static SPA (raw + `.gz`), HTTP/3 (multi-endpoint `--h3-load`), L4 TCP, and L4 UDP (`--udp-load` + `mock_upstream --udp-echo`) scenarios to PGO training and cross-gateway comparison benchmarks, with updated `v0.1.5` `PERFORMANCE.md` and `docs/images/benchmark-throughput.svg` (17/17 clean sweep).

### Fixed
- Enabled on-the-fly compression for `image/svg+xml` while skipping already-compressed `font/woff2` and `font/woff` in `CompiledCompression::should_compress`.
- Suppressed response bodies on `HEAD` requests over HTTP/3 (`src/lib/http3.rs`) per RFC 9110 §9.3.2.

## [0.1.4] - 2026-12-13

### Added
- **HTTP/3 (QUIC) listener (`src/lib/http3.rs`)**:
  - Built-in `quinn` + `h3` UDP listener on TLS endpoints (`server.tls.http3`, `--http3`, `--http3-advertised-port`) with automatic `Alt-Svc` advertisement, per-connection idle/shutdown handling, live SNI/TLS hot-reload, and ACME cert rotation support across YAML, `axle kube`, and `axle pangolin`.
- **Native CrowdSec LAPI bouncer + AppSec WAF middleware (`src/middleware/crowdsec.rs`)**:
  - Traefik `crowdsec-bouncer-traefik-plugin`-compatible live LAPI decision lookup with bounded sharded cache, fail-closed LAPI policy (`updateMaxFailure`), optional AppSec WAF inspection (`crowdsecAppsecHost`, configurable fail-open/fail-closed policies, body-size limits, streaming header-only fallback), and `X-Forwarded-For` trusted-IP filtering.
- **Traefik-compatible JSON Lines access log writer (`src/pangolin/access_log.rs`)**:
  - Dedicated background OS writer thread (`--access-log-file`) emitting `crowdsecurity/traefik-logs`-compatible JSON Lines with lock-free `ArcSwapOption` hot-path enqueue, external logrotate (`copytruncate` and inode replacement) detection, internal size rotation, graceful shutdown flush, and `axle_access_log_dropped_total` metric.
- **Post-Quantum TLS 1.3 (`aws-lc-rs`) & Traefik `tls.options.default` policy**:
  - Migrated TLS/QUIC crypto provider from `ring` to `aws-lc-rs` with `prefer-post-quantum` (`X25519MLKEM768` preferred by default, plus `SecP256r1MLKEM768`, `MLKEM768`, `MLKEM1024`, `X25519`, `CurveP256`, `CurveP384`).
  - Added `min_version` / `minVersion: VersionTLS13` and `curve_preferences` / `curvePreferences` support across YAML (`server.tls`) and Pangolin `dynamic_config.yml` (`tls.options.default`).
- **RFC 8441 WebSocket over HTTP/2 (`CONNECT :protocol=websocket`)**:
  - Enabled HTTP/2 Extended CONNECT (`SETTINGS_ENABLE_CONNECT_PROTOCOL=1`) on the server with multi-tunnel `WsTunnelTracker` idle keep-alive refresh, full H2→H1 WebSocket translation (CSPRNG `Sec-WebSocket-Key`, RFC 3174 SHA-1 `Sec-WebSocket-Accept` verification, hop-by-hop stripping), H2→H2 passthrough (`http2_only: true`), and HTTP/1.1-only ALPN fallback (`UpstreamProtocolMode::Http1Only`) for WebSocket upgrades to TLS upstreams advertising `h2`.
- **Traefik `redirectRegex` middleware & Pangolin DMZ parity**:
  - Full `redirectRegex` support with open-redirect (`//`, `/\`, non-HTTP scheme), CRLF, origin-relative self-loop, and Badger-stripped query hardening, plus `--web-middlewares`, `--websecure-middlewares`, and `--allow-encoded-slash` (`%2F`-aware rule matching and `%2F`-preserving `ReplacePathRegex`).
- **Pure-Rust performance & regression suite (`examples/perf_test.rs`)**:
  - Replaced shell harness with a 29-scenario self-contained Rust benchmark suite covering HTTP/1.1, TLS/HTTP/2, HTTP/3 (QUIC), CrowdSec LAPI + AppSec, Badger, Traefik JSON access logging, and RFC 8441 WebSocket over HTTP/2, with updated `v0.1.4` benchmark & architecture SVGs (`docs/images/`).

### Changed
- Organized core library modules cleanly under `src/lib/` (`http3.rs`, `metrics.rs`, `proxy_protocol.rs`, `router.rs`, `server.rs`, `sharded_map.rs`, `telemetry.rs`, `tls.rs`).
- Upgraded all GitHub Actions workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`) from deprecated Node.js 20 actions to SHA-pinned Node.js 24 releases.

### Fixed
- Guarded empty `FEATURE_ARGS` array expansion in `scripts/build_pgo.sh` for macOS bash 3.2 compatibility (`set -u`).
- Hardened Pangolin translator edge cases: prevented empty-backend self-redirect loops (`508 Loop Detected`), split dual-protocol routers with `redirectScheme`/HSTS, failed closed on broken nested middleware chains, and deduplicated middleware references cleanly.

## [0.1.3] - 2026-12-13

### Added
- **Full Pangolin DMZ Traefik drop-in replacement (`axle pangolin`, zero new external crate dependencies, controlled via default-enabled `pangolin` Cargo feature)**:
  - Native Rust `fosrl/badger` middleware (`src/middleware/badger.rs`) with `exchange-session`, `verify-session`, `Set-Cookie` forwarding, `Remote-*` identity headers, query/cookie stripping, Cloudflare / trusted proxy right-to-left real-IP & `CF-Visitor`/`X-Forwarded-Proto` handling, and XSS/open-redirect-safe HTML redirect pages.
  - Pure-Rust RFC 8555 ACME v2 client (`src/acme/`) with NIST P-256 keygen/PKCS#8/CSR, `ring`-delegated ES256 JWS, HTTP-01 challenge responder, Cloudflare DNS-01 + external `--acme-dns-hook` wildcard support, atomic `0600` combined PEM storage, and automatic Traefik `acme.json` migration import.
  - Traefik v3 rule parser & memoized O(P·N) regex engine (`src/pangolin/`), isolated `@file` vs `@http` provider namespaces, fail-closed per-host mTLS (`LazyConfigAcceptor` + live CA rotation policy hash returning `421` + `passTLSClientCert`), ordered path rewrites (`stripPrefix`/`addPrefix`/`replacePathRegex`), sticky session cookies, and live HTTP poller reconciliation.
  - Dynamic L4 TCP/UDP raw resource proxy (`src/proxy/l4/`) with outbound HAProxy PROXY protocol v1/v2, bounded concurrency/session caps, background UDP DNS cache, and dead-task recovery, paired with L7/L4 module reorganization (`src/proxy/{l7,l4}`).
  - Drop-in Docker Compose deployment guide (`deploy/pangolin/`) and integrated Pangolin benchmark scenarios (`18`–`23`) in `scripts/perf_test.sh`.
- **High-throughput proxy performance architecture (PR #30, PR #29)**:
  - Thread-per-core `SO_REUSEPORT` runtime, direct thread-local HTTP/1.1 keep-alive connection pool (`fast_http1`), and Profile-Guided Optimization (PGO) release builds.
  - 6-way benchmark comparison script (`scripts/bench_compare.sh`), results, and architecture SVG diagrams.

### Fixed
- Hardened `fast_http1` chunked framing (rejecting signed chunk sizes), IPv6 connect targets, retry semantics, `TOKIO_WORKER_THREADS` handling, and endpoint `access_log` timing (PR #30).

## [0.1.2] - 2026-12-12

### Fixed
- Handled explicit JSON `null` slices, maps, and defaulted fields returned by Kubernetes `kube-apiserver` (such as `EndpointSlice.endpoints: null` and `EndpointSlice.ports: null` on empty/headless services) during `LIST`/`WATCH` deserialization (PR #28).

## [0.1.1] - 2026-12-12

### Added
- Kubernetes controller server limit CLI flags in `axle kube`: `--default-timeout`, `--connect-timeout`, `--max-body-bytes` (binary units `b`/`k`/`m`/`g`/`t`), `--idle-timeout` (also governs WebSocket tunnel idle timeouts), and `--write-timeout` (PR #27).
- Per-Ingress `axle.io/max-body-bytes` annotation for `spec.rules` paths with fault-isolated fallback to controller defaults on zero/invalid values (PR #27).
- Shared binary byte-size parser (`src/config/size.rs`) with checked overflow handling and 32-bit portability (PR #27).

### Changed
- Deduplicated shared proxy, upstream, cluster, config, router, metrics, TLS, and Kubernetes translator code paths with zero performance regression (PR #26).
- Optimized proxy hot path without weakening security hardening (PR #25).

### Fixed
- Hardened security, proxy, router port validation, cluster, and Kubernetes control-plane edge cases (PR #25).
- Bounded CLI, Ingress `axle.io/timeout`, and Gateway API `HTTPRoute` timeouts to `MAX_SAFE_DURATION` (`365d`) with checked deadline arithmetic to prevent cross-platform `Instant` overflow panics, and parsed pre-flight `Content-Length` as `u64` (PR #27).
- Deflaked Redis cluster batched rate-limit settle test with RTT slack (PR #24).

## [0.1.0] - 2026-12-11

### Added
- Advanced Gateway API routing, traffic shadowing, `GRPCRoute`, and standalone (`--no-k8s`) release distribution (zero new external crate dependencies):
  - **Header & query-parameter route matching**: `endpoints[].match_headers` and `endpoints[].match_query_params` (exact match, first-value-only query semantics, percent-decoding) with zero-allocation single-slot fast path and full Gateway API precedence ordering (`Exact` > longest `Prefix` > header count > query count > method > oldest route).
  - **Traffic mirroring (`endpoints[].mirror` / Gateway API `RequestMirror`)**: bounded fire-and-forget shadow requests (`256` max concurrent permits, isolated errors/timeouts) with deterministic Bresenham fractional sampling (`percent` / `fraction`) and cross-namespace `ReferenceGrant` enforcement.
  - **Gateway API `GRPCRoute` (`gateway.networking.k8s.io/v1`)**: optional-CRD watching with periodic `404` re-probing, exact `service`/`method` and service-prefix routing over HTTP/2 (`h2c`/`https`, preserving HTTP/2 trailers), exact header matching, header modifiers, `RequestMirror`, cross-namespace `ReferenceGrant`, `GRPCRoute.status`, and `Gateway` `attachedRoutes` accounting.
  - **Standalone (`--no-k8s`) opt-out distribution**: `Dockerfile` `ENABLE_K8S=true|false` build arg, dual full + `-standalone` prebuilt binaries and multi-arch Cosign-signed GHCR container images in `.github/workflows/release.yml`, `install.sh --no-k8s` / `--standalone` / `--flavor` / `AXLE_NO_K8S=1` support, CI dual-flavor verification, and Kustomize-ready `deploy/k8s/controller/` (`kustomization.yaml`, `pdb.yaml`, `GRPCRoute` RBAC).
- Embedded Kubernetes Ingress & Gateway API control plane (`axle kube`, zero new external crate dependencies, controlled via default-enabled `k8s` Cargo feature):
  - Pure-Rust Kubernetes API client (`src/k8s/client.rs`) supporting in-cluster ServiceAccount with automatic projected-token rotation, YAML `kubeconfig` (CA, mTLS, `token`/`tokenFile`), paginated `LIST`, streaming NDJSON `WATCH` with bookmarks, automatic `410 Gone` relist, and graceful `404` handling for optional CRDs.
  - Deterministic translator (`src/k8s/translator.rs`) compiling `Service`, `EndpointSlice` (direct Pod IP routing + `https`/`h2c` detection), TLS `Secret`s, `networking.k8s.io/v1` `Ingress`/`IngressClass` (with `axle.io/*` annotations), and `gateway.networking.k8s.io/v1` `GatewayClass`/`Gateway`/`HTTPRoute` (weighted canary `backendRefs`, `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect`, `URLRewrite`, `timeouts`) with fail-closed `v1beta1` `ReferenceGrant` cross-namespace enforcement.
  - Active-active debounced reconciler (`src/k8s/controller.rs`) hot-swapping `ArcSwap<GatewayState>` and SNI `TlsAcceptorHolder` without dropping connections, paired with `coordination.k8s.io/v1` `Lease` leader election (`src/k8s/leader.rs`) gating `.status` merge-patches and ready-to-apply controller manifests in `deploy/k8s/controller/`.
- Kubernetes Ingress / Gateway API data-plane foundations (zero new external crate dependencies, 100% backward-compatible):
  - **Multi-certificate TLS via SNI (`server.tls.certificates`)**: exact hostname, RFC 6125 single-label wildcard (`*.domain`), and optional default fallback certificate selection (`SniCertResolver`) with both file-backed YAML config (`SIGHUP` hot-rotation) and in-memory PEM API (`PemCertEntry`) ready for Kubernetes `Secret` controllers.
  - **Dual HTTP + HTTPS listeners & built-in redirects**: `server.http_listen` plain-HTTP listener alongside TLS `server.listen`, automatic `server.https_redirect` (`301|302|307|308`, default `308`, ACME `/.well-known/acme-challenge/` exclusion, strict `Host` validation), and Gateway API `RequestRedirect`-compatible `endpoints[].redirect` (`status_code`, `scheme`, `hostname`, `port`, `path`, `replace_prefix`).
  - **Kubernetes `PathType` semantics & `default_backend`**: `endpoints[].path_type: template | exact | prefix` (segment-boundary longest-prefix match with `Exact`/`Template` precedence over `Prefix`) and root `default_backend` catch-all fallback.
  - **HAProxy PROXY protocol v1 & v2 (`server.proxy_protocol`)**: fail-closed parsing (requires non-empty `server.trusted_proxies` and drops untrusted TCP peers) of v1 (`TCP4`/`TCP6`/`UNKNOWN`) and v2 (`PROXY` IPv4/IPv6 + TLVs, `LOCAL`) headers before TLS handshake or HTTP parsing.
- Identity-based rate limiting (`rate_limit.strategy`: `header`, `api_key`, and `jwt_claim` with dot-path `claim` support, SHA-256 128-bit zero-alloc `IdentityBucketKey` hashing so raw secrets/claims are never stored, post-auth enforcement for `api_key`/`jwt_claim`, and automatic IP fallback when an optional header/claim is absent).
- Weighted/Canary load balancing & least-connections LB: `backends[].hosts` now accepts both plain URL strings and `{ url, weight }` entries with pre-expanded O(1) lock-free Nginx Smooth Weighted Round-Robin (proportional redistribution when a host is unhealthy), plus `backends[].lb_strategy: round_robin | least_connections` (exact weighted scan for `<= 8` hosts, Power-of-Two-Choices for `> 8` hosts, with streaming/WebSocket in-flight tracking).
- Path & header manipulation: optional `backends[].url_pattern` (omitting forwards the incoming path verbatim), segment-boundary `backends[].strip_prefix` and `backends[].add_prefix` (baked into pre-parsed `static_uris` at compile time for static routes), global/endpoint `request_headers` (pre-merged into backend `extra_headers`), global/endpoint/backend `remove_request_headers`, and global/endpoint `set_response_headers` (overwrite) and `remove_response_headers` (strip).
- Readiness probe (`GET`/`HEAD /__ready`, returning `503` during graceful shutdown drain or when DNS discovery has zero resolved hosts), `HEAD /__health` support, and updated Kubernetes `readinessProbe` in `deploy/k8s/deployment.yaml` to target `/__ready`.
- Upstream resilience & pooling controls: separate `server.connect_timeout`, `server.upstream_tcp_keepalive`, `server.upstream_http2_keep_alive_interval` / `timeout`, equal-jitter exponential retry backoff, configurable `backends[].retry_on_status` (defaulting to `5xx` excluding `501`/`505`), and optional lock-free `backends[].retry_budget` (`ratio`, `min_retries_per_sec`).
- Standard `Retry-After` and `RateLimit-Limit` / `RateLimit-Remaining` / `RateLimit-Reset` response headers on `429 Too Many Requests` rejections (zero overhead on allowed requests).
- Operational Prometheus metrics (`axle_active_connections`, `axle_max_connections`, `axle_circuit_breaker_state`, `axle_cache_bytes`, `axle_cache_entries`, `axle_cache_total_bytes`, `axle_cache_total_max_bytes`, `axle_rate_limit_overflow_total`, `axle_retry_budget_exhausted_total`) and automatic pruning of removed endpoint/backend metric series on `SIGHUP` reload.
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
- Active health probes now drain small response bodies (up to 64 KiB) within the probe deadline so `hyper` returns HTTP/1.1 connections to the keep-alive pool instead of closing them every tick.
- Passive outlier detection in JSON aggregation mode now records failures on mid-body IO errors/timeouts and only records successes after the upstream response body is fully read.
- Hardened CORS and `OPTIONS` handling: non-CORS `OPTIONS` requests without `Origin` now route normally, browser preflights enforce effective rate limits, `Vary: Origin` is always emitted and deduplicated when origins vary, and `Access-Control-Allow-Credentials`/`Expose-Headers` are omitted for disallowed origins.
- Preserved upstream `Content-Length` on cached explicit `HEAD` cache hits instead of overwriting it with `0`.
- Bounded OAuth2 token introspection headers + body reads under a single shared `timeout` deadline, clamped async auth I/O (JWKS/introspection) to `endpoint_deadline`, switched API key matching to constant-time SHA-256 comparison, and redacted secrets in `Debug` impls (`ApiKeyAuthConfig`, `JwtAuthConfig`, `TracingConfig`) and cache auth fingerprints.
- Hardened proxy security: stripped client-spoofable forwarding and JWT claim headers, added cache isolation and `Set-Cookie`/`Cache-Control` response rules, rejected path traversal and semicolon/query injection in route params, and enforced connection/header/idle/TLS timeouts and `server.max_connections` (PR #1).
- Fixed circuit breaker bugs: client disconnects and aborted uploads no longer trip breakers or outlier detection; packed state, generation, and timestamp/error count into one `AtomicU64` so half-open transitions admit strictly one probe and stale outcomes cannot close an open breaker or restart its timer (PR #1, PR #3, PR #4).
- Fixed HTTP semantics (`HEAD` fallback to `GET` preserving upstream `Content-Length`, `Vary: Accept-Encoding`, `Connection`-nominated hop-by-hop stripping, and `in_flight` metric recovery on disconnect) (PR #2, PR #3).

### Performance
- Upgraded per-IP rate limiting to lock-free atomic GCRA over shared `DashMap::get` read locks (eliminating per-request exclusive shard write locks), offloaded saturated table sweeps to `spawn_blocking`, and eliminated duplicate radix-tree route lookups when OpenTelemetry tracing is enabled.
- Replaced global rate limiter `Mutex` with a cache-aligned lock-free atomic GCRA bucket (PR #4).
- Offloaded large response compression (`>= 64 KiB`) to `spawn_blocking`, switched request-path state loads to `ArcSwap::load` guards, and short-circuited fatal fan-out errors (PR #2, PR #3).
- Reduced request-path CPU overhead by using stack-allocated `tokio::select!` for 2-backend fan-out, eliding redundant inner timers when bounded by `endpoint_deadline`, pre-formatting connection peer IP headers, avoiding static JWT `DecodingKey` clones, pre-reserving upstream `HeaderMap` capacity, and dropping dead clock reads (PR #5).
- Optimized Kubernetes & Gateway API hot paths: single-allocation stack-buffered (`SmallStr<256>`) URI and redirect `Location` assembly, single-pass zero-alloc `validate_request_path`/`is_dot_segment` (skipping validated `Exact` routes), outlined zero-alloc SNI lowercase lookup, early-exit `MethodRouter` exact/prefix matching, lazy `endpoint_deadline` deferral past local fast paths, and gated `Content-Length`/mirror checks (PR #19).
