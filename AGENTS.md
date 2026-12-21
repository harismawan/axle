# AGENTS.md — Axle Development Rules

Guidelines for human and AI contributors working in `/home/homebrew/code/axle`.

---

## 1. Zero New Dependencies
- **Do not add new external crates** to `Cargo.toml` unless explicitly approved.
- Keep `k8s = []` and `pangolin = []` zero-extra-dependency Cargo features (`default = ["k8s", "pangolin"]`).
- Use pure-Rust `rustls` + `aws-lc-rs` for all TLS/crypto — never re-introduce `ring` or OpenSSL.
- Keep `hyper` pinned to `~1.13`: per-stream HTTP/2 `write_timeout` reset (`ConnExecutor` + `PENDING_H2_STREAM` in `src/net/server.rs`) relies on `hyper 1.13` invoking `service.call()` synchronously before `exec.execute_h2stream()`.
- Keep `deny.toml` (`advisories`, `licenses`, `bans`, `sources`) green and use `--locked` in verification commands.

## 2. Performance Is Priority #1
- **Lock-free hot path**: Never put a global `Mutex` on the per-request path. Use `ArcSwap` (`load_full()` whenever held across `.await`), relaxed sharded atomics (`#[repr(align(64))]`), and internal `ShardedMap`.
- **Minimize allocations & syscalls**: Avoid per-request `String` allocations (e.g. eager `.to_ascii_lowercase()`), redundant `Instant::now()` calls, and unnecessary `HeaderMap`/SipHash lookups on the fast path. Keep `ProxyBody` small by boxing cold/rare variants (`StreamTracked`, `PrefixedStream`, `FastStream`, `FileStream`).
- **Never block Tokio workers**: Offload CPU-heavy or blocking work (bcrypt/`$apr1$`, compression `>= 16 KiB` Brotli / `>= 64 KiB` gzip, large config/K8s/CrowdSec compilation, file I/O) to bounded `tokio::task::spawn_blocking`. Always move semaphore permits **into** the `spawn_blocking` closure so future cancellation cannot leak permits.
- **Lazy timers**: On streaming paths, arm idle `tokio::time::Sleep` only on `Poll::Pending` (zero timer-wheel overhead on ready data).
- **Zero cost when disabled**: Optional subsystems (`cluster`, `tracing`, `access_log`, `metrics_enabled: false`) must add zero overhead on the hot path when disabled.
- **Benchmark hot-path changes**: Capture before/after results with `cargo build --profile ci-release --bin axle --example perf_test --locked` and `./target/ci-release/examples/perf_test --axle-bin ./target/ci-release/axle --duration 2s --concurrency 64` (or `scripts/cpu_per_request.sh`). No performance regressions.

## 3. Security & Fail-Closed Defaults
- **Fail closed**: Reject invalid PROXY protocol peers, invalid/missing mTLS `tls.options`, unsupported regex escapes, invalid `redirectRegex`/`replacePathRegex`, malformed/duplicate `Host`/`:authority`, duplicate `Authorization`, empty `X-Forwarded-For` tokens, cross-namespace K8s refs without `ReferenceGrant`, and unclosed/malformed rules during secret redaction.
- **Strip spoofable headers before auth**: Strip client-supplied `X-Client-Cert-*`, `X-Forwarded-Tls-Client-Cert*`, untrusted `X-Axle-Error-Page`, `propagate_claims`, and auth `headerField` headers before auth/Badger runs.
- **Secure defaults**: Upstream HTTPS certificate verification is enabled by default (including `axle pangolin`; opt out only via explicit `--insecure-skip-verify` or per-service `serversTransport`).
- **No secret leakage**: Never emit credentials, tokens, private keys, or secrets in logs, `Debug` impls, error messages, Prometheus labels, or Traefik API responses. Use `redact_url_secrets`, `sanitize_router_rule`, and volatile drop zeroization for private keys and K8s `Secret` data.
- **Bound all untrusted inputs**: Enforce size/count caps on config files (32 MiB), request/response bodies, `1xx` interim responses, HTTP/3 empty `DATA` frames, header sections, caches, and regular-file reads (`read_bounded_regular_file`, rejecting FIFOs/device nodes).
- **Avoid `unsafe` code**: `src/lib.rs` enforces `#![deny(unsafe_code)]` and `src/main.rs` / `tests/suite/main.rs` / `tests/otel_tracing_test.rs` enforce `#![forbid(unsafe_code)]`. Do not introduce new `unsafe` blocks anywhere in `src/` or `tests/`. Prefer safe Rust stdlib/crate APIs (`File::lock`/`unlock`, `zeroize`, `str::from_utf8`, `OsStrExt`, `AsyncReadExt::read_buf`, etc.). Existing `unsafe` is strictly isolated to the Linux `recvmmsg` UDP batch FFI (`src/proxy/l4/udp.rs`); any exception requires explicit approval and a rigorous `// SAFETY:` invariant comment.

## 4. Always Sync Docs With Code Changes
Whenever you add or change CLI flags, defaults, config fields, validation rules, metrics, manifests, scripts, or CI/release behavior, **update the relevant docs in the same PR**:
- `README.md` — Keep **compact** (essential overview, short bullet Design Principles, install/quick-start, doc links); put deep details in dedicated `.md` files.
- `USAGE.md` & `axle.yaml` — Full YAML schema, defaults, validation rules, `SIGHUP` behavior, and Prometheus metrics (verify with `axle check -c axle.yaml`).
- `schema/axle.schema.json` — Hand-written JSON Schema for `axle.yaml` (no generator). Update it whenever a config field or one of its single-field rules changes. `cargo test --locked --test suite config_schema` fails on drift in fields, defaults, nullability, `required`, enum values, numeric ranges, and item counts, and when a duration description disagrees with the zero-duration rule. Still maintained by hand (no test): other description text, string-format rules (address/URL/host/path syntax), and duration upper bounds.
- `deploy/k8s/README.md` — `axle kube` CLI flags and Kubernetes manifests.
- `deploy/pangolin/README.md` & `deploy/pangolin/docker-compose.yml` — `axle pangolin` flags, parity table, and security defaults.
- `PERFORMANCE.md` — Benchmark commands and tool requirements.
- `docs/RELEASING.md` — Image flavors, Cosign verification, and release workflow.
- `CHANGELOG.md` — Update `## [Unreleased]`, calling out any breaking or security default changes.

## 5. Testing, Feature Matrix & Verification
Every PR must pass all of the following locally before push:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --no-default-features --features k8s --all-targets -- -D warnings
cargo clippy --locked --no-default-features --features pangolin --all-targets -- -D warnings
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo test --locked
cargo test --locked --no-default-features --lib --bin axle
```

Additional project rules:
- **Consolidated integration tests**: Add new integration tests as modules under `tests/suite/` and register them in `tests/suite/main.rs` (enforced by `every_integration_test_file_is_built_once`). Do not create new top-level `tests/*.rs` binaries unless a separate OS process is strictly required.
- **No process-global env mutation in tests**: Use `interpolate_env_with` / `GatewayConfig::from_yaml_str_with_env` or child-process isolation.
- **Shell & K8s manifests**: When editing `install.sh`, run `sh -n install.sh` (and `shellcheck -s sh install.sh`). Keep K8s manifests compliant with `kubeconform -strict` and Pod Security Standards `restricted`.
- **MSRV alignment**: Keep `rust-version` in `Cargo.toml`, `Dockerfile`, and `.github/workflows/release.yml` aligned (`1.100`).
- **Atomic reloads**: Preserve `SIGHUP` / controller `ArcSwap` zero-downtime hot-swaps with fingerprinted state carryover, and warn clearly on restart-required listener/socket changes.
- **No unnecessary comments**: Do not add narration/tautological comments that restate obvious code, ASCII banner dividers (`// ----`), or ephemeral PR/review/pass/blocker labels (`Finding #1`, `Pass-2`, `Review Fix`, `[BLOCKER]`). Only comment non-obvious invariants, security/RFC rationale, or subtle concurrency/ordering constraints.
- **Commits**: Use terse Conventional Commits (`feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `chore`, `ci`).
