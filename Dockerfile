# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

FROM rust:1.100-trixie@sha256:6dcfb310c01d394058c01a3ab1ce8aea6a6c2b837ec4a8d0ce388251d7abcfc5 AS builder

ARG CARGO_PROFILE=release

ENV CARGO_INCREMENTAL=0

WORKDIR /app

# Pre-build Cargo dependencies in a dedicated layer before copying `src/` so
# remote BuildKit caches (`type=gha,mode=max`) reuse compiled deps across PRs.
# Declared before ENABLE_PGO and ENABLE_K8S so full, standalone, and PGO builds
# share the exact same dependency pre-build cache layer (`k8s`/`pangolin` are zero-dep).
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    set -eu; \
    case "$CARGO_PROFILE" in \
        release|ci-release) ;; \
        *) echo "ERROR: CARGO_PROFILE must be release or ci-release (got '$CARGO_PROFILE')" >&2; exit 1 ;; \
    esac; \
    mkdir -p src && echo "fn main() {}" > src/main.rs && touch src/lib.rs; \
    cargo build --profile "$CARGO_PROFILE" --bin axle --locked; \
    rm -rf src

# Install PGO training tools before copying source so edits do not bust this layer.
ARG ENABLE_PGO=false
RUN set -eu; \
    case "$ENABLE_PGO" in \
        true|1) \
            if [ "$CARGO_PROFILE" != "release" ]; then \
                echo "ERROR: ENABLE_PGO=true requires CARGO_PROFILE=release (got '$CARGO_PROFILE')" >&2; \
                exit 1; \
            fi; \
            apt-get update && apt-get install -y --no-install-recommends python3 openssl && rm -rf /var/lib/apt/lists/*; \
            rustup component add llvm-tools ;; \
        false|0) ;; \
        *) echo "ERROR: ENABLE_PGO must be true or false (got '$ENABLE_PGO')" >&2; exit 1 ;; \
    esac

# Build actual application binary (with optional Profile-Guided Optimization).
ARG ENABLE_K8S=true
COPY src ./src
COPY examples/mock_upstream.rs ./examples/mock_upstream.rs
COPY examples/perf_test.rs ./examples/perf_test.rs
COPY scripts/build_pgo.sh ./scripts/build_pgo.sh
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    set -eu; \
    touch src/lib.rs src/main.rs; \
    case "$ENABLE_K8S" in \
        true|1)  NO_DEFAULT_FEATURES=0 ;; \
        false|0) NO_DEFAULT_FEATURES=1 ;; \
        *) echo "ERROR: ENABLE_K8S must be true or false (got '$ENABLE_K8S')" >&2; exit 1 ;; \
    esac; \
    case "$ENABLE_PGO" in \
        true|1) \
            if [ "$CARGO_PROFILE" != "release" ]; then \
                echo "ERROR: ENABLE_PGO=true requires CARGO_PROFILE=release (got '$CARGO_PROFILE')" >&2; \
                exit 1; \
            fi; \
            NO_DEFAULT_FEATURES="$NO_DEFAULT_FEATURES" TRAIN_DURATION=2 bash ./scripts/build_pgo.sh; \
            cp /app/target/release/axle /tmp/axle ;; \
        false|0) \
            if [ "$NO_DEFAULT_FEATURES" = "1" ]; then \
                cargo build --profile "$CARGO_PROFILE" --bin axle --locked --no-default-features; \
            else \
                cargo build --profile "$CARGO_PROFILE" --bin axle --locked; \
            fi; \
            cp "/app/target/${CARGO_PROFILE}/axle" /tmp/axle ;; \
        *) echo "ERROR: ENABLE_PGO must be true or false (got '$ENABLE_PGO')" >&2; exit 1 ;; \
    esac; \
    rm -rf /app/target

# Minimal Google Distroless C/C++ runtime (glibc, libgcc_s for mimalloc/std, CA certs, nonroot UID 65532, no shell/apt/curl).
# Docker HEALTHCHECK is intentionally omitted: distroless has no shell/curl, Kubernetes probes /__health via httpGet on admin:9090,
# and hardcoding a single port would conflict between default server.listen (8080) and server.admin_listen (9090).
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS runtime

ARG VERSION=0.3.0
ARG REVISION=unknown
ARG CREATED=unknown

LABEL org.opencontainers.image.title="axle" \
      org.opencontainers.image.description="High-performance stateless YAML-configured API Gateway" \
      org.opencontainers.image.source="https://github.com/harismawan/axle" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

USER 65532:65532
WORKDIR /etc/axle

COPY --from=builder --chown=0:0 --chmod=0555 /tmp/axle /usr/local/bin/axle

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/axle"]
CMD ["run", "-c", "/etc/axle/axle.yaml"]
