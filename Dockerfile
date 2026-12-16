# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

FROM rust:1.100-trixie@sha256:6dcfb310c01d394058c01a3ab1ce8aea6a6c2b837ec4a8d0ce388251d7abcfc5 AS builder

ARG ENABLE_K8S=true
ARG ENABLE_PGO=false

WORKDIR /app

# Cache Cargo dependencies first
COPY Cargo.toml Cargo.lock ./
RUN set -eu; \
    mkdir -p src && echo "fn main() {}" > src/main.rs && touch src/lib.rs; \
    if [ "$ENABLE_K8S" = "false" ] || [ "$ENABLE_K8S" = "0" ]; then \
        cargo build --release --bin axle --locked --no-default-features; \
    elif [ "$ENABLE_K8S" = "true" ] || [ "$ENABLE_K8S" = "1" ]; then \
        cargo build --release --bin axle --locked; \
    else \
        echo "ERROR: ENABLE_K8S must be true or false (got '$ENABLE_K8S')" >&2; \
        exit 1; \
    fi; \
    rm -rf src

# Build actual application binary (with optional Profile-Guided Optimization)
COPY src ./src
COPY examples/mock_upstream.rs ./examples/mock_upstream.rs
COPY examples/perf_test.rs ./examples/perf_test.rs
COPY scripts/build_pgo.sh ./scripts/build_pgo.sh
RUN set -eu; \
    touch src/lib.rs src/main.rs; \
    if [ "$ENABLE_PGO" = "true" ] || [ "$ENABLE_PGO" = "1" ]; then \
        apt-get update && apt-get install -y --no-install-recommends python3 openssl && rm -rf /var/lib/apt/lists/*; \
        rustup component add llvm-tools; \
        if [ "$ENABLE_K8S" = "false" ] || [ "$ENABLE_K8S" = "0" ]; then \
            NO_DEFAULT_FEATURES=1 TRAIN_DURATION=2 bash ./scripts/build_pgo.sh; \
        else \
            NO_DEFAULT_FEATURES=0 TRAIN_DURATION=2 bash ./scripts/build_pgo.sh; \
        fi; \
    elif [ "$ENABLE_K8S" = "false" ] || [ "$ENABLE_K8S" = "0" ]; then \
        cargo build --release --bin axle --locked --no-default-features; \
    else \
        cargo build --release --bin axle --locked; \
    fi; \
    cp /app/target/release/axle /tmp/axle; \
    rm -rf /app/target

# Minimal Google Distroless C/C++ runtime (glibc, libgcc_s for mimalloc/std, CA certs, nonroot UID 65532, no shell/apt/curl).
# Docker HEALTHCHECK is intentionally omitted: distroless has no shell/curl, Kubernetes probes /__health via httpGet on admin:9090,
# and hardcoding a single port would conflict between default server.listen (8080) and server.admin_listen (9090).
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS runtime

ARG VERSION=0.1.0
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
