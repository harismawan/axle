# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

FROM rust:1.100-trixie@sha256:6dcfb310c01d394058c01a3ab1ce8aea6a6c2b837ec4a8d0ce388251d7abcfc5 AS builder

WORKDIR /app

# Cache Cargo dependencies first
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && touch src/lib.rs \
    && cargo build --release --bin axle --locked \
    && rm -rf src

# Build actual application binary
COPY src ./src
RUN touch src/lib.rs src/main.rs && cargo build --release --bin axle --locked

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

COPY --from=builder --chown=65532:65532 /app/target/release/axle /usr/local/bin/axle

EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/axle"]
CMD ["run", "-c", "/etc/axle/axle.yaml"]
