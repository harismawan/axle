#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

DURATION="${DURATION:-5s}"
CONCURRENCY="${CONCURRENCY:-100}"
GATEWAY_PORT="${GATEWAY_PORT:-18080}"
UPSTREAM1_PORT="${UPSTREAM1_PORT:-19001}"
UPSTREAM2_PORT="${UPSTREAM2_PORT:-19002}"
JWT_SECRET="axle-bench-jwt-secret-2026-0123456789"
# Cluster mode: off (default), exact, or batched. exact/batched need a reachable Redis at REDIS_URL
# (point REDIS_URL at a closed port, e.g. redis://127.0.0.1:1, to measure the Redis-down fallback).
CLUSTER_MODE="${CLUSTER_MODE:-off}"
REDIS_URL="${REDIS_URL:-redis://127.0.0.1:6379}"
# Optional prebuilt gateway binary (e.g. a build of another revision); skips building axle.
AXLE_BIN="${AXLE_BIN:-}"

case "$CLUSTER_MODE" in
  off|exact|batched) ;;
  *) echo "ERROR: CLUSTER_MODE must be off, exact, or batched (got '$CLUSTER_MODE')"; exit 1 ;;
esac

if ! command -v oha >/dev/null 2>&1; then
  echo "ERROR: 'oha' not found in PATH. Install via: brew install oha / cargo install oha"
  exit 1
fi

if [[ -n "$AXLE_BIN" ]]; then
  echo "==> Building release mock_upstream (using prebuilt gateway: $AXLE_BIN)..."
  cargo build --release --example mock_upstream --quiet
else
  echo "==> Building release binaries (axle + mock_upstream)..."
  cargo build --release --bin axle --example mock_upstream --quiet
  AXLE_BIN="./target/release/axle"
fi

TMP_DIR="$(mktemp -d)"
BENCH_CFG="$TMP_DIR/axle-bench.yaml"
UP1_PID=""
UP2_PID=""
AXLE_PID=""

cleanup() {
  for pid in "$AXLE_PID" "$UP1_PID" "$UP2_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cat > "$BENCH_CFG" <<EOF
version: 1
name: axle-bench

server:
  listen: "127.0.0.1:${GATEWAY_PORT}"
  timeout: "5s"
  max_body_bytes: 4194304
  pool_max_idle_per_host: 256
  pool_idle_timeout: "90s"
  tcp_nodelay: true
  metrics_enabled: true
  health_enabled: true
  access_log: false

logging:
  level: "warn"
  format: "pretty"

endpoints:
  # 1. Zero-copy streaming no-op pass-through
  - path: "/bench/noop"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:${UPSTREAM1_PORT}", "http://127.0.0.1:${UPSTREAM2_PORT}"]
        url_pattern: "/ping"

  # 2. Single-backend JSON transform (target + nested allow + nested mapping)
  - path: "/bench/transform/{id}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:${UPSTREAM1_PORT}", "http://127.0.0.1:${UPSTREAM2_PORT}"]
        url_pattern: "/users/{id}"
        target: "data"
        allow: ["id", "name", "email", "address.city", "address.geo.lat"]
        mapping:
          email: "contact.email"
          address.city: "city"
          address.geo.lat: "location.lat"

  # 3. 2-backend parallel fan-out + aggregation + nested filtering/mapping
  - path: "/bench/fanout/{id}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:${UPSTREAM1_PORT}"]
        url_pattern: "/users/{id}"
        group: "profile"
        target: "data"
        allow: ["id", "name", "email", "address.city"]
        mapping:
          email: "contact.email"
          address.city: "city"
      - hosts: ["http://127.0.0.1:${UPSTREAM2_PORT}"]
        url_pattern: "/orders"
        group: "orders"
        is_collection: true
        deny: ["collection.internal_cost"]

  # 4. Protected endpoint: JWT HS256 + claim propagation + per-IP rate limit
  - path: "/bench/secure"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 1000000
      burst: 1000000
      strategy: "ip"
    auth:
      jwt:
        secret: "${JWT_SECRET}"
        algorithm: "HS256"
        propagate_claims:
          sub: "X-User-Id"
          role: "X-User-Role"
    backends:
      - hosts: ["http://127.0.0.1:${UPSTREAM1_PORT}"]
        url_pattern: "/ping"

  # 5. In-memory TTL cached GET
  - path: "/bench/cached"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "60s"
    backends:
      - hosts: ["http://127.0.0.1:${UPSTREAM1_PORT}"]
        url_pattern: "/ping"

  # 6. Response compression (~4 KiB JSON with gzip & brotli)
  - path: "/bench/compressed"
    method: "GET"
    output_encoding: "json"
    compression:
      enabled: true
      min_bytes: 512
      gzip: true
      brotli: true
    backends:
      - hosts: ["http://127.0.0.1:${UPSTREAM1_PORT}"]
        url_pattern: "/large"

  # 7. Global rate limit only (isolates rate-limit cost; limit never reached)
  - path: "/bench/ratelimited"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 1000000
      burst: 1000000
      strategy: "global"
    backends:
      - hosts: ["http://127.0.0.1:${UPSTREAM1_PORT}"]
        url_pattern: "/ping"

  # 8. Cached endpoint driven with unique query keys (every request is a cache miss)
  - path: "/bench/cache-miss"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "60s"
    input_query_strings: ["k"]
    backends:
      - hosts: ["http://127.0.0.1:${UPSTREAM1_PORT}"]
        url_pattern: "/ping"
EOF

if [[ "$CLUSTER_MODE" != "off" ]]; then
  cat >> "$BENCH_CFG" <<EOF

cluster:
  enabled: true
  redis:
    url: "${REDIS_URL}"
    key_prefix: "axle-bench:$$:"
  rate_limit:
    mode: "${CLUSTER_MODE}"
EOF
fi

echo "==> Validating benchmark config..."
"$AXLE_BIN" check -c "$BENCH_CFG"

echo "==> Starting 2 mock upstream servers + Axle gateway..."
./target/release/examples/mock_upstream "127.0.0.1:${UPSTREAM1_PORT}" &
UP1_PID=$!
./target/release/examples/mock_upstream "127.0.0.1:${UPSTREAM2_PORT}" &
UP2_PID=$!
"$AXLE_BIN" run -c "$BENCH_CFG" &
AXLE_PID=$!

# Wait for gateway readiness
for _ in $(seq 1 50); do
  if curl -sf "http://127.0.0.1:${GATEWAY_PORT}/__health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

if ! curl -sf "http://127.0.0.1:${GATEWAY_PORT}/__health" >/dev/null 2>&1; then
  echo "ERROR: Axle failed to become ready"
  exit 1
fi

# Generate valid HS256 JWT token using Python stdlib
JWT_TOKEN="$(python3 - "$JWT_SECRET" <<'PY'
import base64, hashlib, hmac, json, sys
secret = sys.argv[1].encode()
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
p = b64u(json.dumps({"sub": "usr_42", "role": "admin", "exp": 4102444800}, separators=(",", ":")).encode())
sig = b64u(hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest())
print(f"{h}.{p}.{sig}")
PY
)"

# Warm up cache & pools
curl -sf "http://127.0.0.1:${GATEWAY_PORT}/bench/noop" >/dev/null
curl -sf "http://127.0.0.1:${GATEWAY_PORT}/bench/cached" >/dev/null

echo ""
echo "=================================================================================================="
echo " AXLE PERFORMANCE BENCHMARK  |  Duration: ${DURATION}  |  Concurrency: ${CONCURRENCY}  |  CPUs: $(nproc)  |  Cluster: ${CLUSTER_MODE}"
echo "=================================================================================================="
printf "%-34s %11s %8s %8s %8s %8s %8s %9s\n" \
  "Scenario" "Req/s" "Avg(ms)" "p50(ms)" "p95(ms)" "p99(ms)" "OK(%)" "MB/s"
echo "--------------------------------------------------------------------------------------------------"

run_bench() {
  local label="$1"
  local url="$2"
  shift 2
  local json_out="$TMP_DIR/out.json"
  oha --no-tui --output-format json -z "$DURATION" -c "$CONCURRENCY" "$@" "$url" > "$json_out"
  python3 - "$label" "$json_out" <<'PY'
import json, sys
label, path = sys.argv[1], sys.argv[2]
with open(path) as f:
    d = json.load(f)
s = d["summary"]
p = d.get("latencyPercentiles", {})
rps = s.get("requestsPerSec", 0.0)
avg = s.get("average", 0.0) * 1000.0
p50 = p.get("p50", 0.0) * 1000.0
p95 = p.get("p95", 0.0) * 1000.0
p99 = p.get("p99", 0.0) * 1000.0
ok = s.get("successRate", 0.0) * 100.0
mbps = s.get("sizePerSec", 0.0) / (1024.0 * 1024.0)
print(f"{label:<34} {rps:>11,.0f} {avg:>8.2f} {p50:>8.2f} {p95:>8.2f} {p99:>8.2f} {ok:>7.2f}% {mbps:>9.2f}")
PY
}

run_bench "0. Direct Upstream (baseline)"  "http://127.0.0.1:${UPSTREAM1_PORT}/ping"
run_bench "1. no-op Streaming PassThrough" "http://127.0.0.1:${GATEWAY_PORT}/bench/noop"
run_bench "2. JSON Nested Transform"       "http://127.0.0.1:${GATEWAY_PORT}/bench/transform/42"
run_bench "3. 2-Backend Parallel Fan-Out"  "http://127.0.0.1:${GATEWAY_PORT}/bench/fanout/42"
run_bench "4. JWT HS256 + IP RateLimit"    "http://127.0.0.1:${GATEWAY_PORT}/bench/secure" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
run_bench "5. In-Memory Cached GET"        "http://127.0.0.1:${GATEWAY_PORT}/bench/cached"
run_bench "6. Compressed JSON (~4KB gzip)" "http://127.0.0.1:${GATEWAY_PORT}/bench/compressed" \
  -H "Accept-Encoding: gzip"
run_bench "7. Compressed JSON (~4KB br)"   "http://127.0.0.1:${GATEWAY_PORT}/bench/compressed" \
  -H "Accept-Encoding: br"
run_bench "8. Global RateLimit Only"       "http://127.0.0.1:${GATEWAY_PORT}/bench/ratelimited"
run_bench "9. Cache Miss (unique keys)"    "http://127.0.0.1:${GATEWAY_PORT}/bench/cache-miss\\?k=[a-z0-9]{16}" \
  --rand-regex-url

echo "=================================================================================================="

RSS_KB="$(ps -o rss= -p "$AXLE_PID" | tr -d ' ')"
RSS_MB="$(python3 -c "print(f'{int(${RSS_KB:-0})/1024:.2f}')")"
echo ""
echo "==> Axle Process Memory (RSS): ${RSS_MB} MiB"
echo "==> Axle /__metrics snapshot (key counters):"
curl -sf "http://127.0.0.1:${GATEWAY_PORT}/__metrics" | grep -E "^axle_(http_requests_total|http_responses_total|backend_requests_total|backend_errors_total|cache_requests_total|endpoint_requests_total|cluster_redis_up|cluster_fallback_total|cache_l2_hits_total)" || true
