#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

pick_free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

DURATION="${DURATION:-5s}"
CONCURRENCY="${CONCURRENCY:-100}"
GATEWAY_PORT="${GATEWAY_PORT:-$(pick_free_port)}"
TLS_PORT="${TLS_PORT:-$(pick_free_port)}"
HIGH_ROUTES_PORT="${HIGH_ROUTES_PORT:-$(pick_free_port)}"
KUBE_GW_PORT="${KUBE_GW_PORT:-$(pick_free_port)}"
PANGOLIN_HTTP_PORT="${PANGOLIN_HTTP_PORT:-$(pick_free_port)}"
PANGOLIN_TLS_PORT="${PANGOLIN_TLS_PORT:-$(pick_free_port)}"
PANGOLIN_ADMIN_PORT="${PANGOLIN_ADMIN_PORT:-$(pick_free_port)}"
PANGOLIN_TCP_PORT="${PANGOLIN_TCP_PORT:-$(pick_free_port)}"
UPSTREAM1_PORT="${UPSTREAM1_PORT:-$(pick_free_port)}"
UPSTREAM2_PORT="${UPSTREAM2_PORT:-$(pick_free_port)}"
HIGH_ROUTE_HOSTS="${HIGH_ROUTE_HOSTS:-250}"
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
HIGH_CFG="$TMP_DIR/axle-high-routes.yaml"
UP1_PID=""
UP2_PID=""
AXLE_PID=""
EXTRA_PIDS=()

cleanup() {
  for pid in "${EXTRA_PIDS[@]:-}" "$AXLE_PID" "$UP1_PID" "$UP2_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

HAS_TLS=0
if command -v openssl >/dev/null 2>&1; then
  HAS_TLS=1
  # Generate 2 self-signed SAN certs (exact app.example.com + wildcard *.example.com) for multi-cert SNI bench
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP_DIR/exact.key" -out "$TMP_DIR/exact.crt" \
    -subj "/CN=app.example.com" -addext "subjectAltName=DNS:app.example.com" \
    >/dev/null 2>&1
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP_DIR/wild.key" -out "$TMP_DIR/wild.crt" \
    -subj "/CN=*.example.com" -addext "subjectAltName=DNS:*.example.com" \
    >/dev/null 2>&1
fi

write_main_config() {
  local primary_up="$1"
  local secondary_up="$2"
  local cfg_out="$3"
  cat > "$cfg_out" <<EOF
version: 1
name: axle-bench

server:
EOF
  if [[ "$HAS_TLS" -eq 1 ]]; then
    cat >> "$cfg_out" <<EOF
  listen: "127.0.0.1:${TLS_PORT}"
  http_listen: "127.0.0.1:${GATEWAY_PORT}"
  tls:
    certificates:
      - cert_path: "${TMP_DIR}/exact.crt"
        key_path: "${TMP_DIR}/exact.key"
        hosts: ["app.example.com"]
        default: true
      - cert_path: "${TMP_DIR}/wild.crt"
        key_path: "${TMP_DIR}/wild.key"
        hosts: ["*.example.com"]
EOF
  else
    cat >> "$cfg_out" <<EOF
  listen: "127.0.0.1:${GATEWAY_PORT}"
EOF
  fi

  cat >> "$cfg_out" <<EOF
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
      - hosts: ["http://127.0.0.1:${primary_up}", "http://127.0.0.1:${secondary_up}"]
        url_pattern: "/ping"

  # 2. Single-backend JSON transform (target + nested allow + nested mapping)
  - path: "/bench/transform/{id}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:${primary_up}", "http://127.0.0.1:${secondary_up}"]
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
      - hosts: ["http://127.0.0.1:${primary_up}"]
        url_pattern: "/users/{id}"
        group: "profile"
        target: "data"
        allow: ["id", "name", "email", "address.city"]
        mapping:
          email: "contact.email"
          address.city: "city"
      - hosts: ["http://127.0.0.1:${secondary_up}"]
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
      - hosts: ["http://127.0.0.1:${primary_up}"]
        url_pattern: "/ping"

  # 5. In-memory TTL cached GET
  - path: "/bench/cached"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "60s"
    backends:
      - hosts: ["http://127.0.0.1:${primary_up}"]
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
      - hosts: ["http://127.0.0.1:${primary_up}"]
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
      - hosts: ["http://127.0.0.1:${primary_up}"]
        url_pattern: "/ping"

  # 8. Cached endpoint driven with unique query keys (every request is a cache miss)
  - path: "/bench/cache-miss"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "60s"
    input_query_strings: ["k"]
    backends:
      - hosts: ["http://127.0.0.1:${primary_up}"]
        url_pattern: "/ping"

  # 10. Gateway API wildcard host + PathType::Prefix + header/query predicate matching + rewrite
  - hosts: ["*.example.com"]
    path: "/gw/items"
    path_type: "prefix"
    method: "ANY"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:${primary_up}"]
        url_pattern: "/ping"

  - hosts: ["*.example.com"]
    path: "/gw/items"
    path_type: "prefix"
    method: "ANY"
    match_headers:
      - name: "X-Env"
        value: "canary"
    match_query_params:
      - name: "version"
        value: "v2 beta"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:${secondary_up}"]
        strip_prefix: "/gw/items"
        add_prefix: "/ping"

  # 11. Gateway API RequestRedirect (301 with replace_prefix, zero upstream hop)
  - hosts: ["*.example.com"]
    path: "/gw/old"
    path_type: "prefix"
    method: "ANY"
    redirect:
      status_code: 301
      scheme: "https"
      replace_prefix: "/gw/new"

  # 12. Gateway API RequestMirror (10% fractional shadow traffic on POST JSON body)
  - hosts: ["*.example.com"]
    path: "/gw/mirrored"
    path_type: "prefix"
    method: "POST"
    output_encoding: "no-op"
    mirror:
      percentage: 10.0
      backend:
        hosts: ["http://127.0.0.1:${secondary_up}"]
        url_pattern: "/ping"
    backends:
      - hosts: ["http://127.0.0.1:${primary_up}"]
        url_pattern: "/ping"

  # 14. Gateway API GRPCRoute (HTTP/2 h2c + grpc-status trailers)
  - hosts: ["grpc.example.com"]
    path: "/pkg.Users/GetUser"
    path_type: "exact"
    method: "POST"
    output_encoding: "no-op"
    input_headers: ["*"]
    backends:
      - hosts: ["http://127.0.0.1:${primary_up}"]
        http2_only: true
        preserve_host: true
EOF

  if [[ "$CLUSTER_MODE" != "off" ]]; then
    cat >> "$cfg_out" <<EOF

cluster:
  enabled: true
  redis:
    url: "${REDIS_URL}"
    key_prefix: "axle-bench:$$:"
  rate_limit:
    mode: "${CLUSTER_MODE}"
EOF
  fi
}

write_main_config "$UPSTREAM1_PORT" "$UPSTREAM2_PORT" "$BENCH_CFG"

echo "==> Validating benchmark config..."
"$AXLE_BIN" check -c "$BENCH_CFG"

echo "==> Starting 2 mock upstream servers (HTTP/1.1 + HTTP/2 h2c) + Axle gateway..."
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
  local expected_code="$2"
  local url="$3"
  shift 3
  local json_out="$TMP_DIR/out.json"
  oha --no-tui --output-format json -z "$DURATION" -c "$CONCURRENCY" "$@" "$url" > "$json_out"
  python3 - "$label" "$expected_code" "$json_out" <<'PY'
import json, sys
label, expected, path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path) as f:
    d = json.load(f)
s = d["summary"]
p = d.get("latencyPercentiles", {})
rps = s.get("requestsPerSec", 0.0)
avg = s.get("average", 0.0) * 1000.0
p50 = p.get("p50", 0.0) * 1000.0
p95 = p.get("p95", 0.0) * 1000.0
p99 = p.get("p99", 0.0) * 1000.0
codes = d.get("statusCodeDistribution", {})
total = sum(codes.values()) or 1
ok_cnt = codes.get(expected, 0)
ok = (ok_cnt / total) * 100.0
mbps = s.get("sizePerSec", 0.0) / (1024.0 * 1024.0)
print(f"{label:<34} {rps:>11,.0f} {avg:>8.2f} {p50:>8.2f} {p95:>8.2f} {p99:>8.2f} {ok:>7.2f}% {mbps:>9.2f}")
PY
}

run_bench "0. Direct Upstream (baseline)"  200 "http://127.0.0.1:${UPSTREAM1_PORT}/ping"
run_bench "1. no-op Streaming PassThrough" 200 "http://127.0.0.1:${GATEWAY_PORT}/bench/noop"
run_bench "2. JSON Nested Transform"       200 "http://127.0.0.1:${GATEWAY_PORT}/bench/transform/42"
run_bench "3. 2-Backend Parallel Fan-Out"  200 "http://127.0.0.1:${GATEWAY_PORT}/bench/fanout/42"
run_bench "4. JWT HS256 + IP RateLimit"    200 "http://127.0.0.1:${GATEWAY_PORT}/bench/secure" \
  -H "Authorization: Bearer ${JWT_TOKEN}"
run_bench "5. In-Memory Cached GET"        200 "http://127.0.0.1:${GATEWAY_PORT}/bench/cached"
run_bench "6. Compressed JSON (~4KB gzip)" 200 "http://127.0.0.1:${GATEWAY_PORT}/bench/compressed" \
  -H "Accept-Encoding: gzip"
run_bench "7. Compressed JSON (~4KB br)"   200 "http://127.0.0.1:${GATEWAY_PORT}/bench/compressed" \
  -H "Accept-Encoding: br"
run_bench "8. Global RateLimit Only"       200 "http://127.0.0.1:${GATEWAY_PORT}/bench/ratelimited"
run_bench "9. Cache Miss (unique keys)"    200 "http://127.0.0.1:${GATEWAY_PORT}/bench/cache-miss\\?k=[a-z0-9]{16}" \
  --rand-regex-url
run_bench "10. GW Wildcard+Prefix+Hdr/Qry" 200 "http://127.0.0.1:${GATEWAY_PORT}/gw/items?version=v2%20beta" \
  -H "Host: api.example.com" -H "X-Env: canary"
run_bench "11. GW RequestRedirect (301)"   301 "http://127.0.0.1:${GATEWAY_PORT}/gw/old/docs?p=1" \
  -H "Host: api.example.com"
run_bench "12. GW RequestMirror (10% POST)" 200 "http://127.0.0.1:${GATEWAY_PORT}/gw/mirrored" \
  -m POST -H "Host: api.example.com" -H "Content-Type: application/json" -d '{"event":"order","id":42}'
if [[ "$HAS_TLS" -eq 1 ]]; then
  run_bench "13. Multi-Cert SNI TLS + HTTP/2" 200 "https://api.example.com/bench/noop" \
    --insecure --http2 --connect-to "api.example.com:443:127.0.0.1:${TLS_PORT}"
fi
run_bench "14. gRPC over HTTP/2 (h2c)"     200 "http://grpc.example.com/pkg.Users/GetUser" \
  --http2 -m POST -H "content-type: application/grpc" -H "te: trailers" \
  --connect-to "grpc.example.com:80:127.0.0.1:${GATEWAY_PORT}"

# 15. Live SIGHUP hot-swap under active load (toggles upstream order every 500ms)
(
  flip=0
  while kill -0 "$AXLE_PID" 2>/dev/null; do
    sleep 0.5
    if [[ "$flip" -eq 0 ]]; then
      write_main_config "$UPSTREAM2_PORT" "$UPSTREAM1_PORT" "$BENCH_CFG.tmp"
      flip=1
    else
      write_main_config "$UPSTREAM1_PORT" "$UPSTREAM2_PORT" "$BENCH_CFG.tmp"
      flip=0
    fi
    mv -f "$BENCH_CFG.tmp" "$BENCH_CFG"
    kill -HUP "$AXLE_PID" 2>/dev/null || break
  done
) &
SIGHUP_LOOP_PID=$!
EXTRA_PIDS+=("$SIGHUP_LOOP_PID")
run_bench "15. Live SIGHUP Swap Under Load" 200 "http://127.0.0.1:${GATEWAY_PORT}/bench/noop"
kill "$SIGHUP_LOOP_PID" 2>/dev/null || true
wait "$SIGHUP_LOOP_PID" 2>/dev/null || true

RSS_KB="$(ps -o rss= -p "$AXLE_PID" | tr -d ' ')"
RSS_MB="$(python3 -c "print(f'{int(${RSS_KB:-0})/1024:.2f}')")"
METRICS_SNAP="$(curl -sf "http://127.0.0.1:${GATEWAY_PORT}/__metrics" | grep -E "^axle_(http_requests_total|http_responses_total|backend_requests_total|backend_errors_total|cache_requests_total|endpoint_requests_total|cluster_redis_up|cluster_fallback_total|cache_l2_hits_total)" || true)"

# 16. High-Route-Count Table (250 virtual hosts x 2 prefix paths = 500 routes)
python3 - "$HIGH_CFG" "$HIGH_ROUTES_PORT" "$UPSTREAM1_PORT" "$HIGH_ROUTE_HOSTS" <<'PY'
import sys
out_path, port, up1, n_hosts = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
lines = [
    "version: 1",
    "name: axle-high-routes",
    "server:",
    f'  listen: "127.0.0.1:{port}"',
    '  timeout: "5s"',
    "  pool_max_idle_per_host: 256",
    "  tcp_nodelay: true",
    "  access_log: false",
    "logging:",
    '  level: "warn"',
    "endpoints:",
]
for i in range(n_hosts):
    h = f"svc-{i:03d}.bench.local"
    for p in ("/api", "/v2"):
        lines += [
            f'  - hosts: ["{h}"]',
            f'    path: "{p}"',
            '    path_type: "prefix"',
            '    method: "ANY"',
            '    output_encoding: "no-op"',
            "    backends:",
            f'      - hosts: ["http://127.0.0.1:{up1}"]',
            '        url_pattern: "/ping"',
        ]
with open(out_path, "w") as f:
    f.write("\n".join(lines) + "\n")
PY

HR_START_NS="$(date +%s%N)"
"$AXLE_BIN" run -c "$HIGH_CFG" &
HR_PID=$!
EXTRA_PIDS+=("$HR_PID")
for _ in $(seq 1 100); do
  if ! kill -0 "$HR_PID" 2>/dev/null; then
    echo "ERROR: High-route Axle instance exited unexpectedly" >&2
    exit 1
  fi
  if curl -sf "http://127.0.0.1:${HIGH_ROUTES_PORT}/__health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.02
done
if ! curl -sf "http://127.0.0.1:${HIGH_ROUTES_PORT}/__health" >/dev/null 2>&1; then
  echo "ERROR: High-route Axle instance did not become ready" >&2
  exit 1
fi
HR_END_NS="$(date +%s%N)"
HR_BOOT_MS="$(python3 -c "print(f'{(${HR_END_NS}-${HR_START_NS})/1e6:.1f}')")"
LAST_HOST="$(printf 'svc-%03d.bench.local' $((HIGH_ROUTE_HOSTS - 1)))"
TOTAL_ROUTES=$((HIGH_ROUTE_HOSTS * 2))
run_bench "16. High-Route Table (${TOTAL_ROUTES} routes)" 200 "http://127.0.0.1:${HIGH_ROUTES_PORT}/v2/items" \
  -H "Host: ${LAST_HOST}"
HR_RSS_KB="$(ps -o rss= -p "$HR_PID" | tr -d ' ')"
HR_RSS_MB="$(python3 -c "print(f'{int(${HR_RSS_KB:-0})/1024:.2f}')")"
kill "$HR_PID" 2>/dev/null || true
wait "$HR_PID" 2>/dev/null || true

# 17. Live K8s Controller (`axle kube`) EndpointSlice WATCH hot-swap under load (when `k8s` feature is enabled)
KUBE_SWAP_NOTE=""
if "$AXLE_BIN" help kube >/dev/null 2>&1; then
  KUBE_API_PORT_FILE="$TMP_DIR/kube-api.port"
  KUBE_SWAPS_FILE="$TMP_DIR/kube-swaps.count"
  KUBECONFIG_PATH="$TMP_DIR/kubeconfig.yaml"
  python3 - "$KUBE_API_PORT_FILE" "$KUBE_SWAPS_FILE" "$UPSTREAM1_PORT" "$UPSTREAM2_PORT" <<'PY' &
import http.server, json, queue, socketserver, sys, threading, time

port_file, swaps_file, up1, up2 = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
watch_queues = []
watch_lock = threading.Lock()
state = {"port": up1, "rv": 1, "swaps": 0}

def make_slice(port, rv):
    return {
        "metadata": {
            "name": "bench-svc-slice",
            "namespace": "bench",
            "resourceVersion": str(rv),
            "labels": {"kubernetes.io/service-name": "bench-svc"},
        },
        "addressType": "IPv4",
        "endpoints": [{"addresses": ["127.0.0.1"], "conditions": {"ready": True}}],
        "ports": [{"name": "http", "port": port}],
    }

LISTS = {
    "/apis/gateway.networking.k8s.io/v1/gatewayclasses": [
        {"metadata": {"name": "axle", "generation": 1}, "spec": {"controllerName": "axle.io/gateway-controller"}}
    ],
    "/apis/gateway.networking.k8s.io/v1/gateways": [
        {
            "metadata": {"name": "bench-gw", "namespace": "bench", "generation": 1},
            "spec": {
                "gatewayClassName": "axle",
                "listeners": [{
                    "name": "http", "hostname": "k8s.example.com", "port": 8080, "protocol": "HTTP",
                    "allowedRoutes": {"namespaces": {"from": "All"}},
                }],
            },
        }
    ],
    "/apis/gateway.networking.k8s.io/v1/httproutes": [
        {
            "metadata": {"name": "bench-route", "namespace": "bench", "generation": 1},
            "spec": {
                "parentRefs": [{"name": "bench-gw", "namespace": "bench", "sectionName": "http"}],
                "hostnames": ["k8s.example.com"],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/ping"}}],
                    "backendRefs": [{"name": "bench-svc", "port": 80}],
                }],
            },
        }
    ],
    "/api/v1/services": [
        {"metadata": {"name": "bench-svc", "namespace": "bench"}, "spec": {"ports": [{"name": "http", "port": 80}]}}
    ],
    "/api/v1/secrets": [],
    "/apis/gateway.networking.k8s.io/v1/referencegrants": [],
    "/apis/gateway.networking.k8s.io/v1/grpcroutes": [],
}

class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def do_PATCH(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 0:
            self.rfile.read(n)
        body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        path, _, query = self.path.partition("?")
        if "watch=true" in query:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            q = queue.Queue()
            with watch_lock:
                watch_queues.append((path, q))
            try:
                while True:
                    line = q.get()
                    chunk = f"{len(line):x}\r\n".encode() + line + b"\r\n"
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except Exception:
                pass
            return
        if path == "/apis/discovery.k8s.io/v1/endpointslices":
            items = [make_slice(state["port"], state["rv"])]
        elif path in LISTS:
            items = LISTS[path]
        else:
            body = b'{"code":404,"reason":"NotFound"}'
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"metadata": {"resourceVersion": str(state["rv"])}, "items": items}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def emitter():
    while True:
        time.sleep(0.5)
        state["port"] = up2 if state["port"] == up1 else up1
        state["rv"] += 1
        state["swaps"] += 1
        with open(swaps_file, "w") as f:
            f.write(str(state["swaps"]))
        ev = (json.dumps({"type": "MODIFIED", "object": make_slice(state["port"], state["rv"])}) + "\n").encode()
        with watch_lock:
            for p, q in list(watch_queues):
                if p == "/apis/discovery.k8s.io/v1/endpointslices":
                    q.put(ev)

httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w") as f:
    f.write(str(httpd.server_address[1]))
threading.Thread(target=emitter, daemon=True).start()
httpd.serve_forever()
PY
  MOCK_KUBE_PID=$!
  EXTRA_PIDS+=("$MOCK_KUBE_PID")
  for _ in $(seq 1 50); do
    [[ -s "$KUBE_API_PORT_FILE" ]] && break
    sleep 0.05
  done
  KUBE_API_PORT="$(cat "$KUBE_API_PORT_FILE")"
  cat > "$KUBECONFIG_PATH" <<EOF
apiVersion: v1
kind: Config
current-context: bench
clusters:
  - name: bench
    cluster:
      server: "http://127.0.0.1:${KUBE_API_PORT}"
contexts:
  - name: bench
    context:
      cluster: bench
      user: bench
users:
  - name: bench
    user:
      token: "bench-token"
EOF
  "$AXLE_BIN" kube \
    --mode=gateway \
    --kubeconfig="$KUBECONFIG_PATH" \
    --listen="127.0.0.1:${KUBE_GW_PORT}" \
    --no-leader-election \
    --log-level=warn &
  KUBE_AXLE_PID=$!
  EXTRA_PIDS+=("$KUBE_AXLE_PID")
  for _ in $(seq 1 100); do
    if ! kill -0 "$KUBE_AXLE_PID" 2>/dev/null; then
      echo "ERROR: axle kube controller exited unexpectedly" >&2
      exit 1
    fi
    if curl -sf "http://127.0.0.1:${KUBE_GW_PORT}/__ready" >/dev/null 2>&1; then
      break
    fi
    sleep 0.05
  done
  if ! curl -sf "http://127.0.0.1:${KUBE_GW_PORT}/__ready" >/dev/null 2>&1; then
    echo "ERROR: axle kube controller did not become ready" >&2
    exit 1
  fi
  SWAPS_BEFORE="$(cat "$KUBE_SWAPS_FILE" 2>/dev/null || echo 0)"
  run_bench "17. Live K8s WATCH Swap (kube)" 200 "http://127.0.0.1:${KUBE_GW_PORT}/ping" \
    -H "Host: k8s.example.com"
  SWAPS_AFTER="$(cat "$KUBE_SWAPS_FILE" 2>/dev/null || echo 0)"
  KUBE_RSS_KB="$(ps -o rss= -p "$KUBE_AXLE_PID" | tr -d ' ')"
  KUBE_RSS_MB="$(python3 -c "print(f'{int(${KUBE_RSS_KB:-0})/1024:.2f}')")"
  KUBE_SWAP_NOTE="==> Live K8s Controller (axle kube): $((SWAPS_AFTER - SWAPS_BEFORE)) live EndpointSlice WATCH swaps during load | RSS: ${KUBE_RSS_MB} MiB"
  kill "$KUBE_AXLE_PID" "$MOCK_KUBE_PID" 2>/dev/null || true
  wait "$KUBE_AXLE_PID" "$MOCK_KUBE_PID" 2>/dev/null || true
fi

# 18-23. Pangolin DMZ Edge Mode (`axle pangolin`) — Traefik v3 rules, Badger SSO forward-auth,
#        ordered path ops + sticky cookies, per-host mTLS + H2, raw L4 TCP proxy, and live poller hot-swap.
PANGOLIN_NOTE=""
if "$AXLE_BIN" help pangolin >/dev/null 2>&1; then
  PG_DIR="$TMP_DIR/pangolin"
  mkdir -p "$PG_DIR/acme"
  PG_CA_PEM=""
  PG_HAS_TLS=0
  if [[ "$HAS_TLS" -eq 1 ]]; then
    PG_HAS_TLS=1
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
      -keyout "$PG_DIR/server.key" -out "$PG_DIR/server.crt" \
      -subj "/CN=app.example.com" \
      -addext "subjectAltName=DNS:app.example.com,DNS:dash.example.com,DNS:sso.example.com,DNS:rewrite.example.com,DNS:mtls.example.com,DNS:*.wild.example.com" \
      >/dev/null 2>&1
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
      -keyout "$PG_DIR/ca.key" -out "$PG_DIR/ca.crt" \
      -subj "/CN=Pangolin Bench Client CA" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      >/dev/null 2>&1
    openssl req -newkey rsa:2048 -nodes \
      -keyout "$PG_DIR/client.key" -out "$PG_DIR/client.csr" \
      -subj "/CN=bench-device/O=Axle Bench" \
      >/dev/null 2>&1
    cat > "$PG_DIR/client_ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:bench-device.local
EOF
    openssl x509 -req -in "$PG_DIR/client.csr" -CA "$PG_DIR/ca.crt" -CAkey "$PG_DIR/ca.key" \
      -CAcreateserial -out "$PG_DIR/client.crt" -days 1 -extfile "$PG_DIR/client_ext.cnf" \
      >/dev/null 2>&1
    PG_CA_PEM="$PG_DIR/ca.crt"
  fi

  PG_DYN_YML="$PG_DIR/dynamic_config.yml"
  cat > "$PG_DYN_YML" <<EOF
http:
  middlewares:
    badger:
      plugin:
        badger:
          disableForwardAuth: true
          disableDefaultCFIPs: true
  routers:
    dash-next:
      entryPoints: [web, websecure]
      rule: "Host(\`dash.example.com\`) && !PathPrefix(\`/api/v1\`)"
      middlewares: [badger]
      service: next-service
  services:
    next-service:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:${UPSTREAM1_PORT}"
EOF

  PG_API_PORT_FILE="$PG_DIR/api.port"
  PG_SWAP_FLAG="$PG_DIR/swap.enabled"
  PG_SWAP_COUNT="$PG_DIR/swap.count"
  python3 - "$PG_API_PORT_FILE" "$PG_SWAP_FLAG" "$PG_SWAP_COUNT" \
    "$UPSTREAM1_PORT" "$UPSTREAM2_PORT" "$PANGOLIN_TCP_PORT" "$PG_CA_PEM" "$PG_HAS_TLS" <<'PY' &
import http.server, json, os, socketserver, sys, threading, time

port_file, swap_flag, swap_count_file = sys.argv[1], sys.argv[2], sys.argv[3]
up1, up2, raw_tcp_port = int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
ca_pem_path, has_tls = sys.argv[7], int(sys.argv[8])
ca_pem = open(ca_pem_path).read() if has_tls and ca_pem_path and os.path.exists(ca_pem_path) else ""

state = {"flip": False, "swaps": 0}
lock = threading.Lock()

def build_cfg():
    with lock:
        primary = up2 if state["flip"] else up1
        secondary = up1 if state["flip"] else up2
    cfg = {
        "http": {
            "middlewares": {
                "m-strip": {"stripPrefix": {"prefixes": ["/legacy"]}},
                "m-add": {"addPrefix": {"prefix": "/v2"}},
                "m-regex": {"replacePathRegex": {"regex": "^/v2/items/([0-9]+)", "replacement": "/ping"}},
                "m-hdrs": {
                    "headers": {
                        "customRequestHeaders": {"X-Pangolin-Bench": "1"},
                        "customResponseHeaders": {"X-Edge": "axle-pangolin"},
                    }
                },
                "m-mtls-hdrs": {"passTLSClientCert": {"pem": False}},
            },
            "routers": {
                "1-host": {
                    "entryPoints": ["web", "websecure"],
                    "rule": "Host(`app.example.com`)",
                    "service": "svc-dual",
                    "priority": 100,
                },
                "2-sso": {
                    "entryPoints": ["web", "websecure"],
                    "middlewares": ["badger"],
                    "rule": "Host(`sso.example.com`)",
                    "service": "svc-primary",
                    "priority": 100,
                },
                "3-ops-sticky": {
                    "entryPoints": ["web", "websecure"],
                    "middlewares": ["m-strip", "m-add", "m-regex", "m-hdrs"],
                    "rule": "HostRegexp(`^[^.]+\\.wild\\.example\\.com$`)",
                    "service": "svc-sticky",
                    "priority": 100,
                },
                "4-mtls": {
                    "entryPoints": ["websecure"],
                    "middlewares": ["m-mtls-hdrs"],
                    "rule": "Host(`mtls.example.com`)",
                    "service": "svc-primary",
                    "priority": 100,
                    "tls": {"options": "bench-mtls"} if has_tls else {},
                },
                "5-swap": {
                    "entryPoints": ["web"],
                    "rule": "Host(`swap.example.com`)",
                    "service": "svc-swap",
                    "priority": 100,
                },
            },
            "services": {
                "svc-primary": {"loadBalancer": {"servers": [{"url": f"http://127.0.0.1:{up1}"}]}},
                "svc-dual": {
                    "loadBalancer": {
                        "servers": [{"url": f"http://127.0.0.1:{up1}"}, {"url": f"http://127.0.0.1:{up2}"}]
                    }
                },
                "svc-sticky": {
                    "loadBalancer": {
                        "servers": [
                            {"url": f"http://127.0.0.1:{up1}", "weight": 3},
                            {"url": f"http://127.0.0.1:{up2}", "weight": 1},
                        ],
                        "sticky": {"cookie": {"name": "p_sticky", "httpOnly": True}},
                    }
                },
                "svc-swap": {
                    "loadBalancer": {
                        "servers": [{"url": f"http://127.0.0.1:{primary}"}, {"url": f"http://127.0.0.1:{secondary}"}]
                    }
                },
            },
        },
        "tcp": {
            "routers": {
                "raw-tcp": {
                    "entryPoints": [f"tcp-{raw_tcp_port}"],
                    "rule": "HostSNI(`*`)",
                    "service": "raw-tcp-svc",
                }
            },
            "services": {
                "raw-tcp-svc": {"loadBalancer": {"servers": [{"address": f"127.0.0.1:{up1}"}]}}
            },
        },
    }
    if has_tls and ca_pem:
        cfg["tls"] = {
            "options": {
                "bench-mtls": {
                    "clientAuth": {"caFiles": [ca_pem], "clientAuthType": "RequireAndVerifyClientCert"}
                }
            }
        }
    return cfg

def flipper():
    while True:
        time.sleep(0.5)
        if os.path.exists(swap_flag):
            with lock:
                state["flip"] = not state["flip"]
                state["swaps"] += 1
                cnt = state["swaps"]
            with open(swap_count_file, "w") as f:
                f.write(str(cnt))

class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == "/api/v1/traefik-config":
            body = json.dumps(build_cfg()).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w") as f:
    f.write(str(httpd.server_address[1]))
threading.Thread(target=flipper, daemon=True).start()
httpd.serve_forever()
PY
  MOCK_PG_PID=$!
  EXTRA_PIDS+=("$MOCK_PG_PID")
  for _ in $(seq 1 50); do
    [[ -s "$PG_API_PORT_FILE" ]] && break
    sleep 0.05
  done
  PG_API_PORT="$(cat "$PG_API_PORT_FILE")"

  PG_ARGS=(
    pangolin
    "--endpoint=http://127.0.0.1:${PG_API_PORT}/api/v1/traefik-config"
    "--api-base-url=http://127.0.0.1:${UPSTREAM1_PORT}/api/v1"
    "--poll-interval=300ms"
    "--dynamic-config=${PG_DYN_YML}"
    "--admin-listen=127.0.0.1:${PANGOLIN_ADMIN_PORT}"
    "--acme-disable"
    "--acme-storage=${PG_DIR}/acme"
    "--disable-default-cf-ips"
    "--l4-bind-ip=127.0.0.1"
    "--log-level=warn"
  )
  if [[ "$PG_HAS_TLS" -eq 1 ]]; then
    PG_ARGS+=(
      "--listen=127.0.0.1:${PANGOLIN_TLS_PORT}"
      "--http-listen=127.0.0.1:${PANGOLIN_HTTP_PORT}"
      "--static-cert=${PG_DIR}/server.crt"
      "--static-key=${PG_DIR}/server.key"
    )
  else
    PG_ARGS+=(
      "--no-tls"
      "--listen=127.0.0.1:${PANGOLIN_HTTP_PORT}"
    )
  fi

  "$AXLE_BIN" "${PG_ARGS[@]}" &
  PG_AXLE_PID=$!
  EXTRA_PIDS+=("$PG_AXLE_PID")
  for _ in $(seq 1 100); do
    if ! kill -0 "$PG_AXLE_PID" 2>/dev/null; then
      echo "ERROR: axle pangolin exited unexpectedly" >&2
      exit 1
    fi
    if curl -sf "http://127.0.0.1:${PANGOLIN_ADMIN_PORT}/__ready" >/dev/null 2>&1; then
      break
    fi
    sleep 0.05
  done
  if ! curl -sf "http://127.0.0.1:${PANGOLIN_ADMIN_PORT}/__ready" >/dev/null 2>&1; then
    echo "ERROR: axle pangolin did not become ready" >&2
    exit 1
  fi
  sleep 0.15

  PG_STICKY="$(curl -sI -H "Host: t1.wild.example.com" "http://127.0.0.1:${PANGOLIN_HTTP_PORT}/legacy/items/42" \
    | awk -F': ' 'tolower($1)=="set-cookie"{print $2}' | cut -d';' -f1 | tr -d '\r')"

  run_bench "18. Pangolin Traefik PassThrough" 200 "http://127.0.0.1:${PANGOLIN_HTTP_PORT}/ping" \
    -H "Host: app.example.com"
  run_bench "19. Pangolin Badger SSO Auth"     200 "http://127.0.0.1:${PANGOLIN_HTTP_PORT}/ping" \
    -H "Host: sso.example.com" -H "Cookie: app=1; p_session_token=bench-tok"
  run_bench "20. Pangolin PathOps+Sticky"      200 "http://127.0.0.1:${PANGOLIN_HTTP_PORT}/legacy/items/42" \
    -H "Host: t1.wild.example.com" -H "Cookie: ${PG_STICKY}"
  if [[ "$PG_HAS_TLS" -eq 1 ]]; then
    run_bench "21. Pangolin Per-Host mTLS H2"  200 "https://mtls.example.com/ping" \
      --insecure --http2 --cert "$PG_DIR/client.crt" --key "$PG_DIR/client.key" \
      --connect-to "mtls.example.com:443:127.0.0.1:${PANGOLIN_TLS_PORT}"
  fi
  run_bench "22. Pangolin Raw L4 TCP Proxy"    200 "http://127.0.0.1:${PANGOLIN_TCP_PORT}/ping"

  touch "$PG_SWAP_FLAG"
  PG_SWAPS_BEFORE="$(cat "$PG_SWAP_COUNT" 2>/dev/null || echo 0)"
  run_bench "23. Live Pangolin Poller Swap"    200 "http://127.0.0.1:${PANGOLIN_HTTP_PORT}/ping" \
    -H "Host: swap.example.com"
  rm -f "$PG_SWAP_FLAG"
  PG_SWAPS_AFTER="$(cat "$PG_SWAP_COUNT" 2>/dev/null || echo 0)"
  PG_RSS_KB="$(ps -o rss= -p "$PG_AXLE_PID" | tr -d ' ')"
  PG_RSS_MB="$(python3 -c "print(f'{int(${PG_RSS_KB:-0})/1024:.2f}')")"
  PANGOLIN_NOTE="==> Live Pangolin Edge (axle pangolin): $((PG_SWAPS_AFTER - PG_SWAPS_BEFORE)) live poller hot-swaps during load | RSS: ${PG_RSS_MB} MiB"
  kill "$PG_AXLE_PID" "$MOCK_PG_PID" 2>/dev/null || true
  wait "$PG_AXLE_PID" "$MOCK_PG_PID" 2>/dev/null || true
fi

echo "=================================================================================================="
echo ""
echo "==> Axle Process Memory (RSS, main suite): ${RSS_MB} MiB"
echo "==> High-Route Table (${TOTAL_ROUTES} routes): ready in ${HR_BOOT_MS} ms | RSS: ${HR_RSS_MB} MiB"
if [[ -n "$KUBE_SWAP_NOTE" ]]; then
  echo "$KUBE_SWAP_NOTE"
fi
if [[ -n "$PANGOLIN_NOTE" ]]; then
  echo "$PANGOLIN_NOTE"
fi
echo "==> Axle /__metrics snapshot (key counters):"
printf '%s\n' "$METRICS_SNAP"
