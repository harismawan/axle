#!/usr/bin/env bash
# Fair, CPU-pinned, interleaved 6-way benchmark harness:
#   Axle vs NGINX vs Traefik vs Kong (DB-less) vs KrakenD vs Tyk
#
# Pins processes to disjoint CPU cores (default for an 8-core host):
#   - Gateway under test : cores 0-1 (2 workers / threads / GOMAXPROCS=2)
#   - Mock upstream 1    : core 2
#   - Mock upstream 2    : core 3 (also hosts ephemeral Redis when Tyk is enabled)
#   - Load generator     : cores 4-7 (oha)
#
# Usage:
#   scripts/bench_compare.sh
#   TARGETS=axle,nginx,traefik scripts/bench_compare.sh
#   TARGETS=axle,kong,krakend,tyk ROUNDS=3 DURATION=4s scripts/bench_compare.sh
#   DRY_RUN=1 scripts/bench_compare.sh
#
# Environment variables:
#   TARGETS=axle,nginx,traefik,kong,krakend,tyk  Comma-separated gateways to run
#   ROUNDS=3                                     Interleaved rounds (rotating order)
#   DURATION=4s                                  Measured duration per scenario/round
#   WARMUP=1s                                    Discarded warmup duration per scenario
#   CONCURRENCY=100                              oha concurrent connections
#   GW_CORES=0-1                                 CPU affinity for gateway under test
#   UP1_CORES=2                                  CPU affinity for mock upstream 1
#   UP2_CORES=3                                  CPU affinity for mock upstream 2 (+ Tyk Redis)
#   OHA_CORES=4-7                                CPU affinity for oha load generator
#   AXLE_BIN=...                                 Optional prebuilt axle release binary
#   MOCK_BIN=...                                 Optional prebuilt mock_upstream binary
#   OUT_JSON=...                                 Optional path to save raw JSON results
#   DRY_RUN=0                                    Set to 1 to verify configs without load test
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

for bin in oha taskset python3 curl openssl; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "ERROR: '$bin' not found in PATH" >&2
    exit 1
  fi
done

TARGETS="${TARGETS:-axle,nginx,traefik,kong,krakend,tyk}"
NEEDS_DOCKER=0
IFS=',' read -ra TARGET_ARR <<< "$TARGETS"
for t in "${TARGET_ARR[@]}"; do
  t="$(echo "$t" | tr -d '[:space:]')"
  case "$t" in
    axle) ;;
    nginx|traefik|kong|krakend|tyk) NEEDS_DOCKER=1 ;;
    *)
      echo "ERROR: unknown target '$t' (expected: axle, nginx, traefik, kong, krakend, tyk)" >&2
      exit 1
      ;;
  esac
done

if [[ "$NEEDS_DOCKER" -eq 1 ]] && ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: 'docker' not found in PATH (required for non-Axle targets)" >&2
  exit 1
fi

MOCK_BIN="${MOCK_BIN:-}"
if [[ -z "$MOCK_BIN" ]]; then
  if [[ ! -x "$ROOT_DIR/target/release/examples/mock_upstream" ]]; then
    echo "==> Building release mock_upstream..."
    cargo build --release --example mock_upstream --quiet
  fi
  MOCK_BIN="$ROOT_DIR/target/release/examples/mock_upstream"
fi

AXLE_BIN="${AXLE_BIN:-}"
if [[ -z "$AXLE_BIN" ]]; then
  if [[ ! -x "$ROOT_DIR/target/release/axle" ]]; then
    echo "==> Building release axle binary..."
    cargo build --release --bin axle --quiet
  fi
  AXLE_BIN="$ROOT_DIR/target/release/axle"
fi

PERF_BIN="${PERF_BIN:-}"
if [[ -z "$PERF_BIN" ]]; then
  if [[ ! -x "$ROOT_DIR/target/release/examples/perf_test" ]]; then
    echo "==> Building release perf_test (HTTP/3 load driver)..."
    cargo build --release --example perf_test --quiet
  fi
  PERF_BIN="$ROOT_DIR/target/release/examples/perf_test"
fi

export AXLE_BIN MOCK_BIN PERF_BIN TARGETS
export ROUNDS="${ROUNDS:-3}"
export DURATION="${DURATION:-4s}"
export WARMUP="${WARMUP:-1s}"
export CONCURRENCY="${CONCURRENCY:-100}"
export GW_CORES="${GW_CORES:-0-1}"
export UP1_CORES="${UP1_CORES:-2}"
export UP2_CORES="${UP2_CORES:-3}"
export OHA_CORES="${OHA_CORES:-4-7}"
export OUT_JSON="${OUT_JSON:-}"
export DRY_RUN="${DRY_RUN:-0}"

exec python3 - <<'PYEOF'
import base64
import gzip
import hashlib
import hmac
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])

AXLE_BIN = os.environ["AXLE_BIN"]
MOCK_BIN = os.environ["MOCK_BIN"]
PERF_BIN = os.environ["PERF_BIN"]
TARGETS = [t.strip() for t in os.environ["TARGETS"].split(",") if t.strip()]
ROUNDS = int(os.environ["ROUNDS"])
DURATION = os.environ["DURATION"]
WARMUP = os.environ["WARMUP"]
CONCURRENCY = int(os.environ["CONCURRENCY"])
GW_CORES = os.environ["GW_CORES"]
UP1_CORES = os.environ["UP1_CORES"]
UP2_CORES = os.environ["UP2_CORES"]
OHA_CORES = os.environ["OHA_CORES"]
OUT_JSON = os.environ["OUT_JSON"]
DRY_RUN = os.environ["DRY_RUN"] == "1"

# Count pinned proxy cores for worker_processes / GOMAXPROCS parity
def count_cpuset(spec: str) -> int:
    total = 0
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            total += int(hi) - int(lo) + 1
        elif part:
            total += 1
    return max(1, total)

GW_WORKERS = count_cpuset(GW_CORES)

IMAGES = {
    "nginx": "nginx:alpine",
    "traefik": "traefik:v3",
    "kong": "kong:3.9",
    "krakend": "krakend:2.13",
    "tyk": "tykio/tyk-gateway:v5.8",
    "redis": "redis:8-alpine",
}

JWT_SECRET = "axle-bench-jwt-secret-2026-0123456789"
JWT_ISS = "bench-iss"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt() -> str:
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "bench-key"}, separators=(",", ":")).encode())
    p = b64u(
        json.dumps(
            {"iss": JWT_ISS, "sub": "usr_42", "role": "admin", "exp": 4102444800},
            separators=(",", ":"),
        ).encode()
    )
    sig = b64u(hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


JWT_TOKEN = make_jwt()

ALL_SCENARIOS = [
    ("noop", "HTTP/1.1 Passthrough (2-UP LB)", 200),
    ("large", "Large Payload (~4 KiB JSON)", 200),
    ("gzip", "Gzip Compression (~4 KiB)", 200),
    ("tls_h2", "TLS + HTTP/2 Passthrough", 200),
    ("http3", "TLS + HTTP/3 (QUIC) Passthrough", 200),
    ("static_raw", "Static SPA Asset (~4 KiB JS)", 200),
    ("static_gzip", "Static SPA Asset (~4 KiB, gzip)", 200),
    ("l4_tcp", "L4 TCP Proxy (raw byte stream)", 200),
    ("l4_udp", "L4 UDP Proxy (64B echo pps)", 200),
    ("redirect", "301 Redirect (no upstream)", 301),
    ("ratelimit", "Per-IP / Local Rate Limit", 200),
    ("hdr_rewrite", "Header+Prefix Match & Rewrite", 200),
    ("cached", "Response Cache Hit", 200),
    ("transform", "JSON Transform (single backend)", 200),
    ("fanout", "2-Backend Parallel Fan-Out", 200),
    ("jwt", "JWT HS256 Auth + Passthrough", 200),
]

SUPPORTED = {
    "axle": {"noop", "large", "gzip", "tls_h2", "http3", "static_raw", "static_gzip", "l4_tcp", "l4_udp", "redirect", "ratelimit", "hdr_rewrite", "cached", "transform", "fanout", "jwt"},
    "nginx": {"noop", "large", "gzip", "tls_h2", "http3", "static_raw", "static_gzip", "l4_tcp", "l4_udp", "redirect", "ratelimit", "hdr_rewrite", "cached"},
    "traefik": {"noop", "large", "gzip", "tls_h2", "http3", "l4_tcp", "l4_udp", "redirect", "ratelimit", "hdr_rewrite"},
    "kong": {"noop", "large", "gzip", "tls_h2", "ratelimit", "hdr_rewrite", "cached", "jwt"},
    "krakend": {"noop", "large", "tls_h2", "ratelimit", "transform", "fanout", "jwt"},
    "tyk": {"noop", "large", "tls_h2", "ratelimit", "cached", "jwt"},
}


_USED_PORTS: set[int] = set()


def free_port() -> int:
    for _ in range(256):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as st:
            st.bind(("127.0.0.1", 0))
            port = st.getsockname()[1]
        if port in _USED_PORTS:
            continue
        # Ensure the same port is also free for UDP (HTTP/3 QUIC / L4 UDP).
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as su:
                su.bind(("127.0.0.1", port))
        except OSError:
            continue
        _USED_PORTS.add(port)
        return port
    raise RuntimeError("failed to allocate free TCP+UDP port")


def chmod_readable(path: str):
    os.chmod(path, 0o644)


def read_pids_cpu_ticks(pids: list[int]) -> int:
    total = 0
    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat", "r") as f:
                data = f.read()
            rest = data[data.rfind(")") + 2 :].split()
            total += int(rest[11]) + int(rest[12])
        except (FileNotFoundError, ProcessLookupError, ValueError, IndexError):
            pass
    return total


def read_pids_rss_kb(pids: list[int]) -> int:
    total = 0
    for pid in pids:
        try:
            with open(f"/proc/{pid}/status", "r") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        total += int(line.split()[1])
                        break
        except (FileNotFoundError, ProcessLookupError, ValueError):
            pass
    return total


def docker_container_pids(name: str) -> list[int]:
    out = subprocess.check_output(
        ["docker", "top", name, "-o", "pid"], text=True, stderr=subprocess.DEVNULL
    )
    return [int(line.strip()) for line in out.splitlines()[1:] if line.strip().isdigit()]


def wait_http_ready(
    url: str, timeout_s: float = 25.0, headers: dict | None = None, insecure_tls: bool = False
) -> float:
    t0 = time.perf_counter()
    deadline = t0 + timeout_s
    while time.perf_counter() < deadline:
        if insecure_tls:
            cmd = ["curl", "-sf", "-k", "--http2", "-o", "/dev/null"]
            for k, v in (headers or {}).items():
                cmd += ["-H", f"{k}: {v}"]
            cmd.append(url)
            if subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                return (time.perf_counter() - t0) * 1000.0
        else:
            req = urllib.request.Request(url, headers=headers or {})
            try:
                with urllib.request.urlopen(req, timeout=0.5) as resp:
                    resp.read()
                    if resp.status == 200:
                        return (time.perf_counter() - t0) * 1000.0
            except Exception:
                pass
        time.sleep(0.05)
    raise RuntimeError(f"Service did not become ready at {url} within {timeout_s}s")


def generate_certs(tmpdir: str) -> tuple[str, str]:
    cert = os.path.join(tmpdir, "server.crt")
    key = os.path.join(tmpdir, "server.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", key, "-out", cert,
            "-subj", "/CN=app.example.com",
            "-addext", "subjectAltName=DNS:app.example.com,DNS:*.example.com",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    chmod_readable(cert)
    chmod_readable(key)
    return cert, key


# ---------------------------------------------------------------------------
# Config generators
# ---------------------------------------------------------------------------

def write_axle_main(path: str, hp: int, tp: int, l4_tcp_p: int, l4_udp_p: int, up1: int, up2: int, up_udp: int, cert: str, key: str, static_dir: str):
    cfg = f"""version: 1
name: axle-compare-bench

server:
  listen: "127.0.0.1:{tp}"
  http_listen: "127.0.0.1:{hp}"
  http3: true
  tls:
    certificates:
      - cert_path: "{cert}"
        key_path: "{key}"
        hosts: ["app.example.com", "*.example.com"]
        default: true
  timeout: "5s"
  max_body_bytes: 4194304
  pool_max_idle_per_host: 256
  pool_idle_timeout: "90s"
  tcp_nodelay: true
  metrics_enabled: false
  health_enabled: true
  access_log: false

logging:
  level: "error"

endpoints:
  - path: "/bench/noop"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{up1}", "http://127.0.0.1:{up2}"]
        url_pattern: "/ping"

  - path: "/bench/large"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{up1}"]
        url_pattern: "/large"

  - path: "/bench/compressed"
    method: "GET"
    output_encoding: "json"
    compression:
      enabled: true
      min_bytes: 512
      gzip: true
      brotli: false
    backends:
      - hosts: ["http://127.0.0.1:{up1}"]
        url_pattern: "/large"

  - path: "/bench/ratelimited"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 1000000
      burst: 1000000
      strategy: "ip"
    backends:
      - hosts: ["http://127.0.0.1:{up1}"]
        url_pattern: "/ping"

  - path: "/bench/cached"
    method: "GET"
    output_encoding: "no-op"
    cache_ttl: "60s"
    backends:
      - hosts: ["http://127.0.0.1:{up1}"]
        url_pattern: "/ping"

  - hosts: ["*.example.com"]
    path: "/gw/old"
    path_type: "prefix"
    method: "ANY"
    redirect:
      status_code: 301
      scheme: "https"
      replace_prefix: "/gw/new"

  - hosts: ["*.example.com"]
    path: "/gw/items"
    path_type: "prefix"
    method: "ANY"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{up1}"]
        url_pattern: "/ping"

  - hosts: ["*.example.com"]
    path: "/gw/items"
    path_type: "prefix"
    method: "ANY"
    match_headers:
      - name: "X-Env"
        value: "canary"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{up2}"]
        strip_prefix: "/gw/items"
        add_prefix: "/ping"

  - path: "/bench/transform/{{id}}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:{up1}"]
        url_pattern: "/users/{{id}}"
        target: "data"
        allow: ["id", "name", "email", "address"]
        mapping:
          email: "contact_email"

  - path: "/bench/fanout/{{id}}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:{up1}"]
        url_pattern: "/users/{{id}}"
        group: "profile"
        target: "data"
        allow: ["id", "name", "email"]
        mapping:
          email: "contact_email"
      - hosts: ["http://127.0.0.1:{up2}"]
        url_pattern: "/orders"
        group: "orders"
        is_collection: true

  - path: "/bench/jwt"
    method: "GET"
    output_encoding: "no-op"
    auth:
      jwt:
        secret: "{JWT_SECRET}"
        algorithm: "HS256"
    backends:
      - hosts: ["http://127.0.0.1:{up1}"]
        url_pattern: "/ping"

  - path: "/bench/static"
    path_type: "prefix"
    method: "GET"
    compression:
      enabled: true
      min_bytes: 256
      gzip: true
      brotli: false
    static_files:
      root: "{static_dir}"
      index: "index.html"
      spa_fallback: "index.html"
      precompressed: true
      cache_control: "no-cache"
      immutable_cache_control: "public, max-age=31536000, immutable"
      immutable_prefixes: ["/assets/"]

l4:
  tcp:
    - listen: "127.0.0.1:{l4_tcp_p}"
      backends: ["127.0.0.1:{up1}"]
  udp:
    - listen: "127.0.0.1:{l4_udp_p}"
      backends: ["127.0.0.1:{up_udp}"]
"""
    with open(path, "w") as f:
        f.write(cfg)
    chmod_readable(path)


def write_axle_hr(path: str, hp: int, up1: int, n_hosts: int = 250):
    lines = [
        "version: 1", "name: axle-hr", "server:",
        f'  listen: "127.0.0.1:{hp}"', '  timeout: "5s"',
        "  pool_max_idle_per_host: 256", "  tcp_nodelay: true",
        "  metrics_enabled: false", "  health_enabled: true", "  access_log: false",
        "logging:", '  level: "error"', "endpoints:",
    ]
    for i in range(n_hosts):
        h = f"svc-{i:03d}.bench.local"
        for p in ("/api", "/v2"):
            lines += [
                f'  - hosts: ["{h}"]', f'    path: "{p}"', '    path_type: "prefix"',
                '    method: "ANY"', '    output_encoding: "no-op"', "    backends:",
                f'      - hosts: ["http://127.0.0.1:{up1}"]', '        url_pattern: "/ping"',
            ]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    chmod_readable(path)


def write_nginx_main(path: str, hp: int, tp: int, l4_tcp_p: int, l4_udp_p: int, up1: int, up2: int, up_udp: int, cert: str, key: str, static_dir: str):
    cfg = f"""worker_processes {GW_WORKERS};
worker_rlimit_nofile 65535;
error_log /dev/stderr crit;
pid /tmp/nginx.pid;

events {{
    worker_connections 4096;
    use epoll;
    multi_accept on;
}}

http {{
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65s;
    keepalive_requests 1000000;
    open_file_cache max=1000 inactive=60s;
    open_file_cache_valid 60s;
    open_file_cache_min_uses 1;
    server_tokens off;

    client_body_temp_path /tmp/nginx-body;
    proxy_temp_path /tmp/nginx-proxy;
    fastcgi_temp_path /tmp/nginx-fastcgi;
    uwsgi_temp_path /tmp/nginx-uwsgi;
    scgi_temp_path /tmp/nginx-scgi;

    proxy_cache_path /dev/shm/nginx-cache levels=1:2 keys_zone=bench_cache:10m max_size=32m inactive=60s use_temp_path=off;
    limit_req_zone $binary_remote_addr zone=ip_rl:10m rate=1000000r/s;

    map $http_x_env $gw_upstream {{
        "canary" up2;
        default  up1;
    }}

    upstream up_lb {{
        server 127.0.0.1:{up1};
        server 127.0.0.1:{up2};
        keepalive 256;
        keepalive_requests 1000000;
        keepalive_timeout 90s;
    }}
    upstream up1 {{
        server 127.0.0.1:{up1};
        keepalive 256;
        keepalive_requests 1000000;
        keepalive_timeout 90s;
    }}
    upstream up2 {{
        server 127.0.0.1:{up2};
        keepalive 256;
        keepalive_requests 1000000;
        keepalive_timeout 90s;
    }}

    server {{
        listen 127.0.0.1:{hp} reuseport default_server;
        listen 127.0.0.1:{tp} ssl reuseport default_server;
        listen 127.0.0.1:{tp} quic reuseport default_server;
        http2 on;
        http3 on;

        ssl_certificate     {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_session_cache shared:SSL:10m;
        ssl_session_timeout 10m;

        proxy_http_version 1.1;
        proxy_set_header Connection "";

        location = /bench/noop {{ proxy_pass http://up_lb/ping; }}
        location = /bench/large {{ proxy_pass http://up1/large; }}
        location = /bench/compressed {{
            gzip on;
            gzip_comp_level 1;
            gzip_min_length 512;
            gzip_types application/json;
            gzip_http_version 1.1;
            gzip_proxied any;
            proxy_pass http://up1/large;
        }}
        location /bench/static/ {{
            alias {static_dir}/;
            types {{ application/javascript js; text/html html; }}
            default_type application/octet-stream;
            gzip_static on;
            gzip on;
            gzip_comp_level 1;
            gzip_min_length 256;
            gzip_types application/javascript text/html;
            gzip_http_version 1.1;
            add_header Cache-Control "public, max-age=31536000, immutable";
            try_files $uri $uri/ /index.html;
        }}
        location = /bench/ratelimited {{
            limit_req zone=ip_rl burst=1000000 nodelay;
            proxy_pass http://up1/ping;
        }}
        location = /bench/cached {{
            proxy_cache bench_cache;
            proxy_cache_valid 200 60s;
            proxy_cache_key "$scheme$request_method$uri";
            add_header X-Cache-Status $upstream_cache_status;
            proxy_pass http://up1/ping;
        }}
        location = /__health {{ return 200 "ok"; }}
    }}

    server {{
        listen 127.0.0.1:{hp};
        server_name *.example.com;
        proxy_http_version 1.1;
        proxy_set_header Connection "";

        location ~ ^/gw/old(.*)$ {{ return 301 https://$host/gw/new$1$is_args$args; }}
        location /gw/items {{
            rewrite ^/gw/items(.*)$ /ping$1 break;
            proxy_pass http://$gw_upstream;
        }}
    }}
}}

stream {{
    tcp_nodelay on;
    server {{
        listen 127.0.0.1:{l4_tcp_p} reuseport;
        proxy_pass 127.0.0.1:{up1};
    }}
    server {{
        listen 127.0.0.1:{l4_udp_p} udp reuseport;
        proxy_timeout 60s;
        proxy_pass 127.0.0.1:{up_udp};
    }}
}}
"""
    with open(path, "w") as f:
        f.write(cfg)
    chmod_readable(path)


def write_nginx_hr(path: str, hp: int, up1: int, n_hosts: int = 250):
    lines = [
        f"worker_processes {GW_WORKERS};", "worker_rlimit_nofile 65535;",
        "error_log /dev/stderr crit;", "pid /tmp/nginx-hr.pid;",
        "events { worker_connections 4096; use epoll; multi_accept on; }",
        "http {", "    access_log off;", "    tcp_nodelay on;",
        "    keepalive_timeout 65s;", "    keepalive_requests 1000000;",
        "    server_names_hash_max_size 1024;", "    server_names_hash_bucket_size 64;",
        "    client_body_temp_path /tmp/nginx-body;", "    proxy_temp_path /tmp/nginx-proxy;",
        "    fastcgi_temp_path /tmp/nginx-fastcgi;", "    uwsgi_temp_path /tmp/nginx-uwsgi;",
        "    scgi_temp_path /tmp/nginx-scgi;",
        f"    upstream up1 {{ server 127.0.0.1:{up1}; keepalive 256; keepalive_requests 1000000; keepalive_timeout 90s; }}",
        f"    server {{ listen 127.0.0.1:{hp} reuseport default_server; location = /__health {{ return 200 'ok'; }} }}",
    ]
    for i in range(n_hosts):
        h = f"svc-{i:03d}.bench.local"
        lines += [
            f"    server {{ listen 127.0.0.1:{hp}; server_name {h}; proxy_http_version 1.1; proxy_set_header Connection \"\";",
            "        location /api { proxy_pass http://up1/ping; }",
            "        location /v2  { proxy_pass http://up1/ping; }",
            "    }",
        ]
    lines.append("}")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    chmod_readable(path)


def write_traefik_main(static_path: str, dyn_path: str, hp: int, tp: int, l4_tcp_p: int, l4_udp_p: int, up1: int, up2: int, up_udp: int, cert: str, key: str):
    static_cfg = f"""entryPoints:
  web:
    address: "127.0.0.1:{hp}"
  websecure:
    address: "127.0.0.1:{tp}"
    http3: {{}}
  l4tcp:
    address: "127.0.0.1:{l4_tcp_p}"
  l4udp:
    address: "127.0.0.1:{l4_udp_p}/udp"
serversTransport:
  maxIdleConnsPerHost: 256
providers:
  file:
    filename: "{dyn_path}"
log:
  level: ERROR
"""
    dyn_cfg = f"""tls:
  certificates:
    - certFile: "{cert}"
      keyFile: "{key}"
  stores:
    default:
      defaultCertificate:
        certFile: "{cert}"
        keyFile: "{key}"

http:
  middlewares:
    to-ping:
      replacePath: {{ path: "/ping" }}
    to-large:
      replacePath: {{ path: "/large" }}
    gzip-mw:
      compress:
        minResponseBodyBytes: 512
        encodings: ["gzip"]
    rl-ip:
      rateLimit: {{ average: 1000000, burst: 1000000 }}
    redir-old:
      redirectRegex:
        regex: "^http://([^/]+)/gw/old(.*)$"
        replacement: "https://${{1}}/gw/new${{2}}"
        permanent: true
    rewrite-gw-items:
      replacePathRegex:
        regex: "^/gw/items(.*)$"
        replacement: "/ping$1"

  services:
    up-lb:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:{up1}"
          - url: "http://127.0.0.1:{up2}"
    up1:
      loadBalancer:
        servers: [{{"url": "http://127.0.0.1:{up1}"}}]
    up2:
      loadBalancer:
        servers: [{{"url": "http://127.0.0.1:{up2}"}}]

  routers:
    noop-http:
      entryPoints: ["web"]
      rule: "Path(`/bench/noop`)"
      middlewares: ["to-ping"]
      service: up-lb
    noop-tls:
      entryPoints: ["websecure"]
      rule: "Path(`/bench/noop`)"
      tls: {{}}
      middlewares: ["to-ping"]
      service: up-lb
    large:
      entryPoints: ["web"]
      rule: "Path(`/bench/large`)"
      middlewares: ["to-large"]
      service: up1
    compressed:
      entryPoints: ["web"]
      rule: "Path(`/bench/compressed`)"
      middlewares: ["gzip-mw", "to-large"]
      service: up1
    ratelimited:
      entryPoints: ["web"]
      rule: "Path(`/bench/ratelimited`)"
      middlewares: ["rl-ip", "to-ping"]
      service: up1
    gw-redirect:
      entryPoints: ["web"]
      rule: 'HostRegexp(`^.+\\.example\\.com$`) && PathPrefix(`/gw/old`)'
      middlewares: ["redir-old"]
      service: up1
    gw-items-default:
      entryPoints: ["web"]
      priority: 10
      rule: 'HostRegexp(`^.+\\.example\\.com$`) && PathPrefix(`/gw/items`)'
      middlewares: ["to-ping"]
      service: up1
    gw-items-canary:
      entryPoints: ["web"]
      priority: 20
      rule: 'HostRegexp(`^.+\\.example\\.com$`) && PathPrefix(`/gw/items`) && Header(`X-Env`, `canary`)'
      middlewares: ["rewrite-gw-items"]
      service: up2

tcp:
  routers:
    l4-tcp-router:
      entryPoints: ["l4tcp"]
      rule: "HostSNI(`*`)"
      service: l4-tcp-svc
  services:
    l4-tcp-svc:
      loadBalancer:
        servers:
          - address: "127.0.0.1:{up1}"

udp:
  routers:
    l4-udp-router:
      entryPoints: ["l4udp"]
      service: l4-udp-svc
  services:
    l4-udp-svc:
      loadBalancer:
        servers:
          - address: "127.0.0.1:{up_udp}"
"""
    with open(static_path, "w") as f:
        f.write(static_cfg)
    with open(dyn_path, "w") as f:
        f.write(dyn_cfg)
    chmod_readable(static_path)
    chmod_readable(dyn_path)


def write_traefik_hr(static_path: str, dyn_path: str, hp: int, up1: int, n_hosts: int = 250):
    static_cfg = f"""entryPoints:
  web:
    address: "127.0.0.1:{hp}"
serversTransport:
  maxIdleConnsPerHost: 256
providers:
  file:
    filename: "{dyn_path}"
log:
  level: ERROR
"""
    lines = [
        "http:", "  middlewares:", "    to-ping:", "      replacePath:", '        path: "/ping"',
        "  services:", "    up1:", "      loadBalancer:", "        servers:",
        f'          - url: "http://127.0.0.1:{up1}"', "  routers:",
    ]
    for i in range(n_hosts):
        h = f"svc-{i:03d}.bench.local"
        for idx, p in enumerate(("/api", "/v2")):
            lines += [
                f"    r-{i:03d}-{idx}:", '      entryPoints: ["web"]',
                f'      rule: "Host(`{h}`) && PathPrefix(`{p}`)"',
                '      middlewares: ["to-ping"]', "      service: up1",
            ]
    with open(static_path, "w") as f:
        f.write(static_cfg)
    with open(dyn_path, "w") as f:
        f.write("\n".join(lines) + "\n")
    chmod_readable(static_path)
    chmod_readable(dyn_path)


def write_kong_main(path: str, up1: int, up2: int):
    cfg = f"""_format_version: "3.0"
_transform: true

upstreams:
  - name: up-lb
    algorithm: round-robin
    targets:
      - target: 127.0.0.1:{up1}
        weight: 100
      - target: 127.0.0.1:{up2}
        weight: 100

consumers:
  - username: bench-user
    jwt_secrets:
      - key: "{JWT_ISS}"
        algorithm: HS256
        secret: "{JWT_SECRET}"

services:
  - name: svc-noop
    url: http://up-lb/ping
    routes:
      - name: r-noop
        paths: ["/bench/noop"]
        strip_path: true
  - name: svc-large
    url: http://127.0.0.1:{up1}/large
    routes:
      - name: r-large
        paths: ["/bench/large"]
        strip_path: true
      - name: r-compressed
        paths: ["/bench/compressed"]
        strip_path: true
  - name: svc-rl
    url: http://127.0.0.1:{up1}/ping
    routes:
      - name: r-rl
        paths: ["/bench/ratelimited"]
        strip_path: true
        plugins:
          - name: rate-limiting
            config:
              second: 1000000
              policy: local
              limit_by: ip
              hide_client_headers: true
  - name: svc-cached
    url: http://127.0.0.1:{up1}/ping
    routes:
      - name: r-cached
        paths: ["/bench/cached"]
        strip_path: true
        plugins:
          - name: proxy-cache
            config:
              strategy: memory
              memory:
                dictionary_name: kong_db_cache
              content_type: ["application/json"]
              cache_ttl: 60
  - name: svc-gw-default
    url: http://127.0.0.1:{up1}/ping
    routes:
      - name: r-gw-default
        hosts: ["*.example.com"]
        paths: ["/gw/items"]
        strip_path: true
  - name: svc-gw-canary
    url: http://127.0.0.1:{up2}/ping
    routes:
      - name: r-gw-canary
        hosts: ["*.example.com"]
        paths: ["/gw/items"]
        headers:
          X-Env: ["canary"]
        strip_path: true
  - name: svc-jwt
    url: http://127.0.0.1:{up1}/ping
    routes:
      - name: r-jwt
        paths: ["/bench/jwt"]
        strip_path: true
        plugins:
          - name: jwt
            config:
              claims_to_verify: ["exp"]
"""
    with open(path, "w") as f:
        f.write(cfg)
    chmod_readable(path)


def write_kong_hr(path: str, up1: int, n_hosts: int = 250):
    lines = ['_format_version: "3.0"', "_transform: true", "services:", "  - name: svc-hr",
             f"    url: http://127.0.0.1:{up1}/ping", "    routes:"]
    for i in range(n_hosts):
        h = f"svc-{i:03d}.bench.local"
        for idx, p in enumerate(("/api", "/v2")):
            lines += [f"      - name: r-{i:03d}-{idx}", f'        hosts: ["{h}"]',
                      f'        paths: ["{p}"]', "        strip_path: true"]
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    chmod_readable(path)


def write_krakend_jwk(path: str):
    with open(path, "w") as f:
        json.dump({"keys": [{"kty": "oct", "alg": "HS256", "kid": "bench-key", "k": b64u(JWT_SECRET.encode())}]}, f)
    chmod_readable(path)


def write_krakend(path: str, port: int, up1: int, up2: int, jwk_path: str, cert: str | None = None, key: str | None = None):
    cfg = {
        "$schema": "https://www.krakend.io/schema/v2.13/krakend.json",
        "version": 3, "name": "krakend-bench", "port": port, "timeout": "5s",
        "max_idle_connections": 512, "max_idle_connections_per_host": 256,
        "idle_connection_timeout": "90s", "disable_keep_alives": False,
        "extra_config": {
            "telemetry/logging": {"level": "ERROR", "stdout": False},
            "router": {"disable_access_log": True},
        },
        "endpoints": [
            {
                "endpoint": "/bench/noop", "method": "GET", "output_encoding": "no-op",
                "backend": [{"host": [f"http://127.0.0.1:{up1}", f"http://127.0.0.1:{up2}"],
                             "url_pattern": "/ping", "encoding": "no-op", "sd": "static"}],
            },
            {
                "endpoint": "/bench/large", "method": "GET", "output_encoding": "no-op",
                "backend": [{"host": [f"http://127.0.0.1:{up1}"], "url_pattern": "/large", "encoding": "no-op"}],
            },
            {
                "endpoint": "/bench/ratelimited", "method": "GET", "output_encoding": "no-op",
                "extra_config": {"qos/ratelimit/router": {
                    "max_rate": 1000000, "capacity": 1000000,
                    "client_max_rate": 1000000, "client_capacity": 1000000, "strategy": "ip",
                }},
                "backend": [{"host": [f"http://127.0.0.1:{up1}"], "url_pattern": "/ping", "encoding": "no-op"}],
            },
            {
                "endpoint": "/bench/transform/{id}", "method": "GET", "output_encoding": "json",
                "backend": [{
                    "host": [f"http://127.0.0.1:{up1}"], "url_pattern": "/users/{id}",
                    "encoding": "json", "target": "data",
                    "allow": ["id", "name", "email", "address"],
                    "mapping": {"email": "contact_email"},
                }],
            },
            {
                "endpoint": "/bench/fanout/{id}", "method": "GET", "output_encoding": "json",
                "backend": [
                    {
                        "host": [f"http://127.0.0.1:{up1}"], "url_pattern": "/users/{id}",
                        "encoding": "json", "group": "profile", "target": "data",
                        "allow": ["id", "name", "email"], "mapping": {"email": "contact_email"},
                    },
                    {
                        "host": [f"http://127.0.0.1:{up2}"], "url_pattern": "/orders",
                        "encoding": "json", "group": "orders", "is_collection": True,
                    },
                ],
            },
            {
                "endpoint": "/bench/jwt", "method": "GET", "output_encoding": "no-op",
                "extra_config": {"auth/validator": {
                    "alg": "HS256", "jwk_local_path": jwk_path, "disable_jwk_security": True,
                }},
                "backend": [{"host": [f"http://127.0.0.1:{up1}"], "url_pattern": "/ping", "encoding": "no-op"}],
            },
        ],
    }
    if cert and key:
        cfg["tls"] = {"public_key": cert, "private_key": key, "enable_mtls": False, "disable_system_ca_pool": True}
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)
    chmod_readable(path)


def write_krakend_hr(path: str, port: int, up1: int, n_groups: int = 250):
    endpoints = [
        {
            "endpoint": f"/svc-{i:03d}/{p}/items", "method": "GET", "output_encoding": "no-op",
            "backend": [{"host": [f"http://127.0.0.1:{up1}"], "url_pattern": "/ping", "encoding": "no-op"}],
        }
        for i in range(n_groups) for p in ("api", "v2")
    ]
    cfg = {
        "$schema": "https://www.krakend.io/schema/v2.13/krakend.json",
        "version": 3, "name": "krakend-hr", "port": port, "timeout": "5s",
        "max_idle_connections": 512, "max_idle_connections_per_host": 256,
        "extra_config": {
            "telemetry/logging": {"level": "ERROR", "stdout": False},
            "router": {"disable_access_log": True},
        },
        "endpoints": endpoints,
    }
    with open(path, "w") as f:
        json.dump(cfg, f)
    chmod_readable(path)


def write_tyk(conf_path: str, apps_dir: str, policies_path: str, port: int, redis_port: int, up1: int, up2: int, cert: str | None = None, key: str | None = None):
    os.makedirs(apps_dir, exist_ok=True)
    os.chmod(apps_dir, 0o755)
    with open(policies_path, "w") as f:
        json.dump({
            "bench-policy": {
                "org_id": "bench", "rate": 1000000, "per": 1,
                "quota_max": -1, "quota_renewal_rate": 60, "active": True,
                "access_rights": {"jwt": {"api_name": "jwt", "api_id": "jwt", "versions": ["Default"]}},
            }
        }, f, indent=2)
    chmod_readable(policies_path)

    conf = {
        "listen_address": "127.0.0.1", "listen_port": port, "secret": "tyk-bench-secret-key",
        "use_db_app_configs": False, "app_path": apps_dir,
        "template_path": "/opt/tyk-gateway/templates", "middleware_path": "/opt/tyk-gateway/middleware",
        "policies": {"policy_source": "file", "policy_record_name": policies_path},
        "global_session_lifetime": 100,
        "storage": {"type": "redis", "host": "127.0.0.1", "port": redis_port,
                    "optimisation_max_idle": 256, "optimisation_max_active": 512},
        "enable_analytics": False, "log_level": "error",
        "http_server_options": {
            "enable_http2": True, "max_idle_conns_per_host": 256, "max_idle_conns": 512,
            "use_ssl": bool(cert and key),
            "certificates": [{"domain_name": "*", "cert_file": cert, "key_file": key}] if (cert and key) else [],
        },
        "proxy_default_timeout": 5, "allow_insecure_configs": True,
        "disable_dashboard_zeroconf": True, "enable_redis_rolling_limiter": False,
    }
    with open(conf_path, "w") as f:
        json.dump(conf, f, indent=2)
    chmod_readable(conf_path)

    def write_app(fname: str, obj: dict):
        p = os.path.join(apps_dir, fname)
        with open(p, "w") as f:
            json.dump(obj, f, indent=2)
        chmod_readable(p)

    vdata = {"not_versioned": True, "versions": {"Default": {"name": "Default", "use_extended_paths": True}}}
    write_app("noop.json", {
        "name": "noop", "api_id": "noop", "org_id": "bench", "use_keyless": True, "active": True,
        "version_data": vdata,
        "proxy": {"listen_path": "/bench/noop", "strip_listen_path": True, "enable_load_balancing": True,
                  "target_list": [f"http://127.0.0.1:{up1}/ping", f"http://127.0.0.1:{up2}/ping"]},
    })
    write_app("large.json", {
        "name": "large", "api_id": "large", "org_id": "bench", "use_keyless": True, "active": True,
        "version_data": vdata,
        "proxy": {"listen_path": "/bench/large", "strip_listen_path": True, "target_url": f"http://127.0.0.1:{up1}/large"},
    })
    write_app("ratelimit.json", {
        "name": "ratelimit", "api_id": "ratelimit", "org_id": "bench", "use_keyless": True, "active": True,
        "disable_rate_limit": False, "global_rate_limit": {"rate": 1000000, "per": 1},
        "version_data": vdata,
        "proxy": {"listen_path": "/bench/ratelimited", "strip_listen_path": True, "target_url": f"http://127.0.0.1:{up1}/ping"},
    })
    write_app("cached.json", {
        "name": "cached", "api_id": "cached", "org_id": "bench", "use_keyless": True, "active": True,
        "cache_options": {"enable_cache": True, "cache_timeout": 60, "cache_all_safe_requests": True,
                          "cache_response_codes": [200], "enable_upstream_cache_control": False},
        "version_data": vdata,
        "proxy": {"listen_path": "/bench/cached", "strip_listen_path": True, "target_url": f"http://127.0.0.1:{up1}/ping"},
    })
    write_app("jwt.json", {
        "name": "jwt", "api_id": "jwt", "org_id": "bench", "use_keyless": False, "active": True,
        "enable_jwt": True, "jwt_signing_method": "hmac",
        "jwt_source": base64.b64encode(JWT_SECRET.encode()).decode(),
        "jwt_identity_base_field": "sub", "jwt_skip_kid": True, "jwt_default_policies": ["bench-policy"],
        "disable_rate_limit": True, "disable_quota": True,
        "version_data": vdata,
        "proxy": {"listen_path": "/bench/jwt", "strip_listen_path": True, "target_url": f"http://127.0.0.1:{up1}/ping"},
    })


def write_tyk_hr(conf_path: str, apps_dir: str, port: int, redis_port: int, up1: int, n_hosts: int = 250):
    os.makedirs(apps_dir, exist_ok=True)
    os.chmod(apps_dir, 0o755)
    conf = {
        "listen_address": "127.0.0.1", "listen_port": port, "secret": "tyk-bench-secret-key",
        "use_db_app_configs": False, "app_path": apps_dir,
        "template_path": "/opt/tyk-gateway/templates", "middleware_path": "/opt/tyk-gateway/middleware",
        "global_session_lifetime": 100,
        "storage": {"type": "redis", "host": "127.0.0.1", "port": redis_port,
                    "optimisation_max_idle": 256, "optimisation_max_active": 512},
        "enable_analytics": False, "log_level": "error",
        "http_server_options": {"enable_http2": True, "max_idle_conns_per_host": 256, "max_idle_conns": 512},
        "proxy_default_timeout": 5, "allow_insecure_configs": True, "disable_dashboard_zeroconf": True,
    }
    with open(conf_path, "w") as f:
        json.dump(conf, f)
    chmod_readable(conf_path)
    for i in range(n_hosts):
        h = f"svc-{i:03d}.bench.local"
        for idx, p in enumerate(("/api", "/v2")):
            ap = os.path.join(apps_dir, f"hr-{i:03d}-{idx}.json")
            with open(ap, "w") as f:
                json.dump({
                    "name": f"hr-{i:03d}-{idx}", "api_id": f"hr-{i:03d}-{idx}", "org_id": "bench",
                    "domain": h, "use_keyless": True, "active": True,
                    "version_data": {"not_versioned": True, "versions": {"Default": {"name": "Default"}}},
                    "proxy": {"listen_path": p, "strip_listen_path": True, "target_url": f"http://127.0.0.1:{up1}/ping"},
                }, f)
            chmod_readable(ap)


# ---------------------------------------------------------------------------
# Process / Container Runners
# ---------------------------------------------------------------------------

class Runner:
    def __init__(self, name: str):
        self.name = name
    def start(self) -> float: raise NotImplementedError
    def pids(self) -> list[int]: raise NotImplementedError
    def stop(self): raise NotImplementedError


class AxleRunner(Runner):
    def __init__(self, cfg_path: str, ready_url: str):
        super().__init__("axle")
        self.cfg_path = cfg_path
        self.ready_url = ready_url
        self.proc = None

    def start(self) -> float:
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(
            ["taskset", "-c", GW_CORES, AXLE_BIN, "run", "-c", self.cfg_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        wait_http_ready(self.ready_url)
        return (time.perf_counter() - t0) * 1000.0

    def pids(self) -> list[int]:
        return [self.proc.pid] if self.proc else []

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc = None


class DockerRunner(Runner):
    def __init__(self, name: str, cname: str, image: str, mounts: list[tuple[str, str]],
                 cmd: list[str], ready_url: str, env: dict[str, str] | None = None,
                 ready_headers: dict[str, str] | None = None, insecure_tls: bool = False):
        super().__init__(name)
        self.cname = cname
        self.image = image
        self.mounts = mounts
        self.cmd = cmd
        self.ready_url = ready_url
        self.env = env or {}
        self.ready_headers = ready_headers
        self.insecure_tls = insecure_tls

    def start(self) -> float:
        subprocess.run(["docker", "rm", "-f", self.cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        args = [
            "docker", "run", "-d", "--name", self.cname,
            "--network=host", "--security-opt", "seccomp=unconfined",
            "--cpuset-cpus", GW_CORES, "--ulimit", "nofile=65535:65535",
        ]
        for k, v in self.env.items():
            args += ["-e", f"{k}={v}"]
        for hp, cp in self.mounts:
            args += ["-v", f"{hp}:{cp}:ro"]
        args += [self.image] + self.cmd

        t0 = time.perf_counter()
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
        try:
            wait_http_ready(self.ready_url, headers=self.ready_headers, insecure_tls=self.insecure_tls)
        except Exception:
            logs = subprocess.run(["docker", "logs", self.cname], capture_output=True, text=True)
            print(f"[{self.name}] startup logs:\n{logs.stdout}\n{logs.stderr}", file=sys.stderr)
            raise
        return (time.perf_counter() - t0) * 1000.0

    def pids(self) -> list[int]:
        return docker_container_pids(self.cname)

    def stop(self):
        subprocess.run(["docker", "rm", "-f", self.cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ---------------------------------------------------------------------------
# Verification & oha runner
# ---------------------------------------------------------------------------

def scenario_oha_args(sc: str, hp: int, tp: int) -> tuple[str, list[str], int]:
    if sc == "noop": return f"http://127.0.0.1:{hp}/bench/noop", [], 200
    if sc == "large": return f"http://127.0.0.1:{hp}/bench/large", [], 200
    if sc == "gzip": return f"http://127.0.0.1:{hp}/bench/compressed", ["-H", "Accept-Encoding: gzip"], 200
    if sc == "tls_h2": return "https://app.example.com/bench/noop", ["--insecure", "--http2", "--connect-to", f"app.example.com:443:127.0.0.1:{tp}"], 200
    if sc == "static_raw": return f"http://127.0.0.1:{hp}/bench/static/assets/app.js", ["-H", "Accept-Encoding: identity"], 200
    if sc == "static_gzip": return f"http://127.0.0.1:{hp}/bench/static/assets/app.js", ["-H", "Accept-Encoding: gzip"], 200
    if sc == "redirect": return f"http://127.0.0.1:{hp}/gw/old/docs?p=1", ["-H", "Host: api.example.com"], 301
    if sc == "ratelimit": return f"http://127.0.0.1:{hp}/bench/ratelimited", [], 200
    if sc == "hdr_rewrite": return f"http://127.0.0.1:{hp}/gw/items", ["-H", "Host: api.example.com", "-H", "X-Env: canary"], 200
    if sc == "cached": return f"http://127.0.0.1:{hp}/bench/cached", [], 200
    if sc == "transform": return f"http://127.0.0.1:{hp}/bench/transform/42", [], 200
    if sc == "fanout": return f"http://127.0.0.1:{hp}/bench/fanout/42", [], 200
    if sc == "jwt": return f"http://127.0.0.1:{hp}/bench/jwt", ["-H", f"Authorization: Bearer {JWT_TOKEN}"], 200
    raise ValueError(sc)


def verify_http(gw: str, hp: int):
    sup = SUPPORTED[gw]
    if "noop" in sup:
        out = subprocess.check_output(["curl", "-sS", "-w", "\n%{http_code}", f"http://127.0.0.1:{hp}/bench/noop"], text=True)
        body, code = out.rsplit("\n", 1)
        assert code == "200" and '{"ok":true}' in body, f"{gw} noop failed: {code} {body}"
    if "large" in sup:
        out = subprocess.check_output(["curl", "-sS", "-w", "\n%{http_code}", f"http://127.0.0.1:{hp}/bench/large"], text=True)
        body, code = out.rsplit("\n", 1)
        assert code == "200" and len(body) > 4000, f"{gw} large failed: {code}"
    if "gzip" in sup:
        hdrs = subprocess.check_output(["curl", "-sS", "-D", "-", "-o", "/dev/null", "-H", "Accept-Encoding: gzip", f"http://127.0.0.1:{hp}/bench/compressed"], text=True).lower()
        assert "content-encoding: gzip" in hdrs, f"{gw} gzip missing Content-Encoding"
    if "redirect" in sup:
        hdrs = subprocess.check_output(["curl", "-sS", "-D", "-", "-o", "/dev/null", "-H", "Host: api.example.com", f"http://127.0.0.1:{hp}/gw/old/docs?p=1"], text=True)
        assert "301" in hdrs.splitlines()[0] and "https://api.example.com/gw/new/docs?p=1" in hdrs, f"{gw} redirect failed:\n{hdrs}"
    if "ratelimit" in sup:
        code = subprocess.check_output(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", f"http://127.0.0.1:{hp}/bench/ratelimited"], text=True)
        assert code == "200", f"{gw} ratelimit failed: {code}"
    if "hdr_rewrite" in sup:
        out = subprocess.check_output(["curl", "-sS", "-w", "\n%{http_code}", "-H", "Host: api.example.com", "-H", "X-Env: canary", f"http://127.0.0.1:{hp}/gw/items"], text=True)
        body, code = out.rsplit("\n", 1)
        assert code == "200" and '{"ok":true}' in body, f"{gw} hdr_rewrite failed: {code} {body}"
    if "cached" in sup:
        subprocess.check_call(["curl", "-sf", "-o", "/dev/null", f"http://127.0.0.1:{hp}/bench/cached"])
        hdrs = subprocess.check_output(["curl", "-sS", "-D", "-", "-o", "/dev/null", f"http://127.0.0.1:{hp}/bench/cached"], text=True).lower()
        assert "200" in hdrs.splitlines()[0], f"{gw} cached failed"
        if gw in ("axle", "nginx", "kong"):
            assert "hit" in hdrs, f"{gw} cached 2nd req not HIT"
    if "transform" in sup:
        out = subprocess.check_output(["curl", "-sS", "-w", "\n%{http_code}", f"http://127.0.0.1:{hp}/bench/transform/42"], text=True)
        body, code = out.rsplit("\n", 1)
        d = json.loads(body)
        assert code == "200" and d.get("contact_email") == "budi@example.com" and "password_hash" not in d, f"{gw} transform failed"
    if "fanout" in sup:
        out = subprocess.check_output(["curl", "-sS", "-w", "\n%{http_code}", f"http://127.0.0.1:{hp}/bench/fanout/42"], text=True)
        body, code = out.rsplit("\n", 1)
        d = json.loads(body)
        assert code == "200" and "profile" in d and "orders" in d, f"{gw} fanout failed"
    if "jwt" in sup:
        bad = subprocess.check_output(["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", f"http://127.0.0.1:{hp}/bench/jwt"], text=True)
        assert bad in ("400", "401", "403"), f"{gw} jwt did not reject unauthenticated req: {bad}"
        out = subprocess.check_output(["curl", "-sS", "-w", "\n%{http_code}", "-H", f"Authorization: Bearer {JWT_TOKEN}", f"http://127.0.0.1:{hp}/bench/jwt"], text=True)
        body, code = out.rsplit("\n", 1)
        assert code == "200" and '{"ok":true}' in body, f"{gw} jwt valid req failed: {code} {body}"
    if "static_raw" in sup:
        out = subprocess.check_output(["curl", "-sS", "-w", "\n%{http_code}", f"http://127.0.0.1:{hp}/bench/static/assets/app.js"], text=True)
        body, code = out.rsplit("\n", 1)
        assert code == "200" and "renderApp" in body and len(body) > 3500, f"{gw} static_raw failed: {code}"
    if "static_gzip" in sup:
        hdrs = subprocess.check_output(["curl", "-sS", "-D", "-", "-o", "/dev/null", "-H", "Accept-Encoding: gzip", f"http://127.0.0.1:{hp}/bench/static/assets/app.js"], text=True).lower()
        assert "200" in hdrs.splitlines()[0] and "content-encoding: gzip" in hdrs, f"{gw} static_gzip failed:\n{hdrs}"


def verify_tls_h2(gw: str, tp: int):
    hdrs = subprocess.check_output([
        "curl", "-sS", "-k", "--http2", "-D", "-", "-o", "/dev/null",
        "--connect-to", f"app.example.com:443:127.0.0.1:{tp}", "https://app.example.com/bench/noop",
    ], text=True)
    assert "HTTP/2 200" in hdrs.splitlines()[0], f"{gw} tls_h2 failed: {hdrs.splitlines()[0]}"
    if "http3" in SUPPORTED[gw]:
        proc = subprocess.run([
            PERF_BIN, "--h3-load", f"127.0.0.1:{tp}", "app.example.com", "/bench/noop",
            "--duration", "300ms", "--concurrency", "4",
        ], capture_output=True, text=True, check=True)
        d = json.loads(proc.stdout)
        ok = d.get("statusCodeDistribution", {}).get("200", 0)
        assert ok > 0, f"{gw} http3 verification failed: {proc.stdout}"


def verify_l4(gw: str, l4_tcp_p: int, l4_udp_p: int):
    if "l4_tcp" in SUPPORTED[gw]:
        out = subprocess.check_output(["curl", "-sS", "-w", "\n%{http_code}", f"http://127.0.0.1:{l4_tcp_p}/ping"], text=True)
        body, code = out.rsplit("\n", 1)
        assert code == "200" and '{"ok":true}' in body, f"{gw} l4_tcp failed: {code} {body}"
    if "l4_udp" in SUPPORTED[gw]:
        proc = subprocess.run([
            PERF_BIN, "--udp-load", f"127.0.0.1:{l4_udp_p}",
            "--duration", "300ms", "--concurrency", "4",
        ], capture_output=True, text=True, check=True)
        d = json.loads(proc.stdout)
        ok = d.get("statusCodeDistribution", {}).get("200", 0)
        assert ok > 0, f"{gw} l4_udp verification failed: {proc.stdout}"


def run_udp_bench(udp_p: int, runner: Runner) -> dict:
    base = [
        "taskset", "-c", OHA_CORES, PERF_BIN,
        "--udp-load", f"127.0.0.1:{udp_p}",
        "--concurrency", str(CONCURRENCY),
    ]
    if WARMUP and WARMUP != "0s":
        subprocess.run(base + ["--duration", WARMUP], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    pids = runner.pids()
    t0 = read_pids_cpu_ticks(pids) if pids else 0
    proc = subprocess.run(base + ["--duration", DURATION], capture_output=True, text=True, check=True)
    t1 = read_pids_cpu_ticks(pids) if pids else 0
    data = json.loads(proc.stdout)
    s, p, codes = data["summary"], data.get("latencyPercentiles", {}), data.get("statusCodeDistribution", {})
    total = sum(codes.values()) or 1
    ok_cnt = codes.get("200", 0)
    cpu_us = ((max(0, t1 - t0) / CLK_TCK) * 1e6 / ok_cnt) if (pids and ok_cnt > 0) else None
    return {
        "rps": s.get("requestsPerSec", 0.0),
        "p50_ms": p.get("p50", 0.0) * 1000.0,
        "p99_ms": p.get("p99", 0.0) * 1000.0,
        "ok_pct": (ok_cnt / total) * 100.0,
        "cpu_us": cpu_us,
    }


def run_h3_bench(tp: int, runner: Runner) -> dict:
    base = [
        "taskset", "-c", OHA_CORES, PERF_BIN,
        "--h3-load", f"127.0.0.1:{tp}", "app.example.com", "/bench/noop",
        "--concurrency", str(CONCURRENCY),
    ]
    if WARMUP and WARMUP != "0s":
        subprocess.run(base + ["--duration", WARMUP], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    pids = runner.pids()
    t0 = read_pids_cpu_ticks(pids) if pids else 0
    proc = subprocess.run(base + ["--duration", DURATION], capture_output=True, text=True, check=True)
    t1 = read_pids_cpu_ticks(pids) if pids else 0
    data = json.loads(proc.stdout)
    s, p, codes = data["summary"], data.get("latencyPercentiles", {}), data.get("statusCodeDistribution", {})
    total = sum(codes.values()) or 1
    ok_cnt = codes.get("200", 0)
    cpu_us = ((max(0, t1 - t0) / CLK_TCK) * 1e6 / ok_cnt) if (pids and ok_cnt > 0) else None
    return {
        "rps": s.get("requestsPerSec", 0.0),
        "p50_ms": p.get("p50", 0.0) * 1000.0,
        "p99_ms": p.get("p99", 0.0) * 1000.0,
        "ok_pct": (ok_cnt / total) * 100.0,
        "cpu_us": cpu_us,
    }


def run_oha(url: str, extra: list[str], exp_code: int, runner: Runner | None) -> dict:
    base = ["taskset", "-c", OHA_CORES, "oha", "--no-tui", "--output-format", "json", "-c", str(CONCURRENCY)]
    if WARMUP and WARMUP != "0s":
        subprocess.run(base + ["-z", WARMUP] + extra + [url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    pids = runner.pids() if runner else []
    t0 = read_pids_cpu_ticks(pids) if pids else 0
    proc = subprocess.run(base + ["-z", DURATION] + extra + [url], capture_output=True, text=True, check=True)
    t1 = read_pids_cpu_ticks(pids) if pids else 0

    data = json.loads(proc.stdout)
    s, p, codes = data["summary"], data.get("latencyPercentiles", {}), data.get("statusCodeDistribution", {})
    total = sum(codes.values()) or 1
    ok_cnt = codes.get(str(exp_code), 0)
    cpu_us = ((max(0, t1 - t0) / CLK_TCK) * 1e6 / ok_cnt) if (pids and ok_cnt > 0) else None
    return {
        "rps": s.get("requestsPerSec", 0.0),
        "p50_ms": p.get("p50", 0.0) * 1000.0,
        "p99_ms": p.get("p99", 0.0) * 1000.0,
        "ok_pct": (ok_cnt / total) * 100.0,
        "cpu_us": cpu_us,
    }


def main():
    tmpdir = tempfile.mkdtemp(prefix="axle-compare-")
    os.chmod(tmpdir, 0o755)
    up1_proc = up2_proc = None
    redis_started = False
    active_runner = None

    try:
        up1_port, up2_port, up_udp_port, redis_port = free_port(), free_port(), free_port(), free_port()
        ports = {g: {"http": free_port(), "tls": free_port(), "l4_tcp": free_port(), "l4_udp": free_port(), "hr": free_port()} for g in TARGETS}
        cert_path, key_path = generate_certs(tmpdir)
        static_dir = os.path.join(tmpdir, "www")
        os.makedirs(os.path.join(static_dir, "assets"), exist_ok=True)
        os.chmod(static_dir, 0o755)
        os.chmod(os.path.join(static_dir, "assets"), 0o755)
        idx_p = os.path.join(static_dir, "index.html")
        js_p = os.path.join(static_dir, "assets", "app.js")
        js_gz_p = js_p + ".gz"
        js_body = ("export function renderApp(state){return state.items.map((x,i)=>`<li data-i=\"${i}\">${x.name}:${x.value}</li>`).join('');}\n" * 32).encode()
        with open(idx_p, "w") as f:
            f.write('<!doctype html><html><head><title>Axle SPA</title></head><body><div id="root"></div><script type="module" src="/assets/app.js"></script></body></html>')
        with open(js_p, "wb") as f:
            f.write(js_body)
        with open(js_gz_p, "wb") as f:
            f.write(gzip.compress(js_body, compresslevel=6))
        chmod_readable(idx_p)
        chmod_readable(js_p)
        chmod_readable(js_gz_p)

        print(f"==> Starting pinned mock_upstream (UP1={up1_port}+UDP:{up_udp_port} core {UP1_CORES}, UP2={up2_port} core {UP2_CORES})...", flush=True)
        up1_proc = subprocess.Popen(["taskset", "-c", UP1_CORES, MOCK_BIN, f"127.0.0.1:{up1_port}", "--udp-echo", f"127.0.0.1:{up_udp_port}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        up2_proc = subprocess.Popen(["taskset", "-c", UP2_CORES, MOCK_BIN, f"127.0.0.1:{up2_port}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_http_ready(f"http://127.0.0.1:{up1_port}/ping")
        wait_http_ready(f"http://127.0.0.1:{up2_port}/ping")

        if "tyk" in TARGETS:
            subprocess.run(["docker", "rm", "-f", "axle-bench-tyk-redis"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([
                "docker", "run", "-d", "--name", "axle-bench-tyk-redis",
                "--network=host", "--security-opt", "seccomp=unconfined", "--cpuset-cpus", UP2_CORES,
                IMAGES["redis"], "redis-server", "--port", str(redis_port), "--save", "", "--appendonly", "no",
            ], check=True, stdout=subprocess.DEVNULL)
            redis_started = True
            time.sleep(0.5)

        # Write configs for selected targets
        cfgs = {}
        if "axle" in TARGETS:
            cfgs["axle_main"] = os.path.join(tmpdir, "axle.yaml")
            cfgs["axle_hr"] = os.path.join(tmpdir, "axle-hr.yaml")
            write_axle_main(cfgs["axle_main"], ports["axle"]["http"], ports["axle"]["tls"], ports["axle"]["l4_tcp"], ports["axle"]["l4_udp"], up1_port, up2_port, up_udp_port, cert_path, key_path, static_dir)
            write_axle_hr(cfgs["axle_hr"], ports["axle"]["hr"], up1_port)
        if "nginx" in TARGETS:
            cfgs["nginx_main"] = os.path.join(tmpdir, "nginx.conf")
            cfgs["nginx_hr"] = os.path.join(tmpdir, "nginx-hr.conf")
            write_nginx_main(cfgs["nginx_main"], ports["nginx"]["http"], ports["nginx"]["tls"], ports["nginx"]["l4_tcp"], ports["nginx"]["l4_udp"], up1_port, up2_port, up_udp_port, cert_path, key_path, static_dir)
            write_nginx_hr(cfgs["nginx_hr"], ports["nginx"]["hr"], up1_port)
        if "traefik" in TARGETS:
            cfgs["traefik_s"] = os.path.join(tmpdir, "traefik-s.yaml")
            cfgs["traefik_d"] = os.path.join(tmpdir, "traefik-d.yaml")
            cfgs["traefik_hr_s"] = os.path.join(tmpdir, "traefik-hr-s.yaml")
            cfgs["traefik_hr_d"] = os.path.join(tmpdir, "traefik-hr-d.yaml")
            write_traefik_main(cfgs["traefik_s"], cfgs["traefik_d"], ports["traefik"]["http"], ports["traefik"]["tls"], ports["traefik"]["l4_tcp"], ports["traefik"]["l4_udp"], up1_port, up2_port, up_udp_port, cert_path, key_path)
            write_traefik_hr(cfgs["traefik_hr_s"], cfgs["traefik_hr_d"], ports["traefik"]["hr"], up1_port)
        if "kong" in TARGETS:
            cfgs["kong_main"] = os.path.join(tmpdir, "kong.yaml")
            cfgs["kong_hr"] = os.path.join(tmpdir, "kong-hr.yaml")
            write_kong_main(cfgs["kong_main"], up1_port, up2_port)
            write_kong_hr(cfgs["kong_hr"], up1_port)
        if "krakend" in TARGETS:
            jwk_p = os.path.join(tmpdir, "jwk.json")
            write_krakend_jwk(jwk_p)
            cfgs["krakend_http"] = os.path.join(tmpdir, "krakend-http.json")
            cfgs["krakend_tls"] = os.path.join(tmpdir, "krakend-tls.json")
            cfgs["krakend_hr"] = os.path.join(tmpdir, "krakend-hr.json")
            write_krakend(cfgs["krakend_http"], ports["krakend"]["http"], up1_port, up2_port, jwk_p)
            write_krakend(cfgs["krakend_tls"], ports["krakend"]["tls"], up1_port, up2_port, jwk_p, cert_path, key_path)
            write_krakend_hr(cfgs["krakend_hr"], ports["krakend"]["hr"], up1_port)
        if "tyk" in TARGETS:
            cfgs["tyk_http"] = os.path.join(tmpdir, "tyk-http.conf")
            cfgs["tyk_tls"] = os.path.join(tmpdir, "tyk-tls.conf")
            cfgs["tyk_hr"] = os.path.join(tmpdir, "tyk-hr.conf")
            tyk_apps = os.path.join(tmpdir, "tyk-apps")
            tyk_pol = os.path.join(tmpdir, "tyk-policies.json")
            write_tyk(cfgs["tyk_http"], tyk_apps, tyk_pol, ports["tyk"]["http"], redis_port, up1_port, up2_port)
            write_tyk(cfgs["tyk_tls"], tyk_apps, tyk_pol, ports["tyk"]["tls"], redis_port, up1_port, up2_port, cert_path, key_path)
            write_tyk_hr(cfgs["tyk_hr"], os.path.join(tmpdir, "tyk-hr-apps"), ports["tyk"]["hr"], redis_port, up1_port)

        def kong_env(decl: str, listen: str, with_tls: bool) -> dict[str, str]:
            env = {
                "KONG_DATABASE": "off", "KONG_DECLARATIVE_CONFIG": decl, "KONG_PROXY_LISTEN": listen,
                "KONG_ADMIN_LISTEN": "off", "KONG_STATUS_LISTEN": "off",
                "KONG_PROXY_ACCESS_LOG": "off", "KONG_ADMIN_ACCESS_LOG": "off",
                "KONG_PROXY_ERROR_LOG": "/dev/stderr", "KONG_LOG_LEVEL": "crit",
                "KONG_NGINX_WORKER_PROCESSES": str(GW_WORKERS),
                "KONG_UPSTREAM_KEEPALIVE_POOL_SIZE": "256", "KONG_UPSTREAM_KEEPALIVE_MAX_REQUESTS": "1000000",
                "KONG_NGINX_HTTP_KEEPALIVE_REQUESTS": "1000000",
                "KONG_NGINX_HTTP_GZIP": "on", "KONG_NGINX_HTTP_GZIP_COMP_LEVEL": "1",
                "KONG_NGINX_HTTP_GZIP_MIN_LENGTH": "512", "KONG_NGINX_HTTP_GZIP_TYPES": "application/json",
                "KONG_NGINX_HTTP_GZIP_PROXIED": "any", "KONG_MEM_CACHE_SIZE": "64m",
            }
            if with_tls:
                env["KONG_SSL_CERT"] = cert_path
                env["KONG_SSL_CERT_KEY"] = key_path
            return env

        def make_main_runner(name: str) -> Runner:
            hp, tp = ports[name]["http"], ports[name]["tls"]
            if name == "axle":
                return AxleRunner(cfgs["axle_main"], f"http://127.0.0.1:{hp}/__health")
            if name == "nginx":
                return DockerRunner("nginx", "axle-bench-nginx", IMAGES["nginx"], [(tmpdir, tmpdir)],
                                    ["nginx", "-c", cfgs["nginx_main"], "-g", "daemon off;"],
                                    f"http://127.0.0.1:{hp}/__health")
            if name == "traefik":
                return DockerRunner("traefik", "axle-bench-traefik", IMAGES["traefik"], [(tmpdir, tmpdir)],
                                    [f"--configFile={cfgs['traefik_s']}"], f"http://127.0.0.1:{hp}/bench/noop",
                                    env={"GOMAXPROCS": str(GW_WORKERS)})
            if name == "kong":
                return DockerRunner("kong", "axle-bench-kong", IMAGES["kong"], [(tmpdir, tmpdir)],
                                    ["kong", "docker-start"], f"http://127.0.0.1:{hp}/bench/noop",
                                    env=kong_env(cfgs["kong_main"], f"127.0.0.1:{hp} reuseport, 127.0.0.1:{tp} ssl http2 reuseport", True))
            if name == "krakend":
                return DockerRunner("krakend", "axle-bench-krakend", IMAGES["krakend"], [(tmpdir, tmpdir)],
                                    ["run", "-c", cfgs["krakend_http"]], f"http://127.0.0.1:{hp}/bench/noop",
                                    env={"GOMAXPROCS": str(GW_WORKERS), "GIN_MODE": "release"})
            if name == "tyk":
                return DockerRunner("tyk", "axle-bench-tyk", IMAGES["tyk"], [(tmpdir, tmpdir)],
                                    [f"--conf={cfgs['tyk_http']}"], f"http://127.0.0.1:{hp}/bench/noop",
                                    env={"GOMAXPROCS": str(GW_WORKERS)})
            raise ValueError(name)

        def make_tls_runner(name: str) -> Runner:
            tp = ports[name]["tls"]
            if name == "krakend":
                return DockerRunner("krakend", "axle-bench-krakend-tls", IMAGES["krakend"], [(tmpdir, tmpdir)],
                                    ["run", "-c", cfgs["krakend_tls"]], f"https://127.0.0.1:{tp}/bench/noop",
                                    env={"GOMAXPROCS": str(GW_WORKERS), "GIN_MODE": "release"}, insecure_tls=True)
            if name == "tyk":
                return DockerRunner("tyk", "axle-bench-tyk-tls", IMAGES["tyk"], [(tmpdir, tmpdir)],
                                    [f"--conf={cfgs['tyk_tls']}"], f"https://127.0.0.1:{tp}/bench/noop",
                                    env={"GOMAXPROCS": str(GW_WORKERS)}, insecure_tls=True)
            raise ValueError(name)

        def make_hr_runner(name: str) -> Runner:
            hrp = ports[name]["hr"]
            if name == "axle":
                return AxleRunner(cfgs["axle_hr"], f"http://127.0.0.1:{hrp}/__health")
            if name == "nginx":
                return DockerRunner("nginx", "axle-bench-nginx-hr", IMAGES["nginx"], [(tmpdir, tmpdir)],
                                    ["nginx", "-c", cfgs["nginx_hr"], "-g", "daemon off;"],
                                    f"http://127.0.0.1:{hrp}/__health")
            if name == "traefik":
                return DockerRunner("traefik", "axle-bench-traefik-hr", IMAGES["traefik"], [(tmpdir, tmpdir)],
                                    [f"--configFile={cfgs['traefik_hr_s']}"], f"http://127.0.0.1:{hrp}/v2/items",
                                    env={"GOMAXPROCS": str(GW_WORKERS)}, ready_headers={"Host": "svc-249.bench.local"})
            if name == "kong":
                return DockerRunner("kong", "axle-bench-kong-hr", IMAGES["kong"], [(tmpdir, tmpdir)],
                                    ["kong", "docker-start"], f"http://127.0.0.1:{hrp}/v2/items",
                                    env=kong_env(cfgs["kong_hr"], f"127.0.0.1:{hrp} reuseport", False),
                                    ready_headers={"Host": "svc-249.bench.local"})
            if name == "krakend":
                return DockerRunner("krakend", "axle-bench-krakend-hr", IMAGES["krakend"], [(tmpdir, tmpdir)],
                                    ["run", "-c", cfgs["krakend_hr"]], f"http://127.0.0.1:{hrp}/svc-249/v2/items",
                                    env={"GOMAXPROCS": str(GW_WORKERS), "GIN_MODE": "release"})
            if name == "tyk":
                return DockerRunner("tyk", "axle-bench-tyk-hr", IMAGES["tyk"], [(tmpdir, tmpdir)],
                                    [f"--conf={cfgs['tyk_hr']}"], f"http://127.0.0.1:{hrp}/v2/items",
                                    env={"GOMAXPROCS": str(GW_WORKERS)}, ready_headers={"Host": "svc-249.bench.local"})
            raise ValueError(name)

        # Dry-run correctness verification
        print(f"==> Verifying correctness for targets: {', '.join(TARGETS)}...", flush=True)
        for name in TARGETS:
            active_runner = make_main_runner(name)
            boot_ms = active_runner.start()
            verify_http(name, ports[name]["http"])
            if name not in ("krakend", "tyk"):
                verify_tls_h2(name, ports[name]["tls"])
            verify_l4(name, ports[name]["l4_tcp"], ports[name]["l4_udp"])
            print(f"    [OK] {name:<8} verified (ready in {boot_ms:.0f} ms)", flush=True)
            active_runner.stop()
            active_runner = None
            if name in ("krakend", "tyk"):
                active_runner = make_tls_runner(name)
                active_runner.start()
                verify_tls_h2(name, ports[name]["tls"])
                print(f"    [OK] {name:<8} TLS+H2 verified", flush=True)
                active_runner.stop()
                active_runner = None

        if DRY_RUN:
            print("==> DRY_RUN=1 verification passed!")
            return

        results = {
            "meta": {"targets": TARGETS, "rounds": ROUNDS, "duration": DURATION, "warmup": WARMUP,
                     "concurrency": CONCURRENCY, "gw_cores": GW_CORES, "gw_workers": GW_WORKERS},
            "baseline": [],
            "main": {g: {k: [] for k, _, _ in ALL_SCENARIOS} for g in TARGETS},
            "main_rss_mb": {g: [] for g in TARGETS},
            "high_routes": {g: [] for g in TARGETS},
        }

        for r in range(ROUNDS):
            order = TARGETS[r % len(TARGETS) :] + TARGETS[: r % len(TARGETS)]
            print(f"\n==> Round {r + 1}/{ROUNDS} (order: {' -> '.join(order)})", flush=True)
            base = run_oha(f"http://127.0.0.1:{up1_port}/ping", [], 200, None)
            results["baseline"].append(base)
            print(f"    baseline  | direct      : {base['rps']:>9,.0f} req/s  p99={base['p99_ms']:.2f}ms  ok={base['ok_pct']:.1f}%", flush=True)

            for name in order:
                active_runner = make_main_runner(name)
                active_runner.start()
                sup = SUPPORTED[name]
                for sc, _, code in ALL_SCENARIOS:
                    if sc not in sup or (sc == "tls_h2" and name in ("krakend", "tyk")):
                        continue
                    if sc == "http3":
                        res = run_h3_bench(ports[name]["tls"], active_runner)
                    elif sc == "l4_tcp":
                        res = run_oha(f"http://127.0.0.1:{ports[name]['l4_tcp']}/ping", [], 200, active_runner)
                    elif sc == "l4_udp":
                        res = run_udp_bench(ports[name]["l4_udp"], active_runner)
                    else:
                        url, extra, _ = scenario_oha_args(sc, ports[name]["http"], ports[name]["tls"])
                        res = run_oha(url, extra, code, active_runner)
                    results["main"][name][sc].append(res)
                    cpu_s = f"{res['cpu_us']:.2f}us" if res["cpu_us"] is not None else "n/a"
                    print(f"    {name:<9} | {sc:<11} : {res['rps']:>9,.0f} req/s  p99={res['p99_ms']:.2f}ms  cpu={cpu_s:<8} ok={res['ok_pct']:.1f}%", flush=True)
                rss_mb = read_pids_rss_kb(active_runner.pids()) / 1024.0
                results["main_rss_mb"][name].append(rss_mb)
                print(f"    {name:<9} | RSS         : {rss_mb:.2f} MiB", flush=True)
                active_runner.stop()
                active_runner = None

                if name in ("krakend", "tyk"):
                    active_runner = make_tls_runner(name)
                    active_runner.start()
                    url, extra, code = scenario_oha_args("tls_h2", ports[name]["http"], ports[name]["tls"])
                    res = run_oha(url, extra, code, active_runner)
                    results["main"][name]["tls_h2"].append(res)
                    cpu_s = f"{res['cpu_us']:.2f}us" if res["cpu_us"] is not None else "n/a"
                    print(f"    {name:<9} | {'tls_h2':<11} : {res['rps']:>9,.0f} req/s  p99={res['p99_ms']:.2f}ms  cpu={cpu_s:<8} ok={res['ok_pct']:.1f}%", flush=True)
                    active_runner.stop()
                    active_runner = None

        print(f"\n==> High-Route Table (500 routes), {ROUNDS} rounds", flush=True)
        for r in range(ROUNDS):
            order = TARGETS[r % len(TARGETS) :] + TARGETS[: r % len(TARGETS)]
            for name in order:
                active_runner = make_hr_runner(name)
                active_runner.start()
                hrp = ports[name]["hr"]
                url = f"http://127.0.0.1:{hrp}/svc-249/v2/items" if name == "krakend" else f"http://127.0.0.1:{hrp}/v2/items"
                extra = [] if name == "krakend" else ["-H", "Host: svc-249.bench.local"]
                res = run_oha(url, extra, 200, active_runner)
                res["rss_mb"] = read_pids_rss_kb(active_runner.pids()) / 1024.0
                results["high_routes"][name].append(res)
                cpu_s = f"{res['cpu_us']:.2f}us" if res["cpu_us"] is not None else "n/a"
                print(f"    R{r+1} {name:<7} | 500-routes  : {res['rps']:>9,.0f} req/s  p99={res['p99_ms']:.2f}ms  cpu={cpu_s:<8} RSS={res['rss_mb']:.2f}MiB", flush=True)
                active_runner.stop()
                active_runner = None

        if OUT_JSON:
            with open(OUT_JSON, "w") as f:
                json.dump(results, f, indent=2)
            print(f"\n==> Saved raw JSON to {OUT_JSON}")

        def med(vals): return statistics.median(vals) if vals else None
        base_rps = med([x["rps"] for x in results["baseline"]])
        base_p99 = med([x["p99_ms"] for x in results["baseline"]])
        hdr = f"{'Scenario':<32} | " + " | ".join(f"{t:>18}" for t in TARGETS)
        print("\n" + "=" * len(hdr))
        print(f" MEDIAN SUMMARY ({ROUNDS} rounds, {DURATION}/run, c={CONCURRENCY}, proxy cores {GW_CORES}) | Direct baseline: {base_rps:,.0f} req/s (p99 {base_p99:.2f}ms)")
        print("=" * len(hdr))
        print(hdr)
        print("-" * len(hdr))
        for sc, label, _ in ALL_SCENARIOS:
            if not any(results["main"][t][sc] for t in TARGETS):
                continue
            cols = []
            for t in TARGETS:
                runs = results["main"][t][sc]
                cols.append(f"{'N/A':>18}" if not runs else f"{med([x['rps'] for x in runs]):>8,.0f} ({med([x['p99_ms'] for x in runs]):>4.1f}ms)")
            print(f"{label:<32} | " + " | ".join(cols))
        cols = [f"{med([x['rps'] for x in results['high_routes'][t]]):>8,.0f} ({med([x['p99_ms'] for x in results['high_routes'][t]]):>4.1f}ms)" for t in TARGETS]
        print(f"{'High-Route Table (500 routes)':<32} | " + " | ".join(cols))
        print("-" * len(hdr))
        cols = [f"{med(results['main_rss_mb'][t]):>14.2f} MiB" for t in TARGETS]
        print(f"{'Memory RSS (main suite)':<32} | " + " | ".join(cols))
        cols = [f"{med([x['rss_mb'] for x in results['high_routes'][t]]):>14.2f} MiB" for t in TARGETS]
        print(f"{'Memory RSS (500 routes)':<32} | " + " | ".join(cols))

    finally:
        if active_runner:
            active_runner.stop()
        if redis_started:
            subprocess.run(["docker", "rm", "-f", "axle-bench-tyk-redis"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for p in (up1_proc, up2_proc):
            if p:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
PYEOF
