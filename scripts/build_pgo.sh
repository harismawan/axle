#!/usr/bin/env bash
# Build a Profile-Guided Optimization (PGO) release binary of Axle.
#
# Runs a 3-stage LLVM PGO pipeline:
#   1. Build an instrumented release binary (`-Cprofile-generate`)
#   2. Run a representative local HTTP/1.1 + TLS/HTTP2 + BFF + JWT + Cache + 500-route
#      training workload against `examples/mock_upstream` (uses `oha` if available,
#      otherwise falls back to a built-in zero-dependency Python 3 keep-alive driver)
#   3. Merge `.profraw` via `llvm-profdata` and rebuild with `-Cprofile-use`
#
# Usage:
#   scripts/build_pgo.sh
#   NO_DEFAULT_FEATURES=1 OUT_BIN=dist/axle-standalone scripts/build_pgo.sh
#   CARGO_TARGET=x86_64-unknown-linux-musl EXTRA_RUSTFLAGS="-C target-feature=+crt-static" scripts/build_pgo.sh
#
# Environment variables:
#   CARGO_TARGET=...         Optional `--target <triple>` for cargo build
#   EXTRA_RUSTFLAGS=...      Optional extra RUSTFLAGS preserved across both builds
#   NO_DEFAULT_FEATURES=0    Set to 1 to pass `--no-default-features` (standalone flavor)
#   OUT_BIN=...              Optional destination path to copy the final PGO binary
#   TRAIN_DURATION=2         Seconds per training scenario (default: 2)
#   LOCKED=1                 Pass `--locked` to cargo (default: 1)
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

find_llvm_profdata() {
  if command -v llvm-profdata >/dev/null 2>&1; then
    command -v llvm-profdata
    return 0
  fi
  local sysroot
  sysroot="$(rustc --print sysroot)"
  local found
  found="$(find "$sysroot/lib/rustlib" -type f -name 'llvm-profdata*' 2>/dev/null | head -n 1 || true)"
  if [[ -n "$found" && -x "$found" ]]; then
    echo "$found"
    return 0
  fi
  return 1
}

LLVM_PROFDATA="$(find_llvm_profdata || true)"
if [[ -z "$LLVM_PROFDATA" ]]; then
  echo "ERROR: 'llvm-profdata' not found. Install via: rustup component add llvm-tools (or llvm package)" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: 'python3' not found in PATH" >&2
  exit 1
fi

CARGO_TARGET="${CARGO_TARGET:-}"
EXTRA_RUSTFLAGS="${EXTRA_RUSTFLAGS:-}"
NO_DEFAULT_FEATURES="${NO_DEFAULT_FEATURES:-0}"
OUT_BIN="${OUT_BIN:-}"
TRAIN_DURATION="${TRAIN_DURATION:-2}"
LOCKED="${LOCKED:-1}"

CARGO_ARGS=(--release)
[[ "$LOCKED" == "1" ]] && CARGO_ARGS+=(--locked)
[[ -n "$CARGO_TARGET" ]] && CARGO_ARGS+=(--target "$CARGO_TARGET")
FEATURE_ARGS=()
if [[ "$NO_DEFAULT_FEATURES" == "1" || "$NO_DEFAULT_FEATURES" == "true" ]]; then
  FEATURE_ARGS+=(--no-default-features)
fi

TARGET_BASE="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
if [[ -n "$CARGO_TARGET" ]]; then
  BIN_DIR="$TARGET_BASE/$CARGO_TARGET/release"
else
  BIN_DIR="$TARGET_BASE/release"
fi

TMP_DIR="$(mktemp -d)"
PGO_DIR="$TMP_DIR/pgo"
mkdir -p "$PGO_DIR"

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

echo "==> [PGO 1/3] Building mock_upstream, perf_test (H3 trainer), and instrumented axle binary..."
echo "    llvm-profdata: $LLVM_PROFDATA"
if [[ -n "$EXTRA_RUSTFLAGS" ]]; then
  RUSTFLAGS="$EXTRA_RUSTFLAGS" cargo build "${CARGO_ARGS[@]}" --example mock_upstream --example perf_test
else
  cargo build "${CARGO_ARGS[@]}" --example mock_upstream --example perf_test
fi
MOCK_BIN="$BIN_DIR/examples/mock_upstream"
PERF_BIN="$BIN_DIR/examples/perf_test"

GEN_FLAGS="-Cprofile-generate=$PGO_DIR"
[[ -n "$EXTRA_RUSTFLAGS" ]] && GEN_FLAGS="$EXTRA_RUSTFLAGS $GEN_FLAGS"
RUSTFLAGS="$GEN_FLAGS" cargo build "${CARGO_ARGS[@]}" ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"} --bin axle
AXLE_GEN="$TMP_DIR/axle-pgo-gen"
cp "$BIN_DIR/axle" "$AXLE_GEN"
chmod 0755 "$AXLE_GEN"

echo "==> [PGO 2/3] Running representative training workload (${TRAIN_DURATION}s/scenario)..."
python3 - "$AXLE_GEN" "$MOCK_BIN" "$PERF_BIN" "$TMP_DIR" "$PGO_DIR" "$TRAIN_DURATION" <<'PYEOF'
import base64
import concurrent.futures
import gzip
import hashlib
import hmac
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time

axle_bin, mock_bin, perf_bin, tmpdir, pgo_dir, dur_s = (
    sys.argv[1],
    sys.argv[2],
    sys.argv[3],
    sys.argv[4],
    sys.argv[5],
    float(sys.argv[6]),
)

_USED_PORTS = set()

def free_port() -> int:
    for _ in range(256):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as st:
            st.bind(("127.0.0.1", 0))
            port = st.getsockname()[1]
        if port in _USED_PORTS:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as su:
                su.bind(("127.0.0.1", port))
        except OSError:
            continue
        _USED_PORTS.add(port)
        return port
    raise RuntimeError("failed to allocate free TCP+UDP port")

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

jwt_secret = "axle-pgo-train-jwt-secret-2026-0123456789"
h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
p = b64u(json.dumps({"sub": "usr_42", "role": "admin", "exp": 4102444800}, separators=(",", ":")).encode())
sig = b64u(hmac.new(jwt_secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
jwt_token = f"{h}.{p}.{sig}"

up1 = free_port()
up2 = free_port()
up_udp = free_port()
hp = free_port()
tp = free_port()
l4_tcp_p = free_port()
l4_udp_p = free_port()
hr_port = free_port()

has_tls = shutil.which("openssl") is not None
cert = os.path.join(tmpdir, "server.crt")
key = os.path.join(tmpdir, "server.key")
if has_tls:
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", key, "-out", cert, "-subj", "/CN=app.example.com",
            "-addext", "subjectAltName=DNS:app.example.com,DNS:*.example.com",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

static_dir = os.path.join(tmpdir, "www")
os.makedirs(os.path.join(static_dir, "assets"), exist_ok=True)
with open(os.path.join(static_dir, "index.html"), "w") as f:
    f.write("<!doctype html><html><body><h1>Axle PGO SPA</h1></body></html>")
js_bytes = ("export const render = (x) => `<div>${x}</div>`;\n" * 80).encode()
with open(os.path.join(static_dir, "assets", "app.js"), "wb") as f:
    f.write(js_bytes)
with open(os.path.join(static_dir, "assets", "app.js.gz"), "wb") as f:
    f.write(gzip.compress(js_bytes, compresslevel=6))

cfg_path = os.path.join(tmpdir, "axle-pgo.yaml")
tls_block = f"""  listen: "127.0.0.1:{tp}"
  http_listen: "127.0.0.1:{hp}"
  http3: true
  tls:
    certificates:
      - cert_path: "{cert}"
        key_path: "{key}"
        hosts: ["app.example.com", "*.example.com"]
        default: true
""" if has_tls else f'  listen: "127.0.0.1:{hp}"\n'

with open(cfg_path, "w") as f:
    f.write(f"""version: 1
name: axle-pgo-train
server:
{tls_block}  timeout: "5s"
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
        secret: "{jwt_secret}"
        algorithm: "HS256"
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
    match_headers:
      - name: "X-Env"
        value: "canary"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{up2}"]
        strip_prefix: "/gw/items"
        add_prefix: "/ping"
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
""")

hr_cfg = os.path.join(tmpdir, "axle-hr.yaml")
hr_lines = [
    "version: 1", "name: axle-pgo-hr", "server:", f'  listen: "127.0.0.1:{hr_port}"',
    '  timeout: "5s"', "  pool_max_idle_per_host: 256", "  tcp_nodelay: true",
    "  metrics_enabled: false", "  health_enabled: true", "  access_log: false",
    "logging:", '  level: "error"', "endpoints:",
]
for i in range(250):
    host = f"svc-{i:03d}.bench.local"
    for pth in ("/api", "/v2"):
        hr_lines += [
            f'  - hosts: ["{host}"]', f'    path: "{pth}"', '    path_type: "prefix"',
            '    method: "ANY"', '    output_encoding: "no-op"', "    backends:",
            f'      - hosts: ["http://127.0.0.1:{up1}"]', '        url_pattern: "/ping"',
        ]
with open(hr_cfg, "w") as f:
    f.write("\n".join(hr_lines) + "\n")

def wait_ready(port: int):
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            c.request("GET", "/__health")
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return
        except Exception:
            pass
        time.sleep(0.05)
    raise RuntimeError(f"Axle did not become ready on port {port}")

has_oha = shutil.which("oha") is not None

def drive_http(port: int, path: str, headers: dict, tls: bool = False):
    if has_oha:
        url = f"https://app.example.com{path}" if tls else f"http://127.0.0.1:{port}{path}"
        cmd = ["oha", "--no-tui", "-z", f"{int(max(1, dur_s))}s", "-c", "32"]
        if tls:
            cmd += ["--insecure", "--http2", "--connect-to", f"app.example.com:443:127.0.0.1:{port}"]
        for k, v in headers.items():
            cmd += ["-H", f"{k}: {v}"]
        cmd.append(url)
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        return

    # Built-in zero-dependency Python keep-alive trainer (used in CI containers without oha)
    end = time.monotonic() + dur_s
    ssl_ctx = ssl._create_unverified_context() if tls else None

    def worker():
        conn = None
        while time.monotonic() < end:
            try:
                if conn is None:
                    if tls:
                        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=2.0, context=ssl_ctx)
                    else:
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                resp.read()
            except Exception:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(worker) for _ in range(12)]
        for f in futs:
            f.result()

env = os.environ.copy()
env["LLVM_PROFILE_FILE"] = os.path.join(pgo_dir, "axle-%p-%m.profraw")

up1_p = subprocess.Popen([mock_bin, f"127.0.0.1:{up1}", "--udp-echo", f"127.0.0.1:{up_udp}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
up2_p = subprocess.Popen([mock_bin, f"127.0.0.1:{up2}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
axle_p = None
hr_p = None
try:
    time.sleep(0.2)
    axle_p = subprocess.Popen([axle_bin, "run", "-c", cfg_path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_ready(hp)

    scenarios = [
        ("/bench/noop", {}, False),
        ("/bench/large", {}, False),
        ("/bench/compressed", {"Accept-Encoding": "gzip"}, False),
        ("/bench/ratelimited", {}, False),
        ("/bench/cached", {}, False),
        ("/bench/transform/42", {}, False),
        ("/bench/fanout/42", {}, False),
        ("/bench/jwt", {"Authorization": f"Bearer {jwt_token}"}, False),
        ("/gw/old/docs?p=1", {"Host": "api.example.com"}, False),
        ("/gw/items", {"Host": "api.example.com", "X-Env": "canary"}, False),
        ("/bench/static/assets/app.js", {}, False),
        ("/bench/static/assets/app.js", {"Accept-Encoding": "gzip"}, False),
        ("/bench/static/dashboard", {}, False),
    ]
    if has_tls:
        scenarios.append(("/bench/noop", {"Host": "app.example.com"}, True))

    for path, hdrs, use_tls in scenarios:
        drive_http(tp if use_tls else hp, path, hdrs, tls=use_tls)

    if has_tls and os.path.exists(perf_bin):
        h3_res = subprocess.run(
            [
                perf_bin,
                "--h3-load",
                f"127.0.0.1:{tp}",
                "app.example.com",
                "/bench/noop",
                "--duration",
                f"{int(max(1, dur_s))}s",
                "--concurrency",
                "32",
            ],
            capture_output=True,
            text=True,
            timeout=max(30, int(dur_s) * 5),
        )
        if h3_res.returncode != 0:
            raise RuntimeError(
                f"HTTP/3 PGO training failed (exit {h3_res.returncode}): {h3_res.stderr.strip()}"
            )

    # Train L4 TCP & L4 UDP SO_REUSEPORT hot paths
    drive_http(l4_tcp_p, "/ping", {}, tls=False)

    def drive_udp(port: int):
        end = time.monotonic() + dur_s
        payload = b"axle-pgo-udp-ping-payload-64-bytes-0123456789abcdef0123456789ab"
        def udp_worker():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.25)
            s.connect(("127.0.0.1", port))
            try:
                while time.monotonic() < end:
                    try:
                        s.send(payload)
                        s.recv(128)
                    except Exception:
                        pass
            finally:
                s.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for f in [pool.submit(udp_worker) for _ in range(8)]:
                f.result()

    drive_udp(l4_udp_p)

    axle_p.terminate()
    axle_p.wait(timeout=10)
    axle_p = None

    hr_p = subprocess.Popen([axle_bin, "run", "-c", hr_cfg], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_ready(hr_port)
    drive_http(hr_port, "/v2/items", {"Host": "svc-249.bench.local"}, tls=False)
    hr_p.terminate()
    hr_p.wait(timeout=10)
    hr_p = None
finally:
    for p in (hr_p, axle_p, up1_p, up2_p):
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
PYEOF

shopt -s nullglob
PROFRAW_FILES=("$PGO_DIR"/*.profraw)
if [[ "${#PROFRAW_FILES[@]}" -eq 0 ]]; then
  echo "ERROR: No .profraw files were generated during PGO training" >&2
  exit 1
fi

MERGED_PROFILE="$PGO_DIR/merged.profdata"
"$LLVM_PROFDATA" merge -o "$MERGED_PROFILE" "${PROFRAW_FILES[@]}"
echo "==> [PGO 3/3] Rebuilding final release binary with merged profile ($(du -h "$MERGED_PROFILE" | cut -f1))..."

USE_FLAGS="-Cprofile-use=$MERGED_PROFILE"
[[ -n "$EXTRA_RUSTFLAGS" ]] && USE_FLAGS="$EXTRA_RUSTFLAGS $USE_FLAGS"
RUSTFLAGS="$USE_FLAGS" cargo build "${CARGO_ARGS[@]}" ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"} --bin axle

if [[ -n "$OUT_BIN" ]]; then
  mkdir -p "$(dirname "$OUT_BIN")"
  cp "$BIN_DIR/axle" "$OUT_BIN"
  chmod 0755 "$OUT_BIN"
  echo "==> PGO binary written to: $OUT_BIN"
else
  echo "==> PGO binary ready at: $BIN_DIR/axle"
fi
