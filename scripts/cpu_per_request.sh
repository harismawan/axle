#!/usr/bin/env bash
# Pinned CPU-time-per-request A/B harness for Axle.
#
# Pins processes to disjoint CPU cores via taskset (default: gateway 0-1,
# mock upstreams 2 and 3, oha 4-7) and measures gateway (utime + stime) from
# /proc/<pid>/stat divided by completed HTTP 200 requests.
#
# Usage:
#   scripts/cpu_per_request.sh [label=/path/to/axle ...]
#   # If no arguments are given, builds and measures ./target/release/axle.
#
# Environment variables:
#   DURATION=10s             Measured duration per scenario per round (default: 10s)
#   WARMUP_DURATION=3s       Discarded warmup duration per scenario (default: 3s)
#   CONCURRENCY=100          oha concurrency (default: 100)
#   ROUNDS=3                 Alternating measurement rounds (default: 3)
#   SCENARIOS=noop,transform,fanout,secure,cached
#   GW_CORES=0-1             CPU affinity for axle gateway
#   UP1_CORES=2              CPU affinity for mock upstream 1
#   UP2_CORES=3              CPU affinity for mock upstream 2
#   OHA_CORES=4-7            CPU affinity for oha load generator
#   MOCK_BIN=...             Optional prebuilt mock_upstream binary
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v oha >/dev/null 2>&1; then
  echo "ERROR: 'oha' not found in PATH" >&2
  exit 1
fi
if ! command -v taskset >/dev/null 2>&1; then
  echo "ERROR: 'taskset' not found in PATH" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: 'python3' not found in PATH" >&2
  exit 1
fi

MOCK_BIN="${MOCK_BIN:-}"
if [[ -z "$MOCK_BIN" ]]; then
  if [[ ! -x "$ROOT_DIR/target/release/examples/mock_upstream" ]]; then
    echo "==> Building mock_upstream example..."
    cargo build --release --example mock_upstream --quiet
  fi
  MOCK_BIN="$ROOT_DIR/target/release/examples/mock_upstream"
fi

if [[ "$#" -eq 0 ]]; then
  echo "==> Building release axle binary..."
  cargo build --release --bin axle --quiet
  set -- "current=$ROOT_DIR/target/release/axle"
fi

export MOCK_BIN
export DURATION="${DURATION:-10s}"
export WARMUP_DURATION="${WARMUP_DURATION:-3s}"
export CONCURRENCY="${CONCURRENCY:-100}"
export ROUNDS="${ROUNDS:-3}"
export SCENARIOS="${SCENARIOS:-noop,transform,fanout,secure,cached}"
export GW_CORES="${GW_CORES:-0-1}"
export UP1_CORES="${UP1_CORES:-2}"
export UP2_CORES="${UP2_CORES:-3}"
export OHA_CORES="${OHA_CORES:-4-7}"

exec python3 - "$@" <<'PYEOF'
import base64
import hashlib
import hmac
import json
import math
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
MOCK_BIN = os.environ["MOCK_BIN"]
DURATION = os.environ["DURATION"]
WARMUP_DURATION = os.environ["WARMUP_DURATION"]
CONCURRENCY = os.environ["CONCURRENCY"]
ROUNDS = int(os.environ["ROUNDS"])
SCENARIO_NAMES = [s.strip() for s in os.environ["SCENARIOS"].split(",") if s.strip()]
GW_CORES = os.environ["GW_CORES"]
UP1_CORES = os.environ["UP1_CORES"]
UP2_CORES = os.environ["UP2_CORES"]
OHA_CORES = os.environ["OHA_CORES"]

# >= 32 bytes so it passes strict HMAC validation on all branches including main (94eeff9)
JWT_SECRET = "axle-bench-jwt-secret-2026-0123456789"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(secret: str) -> str:
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64u(
        json.dumps(
            {"sub": "usr_42", "role": "admin", "exp": 4102444800}, separators=(",", ":")
        ).encode()
    )
    sig = b64u(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


JWT_TOKEN = make_jwt(JWT_SECRET)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_cpu_secs(pid: int) -> float:
    with open(f"/proc/{pid}/stat", "r") as f:
        s = f.read()
    rest = s[s.rfind(")") + 2 :].split()
    utime = int(rest[11])
    stime = int(rest[12])
    return (utime + stime) / CLK_TCK


def wait_ready(url: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=0.5) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"endpoint did not become ready: {url}")


def parse_builds(argv):
    builds = []
    for arg in argv:
        if "=" in arg:
            label, path = arg.split("=", 1)
        else:
            label = os.path.basename(arg)
            path = arg
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise SystemExit(f"ERROR: axle binary not executable: {path}")
        builds.append((label, path))
    return builds


def make_config(gw_port: int, up1_port: int, up2_port: int) -> str:
    return f"""
version: 1
name: axle-cpu-bench

server:
  listen: "127.0.0.1:{gw_port}"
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
  - path: "/bench/noop"
    method: "GET"
    output_encoding: "no-op"
    backends:
      - hosts: ["http://127.0.0.1:{up1_port}", "http://127.0.0.1:{up2_port}"]
        url_pattern: "/ping"

  - path: "/bench/transform/{{id}}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:{up1_port}", "http://127.0.0.1:{up2_port}"]
        url_pattern: "/users/{{id}}"
        target: "data"
        allow: ["id", "name", "email", "address.city", "address.geo.lat"]
        mapping:
          email: "contact.email"
          address.city: "city"
          address.geo.lat: "location.lat"

  - path: "/bench/fanout/{{id}}"
    method: "GET"
    output_encoding: "json"
    backends:
      - hosts: ["http://127.0.0.1:{up1_port}"]
        url_pattern: "/users/{{id}}"
        group: "profile"
        target: "data"
        allow: ["id", "name", "email", "address.city"]
        mapping:
          email: "contact.email"
          address.city: "city"
      - hosts: ["http://127.0.0.1:{up2_port}"]
        url_pattern: "/orders"
        group: "orders"
        is_collection: true
        deny: ["collection.internal_cost"]

  - path: "/bench/secure"
    method: "GET"
    output_encoding: "no-op"
    rate_limit:
      per_second: 1000000
      burst: 1000000
      strategy: "ip"
    auth:
      jwt:
        secret: "{JWT_SECRET}"
        algorithm: "HS256"
        propagate_claims:
          sub: "X-User-Id"
          role: "X-User-Role"
    backends:
      - hosts: ["http://127.0.0.1:{up1_port}"]
        url_pattern: "/ping"

  - path: "/bench/cached"
    method: "GET"
    output_encoding: "json"
    cache_ttl: "300s"
    backends:
      - hosts: ["http://127.0.0.1:{up1_port}"]
        url_pattern: "/users/42"
        target: "data"
        allow: ["id", "name", "email"]
"""


def run_oha(url: str, duration: str, extra_args):
    cmd = [
        "taskset",
        "-c",
        OHA_CORES,
        "oha",
        "--no-tui",
        "--output-format",
        "json",
        "-z",
        duration,
        "-c",
        CONCURRENCY,
    ] + extra_args + [url]
    p = subprocess.run(cmd, capture_output=True, text=True, check=True)
    d = json.loads(p.stdout)
    codes = d.get("statusCodeDistribution", {})
    if set(codes.keys()) != {"200"}:
        raise RuntimeError(f"Non-200 status codes on {url}: {codes}")
    return d["summary"]["requestsPerSec"], int(codes["200"])


def measure_build(label: str, bin_path: str, cfg_path: str, gw_port: int, scenarios, duration: str, warmup_dur: str):
    gw = subprocess.Popen(
        ["taskset", "-c", GW_CORES, bin_path, "run", "-c", cfg_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_ready(f"http://127.0.0.1:{gw_port}/__health")
        results = {}
        for name, url, extra in scenarios:
            # Prime pools and caches for this scenario before sampling
            run_oha(url, warmup_dur, extra)
            c0 = read_cpu_secs(gw.pid)
            rps, reqs = run_oha(url, duration, extra)
            c1 = read_cpu_secs(gw.pid)
            cpu_s = c1 - c0
            cpu_us = (cpu_s * 1e6) / reqs
            results[name] = (cpu_us, rps, reqs, cpu_s)
        return results
    finally:
        gw.terminate()
        try:
            gw.wait(timeout=5)
        except subprocess.TimeoutExpired:
            gw.kill()
            gw.wait()


def main():
    builds = parse_builds(sys.argv[1:])
    up1_port = free_port()
    up2_port = free_port()
    gw_port = free_port()

    all_scenarios = {
        "noop": (f"http://127.0.0.1:{gw_port}/bench/noop", []),
        "transform": (f"http://127.0.0.1:{gw_port}/bench/transform/42", []),
        "fanout": (f"http://127.0.0.1:{gw_port}/bench/fanout/42", []),
        "secure": (
            f"http://127.0.0.1:{gw_port}/bench/secure",
            ["-H", f"Authorization: Bearer {JWT_TOKEN}"],
        ),
        "cached": (f"http://127.0.0.1:{gw_port}/bench/cached", []),
    }
    scenarios = []
    for name in SCENARIO_NAMES:
        if name not in all_scenarios:
            raise SystemExit(f"ERROR: unknown scenario '{name}' (valid: {list(all_scenarios)})")
        url, extra = all_scenarios[name]
        scenarios.append((name, url, extra))

    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
        tf.write(make_config(gw_port, up1_port, up2_port))
        cfg_path = tf.name

    m1 = subprocess.Popen(
        ["taskset", "-c", UP1_CORES, MOCK_BIN, f"127.0.0.1:{up1_port}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    m2 = subprocess.Popen(
        ["taskset", "-c", UP2_CORES, MOCK_BIN, f"127.0.0.1:{up2_port}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_ready(f"http://127.0.0.1:{up1_port}/ping")
        wait_ready(f"http://127.0.0.1:{up2_port}/ping")

        print(
            f"Pinned CPU/req bench | gw={GW_CORES} up1={UP1_CORES} up2={UP2_CORES} oha={OHA_CORES} | "
            f"dur={DURATION} warmup={WARMUP_DURATION} c={CONCURRENCY} rounds={ROUNDS}",
            flush=True,
        )

        # Discarded thermal warmup run on the first build
        print(f"Warmup (discarded): {builds[0][0]} ({WARMUP_DURATION})...", flush=True)
        measure_build(builds[0][0], builds[0][1], cfg_path, gw_port, scenarios, WARMUP_DURATION, "1s")

        # Collect samples: samples[label][scenario] = list of (cpu_us, rps)
        samples = {label: {name: [] for name, _, _ in scenarios} for label, _ in builds}

        for r in range(1, ROUNDS + 1):
            order = builds if r % 2 == 1 else list(reversed(builds))
            print(f"\nRound {r}/{ROUNDS} (order: {', '.join(lbl for lbl, _ in order)}):", flush=True)
            for label, path in order:
                res = measure_build(label, path, cfg_path, gw_port, scenarios, DURATION, "1s")
                parts = []
                for name, _, _ in scenarios:
                    cpu_us, rps, reqs, cpu_s = res[name]
                    samples[label][name].append((cpu_us, rps))
                    parts.append(f"{name}={cpu_us:.2f}us ({rps/1e3:.1f}k)")
                print(f"  {label:14s} | " + "  ".join(parts), flush=True)

        base_label = builds[0][0]
        print("\n=== Summary (gateway CPU us/req from /proc/<pid>/stat utime+stime) ===")
        print(
            f"{'Scenario':10s} {'Build':14s} {'Mean us/req':>11s} {'Min..Max':>15s} "
            f"{'Spread%':>8s} {'Mean rps':>10s} {'Delta vs ' + base_label:>16s}"
        )
        for name, _, _ in scenarios:
            base_mean = statistics.mean(x[0] for x in samples[base_label][name])
            for label, _ in builds:
                cpus = [x[0] for x in samples[label][name]]
                rpss = [x[1] for x in samples[label][name]]
                mean_c = statistics.mean(cpus)
                min_c, max_c = min(cpus), max(cpus)
                spread_pct = ((max_c - min_c) / mean_c * 100.0) if mean_c > 0 else 0.0
                mean_r = statistics.mean(rpss)
                delta = (mean_c - base_mean) / base_mean * 100.0
                delta_str = "baseline" if label == base_label else f"{delta:+.2f}%"
                print(
                    f"{name:10s} {label:14s} {mean_c:11.2f} {min_c:6.2f}..{max_c:<6.2f} "
                    f"{spread_pct:7.2f}% {mean_r:10,.0f} {delta_str:>16s}"
                )
    finally:
        for proc in (m1, m2):
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        os.unlink(cfg_path)


if __name__ == "__main__":
    main()
PYEOF
