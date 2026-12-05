#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TLS_MODE="${TLS_MODE:-mbedtls-static}"
PROFILE="${PROFILE:-openwrt_tiny}"
BYTES_MB="${BYTES_MB:-32}"
RUN_SIZES=1
RUN_RUNTIME=1

for arg in "$@"; do
    case "$arg" in
        --sizes-only) RUN_RUNTIME=0 ;;
        --runtime-only) RUN_SIZES=0 ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/bench.sh [--sizes-only | --runtime-only]

Environment variables:
  TLS_MODE   TLS backend for zig build (default: mbedtls-static)
  PROFILE    Memory profile for runtime bench (default: openwrt_tiny)
  BYTES_MB   Loopback transfer size in MiB (default: 32)
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 1
            ;;
    esac
done

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/virm-bench.XXXXXX")"
VIRM_PID=""
cleanup() {
    if [[ -n "$VIRM_PID" ]]; then
        kill "$VIRM_PID" 2>/dev/null || true
        wait "$VIRM_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

TARGETS=(
    "x86_64-linux-musl"
    "aarch64-linux-musl"
    "arm-linux-musleabihf"
    "mipsel-linux-musleabi"
)

if (( RUN_SIZES )); then
    printf "=== Binary Sizes (ReleaseSmall, stripped, tls=%s) ===\n" "$TLS_MODE"
    printf "%-24s %12s %12s\n" "TARGET" "BYTES" "SIZE_MIB"
    for target in "${TARGETS[@]}"; do
        prefix="$TMP_DIR/$target"
        zig build \
            -Dtarget="$target" \
            -Doptimize=ReleaseSmall \
            -Dstrip=true \
            -Dtls="$TLS_MODE" \
            --prefix "$prefix" >/dev/null
        bin="$prefix/bin/virm"
        bytes="$(wc -c < "$bin" | tr -d ' ')"
        mib="$(awk "BEGIN { printf \"%.2f\", $bytes / (1024 * 1024) }")"
        printf "%-24s %12s %12s\n" "$target" "$bytes" "${mib} MiB"
    done
    printf "\n"
fi

if (( RUN_RUNTIME )); then
    printf "=== Runtime Benchmark (ReleaseSafe, profile=%s, tls=%s) ===\n" "$PROFILE" "$TLS_MODE"
    host_prefix="$TMP_DIR/host"
    zig build \
        -Doptimize=ReleaseSafe \
        -Dtls="$TLS_MODE" \
        --prefix "$host_prefix" >/dev/null
    host_bin="$host_prefix/bin/virm"

    read -r TARGET_PORT PROXY_PORT < <(python3 -c '
import socket
s1 = socket.socket()
s1.bind(("127.0.0.1", 0))
s2 = socket.socket()
s2.bind(("127.0.0.1", 0))
print(s1.getsockname()[1], s2.getsockname()[1])
s1.close()
s2.close()
')

    python3 - "$TARGET_PORT" "$PROXY_PORT" "$host_bin" "$PROFILE" "$BYTES_MB" <<'PY'
import os
import socket
import subprocess
import sys
import threading
import time

target_port = int(sys.argv[1])
proxy_port = int(sys.argv[2])
host_bin = sys.argv[3]
profile = sys.argv[4]
bytes_mb = int(sys.argv[5])
total_bytes = bytes_mb * 1024 * 1024

def get_rss_kb(pid):
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out) if out else 0

server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server_sock.bind(("127.0.0.1", target_port))
server_sock.listen(8)
server_sock.settimeout(0.2)

received = 0
stop_evt = threading.Event()
done_evt = threading.Event()

def sink():
    global received
    while not stop_evt.is_set():
        try:
            conn, _ = server_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(5.0)
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                received += len(chunk)
        if received >= total_bytes:
            done_evt.set()

t = threading.Thread(target=sink, daemon=True)
t.start()

proc = subprocess.Popen(
    [
        host_bin,
        "--profile", profile,
        "--mode", "l4",
        "--listen", f"127.0.0.1:{proxy_port}",
        "--target", f"127.0.0.1:{target_port}",
    ],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)

try:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            probe = socket.create_connection(("127.0.0.1", proxy_port), timeout=0.2)
            probe.close()
            break
        except OSError:
            time.sleep(0.05)
    else:
        raise RuntimeError("virm listener did not become ready in time")

    time.sleep(0.1)
    idle_rss_kb = get_rss_kb(proc.pid)

    payload = b"\x5a" * 65536
    peak_rss_kb = idle_rss_kb
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as cli:
        remaining = total_bytes
        iters = 0
        while remaining > 0:
            chunk = payload if remaining >= len(payload) else payload[:remaining]
            cli.sendall(chunk)
            remaining -= len(chunk)
            iters += 1
            if iters % 64 == 0:
                peak_rss_kb = max(peak_rss_kb, get_rss_kb(proc.pid))
        cli.shutdown(socket.SHUT_WR)
    done_evt.wait(timeout=10.0)
    elapsed = max(time.monotonic() - start, 1e-6)
    peak_rss_kb = max(peak_rss_kb, get_rss_kb(proc.pid))

    mbps = (received / (1024 * 1024)) / elapsed
    print(f"Idle RSS:            {idle_rss_kb} KiB ({idle_rss_kb / 1024:.2f} MiB)")
    print(f"Active Peak RSS:     {peak_rss_kb} KiB ({peak_rss_kb / 1024:.2f} MiB)")
    print(f"Loopback Throughput: {mbps:.2f} MiB/s ({received} bytes in {elapsed:.3f}s)")
finally:
    stop_evt.set()
    proc.terminate()
    proc.wait(timeout=5)
    server_sock.close()
PY
fi
