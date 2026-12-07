[English](README.md) | [Русский](lang/README.ru.md)

# Virm

An ultra-lightweight network proxy and L4 relay core written in **Zig 0.17.1**, purpose-built for **OpenWrt routers**, **micro-VPS nodes**, and **L4 relays**. Virm uses deterministic memory budgets (`MemoryProfile`: `openwrt_tiny` / `server`), zero garbage collection, and an embedded **JSON-RPC 2.0 Control Plane** over a Unix Domain Socket (UDS).

## Core Architecture & Features

- **I/O Runtime**: Unified readiness event loop (`kqueue` with changelist batching on macOS; `epoll` + `eventfd` + `SO_MARK` / `SO_BINDTODEVICE` / `splice(2)` on Linux), fixed 16 KiB `BufferPool`, bounded FIFOs (64 KiB, 48/32 KiB hysteresis, tail-coalescing), `WaitQueue`, and indexed `DeadlineTracker` with zero hot-path heap allocations.
- **Protocols**:
  - **L4 Relay**: TCP and UDP forwarding (`l4`, `l4_udp`).
  - **SOCKS5**: `CONNECT` (TCP) and `UDP ASSOCIATE` (IPv4/IPv6).
  - **VLESS v0**: `0x01` TCP and `0x02` UDP framing, UUIDv1–v5, plus **XTLS Vision** (`xtls-rprx-vision` with direct bypass switching).
  - **Shadowsocks-2022**: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` (compile-gated via `-Dwith-ss2022`).
  - **Outbounds & DNS**: Direct/Block outbounds and async UDP 53 DNS resolver (Bootstrap vs User).
- **VLESS Transports & Security**:
  - **All 6 VLESS Transports**: `raw` (`tcp`), `httpupgrade`, `ws` (RFC 6455 + early-data), `h2` (`http`), `grpc` (`gun`/`multi`), and `xhttp` (`splithttp` with `auto`/`stream-one`/`stream-up`/`packet-up`).
  - **TLS**: `mbedTLS 3.6` (`-Dtls=mbedtls-static|mbedtls-system|none`) backed by a dedicated `SecurityPool`.
  - **Pure-Zig REALITY**: Server & client REALITY (X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519/`MLDSA65` + transparent fallback to `dest`).
- **Control Plane & Config**: UDS JSON-RPC 2.0 (`0600`/`0660`) with epoch-based instant `User Eviction`, generational Hot Reload, native JSON config with fail-fast `CapabilityTuple` validation, and Xray JSON / `vless://` share-link support.

## Quick Start & CLI Usage

```sh
# Local SOCKS5 listener using the tiny OpenWrt memory profile
virm --mode socks5 --listen 127.0.0.1:1080 --profile openwrt_tiny

# L4 TCP / UDP relay
virm --mode l4 --listen 0.0.0.0:8443 --target 198.51.100.10:8443
virm --mode l4_udp --listen 0.0.0.0:8443 --target 198.51.100.10:8443

# Connect directly from a vless:// share link (local SOCKS5 -> VLESS outbound)
virm --mode socks5 --listen 127.0.0.1:1080 \
  --vless-uri "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=ws&security=tls&sni=example.com&path=%2Fws#Edge"

# Native JSON config with UDS Control Plane
virm --config /etc/virm/config.json --control-socket /var/run/virm/virm.sock --profile server

# Import an Xray JSON config
virm --xray-config /etc/xray/config.json --profile server
```

### CLI Flags

| Flag | Description |
| :--- | :--- |
| `--mode, -m <socks5\|l4\|l4_udp>` | Proxy/relay mode (default: `socks5`) |
| `--profile, -p <openwrt_tiny\|server>` | Deterministic memory budget profile (default: `server`) |
| `--config <path>` | Path to native Virm JSON configuration |
| `--xray-config <path>` | Path to Xray JSON configuration (subset importer) |
| `--vless-uri <uri>` | `vless://` share-link URI for outbound configuration |
| `--control-socket <path>` | Enable UDS JSON-RPC 2.0 control plane socket |

## UDS JSON-RPC 2.0 Control Plane

Connect to `--control-socket` (e.g., via `socat - UNIX-CONNECT:/var/run/virm/virm.sock`) and send newline-delimited JSON-RPC 2.0 requests:

```json
{"jsonrpc":"2.0","id":1,"method":"user.add","params":{"user_id":101,"name":"alice","uuid":"11111111-1111-1111-1111-111111111111","flow":"vision"}}
{"jsonrpc":"2.0","id":2,"method":"user.update","params":{"user_id":101,"uuid":"22222222-2222-2222-2222-222222222222","flow":"none","evict_existing":true}}
{"jsonrpc":"2.0","id":3,"method":"user.disable","params":{"user_id":101}}
{"jsonrpc":"2.0","id":4,"method":"stats.get","params":{"user_id":101}}
{"jsonrpc":"2.0","id":5,"method":"stats.get"}
{"jsonrpc":"2.0","method":"config.reload"}
```

## Build Flags & OpenWrt Packaging

### Build Options

| Flag | Values / Default | Description |
| :--- | :--- | :--- |
| `-Dtls` | `mbedtls-static` \| `mbedtls-system` \| `none` | TLS backend (default: `mbedtls-static`) |
| `-Dwith-ss2022` | `true` \| `false` | Enable Shadowsocks-2022 protocol & adapter (default: `true`) |
| `-Dwith-grpc` | `true` \| `false` | Enable gRPC VLESS transport |
| `-Dwith-xhttp` | `true` \| `false` | Enable XHTTP / SplitHTTP VLESS transport |
| `-Dstrip` | `true` \| `false` | Strip debug symbols from output binary |

### OpenWrt Packaging

OpenWrt build recipe and `procd` init script live in `packaging/openwrt/`:

- `packaging/openwrt/Makefile`: cross-compiles with `-Doptimize=ReleaseSmall -Dstrip=true -Dtls=mbedtls-system` (links against OpenWrt's `libmbedtls`, or override `ZIG_TLS_MODE:=mbedtls-static` for a self-contained binary).
- `packaging/openwrt/virm.init`: `procd` service script launching `virm --profile openwrt_tiny --config /etc/virm/config.json --control-socket /var/run/virm/virm.sock`.

## Static Binary Sizes (Linux musl, `ReleaseSmall`, stripped)

> **Note:** The measurements below reflect the baseline core prior to `h2`/`grpc`/`xhttp` transport additions. Wave 3 will refresh exact post-`h2`/`grpc`/`xhttp` binary sizes.

| Target | `-Dtls=mbedtls-static` | `-Dtls=none` (with REALITY + SS-2022) |
| :--- | :---: | :---: |
| `x86_64-linux-musl` | 1,089 KiB | 797 KiB |
| `aarch64-linux-musl` | 1,025 KiB | 744 KiB |
| `arm-linux-musleabihf` | 1,274 KiB | 1,127 KiB |
| `mipsel-linux-musleabi` | 1,698 KiB | 1,392 KiB |

## Development Environment

After cloning, with Git and `mise` (`2026.10.4` or newer) installed:

```sh
mise trust
mise install --locked
```

This installs the pinned Zig toolchain (`0.17.1`) and configures Git hooks. Common tasks:

```sh
mise run build
mise run build-small
mise run check
```

- `build-small` produces a minimal stripped binary (`ReleaseSmall`, `-Dstrip=true`) for embedded systems and OpenWrt.
- `check` runs formatting checks, Debug tests, ReleaseSafe tests, and ReleaseSafe build on the working tree.
