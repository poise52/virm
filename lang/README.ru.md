[English](../README.md) | [Русский](README.ru.md)

# Virm

Ультралёгкое сетевое прокси- и L4-релей ядро на **Zig 0.17.1**, созданное для **роутеров OpenWrt**, **микро-VPS** и **L4-релеев**. Virm использует детерминированные бюджеты памяти (`MemoryProfile`: `openwrt_tiny` / `server`), не имеет сборщика мусора (zero-GC) и включает встроенный **Control Plane** (JSON-RPC 2.0 поверх Unix Domain Socket).

## Возможности и архитектура

- **I/O Runtime**: единый readiness-рантайм (`kqueue` с батчингом changelist на macOS; `epoll` + `eventfd` + `SO_MARK` / `SO_BINDTODEVICE` / `splice(2)` на Linux), фиксированный пул буферов 16 KiB (`BufferPool`), ограниченные FIFO (64 KiB, гистерезис 48/32 KiB, tail-coalescing), `WaitQueue` и индексированный `DeadlineTracker` без heap-аллокаций на hot path.
- **Протоколы**:
  - **L4-релей**: проброс TCP и UDP (`l4`, `l4_udp`).
  - **SOCKS5**: `CONNECT` (TCP) и `UDP ASSOCIATE` (IPv4/IPv6).
  - **VLESS v0**: `0x01` TCP и `0x02` UDP, UUIDv1–v5, а также **XTLS Vision** (`xtls-rprx-vision` с переключением в direct bypass).
  - **Shadowsocks-2022**: `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` (опция сборки `-Dwith-ss2022`).
  - **Outbounds и DNS**: Direct/Block outbounds и асинхронный UDP 53 DNS-резолвер (Bootstrap vs User).
- **Транспорты VLESS и безопасность**:
  - **Все 6 транспортов VLESS**: `raw` (`tcp`), `httpupgrade`, `ws` (RFC 6455 + early-data), `h2` (`http`), `grpc` (`gun`/`multi`) и `xhttp` (`splithttp` с режимами `auto`/`stream-one`/`stream-up`/`packet-up`).
  - **TLS**: `mbedTLS 3.6` (`-Dtls=mbedtls-static|mbedtls-system|none`) с отдельной таблицей `SecurityPool`.
  - **Чистый Zig REALITY**: Server/Client REALITY (X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519/`MLDSA65` + прозрачный fallback на `dest`).
- **Control Plane и конфигурация**: UDS JSON-RPC 2.0 (`0600`/`0660`) с мгновенным epoch-based `User Eviction`, генерационным Hot Reload, нативным JSON-конфигом с fail-fast валидацией `CapabilityTuple`, импортёром Xray JSON и поддержкой ссылок `vless://`.

## Быстрый запуск и CLI

```sh
# Локальный SOCKS5-прокси с минимальным профилем памяти OpenWrt
virm --mode socks5 --listen 127.0.0.1:1080 --profile openwrt_tiny

# L4 TCP / UDP релей
virm --mode l4 --listen 0.0.0.0:8443 --target 198.51.100.10:8443
virm --mode l4_udp --listen 0.0.0.0:8443 --target 198.51.100.10:8443

# Подключение по share-ссылке vless:// (локальный SOCKS5 -> VLESS outbound)
virm --mode socks5 --listen 127.0.0.1:1080 \
  --vless-uri "vless://00000000-0000-0000-0000-000000000001@example.com:443?type=ws&security=tls&sni=example.com&path=%2Fws#Edge"

# Нативный JSON-конфиг с UDS Control Plane
virm --config /etc/virm/config.json --control-socket /var/run/virm/virm.sock --profile server

# Импорт конфигурации Xray JSON
virm --xray-config /etc/xray/config.json --profile server
```

### Флаги CLI

| Флаг | Описание |
| :--- | :--- |
| `--mode, -m <socks5\|l4\|l4_udp>` | Режим работы прокси/релея (по умолчанию: `socks5`) |
| `--profile, -p <openwrt_tiny\|server>` | Детерминированный профиль бюджета памяти (по умолчанию: `server`) |
| `--config <path>` | Путь к нативному JSON-конфигу Virm |
| `--xray-config <path>` | Путь к конфигу Xray JSON (импортёр подмножества) |
| `--vless-uri <uri>` | Share-ссылка `vless://` для настройки исходящего подключения |
| `--control-socket <path>` | Включить UDS JSON-RPC 2.0 сокет Control Plane |

## UDS JSON-RPC 2.0 Control Plane

Подключитесь к сокету `--control-socket` (например, через `socat - UNIX-CONNECT:/var/run/virm/virm.sock`) и отправляйте построчные JSON-RPC 2.0 запросы:

```json
{"jsonrpc":"2.0","id":1,"method":"user.add","params":{"user_id":101,"name":"alice","uuid":"11111111-1111-1111-1111-111111111111","flow":"vision"}}
{"jsonrpc":"2.0","id":2,"method":"user.update","params":{"user_id":101,"uuid":"22222222-2222-2222-2222-222222222222","flow":"none","evict_existing":true}}
{"jsonrpc":"2.0","id":3,"method":"user.disable","params":{"user_id":101}}
{"jsonrpc":"2.0","id":4,"method":"stats.get","params":{"user_id":101}}
{"jsonrpc":"2.0","id":5,"method":"stats.get"}
{"jsonrpc":"2.0","method":"config.reload"}
```

## Флаги сборки и OpenWrt

### Параметры сборки

| Флаг | Значения / По умолчанию | Описание |
| :--- | :--- | :--- |
| `-Dtls` | `mbedtls-static` \| `mbedtls-system` \| `none` | Бэкенд TLS (по умолчанию: `mbedtls-static`) |
| `-Dwith-ss2022` | `true` \| `false` | Включить протокол и адаптер Shadowsocks-2022 (по умолчанию: `true`) |
| `-Dwith-grpc` | `true` \| `false` | Включить транспорт VLESS gRPC |
| `-Dwith-xhttp` | `true` \| `false` | Включить транспорт VLESS XHTTP / SplitHTTP |
| `-Dstrip` | `true` \| `false` | Удалить отладочные символы из бинарника |

### Упаковка для OpenWrt

Рецепт сборки OpenWrt и `procd` init-скрипт находятся в `packaging/openwrt/`:

- `packaging/openwrt/Makefile`: кросс-компиляция с `-Doptimize=ReleaseSmall -Dstrip=true -Dtls=mbedtls-system` (линковка с системной `libmbedtls` OpenWrt; для статической сборки без зависимостей задайте `ZIG_TLS_MODE:=mbedtls-static`).
- `packaging/openwrt/virm.init`: `procd`-скрипт сервиса, запускающий `virm --profile openwrt_tiny --config /etc/virm/config.json --control-socket /var/run/virm/virm.sock`.

## Размеры статических бинарников (Linux musl, `ReleaseSmall`, stripped)

> **Примечание:** Приведённые значения соответствуют базовому ядру до добавления транспортов `h2`/`grpc`/`xhttp`. В Wave 3 таблица будет обновлена точными размерами после их интеграции.

| Target | `-Dtls=mbedtls-static` | `-Dtls=none` (с REALITY + SS-2022) |
| :--- | :---: | :---: |
| `x86_64-linux-musl` | 1,089 KiB | 797 KiB |
| `aarch64-linux-musl` | 1,025 KiB | 744 KiB |
| `arm-linux-musleabihf` | 1,274 KiB | 1,127 KiB |
| `mipsel-linux-musleabi` | 1,698 KiB | 1,392 KiB |

## Подготовка окружения

После клонирования репозитория с установленными Git и `mise` (`2026.10.4` или новее) выполните из корня проекта:

```sh
mise trust
mise install --locked
```

Команда устанавливает закреплённый Zig (`0.17.1`) и подключает Git hooks. Основные задачи:

```sh
mise run build
mise run build-small
mise run check
```

- `build-small` собирает минимальный stripped-бинарник (`ReleaseSmall`, `-Dstrip=true`) для встраиваемых систем и OpenWrt.
- `check` запускает проверку форматирования, тесты Debug, тесты ReleaseSafe и сборку ReleaseSafe на рабочем дереве.
