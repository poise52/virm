# Virm

Ультралёгкое сетевое прокси-ядро на **Zig 0.17.1** для серверов, L4-релеев и роутеров OpenWrt с детерминированными бюджетами памяти (`MemoryProfile`: `openwrt_tiny` / `server`), отсутствием GC и встроенным Control Plane (JSON-RPC 2.0 поверх Unix Domain Socket).

## Возможности ядра

- **I/O Runtime**: единый readiness-рантайм (`kqueue` с батчингом changelist на macOS, `epoll` + `eventfd` + `SO_MARK` / `SO_BINDTODEVICE` / `splice(2)` на Linux), фиксированный пул буферов 16 KiB, ограниченные FIFO (64 KiB, гистерезис 48/32 KiB, tail-coalescing), `WaitQueue` и индексированный `DeadlineTracker` без heap-аллокаций на hot path.
- **Протоколы**: L4 TCP/UDP relay, SOCKS5 (`CONNECT` + `UDP ASSOCIATE`, IPv4/IPv6), VLESS v0 (`0x01` TCP + `0x02` UDP, UUIDv1–v5), XTLS Vision (`xtls-rprx-vision` с переключением в direct bypass), Shadowsocks-2022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, опция `-Dwith-ss2022=true|false`), Direct и Block outbounds, асинхронный UDP 53 DNS (Bootstrap vs User).
- **Транспорты и безопасность**: `raw`, `httpupgrade`, `ws` (RFC 6455 + early-data); `mbedTLS 3.6.3` (`-Dtls=mbedtls-static|mbedtls-system|none`) с отдельной таблицей `SecurityPool`; чистый Zig Server/Client **REALITY** (X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519/`MLDSA65` + прозрачный fallback на `dest`).
- **Control Plane и конфигурация**: UDS JSON-RPC 2.0 (`0600`/`0660`: `user.add/remove/enable/disable/update`, `stats.get`, `config.reload`), мгновенный epoch-based `User Eviction`, генерационный Hot Reload, нативный JSON-конфиг с fail-fast `CapabilityTuple`-валидацией и импортёр подмножества Xray JSON.
- **OpenWrt**: `packaging/openwrt/Makefile` (`-Dtls=mbedtls-system`) и `packaging/openwrt/virm.init` (`procd`, `--profile openwrt_tiny`), бенчмарк-скрипт `scripts/bench.sh`.

## Размеры статических бинарников (Linux musl, `ReleaseSmall`, stripped)

| Target | `-Dtls=mbedtls-static` | `-Dtls=none` (с REALITY + SS-2022) |
| :--- | :---: | :---: |
| `x86_64-linux-musl` | 1,089 KiB | 797 KiB |
| `aarch64-linux-musl` | 1,025 KiB | 744 KiB |
| `arm-linux-musleabihf` | 1,274 KiB | 1,127 KiB |
| `mipsel-linux-musleabi` | 1,698 KiB | 1,392 KiB |

## Быстрый запуск

```sh
virm --mode socks5 --listen 127.0.0.1:1080 --profile openwrt_tiny
virm --config /etc/virm/config.json --control-socket /var/run/virm/virm.sock
virm --xray-config /etc/xray/config.json --profile server
```

## Подготовка окружения

После клонирования, с установленными Git и mise версии 2026.10.4 или новее,
из корня проекта:

```sh
mise trust
mise install --locked
```

Команда устанавливает закреплённый Zig и автоматически подключает Git hooks.
С активированным в shell mise hooks также подключаются при входе в доверенный
проект. Сам `git clone` скрипты проекта не запускает.

Перед коммитом hook форматирует staged `.zig`/`.zon`, добавляет результаты
форматирования в index и последовательно запускает проверку форматирования,
тесты Debug, тесты ReleaseSafe и сборку ReleaseSafe. Ошибки блокируют коммит;
последующие проверки при отказе не запускаются.

Для коммитов из IDE hook также ищет mise в `~/.local/bin`, `/opt/homebrew/bin`
и `/usr/local/bin`, если он отсутствует в PATH. Для другой директории установки
добавьте mise в окружение IDE.

Если staged Zig-файл содержит незастейдженные правки, hook останавливается до
форматирования: добавьте файл целиком или разделите изменения. Другие файлы
автоматически в index не добавляются.

```sh
mise run build
mise run build-small
mise run check
```

`build-small` собирает минимальный stripped-бинарник (`ReleaseSmall`, `-Dstrip=true`) для встроенных систем и OpenWrt. `check` проверяет рабочее дерево без автоисправлений. Hook проверяет рабочее
дерево, а не отдельный экспорт Git index; перед коммитом добавьте все связанные
изменения, нужные для сборки. В CI используйте `mise run check` на чистом checkout
после установки инструментов. Сетевые тесты текущего relay требуют macOS.

`mise.lock` закрепляет Zig для macOS ARM64, Linux x64 и Linux ARM64. Linux-записи
фиксируют инструментарий для будущего Linux runtime; переносимость ядра этим
не подтверждается. Для обновления lockfile без смены версии Zig:

```sh
mise lock
```

Список платформ сохраняется в `mise.toml`. В копии проекта без Git metadata
установка инструментов работает, а подключение Git hooks пропускается.
