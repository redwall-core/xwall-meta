# xwall-meta

[English](#english) | [Русский](#русский)

---

## English

**xwall-meta** is an independent desktop client core fork integrating the
[xwall v2.1.1](https://github.com/redwall-core/xwall) TCP-only transport
protocol as a first-class outbound proxy type.

It is distributed under the terms of the **GNU General Public License v3.0**
(see [LICENSE](LICENSE)), as inherited from the upstream project.

### What is xwall?

`xwall` is a production-grade, TCP-only VPN transport and multiplexing protocol
engineered for high-censorship networks (TSPU/DPI):

- Genuine HTTP/2 transport over TLS 1.3 via uTLS (`chrome`, `firefox`, `safari`,
  `randomized`) with a built-in Chrome 155 HTTP/2 framer (`chromeH2Conn`,
  `uTLS HelloChrome_155`, `16401 B` TLS records, `~0.4 WU/MiB`) behind Nginx or
  a standalone TLS edge, paired with a hybrid post-quantum
  `X25519 + ML-KEM-1024 + 256-bit PSK` end-to-end key exchange (`HKDF-SHA384` /
  `SHA-384` transcript) and `AES-256-GCM` default AEAD;
- Five carrier modes: `stream` (full-duplex HTTP/2 POST), `split` (GET downlink
  + streaming POST uplink), accelerated `packet-up` (buffering-CDN/Cloudflare-compatible
  GET downlink + finite chunked POST uplinks), `xmine` (Minecraft Java Edition TCP
  `:25565` masquerade carrier with pre-auth/DoS hardening, `165 MiB/s` / `0 allocs`
  hot-path gate, `pool-size: 1` default, bare-host `:25565` default port, and
  optional `max-upload-mbps` pacing), and `xdrop` (asynchronous cloud object-storage
  carrier: S3 SigV4 with `0 LIST` data plane, or Google Drive API v3 using
  `files.list` lookups as a higher-latency emergency whitelist fallback); server
  deployments also harden static decoy serving via `os.OpenRoot` `decoy_root`;
- Universal `< 1 s` fail-fast via `Permanent() bool` across all three transports
  (`h2`, `xmine`, `xdrop`, `ErrClientClosed`), warm-pool multiplexing with
  zero-drop stream migration across reset links, 45-second cold-dial timeout
  budget for `xdrop` sessions, seamless hitless hot-reload
  (`xwallReloadDrainGrace = 60 s`) across `proxies:` and `proxy-providers:` +
  `select` groups with immediate cancellation of `DrainAndClose` on direct
  `Close()` or `Shutdown()`, no head-of-line blocking in `xwallAsyncCloser` for
  idle adapters, `InlineProvider.Close()` eviction, and `0` vulnerabilities in
  `govulncheck`;
- Strict 3-lane priority QoS (control and realtime traffic preempt bulk transfers);
- FullCone UDP-over-TCP relay for latency-sensitive applications.

The integration uses only the public Go module
`github.com/redwall-core/xwall/v2/pkg/xwallclient` — no protocol internals are
copied into this repository.

### Downloads

Prebuilt binaries are published on the
[Releases](../../releases) page as `xwall-meta-<os>-<arch>`
(`xwall-meta-windows-amd64.exe`, `xwall-meta-linux-amd64`,
`xwall-meta-darwin-arm64`, …) together with `SHA256SUMS.txt`.
All binaries are built with the `with_gvisor` tag, so the TUN stack works
out of the box.

### Using with desktop clients

The binary is a drop-in replacement for the desktop client core:

1. Download the `xwall-meta-<os>-<arch>` binary for your platform from the
   release page and verify it against `SHA256SUMS.txt`.
2. **Rename the downloaded file locally** to the exact core executable name
   expected by your desktop client (consult your client's documentation; on
   Windows keep the `.exe` extension).
3. Place the renamed binary into the client's core directory, replacing the
   original file (back the original up first), or point the client at the new
   binary if it supports custom core paths.
4. Restart the client.

### Configuration example

> **Important (`XDrop` and `url-test` groups):** Do **not** add `transport: xdrop`
> proxies to automatic `url-test` / `fallback` health-check groups. Periodic
> probe requests wake the cloud storage session from `Sleep` mode and generate
> unnecessary S3 / Google Drive API calls. Put `xdrop` nodes in a manual `select`
> group only.

```yaml
proxies:
  - name: "my-xwall-node"
    type: xwall
    server: edge.example.com   # or IPv4/IPv6 literal (requires explicit sni)
    port: 443
    psk: "base64url_psk"       # 32-byte (256-bit) PSK, raw base64url
    public-key: "base64url_pk" # server X25519 public key, raw base64url (alias: pbk)
    path: "/secret-endpoint"   # required secret HTTP/2 carrier path
    # sni: edge.example.com    # optional for domain hosts; required for IP literals
    # split-path: "/secret-post" # optional separate POST uplink path (split / packet-up modes)
    # h2-mode: stream          # stream (default), split, or packet-up (alias: mode)
    # max-each-post-bytes: 262144  # max bytes per finite POST in packet-up mode (65536..4194304, default 262144)
    # packet-up-concurrency: 2 # concurrent in-flight POSTs per link in packet-up mode (1..4, default 2)
    # client-fingerprint: chrome  # chrome, firefox, safari, or randomized
    # h2-streams: 1            # concurrent HTTP/2 streams per TLS conn (default 1, 1..4)
    # cipher: aes-256-gcm      # aes-256-gcm (default), chacha20-poly1305, or aes-128-gcm
    # pool-size: 2             # logical links per direction (default pool-size: 2 × h2-streams: 1 = 2 TCP+TLS sockets)
    # downlink-addr: dl.example.com:8443  # optional separate downlink endpoint (split / packet-up modes)
    # downlink-sni: dl.example.com        # optional SNI override for downlink-addr (split / packet-up modes)
    # tls-cert-sha256: "<64-hex-sha256>"  # optional leaf/SPKI SHA-256 certificate pin
    # downlink-tls-cert-sha256: "<64-hex-sha256>"  # optional certificate pin for downlink-addr
    # idle-pool-timeout: 120s  # 0s disables idle pool scale-down
    # skip-cert-verify: false  # TLS certificate verification override
    # udp: true                # UDP-over-TCP relay, enabled by default
    # dialer-proxy: another-group   # optional proxy chaining
    # interface-name: eth0     # optional outbound interface binding
    # routing-mark: 1234       # optional Linux routing mark
    # ip-version: ipv4         # optional ipv4/ipv6 preference

  - name: "my-xdrop-s3"
    type: xwall
    transport: xdrop
    psk: "base64url_psk"
    public-key: "base64url_pk"
    xdrop:
      backend: s3                # s3 (default) or gdrive
      preset: balanced           # eco, balanced (default), or fast
      endpoint: "https://storage.yandexcloud.net"
      region: "ru-central1"
      bucket: "example-bucket"
      prefix: "sync"
      access-key: "YOUR_ACCESS_KEY"
      secret-key: "YOUR_SECRET_KEY"
      # path-style: false
      # fronting-addr: "198.51.100.10"
      # fronting-port: 443
      # tls-cert-sha256: "<64-hex-sha256>"
      # poll-jitter-pct: 25      # 0..50 (default 25)
      # night-hours: "23:00-07:00"
      # night-utc-offset: 3
      # night-scale: 3
      # discovery-mode: auto     # auto, get, or list
      # max-rate-mbps: 0         # optional outbound PUT cap in Mbps (0..1000, 0 = unlimited)

  - name: "my-xdrop-gdrive"
    type: xwall
    transport: xdrop
    psk: "base64url_psk"
    public-key: "base64url_pk"
    xdrop:
      backend: gdrive
      preset: balanced
      folder-id: "YOUR_GDRIVE_FOLDER_ID"
      client-id: "YOUR_OAUTH_CLIENT_ID.apps.googleusercontent.com"
      client-secret: "YOUR_OAUTH_CLIENT_SECRET"
      refresh-token: "YOUR_OAUTH_REFRESH_TOKEN"
      prefix: "sync"
      # tls-cert-sha256: "<64-hex-sha256>"
      # token-tls-cert-sha256: "<64-hex-sha256>"  # optional pin for OAuth2 token_url
      # max-rate-mbps: 0

  - name: "my-xmine-node"
    type: xwall
    transport: xmine
    server: play.example.com   # domain or IPv4/IPv6 literal (no TLS/SNI or path required)
    port: 25565                # optional for xmine (defaults to 25565; no system SRV lookup via net.DefaultResolver)
    psk: "base64url_psk"
    public-key: "base64url_pk"
    # pool-size: 1             # default 1 for xmine
    # cipher: aes-256-gcm      # aes-256-gcm (default), chacha20-poly1305, or aes-128-gcm
    # udp: true                # UDP-over-TCP relay, enabled by default
    xmine:                     # optional block
      protocol-version: 777    # Minecraft Java protocol version (766..100000, default 777)
      # server-address: "mc.example.com"  # optional Handshake server_address override
      # username: "Steve_99"              # optional 3..16 [A-Za-z0-9_]
      # max-upload-mbps: 0                # optional upload pacing cap in Mbps (0 = unlimited, or 0.5..1000)
```

Subscription links are handled by a unified strict `xwall://` URI parser
(supporting bracketed `[ipv6]` literals, rejecting empty `mc_ver=`, enforcing
strict UTF-8 `#fragment` validation with Bidi `Cf` URI parity that rejects
Unicode control / Bidi format characters and names over `128` runes, and
emitting redacted per-line warning logs that report only line numbers and error
classes without exposing URIs, hosts, or secrets):

```text
xwall://<psk>@<host>:<port>?pbk=<pub>&path=<secret_path>[&split_path=<path>][&sni=name][&mode=stream|split|packet-up][&fp=chrome|firefox|safari|randomized][&pool=2][&idle=120s][&h2_streams=1][&dl=host:port][&dl_sni=name][&pcs=sha256hex][&dl_pcs=sha256hex][&cipher=aes-256-gcm]#<NodeName>
xwall://<psk>@<host>[:<port>]?mode=xmine&pbk=<pub>[&mc_ver=777][&mc_host=play.example.com][&mc_user=Steve_99][&ul_mbps=4.5][&pool=1][&idle=120s][&cipher=aes-256-gcm]#<NodeName>
```

> **Note (`xmine` default port & DNS SRV):** When `port` is omitted (or `0` in
> YAML) for `transport: xmine` / `mode=xmine`, `xwall-meta` defaults directly to
> port `25565` and always passes an explicit `host:port` to `xwallclient`. It
> intentionally does not invoke `net.DefaultResolver.LookupSRV` (system resolver
> calls are disabled in `mihomo`).

### License

GNU General Public License v3.0. This fork remains a derived work of the
upstream GPL-3.0 project; all licensing obligations of the upstream project
apply. See [LICENSE](LICENSE).

---

## Русский

**xwall-meta** — независимый форк десктопного прокси-ядра (`desktop client core`)
со встроенной поддержкой транспортного протокола
[xwall v2.1.1](https://github.com/redwall-core/xwall) — TCP-only транспорта для
сетей с активной цензурой (ТСПУ/DPI).

Распространяется по лицензии **GNU GPL v3.0** (см. [LICENSE](LICENSE)),
унаследованной от апстримного проекта.

### Загрузка

Готовые бинарники публикуются на странице [Releases](../../releases) под
именами `xwall-meta-<os>-<arch>` (`xwall-meta-windows-amd64.exe`,
`xwall-meta-linux-amd64`, `xwall-meta-darwin-arm64` и т.д.) вместе с файлом
`SHA256SUMS.txt`. Все бинарники собраны с тегом `with_gvisor`, поэтому
TUN-стек работает из коробки.

### Подмена ядра в десктоп-клиентах

Бинарник является прямой заменой оригинального ядра десктоп-клиента (`desktop client core`):

1. Скачайте бинарник `xwall-meta-<os>-<arch>` для своей платформы и проверьте
   его хеш по `SHA256SUMS.txt`.
2. **Переименуйте скачанный файл локально** в точное имя исполняемого файла ядра,
   которое ожидает ваш десктоп-клиент (см. документацию клиента; на Windows
   сохраните расширение `.exe`).
3. Поместите переименованный файл в каталог ядра клиента, заменив оригинал
   (предварительно сделав резервную копию), либо укажите путь к новому ядру,
   если клиент это поддерживает.
4. Перезапустите клиент.

### Пример конфигурации

> **Важно (`XDrop` и группы `url-test`):** **Не добавляйте** узлы с
> `transport: xdrop` в автоматические группы `url-test` / `fallback`. Регулярные
> проверки доступности выводят облачный канал из режима `Sleep` и создают
> лишние запросы к API S3 / Google Drive. Размещайте `xdrop`-узлы только в
> ручных группах `select`.

См. английский раздел выше — формат YAML единый (поддерживаются:

- HTTP/2-клиент на встроенном Chrome 155 фреймере (`chromeH2Conn`,
  `uTLS HelloChrome_155`, TLS-рекорды `16401 B`, `~0.4 WU/MiB`) для режимов
  `stream`, `split` и ускоренного `packet-up` (вместе с `os.OpenRoot`
  `decoy_root` на стороне протокола);
- `transport: xmine` (маскировка под Minecraft Java TCP `:25565`, pre-auth/DoS
  hardening + `165 MiB/s` / `0 allocs` gate, YAML-блок `xmine` и подписки
  `xwall://...?mode=xmine`, порт по умолчанию `25565` для bare-host,
  `pool-size: 1`, опциональный `max-upload-mbps`);
- `transport: xdrop` (`s3` с `0 LIST` на data plane и `gdrive` как
  высоколатентный аварийный fallback на `files.list`, включая `max-rate-mbps`,
  `token-tls-cert-sha256` и 45-секундный cold-dial бюджет);
- универсальный fail-fast через `Permanent() bool` для всех 3 транспортов
  (`h2`, `xmine`, `xdrop`, `ErrClientClosed`), бесшовный hitless hot-reload
  (`xwallReloadDrainGrace = 60 s`) для `proxies:` и `proxy-providers:` +
  `select`-групп с немедленным прерыванием `DrainAndClose` при прямом `Close()`
  и `Shutdown()`, отсутствием HoL-блокировки в `xwallAsyncCloser` для
  idle-адаптеров, `InlineProvider.Close()` eviction и `0` уязвимостей в
  `govulncheck`;
- единый строгий парсер `xwall://` URI с поддержкой `[ipv6]` в квадратных
  скобках, валидацией UTF-8 `#fragment` с Bidi `Cf` URI parity, отказом пустых
  `mc_ver=` и redacted-предупреждениями).

### Лицензия

GNU GPL v3.0. Форк остаётся производной работой апстримного GPL-3.0-проекта;
все лицензионные обязательства апстрима сохраняются. См. [LICENSE](LICENSE).
