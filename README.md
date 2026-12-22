# Zurvan

<p align="center">
  <img src="logo/png/3d/color/transparent/zurvan-mark-512.png" width="168" alt="Zurvan logo">
</p>

<p align="center">
  Clean-slate, memory-safe, cross-platform universal proxy core in Rust for Linux, Windows, macOS, and Android — with post-quantum TLS, REALITY, XHTTP, Hysteria 2, TUIC v5, and zero-copy routing.
</p>

<p align="center">
  <a href="https://github.com/ZethRise/Zurvan"><img src="https://img.shields.io/badge/version-v0.1.1-e17055?style=for-the-badge&logo=rust" alt="Version v0.1.1"></a>
  <a href="#cross-platform-support"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android-2d3436?style=for-the-badge" alt="Supported Platforms: Linux, Windows, macOS, Android"></a>
  <a href="https://github.com/ZethRise/Zurvan/releases"><img src="https://img.shields.io/github/downloads/ZethRise/Zurvan/total?style=for-the-badge&color=00b894" alt="Downloads"></a>
  <a href="https://github.com/ZethRise/Zurvan/stargazers"><img src="https://img.shields.io/github/stars/ZethRise/Zurvan?style=for-the-badge&color=0984e3" alt="GitHub Stars"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-6c5ce7?style=for-the-badge" alt="AGPL-3.0 License"></a>
</p>

> [!WARNING]
> **v0.1.1** — Zurvan is a proxy core engineered from scratch in Rust, it's STILL in development and may not be stable yet. the project is formed and built with AI Agents help.

## What Zurvan does

Zurvan unifies client, gateway, and server proxying across **Linux, Windows, macOS, and Android** in a single memory-safe binary (and mobile `libzurvan.so` SDK). It combines a thread-local zero-allocation relay engine with native OS TUN & System Proxy drivers, Linux kernel offloads (`splice`, kTLS, `io_uring`), memory-mapped zero-copy `.zrs` rule-sets, browser-accurate TLS/H2 fingerprint impersonation, and wait-free `arc-swap` hot reloads.

```text
Clients / TUN (Linux · Wintun · utun · VpnService) / TPROXY / SOCKS5 / HTTP / Mixed
                                     │
                                     ▼
          Sniffer (TLS / QUIC Initial / HTTP / DNS / SSH / RDP / STUN / DTLS)
                                     │
                                     ▼
        Zero-Copy Router (mmap .zrs + Process / Source / Wi-Fi / Domain Tries)
                                     │
                                     ▼
               Outbound Groups (Selector / URLTest / Fallback / LB)
                                     │
                                     ▼
   Protocols & Transports (VLESS+REALITY / XHTTP / Hy2 / TUIC / WG / ShadowTLS / SSH)
                                     │
                                     ▼
        Zero-Alloc Slab Relay (epoll / IOCP / kqueue + Linux splice(2) Fast Path)
```

## Highlights

- **Zero-Allocation Data Plane**: Cross-platform `tokio` (`epoll` / `IOCP` / `kqueue`) runtime with a thread-local bounded slab buffer pool (`4–64 KiB`), stack-pinned bidirectional relay with **0 steady-state heap allocations**, and zero-dup Linux `splice(2)` / kTLS / `io_uring` offload support.
- **Post-Quantum & Anti-DPI TLS**: Pure-Rust Chrome 131+ uTLS 1.3 (`X25519MLKEM768` + GREASE + ECH GREASE + ALPS + PSK session resumption), `rustls` + `aws-lc-rs` hardware-accelerated AEAD, ECH, browser JA3/JA4/Akamai H2 profiles, and probe-proof **REALITY** with transparent camouflage fallback.
- **Complete Protocol Matrix**:
  - **TCP & CDN**: VLESS v0 + `xtls-rprx-vision` + `mlkem768x25519plus` (0-RTT), anti-leak XHTTP, AnyTLS, Trojan, Shadowsocks 2022 (SIP022/023), VMess AEAD (inbound & outbound), ShadowTLS v3, SSH, WebSocket (0-RTT Early Data), HTTPUpgrade, gRPC, server-side CDN transport termination, `sing-mux` v1 (`smux`/`yamux`/`h2mux`), SOCKS5, HTTP/1.1, Tunnel, and Mixed.
  - **UDP, QUIC & VPN**: Live UDP relay across VLESS (including Xray `XUDP` GlobalID), Trojan, and Shadowsocks; `quinn` QUIC with UDP GSO/GRO, Brutal congestion control, and live connection migration; Hysteria 2 (Salamander + port hopping); TUIC v5 (0-RTT TLS exporter); WireGuard (inbound & outbound) / Cloudflare WARP / AmneziaWG; and FinalMask TCP ClientHello fragmentation + UDP wire masking.
- **Zero-Copy Routing & Split-DNS**: Zero-copy memory-mapped `.zrs` rule-sets (`rkyv` + `bytecheck`) with remote auto-refresh, native Xray `.dat` (GeoSite/GeoIP), sing-box `.srs`, and Clash/Mihomo YAML importers, multi-protocol sniffer (TLS, RFC 9001 QUIC Initial, HTTP, DNS, SSH, RDP, STUN, DTLS, BitTorrent), source IP/port & Wi-Fi SSID/BSSID rules, live split-DNS (`DoH`/`DoT`/`DoQ`/`DoH3`/`UDP`/`TCP`/`FakeIP`) with per-server `detour` proxy routing and `moka` SWR cache, and lock-free persistent FakeIP pool.
- **Cross-Platform TUN, TPROXY & Zero-Downtime Reloads**: Full native TUN on **Linux** (`/dev/net/tun` + `ip -batch`), **Windows** (**Wintun** 4 MiB ring + IP Helper API), **macOS** (native Darwin **`utun`** + `ifconfig`/`route`/`networksetup`), and **Android** (zero-root **`VpnService` FD handoff** + automatic `protect(fd)`) backed by a userspace L3→L4 stack with TCP out-of-order reassembly/retransmission, UDP, and ICMPv4/v6 echo; RAII route/DNS rollback; OS System Proxy (Windows WinINet, macOS dynamic `networksetup`, GNOME, KDE); per-application process routing (Linux `/proc`, Windows IP Helper, macOS `libproc`, Android `ProcessLookupHook`/`/proc` UID); Linux `TPROXY`/`REDIRECT` + auto-`nftables`; outbound `detour` chaining; circuit breakers; and `arc-swap` transactional hot reload (`SIGHUP` / API / FFI) with 0 dropped active sessions plus Windows `SetConsoleCtrlHandler` graceful shutdown.
- **Control Plane, Mobile FFI & Embedded**: Clash-compatible REST/WebSocket API, zero-restart user/billing API, Prometheus `/metrics`, `zurvan-ffi` C ABI (`libzurvan.so`, `zurvan.h`, Kotlin `ZurvanCore`/`ZurvanVpnService`, `--features mobile` `< 25 MB` RSS profile tuned for Android and the iOS 50 MB `NEPacketTunnelProvider` ceiling), and `zurvan-lite` embedded builds.

## Cross-Platform Support

| Capability | Linux (`x86_64` / `aarch64`) | Windows (`x86_64` / `aarch64`) | macOS (`aarch64` / `x86_64`) | Android (`arm64-v8a` / `armeabi-v7a` / `x86_64`) |
| --- | --- | --- | --- | --- |
| **SOCKS5 / HTTP / Mixed Proxy** | Full (`tokio` epoll) | Full (`tokio` IOCP, `TCP_NODELAY`) | Full (`tokio` kqueue, `TCP_NODELAY`) | Full (`tokio` epoll, `libzurvan.so` & Termux CLI) |
| **System Proxy (`--system-proxy`)** | GNOME (`gsettings`) & KDE (`kwriteconfig5/6`) + RAII restore | Native Registry (`HKCU\...\Internet Settings`) + WinINet instant refresh + RAII restore | Dynamic active Network Service (`networksetup`) + exact RAII snapshot/restore | `VpnService` system-wide VPN routing |
| **Full-System TUN (`--tun`)** | Native `/dev/net/tun` + `ip -batch` (`table 2026`) | Native **Wintun** (`wintun.dll`, 4 MiB ring) + IP Helper API | Native Darwin **`utun`** (`PF_SYSTEM` + `AsyncFd`) + `ifconfig`/`route`/`networksetup` Split-DNS | Native **`VpnService` FD handoff** (`AndroidTunDevice`, zero-root) + FakeIP Split-DNS |
| **Loop Prevention** | `SO_MARK = 0xFF` | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` (`GetBestInterfaceEx`) | `IP_BOUND_IF` / `IPV6_BOUND_IF` (`route -n get default`) | Automatic **`VpnService.protect(fd)`** (C callback or `SCM_RIGHTS` `protect_path`) |
| **Process Routing (`process_name`)** | `/proc/net/{tcp,udp}` + `/proc/<pid>/comm` | `GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageNameW` | Native `libproc` (`proc_listallpids` + `proc_pidfdinfo` + `proc_pidpath`) | `VpnService` app filter + pluggable `ProcessLookupHook` (`ConnectivityManager`) & `/proc` UID |
| **Graceful Shutdown & Reload** | `SIGINT` / `SIGTERM` / `SIGHUP` (hot reload) | `Ctrl+C` + `SetConsoleCtrlHandler` (`CTRL_CLOSE` / `CTRL_SHUTDOWN`) + UTF-8 console | `SIGINT` / `SIGTERM` / `SIGHUP` (hot reload) | `onRevoke` / `onDestroy` → `zurvan_stop()` + `zurvan_reload()` |
| **Service / Packaging** | `packaging/zurvan.service` (`systemd`) | `packaging/install-windows-service.ps1` + release `.zip` with signed `wintun.dll` | `packaging/com.zurvan.proxy.plist` + `install-macos-service.sh` (`launchd`) | `packaging/android/` (`build-android.sh`, `ZurvanCore.kt`, `ZurvanVpnService.kt`, `zurvan.h`) |

## Quick start

### Requirements

- Rust `1.90+` (workspace uses Rust Edition 2024; `rust-toolchain.toml` pins the exact toolchain)
- **Linux**: `splice`, `TPROXY`, and `io_uring` offloads activate automatically
- **Windows**: Windows 10/11 (`x86_64` or `aarch64`); place official signed `wintun.dll` alongside `zurvan.exe` (included in Windows release `.zip` archives) and run an elevated PowerShell/Terminal for `--tun`
- **macOS**: macOS 12+ (Apple Silicon `aarch64` or Intel `x86_64`); uses built-in Darwin `utun` (no third-party kernel extension required; run with `sudo` for `--tun`)
- **Android**: Android 7.0+ (API 24+); build `libzurvan.so` (`--features mobile`, `< 25 MB` RSS profile) via `packaging/android/build-android.sh` and integrate with `ZurvanVpnService.kt` (no root required)

### Build

```bash
# Full release binary (fat LTO, stripped, mimalloc allocator)
cargo build --release -p zurvan-cli

# Minimal embedded / OpenWrt binary (size-optimized, without API server)
cargo build --profile embedded -p zurvan-cli --no-default-features --features lite
```

### Everyday CLI commands

```bash
# Inspect host capabilities (Linux splice/kTLS/io_uring/BBR, Windows Wintun/UAC/WinINet, macOS utun/SystemProxy, Android VpnService, IPv6, HW crypto)
./target/release/zurvan doctor

# Generate credentials (UUID, X25519, WireGuard, REALITY shortId, ML-KEM-768, SS-2022 PSK)
./target/release/zurvan keygen

# Validate a TOML, JSON, or YAML configuration with secret redaction
./target/release/zurvan check -c config.toml --dump-redacted

# Convert an existing Xray-core or sing-box JSON config into canonical Zurvan TOML
./target/release/zurvan convert -i xray.json -o zurvan.toml

# Compile plain CIDR/domain lists or sing-box JSON rule-sets into zero-copy .zrs archives
./target/release/zurvan compile-rules -i geosite.json -o geosite.zrs

# Probe a REALITY camouflage target for TLS 1.3, H2, and key-exchange parity
./target/release/zurvan reality-check www.example.com:443
```

### Windows quick start (PowerShell)

```powershell
# Start local Mixed SOCKS5 + HTTP proxy on 127.0.0.1:1080 and enable Windows System Proxy
.\zurvan.exe run --uri "vless://..." --system-proxy

# Full-system Wintun TUN mode with FakeIP Split-DNS (run PowerShell as Administrator)
.\zurvan.exe run --uri "vless://..." --tun --fakeip

# Inspect Windows diagnostics (OS version, Admin/UAC, wintun.dll, default NIC, WinINet proxy, HW crypto)
.\zurvan.exe doctor

# Optional: install as an always-on background SYSTEM service task (NSSM-free, Administrator)
.\packaging\install-windows-service.ps1 -Action Install -ConfigPath "C:\ProgramData\Zurvan\config.toml" -EnableTun
```

### macOS quick start (Terminal)

```bash
# Start local Mixed SOCKS5 + HTTP proxy on 127.0.0.1:1080 and enable macOS System Proxy
./zurvan run --uri "vless://..." --system-proxy

# Full-system native Darwin utun TUN mode with FakeIP Split-DNS (requires sudo)
sudo ./zurvan run --uri "vless://..." --tun --fakeip

# Inspect macOS diagnostics (OS version, root/sudo, default NIC, System Proxy, utun, HW crypto)
./zurvan doctor

# Optional: install as an always-on launchd LaunchDaemon
sudo ./packaging/install-macos-service.sh install
```

### Android SDK quick start

```bash
# Build stripped mobile libzurvan.so for arm64-v8a, armeabi-v7a, and x86_64
# Stages dist/android/jniLibs/, include/zurvan.h, ZurvanCore.kt, and ZurvanVpnService.kt
./packaging/android/build-android.sh
```

### Minimal configuration (`config.toml`)

```toml
[log]
level = "info"
format = "pretty"

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 1080
sniff = true

[[outbounds]]
tag = "proxy"
type = "vless"
server = "edge.example.com"
server_port = 443
uuid = "550e8400-e29b-41d4-a716-446655440000"
flow = "xtls-rprx-vision"

[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "proxy"

[[route.rules]]
ip_cidr = ["10.0.0.0/8", "192.168.0.0/16"]
outbound = "direct"
```

## Footprint & Invariants

Hardware-independent footprint and runtime invariants verified on Linux `x86_64` (see [benchmarks/README.md](benchmarks/README.md) to run Criterion timing benchmarks on your own hardware):

### Footprint vs. Xray-core & sing-box

| Metric | **Zurvan `0.1.1`** (Rust) | **Xray `26.12.1`** (Go 1.27) | **sing-box `1.14.7`** (Go 1.26, full tags) |
| --- | ---: | ---: | ---: |
| **Release binary size** | **12.28 MiB** | 34.44 MiB (2.8×) | 78.09 MiB (6.4×) |
| **Idle memory (RSS)** | **10.94 MiB** | 41.35 MiB (3.8×) | 85.24 MiB (7.8×) |
| **Peak memory under load** (1 GiB + 100 conns) | **12.62 MiB** | 58.66 MiB (4.6×) | 91.99 MiB (7.3×) |

### Deterministic runtime invariants

| Check | Verified Result | Verification |
| --- | --- | --- |
| Steady-state 4 MiB bidirectional relay | **0 heap allocations** | `cargo test -p zurvan-common --test zero_alloc_relay` |
| 50,000 abruptly aborted/cancelled sessions | **0 leaked entries/buckets** | `cargo test -p zurvan-common` |
| 100 consecutive `SIGHUP` hot reloads | **0 dropped active sessions** | `cargo test -p zurvan-core` |

## Migration from Xray-core & sing-box

Zurvan ships with built-in importers and share URI codecs (`vless://`, `hy2://`, `tuic://`, `ss://`, `trojan://`, `anytls://`, plus Base64 subscriptions):

| Feature | Xray-core / sing-box | Zurvan |
| --- | --- | --- |
| Config format | JSON | **TOML / JSON / YAML** |
| Rule-sets | JSON / `.srs` / `.dat` | Zero-copy mmap **`.zrs`** (`compile-rules`) |
| Config import | — | `zurvan convert -i <file> --from auto` |
| Hot reload | Restart / partial | Wait-free **`arc-swap`** (`SIGHUP` / API / FFI, 0 drops) |
| Post-quantum TLS | Optional | **`X25519MLKEM768`** default |
| Memory safety | Go GC | **Rust** (workspace `deny(unsafe_code)`, scoped OS FFI only) |

## Project layout

```text
crates/zurvan-common/     Core traits, cancellation tree, connection tracker, slab pool, relay
crates/zurvan-config/     TOML/JSON/YAML schema, validator, SecretString, compat & share URIs
crates/zurvan-net/        Socket factory, Happy Eyeballs v2, Linux splice/kTLS/io_uring/TPROXY, Win/macOS/Android loop prevention
crates/zurvan-crypto/     AEAD, X25519, ML-KEM-768, BLAKE3, replay filter, HW caps
crates/zurvan-tls/        rustls/aws-lc-rs PQC TLS, ECH, JA3/JA4/H2 profiles, REALITY
crates/zurvan-dns/        DNS router (DoH/DoT/DoQ/DoH3/UDP/TCP + detour), moka SWR cache, EDNS0 ECS, FakeIP
crates/zurvan-route/      Protocol sniffer (TLS/QUIC/HTTP/DNS/SSH/RDP/STUN/DTLS), cross-platform process lookup, trie router, mmap .zrs
crates/zurvan-transport/  XHTTP, WebSocket, HTTPUpgrade, gRPC, sing-mux v1, QUIC/Brutal, FinalMask
crates/zurvan-proto/      VLESS/Vision/PQ/XUDP, AnyTLS, Trojan, SS-2022, VMess, ShadowTLS v3, SSH, Hy2, TUIC v5, WG/AWG, Mixed
crates/zurvan-tun/        Native TUN (Linux/Wintun/macOS utun/Android VpnService), L3->L4 TCP/UDP/ICMP stack, RAII routes & DNS
crates/zurvan-core/       Outbound chaining/groups/circuit breakers, OS System Proxy, remote rule-set refresh, hot reload, anti-DoS
crates/zurvan-api/        Control plane user/billing API, Clash REST/WS API, Prometheus /metrics
crates/zurvan-ffi/        C ABI & mobile SDK (cdylib/staticlib, --features mobile, zurvan.h)
crates/zurvan-cli/        Unified zurvan CLI binary (full & lite profiles)
benchmarks/               Criterion baseline docs and reproduction commands
logo/                     Code-generated 2D/3D SVG & PNG brand assets, lockups, and backgrounds
packaging/                Linux systemd unit, Windows service script, macOS launchd daemon, Android SDK/NDK scripts
scripts/                  Linux tc netem chaos lab and 72h soak monitor
tests/interop/            Docker Compose cross-core interoperability lab
```

## Documentation

| Guide | Description |
| :--- | :--- |
| [Getting Started](docs/getting-started.md) | Installation, prebuilt releases, build profiles, and quick-start examples |
| [Architecture](docs/architecture.md) | 14-crate workspace layout, zero-alloc slab relay, `arc-swap` hot reload, invariants |
| [CLI Reference](docs/cli-reference.md) | All 13 `zurvan` subcommands (`run`, `check`, `ping`, `convert`, `keygen`, `doctor`, etc.) |
| [Configuration Reference](docs/configuration.md) | Complete TOML/JSON/YAML schema, `sockopt`, `fallbacks`, services, and offloads |
| [Protocols & Share URIs](docs/protocols.md) | Full inbound/outbound protocol matrix, 6 DNS tunnel protocols, and share URI codecs |
| [Transports, TLS & Anti-DPI](docs/transports-tls.md) | Post-quantum TLS 1.3, uTLS fingerprints, REALITY, XHTTP, gRPC, QUIC/Brutal, FinalMask |
| [Routing & Split-DNS](docs/routing-dns.md) | Zero-copy `.zrs` rule-sets, protocol sniffer, outbound groups, DoH/DoT/DoQ, FakeIP |
| [TUN, TPROXY & System Proxy](docs/tun-tproxy-sysproxy.md) | Native TUN on Linux/Windows/macOS/Android, loop prevention, TPROXY, OS services |
| [API Reference](docs/api-reference.md) | Control Plane & Clash REST API, Prometheus `/metrics`, V2Ray gRPC, and SSM API |
| [FFI & Mobile SDK](docs/ffi-mobile-sdk.md) | `zurvan-ffi` C ABI (`zurvan.h`), `--features mobile` `< 25 MB` RSS, Android `VpnService` |

## Security

Do not report security-sensitive issues or vulnerabilities in public issues. Read [SECURITY.md](SECURITY.md) and send private reports to `ZethRise@proton.me`.

## License

Zurvan is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (see [LICENSE](LICENSE)).

## Credits

- Built and maintained by [ZethRise](https://github.com/ZethRise).
