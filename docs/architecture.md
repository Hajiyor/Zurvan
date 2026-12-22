# Architecture

**Zurvan** is organized as a modular 14-crate Rust workspace engineered for predictable low RSS memory, zero-allocation steady-state relaying, leak-free cancellation, and wait-free configuration reloads.

---

## Data Plane Pipeline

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
   Protocols & Transports (VLESS+REALITY / XHTTP / Hy2 / TUIC / WG / DNS Tunnels)
                                     │
                                     ▼
        Zero-Alloc Slab Relay (epoll / IOCP / kqueue + Linux splice(2) Fast Path)
```

---

## Crate Map

| Crate | Responsibility |
| :--- | :--- |
| `zurvan-common` | Core `Inbound`/`Outbound` traits, hierarchical `CancellationToken` tree, `ConnectionTracker`, bounded thread-local slab pool, zero-alloc bidirectional relay |
| `zurvan-config` | Strict TOML/JSON/YAML schema (`deny_unknown_fields`), validator, `SecretString` redaction, Xray/sing-box config converters, share URI parser & serializer |
| `zurvan-net` | Cross-platform socket factory, Happy Eyeballs v2, Linux `splice(2)`/`kTLS`/`io_uring`/`TPROXY`, OS-specific loop prevention (`SO_MARK`, `IP_UNICAST_IF`, `IP_BOUND_IF`, `protect(fd)`), UDS helpers |
| `zurvan-crypto` | Hardware-accelerated AEAD (`aws-lc-rs`), X25519, ML-KEM-768, BLAKE3, Noise, replay filter, CPU crypto feature detection |
| `zurvan-tls` | Post-quantum TLS 1.3 (`X25519MLKEM768`), Chrome/Firefox/Safari uTLS/JA3/JA4/H2 profiles, ECH, probe-proof REALITY server & client |
| `zurvan-dns` | Split-DNS router (`DoH`, `DoT`, `DoQ`, `DoH3`, `UDP`, `TCP`), per-server `detour`, `moka` stale-while-revalidate cache, EDNS0 ECS, persistent FakeIP pool |
| `zurvan-route` | Multi-protocol sniffer, cross-platform process lookup, radix/domain tries, zero-copy `rkyv`+`bytecheck` mmap `.zrs` compiler & reader, `.srs`/`.dat` importers |
| `zurvan-transport` | XHTTP, WebSocket (0-RTT), HTTPUpgrade, gRPC (Xray Gun), mKCP, Meek, HTTP Header, `sing-mux` v1 (`smux`/`yamux`/`h2mux`), QUIC/Brutal/GSO/GRO, FinalMask |
| `zurvan-proto` | All inbound & outbound proxy/VPN/DNS-tunnel protocol state machines |
| `zurvan-tun` | Native OS TUN devices (Linux, Wintun, macOS `utun`, Android `VpnService`), userspace L3→L4 TCP/UDP/ICMP stack, NAT64, RAII route & DNS rollback |
| `zurvan-core` | `ZurvanEngine`, outbound groups & detour chaining, circuit breakers, observatory, OS System Proxy, subscription fetcher, live ping engine, `arc-swap` hot reload |
| `zurvan-api` | Control plane & Clash-compatible REST API, Prometheus `/metrics`, V2Ray gRPC API, Shadowsocks SSM API, `cache_file`, NTP & `systemd-resolved` services |
| `zurvan-ffi` | C ABI (`cdylib`/`staticlib`) and mobile SDK (`--features mobile` `< 25 MB` RSS profile) |
| `zurvan-cli` | Unified `zurvan` executable (`full` and `lite` feature profiles) |

---

## Key Engineering Design Choices

### Zero-Allocation Slab Relay
Steady-state TCP/UDP relaying borrows buffers from a bounded thread-local slab pool (`4–64 KiB`) and runs a stack-pinned bidirectional copy loop with **0 heap allocations**. On Linux, eligible TCP-to-TCP flows automatically promote to kernel-space `splice(2)` (and optional `kTLS` / `io_uring`).

### Wait-Free Hot Reload (`arc-swap`)
Reloading via `SIGHUP`, `POST /api/v1/reload`, or `zurvan_reload()` parses and validates the new configuration before atomically swapping the active `Arc<EngineSnapshot>` via `arc-swap`. Existing connections drain cleanly on their previous snapshot with **0 dropped active sessions**.

### Memory Safety & Allocators
- Workspace enforces `unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`, and `panic = "deny"` (unsafe blocks are strictly isolated to thin OS/FFI wrappers).
- Default release allocator is the system allocator (`default = ["full"]` in `zurvan-cli`); optional `mimalloc` (`--features mimalloc`) and Linux `jemalloc` (`--features jemalloc`) allocators are available.

---

## Verified Runtime Invariants & Footprint

| Metric | Zurvan `0.1.1` (Rust) | Xray `26.12.1` (Go) | sing-box `1.14.7` (Go) |
| :--- | ---: | ---: | ---: |
| **Release binary size** | **12.28 MiB** | 34.44 MiB (2.8×) | 78.09 MiB (6.4×) |
| **Idle memory (RSS)** | **10.94 MiB** | 41.35 MiB (3.8×) | 85.24 MiB (7.8×) |
| **Peak memory under load** | **12.62 MiB** | 58.66 MiB (4.6×) | 91.99 MiB (7.3×) |

- **0 heap allocations** across a 4 MiB steady-state bidirectional relay (`cargo test -p zurvan-common --test zero_alloc_relay`).
- **0 leaked sessions** across 50,000 abruptly cancelled connections (`cargo test -p zurvan-common`).
- **0 dropped active sessions** across 100 consecutive `SIGHUP` hot reloads (`cargo test -p zurvan-core`).
