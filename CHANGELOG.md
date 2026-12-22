# Changelog

All notable changes to Zurvan are documented in this file.

## [0.1.1] - 2026-12-22

Core hardening, protocol/transport audit remediation, zero-copy VLESS/splice performance and memory optimizations, community fixes, and AGPL-3.0 documentation updates:

- **VLESS Zero-Copy & Memory Footprint:** Zero-alloc vectored writes and mid-stream Linux `splice(2)` handoff for `VlessClientStream`, `256 KiB` pipe budget (avoiding 64 MiB `pipe-user-pages-soft` 4 KiB clamping), batched `TrafficCounters`, worker scaling `clamp(2, 16)`, slab pool cap `2`, and default system allocator in `zurvan-cli` (cutting binary size to `12.28 MiB`, idle RSS to `10.94 MiB`, and loopback peak RSS to `12.62 MiB` / VLESS client peak to `13.48 MiB`).
- **Community Contributions (PR #2 by @Hajiyor / `hpanel`):** Periodic idle UDP NAT socket reaping in `FullConeUdpTable::get_or_bind`, HTTP/2 flow-control backpressure and multiplexed `accept_grpc_h2_streams` for VLESS gRPC inbounds, `h2`/`http/1.1` ALPN and `RealityEd25519SigningKey` in `RealityServer`, `online_users` in `GET /health`, and `user`/`source` fields in Clash API `GET /connections`.
- **Vision, uTLS & CI Hardening:** `xtls-rprx-vision-udp443` support, complete TLS 1.3 record boundary checks and `rx_tls13_detected` gating before `PaddingDirect`, full `wire_write_buf` draining on `UtlsClientStream::poll_flush`/`poll_shutdown`, and `fetch-depth: 0` in CI/release workflows for accurate build numbers.
- **Full Core Audit Fixes (14 crates):** Remediated stubs and bugs across `zurvan-core` (real bidirectional reverse bridges, CSPRNG DERP keys, circuit breaker/observatory wiring, per-generation reload cancellation & remote `.zrs` reload, MSRV 1.90 CAS loop, GNOME/KDE sysproxy escaping, exposed selectors/observatory snapshots), `zurvan-crypto`/`zurvan-tls`/`zurvan-transport` (`sig.rs` X.509/TLS 1.3 verification, `WebPkiServerVerifier`, REALITY auth-before-insert, MasterDNS/mKCP/XHTTP/Meek/Mux/Sudoku/Brutal/DoH3/Multipath fixes), `zurvan-proto` (ShadowTLS/Hy2/TUIC/WG/AnyTLS/Naive/VMess/Trojan/SS-2022/Mieru/Redirect/MASQUE/Tailscale/VLESS/Iodine hardening), `zurvan-common`/`zurvan-net`/`zurvan-tun` (honest `io_uring` probing, macOS TUN EOF, NAT64, TUN TCP SACK/backoff/RST, TPROXY IPv6, kTLS, Happy Eyeballs), `zurvan-dns`/`zurvan-route`/`zurvan-config` (cached TLS configs, FakeIP bounds, `.srs` LOUDS/IPv6 CIDR splitting, sniffer/router/compat/share URI/validation fixes), and `zurvan-api`/`zurvan-cli`/`zurvan-ffi` (Clash WS auth/rates/selectors, gRPC/SSM hardening, CLI exit codes/outputs, FFI lifecycle safety).
- **Licensing & Documentation:** Updated license metadata to **AGPL-3.0-only**, added `LICENSE` and `CONTRIBUTING.md`, and added comprehensive guides under `docs/`.

## [0.1.0] - 2026-12-05

Initial complete implementation of the Zurvan proxy core across all 8 architectural epochs:

- **Core Foundation:** 14-crate Rust 2024 workspace, strict Clippy lints, `mimalloc`/`jemalloc` allocator gates, TOML/JSON/YAML config engine with secret redaction, structured cancellation tree, sharded `ConnectionTracker`, thread-local slab buffer pool, and zero-allocation bidirectional relay.
- **Networking, DNS & Routing:** Happy Eyeballs v2, SOCKS5/HTTP/Mixed inbounds, Direct/Block outbounds, DoH/UDP/TCP/FakeIP DNS engine with `moka` SWR cache, TLS/QUIC/HTTP/BitTorrent/DNS protocol sniffer, and zero-copy mmap `.zrs` rule-set router + `zurvan compile-rules`.
- **Crypto, PQC TLS & Offload:** AEAD, X25519, NIST FIPS 203 ML-KEM-768 hybrid KEX, `rustls`/`aws-lc-rs` `X25519MLKEM768` + ECH, browser JA3/JA4/H2 profiles, REALITY + `zurvan reality-check`, and Linux `splice(2)` / kTLS / `io_uring` offload.
- **Protocols & Transports:** VLESS v0 + `mlkem768x25519plus` + `xtls-rprx-vision`, anti-leak XHTTP, WebSocket (0-RTT), HTTPUpgrade, gRPC, Mux, AnyTLS, Trojan, Shadowsocks 2022 (SIP022/023), `quinn` QUIC + Brutal CC + migration, Hysteria 2 + Salamander + port hopping, TUIC v5, WireGuard/WARP/AmneziaWG, and FinalMask.
- **TUN, TPROXY, Orchestration & Compat:** Userspace TUN engine + RAII route rollback, Linux `TPROXY`/`REDIRECT` + auto-`nftables`, outbound chaining/groups/circuit breakers, `arc-swap` zero-downtime hot reload, and `zurvan convert` (Xray-core/sing-box) + share URI codecs.
- **Control Plane, FFI, Embedded & Verification:** Clash REST/WebSocket API, zero-restart user/billing API, Prometheus `/metrics`, `zurvan doctor` & `zurvan keygen`, anti-DoS & systemd sandboxing, C ABI / mobile FFI (`zurvan-ffi`), `zurvan-lite` embedded profile, interop/DPI/fuzz/soak suites, and release packaging.
