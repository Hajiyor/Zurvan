# Zurvan Benchmarks & Verification (`v0.1.1`)

Reproducible Criterion micro-benchmarks and hardware-independent runtime invariants.

## Running Benchmarks on Your Hardware

```bash
# Buffer slab pool & zero-allocation bidirectional relay
cargo bench -p zurvan-common --bench relay_bench

# TLS/QUIC sniffer & zero-copy mmap .zrs 50k rule-set router
cargo bench -p zurvan-route --bench route_bench

# Verify exact 0 heap allocations on steady-state 4 MiB relay
cargo test -p zurvan-common --test zero_alloc_relay
```

## Hardware-Independent Invariants & Footprint

| Check | Verified Result | Notes |
| :--- | :--- | :--- |
| Steady-state 4 MiB bidirectional relay | **0 heap allocations** | Enforced by custom counting allocator test |
| 50,000 abruptly aborted/cancelled sessions | **0 leaked entries/buckets** | Exact `0` active gauges and per-user buckets |
| 100 consecutive zero-downtime hot reloads | **0 dropped active sessions** | Wait-free `arc-swap` snapshot swap |
| Release binary size (`cargo build --release`) | **12.28 MiB** | Stripped fat-LTO single binary (Linux `x86_64`) |
| Idle RSS memory (Linux `x86_64`) | **10.94 MiB** | System allocator, no GC runtime heap |
| Peak RSS under load (1 GiB + 100 conns) | **12.62 MiB** | Bounded thread-local slab & 256 KiB pipe pools |
