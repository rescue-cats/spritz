# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-29T19:24:55Z` |
| **Host CPU** | `AMD EPYC 7763 64-Core Processor` (4 vCPUs, `x86_64`) |
| **Linux Kernel** | `7.0.0-1020-azure` |
| **Container Runtime** | Docker `29.4.2` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 0.4.1` (`nftables v1.0.6 (Lester Gooch #5)`) |
| **`fail2ban`** | `Fail2Ban v1.0.2 (Python 3.11.2)` (`nftables v1.0.6 (Lester Gooch #5)`) |

**Apples-to-apples controls**:
- Both run in identical isolated `debian:bookworm-slim` containers with the exact same `nftables` (`1.0.6`) userspace and host Linux kernel.
- Both use **inotify** file watching (`notify` in `spritz`, `backend = pyinotify` in `fail2ban` — not polling).
- Both enforce **all-port `nftables` `drop`** rules (`table inet spritz` vs `banaction = nftables[type=allports, blocktype=drop]`).
- Both use the **exact same single SSH `Failed password` regex** (`usedns = no` for `fail2ban`, stripped single-pattern custom filter so `fail2ban` is not penalized by unused default SSH regexes).
- Both are warmed up with 1 initial ban before timed bursts so `fail2ban`'s `actionstart_on_demand` table initialization is excluded from steady-state latency and burst timings.

---

## Summary Comparison

| Benchmark | Metric | `spritz` | `fail2ban` | Advantage (`spritz` vs `fail2ban`) |
|---|---|---:|---:|---|
| **Disk / Binary** | Binary vs package footprint | 2.44 MiB | 22.84 MiB | **9.4x smaller** |
| **Container Image** | Minimal runtime Docker image | 5.94 MiB | 43.37 MiB | **7.3x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 13.49 ms | 223.58 ms | **16.6x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 2.38 MiB | 17.66 MiB | **7.4x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 10.76 ms | 156.7 ms | **14.6x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 11.86 ms | 159.33 ms | **13.4x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 2,965,863 lines/s | 47,879 lines/s | **61.9x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.034s / 2.89 MiB | 2.089s / 19.36 MiB | **62.0x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.031s (6542.8 bans/s) | 2.248s (89.0 bans/s) | **73.5x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 2130 ms | **213.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 3.72 MiB | 25.87 MiB | **7.0x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 6.5 ms | 57.9 ms | **8.9x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.137s (364,676 IPs/s) | 3.787s (13,203 IPs/s) | **27.6x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 8.46 MiB | 69.57 MiB | **8.2x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 630.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.054s (1,865,672 lines/s) | 2.474s (40,427 lines/s) | **46.1x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `2.44 MiB` stripped static-ish Rust binary, `13.49 ms` median cold start, `2.38 MiB` RSS (`2.37 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `223.58 ms` median cold start, `17.66 MiB` RSS (`14.99 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `6.7 ms`, p50 `10.76 ms`, mean `9.96 ms`, p95 `11.86 ms`, max `12.31 ms`.
- **`fail2ban`**: min `154.72 ms`, p50 `156.7 ms`, mean `168.92 ms`, p95 `159.33 ms`, max `401.93 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.034s` (`2,965,863 lines/s`), daemon CPU `30.0 ms`, child CPU `0.0 ms`, peak RSS `2.89 MiB`.
- **`fail2ban`**: `2.089s` (`47,879 lines/s`), daemon CPU `2090.0 ms`, child CPU `0.0 ms`, peak RSS `19.36 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.031s` (`6542.8 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `3.72 MiB`, steady RSS `3.68 MiB`.
- **`fail2ban`**: `2.248s` (`89.0 bans/s`), daemon CPU `1170.0 ms`, child (`sh`/`nft`) CPU `960.0 ms`, total CPU `2130.0 ms`, peak RSS `25.87 MiB`, steady RSS `25.87 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.137s` (`364,676 unique IPs/s`), daemon CPU `130.0 ms`, peak RSS `8.46 MiB`.
- **`fail2ban`**: `3.787s` (`13,203 unique IPs/s`), daemon CPU `3300.0 ms`, peak RSS `69.57 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.01s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.13s` with **`180.0 ms` daemon CPU** and **`450.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.054s` (`1,865,672 lines/s`, runs: `[0.0536, 0.0535, 0.0536]`).
- **`fail2ban-regex`**: median `2.474s` (`40,427 lines/s`, runs: `[2.4655, 2.4857, 2.4736]`).
