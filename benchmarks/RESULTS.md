# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-29T21:08:00Z` |
| **Host CPU** | `AMD EPYC 7763 64-Core Processor` (4 vCPUs, `x86_64`) |
| **Linux Kernel** | `7.0.0-1020-azure` |
| **Container Runtime** | Docker `29.4.2` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 0.4.2` (`nftables v1.0.6 (Lester Gooch #5)`) |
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
| **Disk / Binary** | Binary vs package footprint | 3.28 MiB | 22.84 MiB | **7.0x smaller** |
| **Container Image** | Minimal runtime Docker image | 6.28 MiB | 43.37 MiB | **6.9x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 14.66 ms | 220.25 ms | **15.0x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.29 MiB | 17.57 MiB | **5.3x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 8.06 ms | 156.28 ms | **19.4x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 11.88 ms | 157.92 ms | **13.3x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 4,135,061 lines/s | 48,710 lines/s | **84.9x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.024s / 3.63 MiB | 2.053s / 19.28 MiB | **84.8x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.036s (5547.6 bans/s) | 1.689s (118.4 bans/s) | **46.8x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 2030 ms | **203.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.60 MiB | 26.29 MiB | **5.7x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 6.31 ms | 54.14 ms | **8.6x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.091s (551,540 IPs/s) | 3.237s (15,446 IPs/s) | **35.7x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.37 MiB | 69.48 MiB | **7.4x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 560.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.040s (2,500,000 lines/s) | 2.419s (41,336 lines/s) | **60.5x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.28 MiB` stripped static-ish Rust binary, `14.66 ms` median cold start, `3.29 MiB` RSS (`3.28 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `220.25 ms` median cold start, `17.57 MiB` RSS (`15.00 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `5.93 ms`, p50 `8.06 ms`, mean `8.55 ms`, p95 `11.88 ms`, max `12.15 ms`.
- **`fail2ban`**: min `154.45 ms`, p50 `156.28 ms`, mean `168.7 ms`, p95 `157.92 ms`, max `405.08 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.024s` (`4,135,061 lines/s`), daemon CPU `10.0 ms`, child CPU `0.0 ms`, peak RSS `3.63 MiB`.
- **`fail2ban`**: `2.053s` (`48,710 lines/s`), daemon CPU `2070.0 ms`, child CPU `0.0 ms`, peak RSS `19.28 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.036s` (`5547.6 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `4.60 MiB`, steady RSS `4.60 MiB`.
- **`fail2ban`**: `1.689s` (`118.4 bans/s`), daemon CPU `1120.0 ms`, child (`sh`/`nft`) CPU `910.0 ms`, total CPU `2030.0 ms`, peak RSS `26.29 MiB`, steady RSS `26.29 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.091s` (`551,540 unique IPs/s`), daemon CPU `80.0 ms`, peak RSS `9.37 MiB`.
- **`fail2ban`**: `3.237s` (`15,446 unique IPs/s`), daemon CPU `3250.0 ms`, peak RSS `69.48 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.03s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `4.93s` with **`150.0 ms` daemon CPU** and **`410.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.040s` (`2,500,000 lines/s`, runs: `[0.0406, 0.04, 0.0394]`).
- **`fail2ban-regex`**: median `2.419s` (`41,336 lines/s`, runs: `[2.4192, 2.4325, 2.4001]`).
