# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-30T02:36:06Z` |
| **Host CPU** | `AMD EPYC 9V74 80-Core Processor` (4 vCPUs, `x86_64`) |
| **Linux Kernel** | `7.0.0-1020-azure` |
| **Container Runtime** | Docker `29.4.2` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 1.0.0` (`nftables v1.0.6 (Lester Gooch #5)`) |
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
| **Disk / Binary** | Binary vs package footprint | 3.33 MiB | 22.84 MiB | **6.9x smaller** |
| **Container Image** | Minimal runtime Docker image | 6.30 MiB | 43.37 MiB | **6.9x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 15.36 ms | 193.8 ms | **12.6x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.32 MiB | 17.62 MiB | **5.3x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 9.88 ms | 155.16 ms | **15.7x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 11.85 ms | 156.45 ms | **13.2x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 4,274,730 lines/s | 70,842 lines/s | **60.3x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.023s / 3.67 MiB | 1.412s / 19.43 MiB | **60.3x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.022s (9172.3 bans/s) | 1.353s (147.8 bans/s) | **62.1x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1550 ms | **155.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.60 MiB | 26.02 MiB | **5.7x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 5.36 ms | 44.59 ms | **8.3x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.074s (675,589 IPs/s) | 2.269s (22,034 IPs/s) | **30.7x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.41 MiB | 70.34 MiB | **7.5x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 490.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.033s (2,994,012 lines/s) | 1.528s (65,428 lines/s) | **45.8x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.33 MiB` stripped static-ish Rust binary, `15.36 ms` median cold start, `3.32 MiB` RSS (`3.31 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `193.8 ms` median cold start, `17.62 MiB` RSS (`14.99 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `5.48 ms`, p50 `9.88 ms`, mean `9.38 ms`, p95 `11.85 ms`, max `11.85 ms`.
- **`fail2ban`**: min `154.27 ms`, p50 `155.16 ms`, mean `167.55 ms`, p95 `156.45 ms`, max `402.04 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.023s` (`4,274,730 lines/s`), daemon CPU `20.0 ms`, child CPU `0.0 ms`, peak RSS `3.67 MiB`.
- **`fail2ban`**: `1.412s` (`70,842 lines/s`), daemon CPU `1420.0 ms`, child CPU `0.0 ms`, peak RSS `19.43 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.022s` (`9172.3 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `4.60 MiB`, steady RSS `4.60 MiB`.
- **`fail2ban`**: `1.353s` (`147.8 bans/s`), daemon CPU `800.0 ms`, child (`sh`/`nft`) CPU `750.0 ms`, total CPU `1550.0 ms`, peak RSS `26.02 MiB`, steady RSS `26.02 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.074s` (`675,589 unique IPs/s`), daemon CPU `60.0 ms`, peak RSS `9.41 MiB`.
- **`fail2ban`**: `2.269s` (`22,034 unique IPs/s`), daemon CPU `1850.0 ms`, peak RSS `70.34 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.00s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `4.90s` with **`140.0 ms` daemon CPU** and **`350.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.033s` (`2,994,012 lines/s`, runs: `[0.0331, 0.0342, 0.0334]`).
- **`fail2ban-regex`**: median `1.528s` (`65,428 lines/s`, runs: `[1.5187, 1.5307, 1.5284]`).
