# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-30T11:09:49Z` |
| **Host CPU** | `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPUs, `x86_64`) |
| **Linux Kernel** | `7.0.0-1020-azure` |
| **Container Runtime** | Docker `29.4.2` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 1.0.1` (`nftables v1.0.6 (Lester Gooch #5)`) |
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
| **Cold Startup** | Median boot-to-ready (5 runs) | 12.19 ms | 218.2 ms | **17.9x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.35 MiB | 17.66 MiB | **5.3x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 10.92 ms | 155.66 ms | **14.3x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 11.99 ms | 157.74 ms | **13.2x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 4,157,157 lines/s | 70,027 lines/s | **59.4x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.024s / 3.75 MiB | 1.428s / 19.39 MiB | **59.3x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.018s (10917.0 bans/s) | 1.389s (144.0 bans/s) | **75.9x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1750 ms | **175.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.60 MiB | 26.23 MiB | **5.7x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 6.26 ms | 53.3 ms | **8.5x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.076s (653,420 IPs/s) | 2.442s (20,472 IPs/s) | **31.9x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.57 MiB | 71.38 MiB | **7.5x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 540.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.038s (2,631,579 lines/s) | 1.702s (58,768 lines/s) | **44.8x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.33 MiB` stripped static-ish Rust binary, `12.19 ms` median cold start, `3.35 MiB` RSS (`3.34 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `218.2 ms` median cold start, `17.66 MiB` RSS (`15.09 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `5.81 ms`, p50 `10.92 ms`, mean `10.45 ms`, p95 `11.99 ms`, max `12.78 ms`.
- **`fail2ban`**: min `154.12 ms`, p50 `155.66 ms`, mean `168.19 ms`, p95 `157.74 ms`, max `402.7 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.024s` (`4,157,157 lines/s`), daemon CPU `20.0 ms`, child CPU `0.0 ms`, peak RSS `3.75 MiB`.
- **`fail2ban`**: `1.428s` (`70,027 lines/s`), daemon CPU `1430.0 ms`, child CPU `0.0 ms`, peak RSS `19.39 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.018s` (`10917.0 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `4.60 MiB`, steady RSS `4.60 MiB`.
- **`fail2ban`**: `1.389s` (`144.0 bans/s`), daemon CPU `950.0 ms`, child (`sh`/`nft`) CPU `800.0 ms`, total CPU `1750.0 ms`, peak RSS `26.23 MiB`, steady RSS `26.23 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.076s` (`653,420 unique IPs/s`), daemon CPU `70.0 ms`, peak RSS `9.57 MiB`.
- **`fail2ban`**: `2.442s` (`20,472 unique IPs/s`), daemon CPU `2460.0 ms`, peak RSS `71.38 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.03s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.08s` with **`160.0 ms` daemon CPU** and **`380.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.038s` (`2,631,579 lines/s`, runs: `[0.038, 0.038, 0.0381]`).
- **`fail2ban-regex`**: median `1.702s` (`58,768 lines/s`, runs: `[1.7394, 1.6846, 1.7016]`).
