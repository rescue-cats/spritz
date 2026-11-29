# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-29T18:09:09Z` |
| **Host CPU** | `11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz` (8 vCPUs, `x86_64`) |
| **Linux Kernel** | `6.17.0-40-generic` |
| **Container Runtime** | Docker `29.6.1` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 0.3.0` (`nftables v1.0.6 (Lester Gooch #5)`) |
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
| **Disk / Binary** | Binary vs package footprint | 2.38 MiB | 22.84 MiB | **9.6x smaller** |
| **Container Image** | Minimal runtime Docker image | 12.35 MiB | 118.81 MiB | **9.6x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 16.35 ms | 186.26 ms | **11.4x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 2.29 MiB | 17.39 MiB | **7.6x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 11.34 ms | 153.36 ms | **13.5x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 17.51 ms | 154.99 ms | **8.9x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 3,272,629 lines/s | 53,518 lines/s | **61.1x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.031s / 2.64 MiB | 1.869s / 19.19 MiB | **61.1x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.026s (7548.1 bans/s) | 1.050s (190.4 bans/s) | **39.6x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1180 ms | **118.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 3.16 MiB | 25.72 MiB | **8.1x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 4.47 ms | 46.03 ms | **10.3x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.110s (454,468 IPs/s) | 3.805s (13,140 IPs/s) | **34.6x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 8.46 MiB | 68.89 MiB | **8.1x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 420.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.040s (2,518,892 lines/s) | 3.277s (30,511 lines/s) | **82.6x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `2.38 MiB` stripped static-ish Rust binary, `16.35 ms` median cold start, `2.29 MiB` RSS (`2.29 MiB` PSS), `3` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `186.26 ms` median cold start, `17.39 MiB` RSS (`14.87 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `7.21 ms`, p50 `11.34 ms`, mean `12.13 ms`, p95 `17.51 ms`, max `20.23 ms`.
- **`fail2ban`**: min `151.56 ms`, p50 `153.36 ms`, mean `165.63 ms`, p95 `154.99 ms`, max `401.76 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.031s` (`3,272,629 lines/s`), daemon CPU `20.0 ms`, child CPU `0.0 ms`, peak RSS `2.64 MiB`.
- **`fail2ban`**: `1.869s` (`53,518 lines/s`), daemon CPU `1460.0 ms`, child CPU `10.0 ms`, peak RSS `19.19 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.026s` (`7548.1 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `3.16 MiB`, steady RSS `2.93 MiB`.
- **`fail2ban`**: `1.050s` (`190.4 bans/s`), daemon CPU `690.0 ms`, child (`sh`/`nft`) CPU `490.0 ms`, total CPU `1180.0 ms`, peak RSS `25.72 MiB`, steady RSS `25.72 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.110s` (`454,468 unique IPs/s`), daemon CPU `100.0 ms`, peak RSS `8.46 MiB`.
- **`fail2ban`**: `3.805s` (`13,140 unique IPs/s`), daemon CPU `3270.0 ms`, peak RSS `68.89 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.03s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.24s` with **`120.0 ms` daemon CPU** and **`300.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.040s` (`2,518,892 lines/s`, runs: `[0.0421, 0.0393, 0.0397]`).
- **`fail2ban-regex`**: median `3.277s` (`30,511 lines/s`, runs: `[3.6042, 3.2775, 3.1415]`).
