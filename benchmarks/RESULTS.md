# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-30T01:39:22Z` |
| **Host CPU** | `Intel(R) Xeon(R) 6975P-C` (4 vCPUs, `x86_64`) |
| **Linux Kernel** | `7.0.0-1018-aws` |
| **Container Runtime** | Docker `29.4.2` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 1.0.0-rc.2` (`nftables v1.0.6 (Lester Gooch #5)`) |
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
| **Cold Startup** | Median boot-to-ready (5 runs) | 15.32 ms | 190.66 ms | **12.4x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.26 MiB | 17.68 MiB | **5.4x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 11.84 ms | 154.12 ms | **13.0x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 16.9 ms | 156.61 ms | **9.3x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 3,988,529 lines/s | 85,937 lines/s | **46.4x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.025s / 3.71 MiB | 1.164s / 19.46 MiB | **46.4x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.023s (8835.5 bans/s) | 1.078s (185.6 bans/s) | **47.7x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1140 ms | **114.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.52 MiB | 26.37 MiB | **5.8x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 4.42 ms | 39.54 ms | **8.9x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.060s (836,242 IPs/s) | 3.127s (15,989 IPs/s) | **52.3x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.48 MiB | 71.38 MiB | **7.5x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 370.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.029s (3,436,426 lines/s) | 1.300s (76,899 lines/s) | **44.7x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.33 MiB` stripped static-ish Rust binary, `15.32 ms` median cold start, `3.26 MiB` RSS (`3.25 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `190.66 ms` median cold start, `17.68 MiB` RSS (`14.99 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `7.88 ms`, p50 `11.84 ms`, mean `11.78 ms`, p95 `16.9 ms`, max `18.86 ms`.
- **`fail2ban`**: min `152.12 ms`, p50 `154.12 ms`, mean `166.61 ms`, p95 `156.61 ms`, max `405.65 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.025s` (`3,988,529 lines/s`), daemon CPU `10.0 ms`, child CPU `0.0 ms`, peak RSS `3.71 MiB`.
- **`fail2ban`**: `1.164s` (`85,937 lines/s`), daemon CPU `1030.0 ms`, child CPU `0.0 ms`, peak RSS `19.46 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.023s` (`8835.5 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `4.52 MiB`, steady RSS `4.52 MiB`.
- **`fail2ban`**: `1.078s` (`185.6 bans/s`), daemon CPU `620.0 ms`, child (`sh`/`nft`) CPU `520.0 ms`, total CPU `1140.0 ms`, peak RSS `26.37 MiB`, steady RSS `26.37 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.060s` (`836,242 unique IPs/s`), daemon CPU `50.0 ms`, peak RSS `9.48 MiB`.
- **`fail2ban`**: `3.127s` (`15,989 unique IPs/s`), daemon CPU `3160.0 ms`, peak RSS `71.38 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.03s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.28s` with **`100.0 ms` daemon CPU** and **`270.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.029s` (`3,436,426 lines/s`, runs: `[0.0299, 0.029, 0.0291]`).
- **`fail2ban-regex`**: median `1.300s` (`76,899 lines/s`, runs: `[1.3087, 1.3004, 1.2981]`).
