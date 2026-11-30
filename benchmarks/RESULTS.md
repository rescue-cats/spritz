# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-30T02:11:03Z` |
| **Host CPU** | `Intel(R) Xeon(R) 6975P-C` (4 vCPUs, `x86_64`) |
| **Linux Kernel** | `7.0.0-1018-aws` |
| **Container Runtime** | Docker `29.4.2` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 1.0.0-rc.3` (`nftables v1.0.6 (Lester Gooch #5)`) |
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
| **Cold Startup** | Median boot-to-ready (5 runs) | 14.36 ms | 185.17 ms | **12.9x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.32 MiB | 17.70 MiB | **5.3x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 11.84 ms | 153.59 ms | **13.0x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 15.86 ms | 155.53 ms | **9.8x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 4,507,037 lines/s | 53,504 lines/s | **84.2x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.022s / 3.72 MiB | 1.869s / 19.37 MiB | **84.2x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.024s (8253.7 bans/s) | 1.079s (185.3 bans/s) | **44.6x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1160 ms | **116.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.62 MiB | 26.29 MiB | **5.7x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 4.46 ms | 40.48 ms | **9.1x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.061s (814,542 IPs/s) | 3.376s (14,812 IPs/s) | **55.0x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.44 MiB | 71.72 MiB | **7.6x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 360.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.029s (3,424,658 lines/s) | 1.308s (76,423 lines/s) | **44.8x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.33 MiB` stripped static-ish Rust binary, `14.36 ms` median cold start, `3.32 MiB` RSS (`3.32 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `185.17 ms` median cold start, `17.70 MiB` RSS (`15.02 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `7.83 ms`, p50 `11.84 ms`, mean `11.79 ms`, p95 `15.86 ms`, max `17.88 ms`.
- **`fail2ban`**: min `152.81 ms`, p50 `153.59 ms`, mean `166.23 ms`, p95 `155.53 ms`, max `402.89 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.022s` (`4,507,037 lines/s`), daemon CPU `10.0 ms`, child CPU `0.0 ms`, peak RSS `3.72 MiB`.
- **`fail2ban`**: `1.869s` (`53,504 lines/s`), daemon CPU `1060.0 ms`, child CPU `0.0 ms`, peak RSS `19.37 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.024s` (`8253.7 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `4.62 MiB`, steady RSS `4.62 MiB`.
- **`fail2ban`**: `1.079s` (`185.3 bans/s`), daemon CPU `630.0 ms`, child (`sh`/`nft`) CPU `530.0 ms`, total CPU `1160.0 ms`, peak RSS `26.29 MiB`, steady RSS `26.29 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.061s` (`814,542 unique IPs/s`), daemon CPU `50.0 ms`, peak RSS `9.44 MiB`.
- **`fail2ban`**: `3.376s` (`14,812 unique IPs/s`), daemon CPU `3400.0 ms`, peak RSS `71.72 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.02s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.08s` with **`100.0 ms` daemon CPU** and **`260.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.029s` (`3,424,658 lines/s`, runs: `[0.0295, 0.0292, 0.0285]`).
- **`fail2ban-regex`**: median `1.308s` (`76,423 lines/s`, runs: `[1.3185, 1.3085, 1.3001]`).
