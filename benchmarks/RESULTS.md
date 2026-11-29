# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-29T18:27:39Z` |
| **Host CPU** | `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPUs, `x86_64`) |
| **Linux Kernel** | `7.0.0-1020-azure` |
| **Container Runtime** | Docker `29.4.2` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 0.4.0` (`nftables v1.0.6 (Lester Gooch #5)`) |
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
| **Container Image** | Minimal runtime Docker image | 5.91 MiB | 43.37 MiB | **7.3x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 14.21 ms | 212.62 ms | **15.0x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 2.34 MiB | 17.67 MiB | **7.6x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 9.3 ms | 155.33 ms | **16.7x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 11.85 ms | 157.34 ms | **13.3x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 2,912,068 lines/s | 73,016 lines/s | **39.9x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.034s / 2.72 MiB | 1.370s / 19.49 MiB | **39.9x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.030s (6736.5 bans/s) | 1.329s (150.5 bans/s) | **44.7x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1670 ms | **167.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 3.20 MiB | 26.20 MiB | **8.2x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 5.96 ms | 50.23 ms | **8.4x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.132s (380,124 IPs/s) | 2.343s (21,344 IPs/s) | **17.8x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 8.36 MiB | 72.54 MiB | **8.7x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 480.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.050s (2,016,129 lines/s) | 1.663s (60,136 lines/s) | **33.5x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `2.38 MiB` stripped static-ish Rust binary, `14.21 ms` median cold start, `2.34 MiB` RSS (`2.33 MiB` PSS), `3` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `212.62 ms` median cold start, `17.67 MiB` RSS (`15.05 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `5.04 ms`, p50 `9.3 ms`, mean `8.76 ms`, p95 `11.85 ms`, max `12.88 ms`.
- **`fail2ban`**: min `153.95 ms`, p50 `155.33 ms`, mean `167.67 ms`, p95 `157.34 ms`, max `399.84 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.034s` (`2,912,068 lines/s`), daemon CPU `30.0 ms`, child CPU `0.0 ms`, peak RSS `2.72 MiB`.
- **`fail2ban`**: `1.370s` (`73,016 lines/s`), daemon CPU `1380.0 ms`, child CPU `10.0 ms`, peak RSS `19.49 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.030s` (`6736.5 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `3.20 MiB`, steady RSS `3.02 MiB`.
- **`fail2ban`**: `1.329s` (`150.5 bans/s`), daemon CPU `910.0 ms`, child (`sh`/`nft`) CPU `760.0 ms`, total CPU `1670.0 ms`, peak RSS `26.20 MiB`, steady RSS `26.20 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.132s` (`380,124 unique IPs/s`), daemon CPU `120.0 ms`, peak RSS `8.36 MiB`.
- **`fail2ban`**: `2.343s` (`21,344 unique IPs/s`), daemon CPU `2360.0 ms`, peak RSS `72.54 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.04s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.48s` with **`140.0 ms` daemon CPU** and **`340.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.050s` (`2,016,129 lines/s`, runs: `[0.0496, 0.0494, 0.05]`).
- **`fail2ban-regex`**: median `1.663s` (`60,136 lines/s`, runs: `[1.6559, 1.6629, 1.6775]`).
