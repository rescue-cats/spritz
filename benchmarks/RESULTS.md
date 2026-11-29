# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-29T19:03:00Z` |
| **Host CPU** | `11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz` (8 vCPUs, `x86_64`) |
| **Linux Kernel** | `6.17.0-40-generic` |
| **Container Runtime** | Docker `29.6.1` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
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
| **Disk / Binary** | Binary vs package footprint | 2.44 MiB | 22.84 MiB | **9.4x smaller** |
| **Container Image** | Minimal runtime Docker image | 13.12 MiB | 118.81 MiB | **9.1x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 13.72 ms | 185.93 ms | **13.6x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 2.47 MiB | 17.48 MiB | **7.1x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 10.98 ms | 153.3 ms | **14.0x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 15.03 ms | 155.2 ms | **10.3x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 4,318,326 lines/s | 53,816 lines/s | **80.2x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.023s / 2.80 MiB | 1.858s / 19.22 MiB | **80.1x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.027s (7367.7 bans/s) | 0.991s (201.7 bans/s) | **36.6x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1090 ms | **109.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 3.68 MiB | 25.89 MiB | **7.0x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 4.67 ms | 38.87 ms | **8.3x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.107s (466,675 IPs/s) | 2.525s (19,804 IPs/s) | **23.6x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 8.74 MiB | 70.68 MiB | **8.1x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 340.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.043s (2,336,449 lines/s) | 1.810s (55,236 lines/s) | **42.3x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `2.44 MiB` stripped static-ish Rust binary, `13.72 ms` median cold start, `2.47 MiB` RSS (`2.46 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `185.93 ms` median cold start, `17.48 MiB` RSS (`14.98 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `6.46 ms`, p50 `10.98 ms`, mean `11.24 ms`, p95 `15.03 ms`, max `17.9 ms`.
- **`fail2ban`**: min `151.86 ms`, p50 `153.3 ms`, mean `165.77 ms`, p95 `155.2 ms`, max `402.57 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.023s` (`4,318,326 lines/s`), daemon CPU `10.0 ms`, child CPU `0.0 ms`, peak RSS `2.80 MiB`.
- **`fail2ban`**: `1.858s` (`53,816 lines/s`), daemon CPU `1590.0 ms`, child CPU `0.0 ms`, peak RSS `19.22 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.027s` (`7367.7 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `3.68 MiB`, steady RSS `3.68 MiB`.
- **`fail2ban`**: `0.991s` (`201.7 bans/s`), daemon CPU `610.0 ms`, child (`sh`/`nft`) CPU `480.0 ms`, total CPU `1090.0 ms`, peak RSS `25.89 MiB`, steady RSS `25.89 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.107s` (`466,675 unique IPs/s`), daemon CPU `100.0 ms`, peak RSS `8.74 MiB`.
- **`fail2ban`**: `2.525s` (`19,804 unique IPs/s`), daemon CPU `2260.0 ms`, peak RSS `70.68 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.03s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.35s` with **`100.0 ms` daemon CPU** and **`240.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.043s` (`2,336,449 lines/s`, runs: `[0.0428, 0.0428, 0.0437]`).
- **`fail2ban-regex`**: median `1.810s` (`55,236 lines/s`, runs: `[1.8104, 1.6213, 1.9619]`).
