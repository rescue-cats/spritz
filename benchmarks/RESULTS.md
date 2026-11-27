# Benchmark Results: `rustban` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`rustban`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-27T12:07:37Z` |
| **Host CPU** | `11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz` (8 vCPUs, `x86_64`) |
| **Linux Kernel** | `6.17.0-40-generic` |
| **Container Runtime** | Docker `29.6.1` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`rustban`** | `rustban 0.3.0` (`nftables v1.0.6 (Lester Gooch #5)`) |
| **`fail2ban`** | `Fail2Ban v1.0.2 (Python 3.11.2)` (`nftables v1.0.6 (Lester Gooch #5)`) |

**Apples-to-apples controls**:
- Both run in identical isolated `debian:bookworm-slim` containers with the exact same `nftables` (`1.0.6`) userspace and host Linux kernel.
- Both use **inotify** file watching (`notify` in `rustban`, `backend = pyinotify` in `fail2ban` — not polling).
- Both enforce **all-port `nftables` `drop`** rules (`table inet rustban` vs `banaction = nftables[type=allports, blocktype=drop]`).
- Both use the **exact same single SSH `Failed password` regex** (`usedns = no` for `fail2ban`, stripped single-pattern custom filter so `fail2ban` is not penalized by unused default SSH regexes).
- Both are warmed up with 1 initial ban before timed bursts so `fail2ban`'s `actionstart_on_demand` table initialization is excluded from steady-state latency and burst timings.

---

## Summary Comparison

| Benchmark | Metric | `rustban` | `fail2ban` | Advantage (`rustban` vs `fail2ban`) |
|---|---|---:|---:|---|
| **Disk / Binary** | Binary vs package footprint | 2.37 MiB | 22.84 MiB | **9.6x smaller** |
| **Container Image** | Minimal runtime Docker image | 12.34 MiB | 118.81 MiB | **9.6x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 15.37 ms | 179.7 ms | **11.7x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 2.39 MiB | 17.45 MiB | **7.3x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 13.32 ms | 153.2 ms | **11.5x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 20.07 ms | 154.25 ms | **7.7x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 2,975,499 lines/s | 50,700 lines/s | **58.7x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.034s / 3.47 MiB | 1.972s / 19.23 MiB | **58.7x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.027s (7413.7 bans/s) | 1.001s (199.7 bans/s) | **37.1x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1110 ms | **111.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 3.25 MiB | 26.04 MiB | **8.0x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 4.32 ms | 38.94 ms | **9.0x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.115s (433,177 IPs/s) | 2.422s (20,645 IPs/s) | **21.0x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.31 MiB | 70.23 MiB | **7.5x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 340.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `rustban test` vs `fail2ban-regex` (10k matches) | 0.033s (3,067,485 lines/s) | 1.612s (62,019 lines/s) | **49.5x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`rustban`**: `2.37 MiB` stripped static-ish Rust binary, `15.37 ms` median cold start, `2.39 MiB` RSS (`2.39 MiB` PSS), `3` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `179.7 ms` median cold start, `17.45 MiB` RSS (`14.95 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`rustban`**: min `7.01 ms`, p50 `13.32 ms`, mean `13.5 ms`, p95 `20.07 ms`, max `20.2 ms`.
- **`fail2ban`**: min `151.81 ms`, p50 `153.2 ms`, mean `165.57 ms`, p95 `154.25 ms`, max `402.24 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`rustban`**: `0.034s` (`2,975,499 lines/s`), daemon CPU `20.0 ms`, child CPU `0.0 ms`, peak RSS `3.47 MiB`.
- **`fail2ban`**: `1.972s` (`50,700 lines/s`), daemon CPU `1310.0 ms`, child CPU `0.0 ms`, peak RSS `19.23 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`rustban`**: `0.027s` (`7413.7 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `3.25 MiB`, steady RSS `3.11 MiB`.
- **`fail2ban`**: `1.001s` (`199.7 bans/s`), daemon CPU `650.0 ms`, child (`sh`/`nft`) CPU `460.0 ms`, total CPU `1110.0 ms`, peak RSS `26.04 MiB`, steady RSS `26.04 MiB`.
- *Note*: `rustban` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`rustban`**: `0.115s` (`433,177 unique IPs/s`), daemon CPU `110.0 ms`, peak RSS `9.31 MiB`.
- **`fail2ban`**: `2.422s` (`20,645 unique IPs/s`), daemon CPU `2400.0 ms`, peak RSS `70.23 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `rustban`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`rustban`**: drained in `5.02s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.69s` with **`100.0 ms` daemon CPU** and **`240.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`rustban test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`rustban test`**: median `0.033s` (`3,067,485 lines/s`, runs: `[0.0345, 0.0325, 0.0326]`).
- **`fail2ban-regex`**: median `1.612s` (`62,019 lines/s`, runs: `[1.6124, 1.8075, 1.6091]`).
