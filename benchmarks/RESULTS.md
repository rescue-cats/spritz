# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-11-29T20:52:52Z` |
| **Host CPU** | `11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz` (8 vCPUs, `x86_64`) |
| **Linux Kernel** | `6.17.0-40-generic` |
| **Container Runtime** | Docker `29.6.1` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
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
| **Disk / Binary** | Binary vs package footprint | 3.28 MiB | 22.84 MiB | **7.0x smaller** |
| **Container Image** | Minimal runtime Docker image | 13.96 MiB | 118.81 MiB | **8.5x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 14.03 ms | 188.87 ms | **13.5x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.28 MiB | 17.43 MiB | **5.3x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 11.13 ms | 153.42 ms | **13.8x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 16.17 ms | 154.83 ms | **9.6x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 4,554,763 lines/s | 54,453 lines/s | **83.6x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.022s / 3.62 MiB | 1.836s / 19.04 MiB | **83.5x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.021s (9335.0 bans/s) | 1.075s (186.1 bans/s) | **50.2x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 10 ms | 1200 ms | **120.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.54 MiB | 25.64 MiB | **5.6x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 4.58 ms | 42.36 ms | **9.2x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.068s (735,331 IPs/s) | 2.299s (21,750 IPs/s) | **33.8x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.30 MiB | 69.93 MiB | **7.5x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 370.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.034s (2,985,075 lines/s) | 2.112s (47,358 lines/s) | **63.0x higher** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.28 MiB` stripped static-ish Rust binary, `14.03 ms` median cold start, `3.28 MiB` RSS (`3.27 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `188.87 ms` median cold start, `17.43 MiB` RSS (`14.90 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `7.64 ms`, p50 `11.13 ms`, mean `11.35 ms`, p95 `16.17 ms`, max `20.89 ms`.
- **`fail2ban`**: min `151.5 ms`, p50 `153.42 ms`, mean `165.65 ms`, p95 `154.83 ms`, max `399.61 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.022s` (`4,554,763 lines/s`), daemon CPU `10.0 ms`, child CPU `0.0 ms`, peak RSS `3.62 MiB`.
- **`fail2ban`**: `1.836s` (`54,453 lines/s`), daemon CPU `1780.0 ms`, child CPU `0.0 ms`, peak RSS `19.04 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.021s` (`9335.0 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `4.54 MiB`, steady RSS `4.54 MiB`.
- **`fail2ban`**: `1.075s` (`186.1 bans/s`), daemon CPU `700.0 ms`, child (`sh`/`nft`) CPU `500.0 ms`, total CPU `1200.0 ms`, peak RSS `25.64 MiB`, steady RSS `25.64 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.068s` (`735,331 unique IPs/s`), daemon CPU `60.0 ms`, peak RSS `9.30 MiB`.
- **`fail2ban`**: `2.299s` (`21,750 unique IPs/s`), daemon CPU `2310.0 ms`, peak RSS `69.93 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.03s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.03s` with **`110.0 ms` daemon CPU** and **`260.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.034s` (`2,985,075 lines/s`, runs: `[0.0316, 0.0335, 0.0336]`).
- **`fail2ban-regex`**: median `2.112s` (`47,358 lines/s`, runs: `[2.114, 1.9997, 2.1116]`).
