# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-12-02T02:05:27Z` |
| **Host CPU** | `11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz` (8 vCPUs, `x86_64`) |
| **Linux Kernel** | `6.17.0-40-generic` |
| **Container Runtime** | Docker `29.6.1` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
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
| **Disk / Binary** | Binary vs package footprint | 3.39 MiB | 22.84 MiB | **6.7x smaller** |
| **Container Image** | Minimal runtime Docker image | 14.07 MiB | 118.81 MiB | **8.4x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 22.35 ms | 435.94 ms | **19.5x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.19 MiB | 17.44 MiB | **5.5x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 15.3 ms | 157.7 ms | **10.3x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 21.84 ms | 159.35 ms | **7.3x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 1,938,869 lines/s | 28,451 lines/s | **68.1x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.052s / 3.55 MiB | 3.515s / 19.23 MiB | **68.1x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.036s (5596.4 bans/s) | 2.525s (79.2 bans/s) | **70.7x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 20 ms | 2800 ms | **140.0x faster / lower** |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.42 MiB | 25.92 MiB | **5.9x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 9.84 ms | 101.37 ms | **10.3x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.143s (348,598 IPs/s) | 5.818s (8,594 IPs/s) | **40.6x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.44 MiB | 69.16 MiB | **7.3x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 780.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.072s (1,396,648 lines/s) | 5.114s (19,555 lines/s) | **71.4x higher** |
| **2k High-Cardinality Bans** | Wall time / Total CPU (2,000 live IPv4 bans) | 0.159s / 70 ms | 17.830s / 21970 ms | **112.1x faster / lower** |
| **2k High-Cardinality Bans** | `nft -j` dump size / CLI `status` latency | 170.0 KiB / 52.54 ms | 31.1 KiB / 123.27 ms | **2.3x faster / lower** |
| **IPv6 `/48` Rotation Flood** | Wall time / Kernel IPv6 elements (256 `/64`s) | 0.020s / **1 elem** | 2.362s / 256 elems | **256.0x faster / lower** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.39 MiB` stripped static-ish Rust binary, `22.35 ms` median cold start, `3.19 MiB` RSS (`3.18 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `435.94 ms` median cold start, `17.44 MiB` RSS (`14.57 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `9.45 ms`, p50 `15.3 ms`, mean `15.2 ms`, p95 `21.84 ms`, max `22.21 ms`.
- **`fail2ban`**: min `154.28 ms`, p50 `157.7 ms`, mean `169.79 ms`, p95 `159.35 ms`, max `407.11 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.052s` (`1,938,869 lines/s`), daemon CPU `30.0 ms`, child CPU `0.0 ms`, peak RSS `3.55 MiB`.
- **`fail2ban`**: `3.515s` (`28,451 lines/s`), daemon CPU `3520.0 ms`, child CPU `0.0 ms`, peak RSS `19.23 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.036s` (`5596.4 bans/s`), daemon CPU `20.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `20.0 ms`, peak RSS `4.42 MiB`, steady RSS `4.42 MiB`.
- **`fail2ban`**: `2.525s` (`79.2 bans/s`), daemon CPU `1580.0 ms`, child (`sh`/`nft`) CPU `1220.0 ms`, total CPU `2800.0 ms`, peak RSS `25.92 MiB`, steady RSS `25.92 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.143s` (`348,598 unique IPs/s`), daemon CPU `150.0 ms`, peak RSS `9.44 MiB`.
- **`fail2ban`**: `5.818s` (`8,594 unique IPs/s`), daemon CPU `5690.0 ms`, peak RSS `69.16 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.00s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.82s` with **`210.0 ms` daemon CPU** and **`570.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.072s` (`1,396,648 lines/s`, runs: `[0.0756, 0.0708, 0.0716]`).
- **`fail2ban-regex`**: median `5.114s` (`19,555 lines/s`, runs: `[4.8487, 5.1138, 5.309]`).

### 8. High-Cardinality Ban Flood (2,000 live IPv4 bans across distinct `/24`s)
Measures kernel set insertion, `nft -j` wire/JSON overhead, and `status` latency at 2,000 concurrent bans:
- **`spritz`**: `0.159s` (`12,579.6 bans/s`), total CPU `70.0 ms`, peak RSS `4.46 MiB`, `nft -j` dump `170.0 KiB` (per-element counters: `False`), CLI `status` median `52.54 ms`.
- **`fail2ban`**: `17.830s` (`112.2 bans/s`), total CPU `21970.0 ms`, peak RSS `24.29 MiB`, `nft -j` dump `31.1 KiB` (per-element counters: `False`), CLI `status` median `123.27 ms`.

### 9. IPv6 `/48` Prefix-Rotation Flood (256 distinct `/64` prefixes inside one `/48`)
Tests kernel set cardinality resilience when an attacker rotates across 256 `/64` subnets inside a single `/48` allocation:
- **`spritz`**: `0.020s`, total CPU `0.0 ms`, peak RSS `3.46 MiB`, **`1` kernel IPv6 element(s)** (coalesced into `banned_v6_48`), `nft -j` dump `3.1 KiB`.
- **`fail2ban`**: `2.362s`, total CPU `2480.0 ms`, peak RSS `20.36 MiB`, **`256` kernel IPv6 element(s)**, `nft -j` dump `6.9 KiB`.
