# Benchmark Results: `spritz` vs `fail2ban`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-12-02T02:37:49Z` |
| **Host CPU** | `AMD EPYC 9V45 96-Core Processor` (4 vCPUs, `x86_64`) |
| **Linux Kernel** | `7.0.0-1020-azure` |
| **Container Runtime** | Docker `29.4.2` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 2.0.0` (`nftables v1.0.6 (Lester Gooch #5)`) |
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
| **Container Image** | Minimal runtime Docker image | 6.33 MiB | 43.37 MiB | **6.8x smaller** |
| **Cold Startup** | Median boot-to-ready (5 runs) | 11.49 ms | 183.05 ms | **15.9x faster / lower** |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.27 MiB | 17.63 MiB | **5.4x less RAM** |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 8.7 ms | 154.96 ms | **17.8x faster / lower** |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 12.1 ms | 156.08 ms | **12.9x faster / lower** |
| **100k Noise Ingestion** | Live throughput | 5,151,955 lines/s | 83,270 lines/s | **61.9x higher** |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.019s / 3.50 MiB | 1.201s / 19.42 MiB | **61.9x faster / lower** |
| **200-Ban Attack Burst** | Wall time (200 real `nft` bans + 5k scanners + 10k noise) | 0.016s (12373.0 bans/s) | 1.358s (147.3 bans/s) | **83.8x faster / lower** |
| **200-Ban Attack Burst** | Total CPU (daemon + `nft` children) | 0 ms | 1470 ms | ∞ (0 ms) |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.48 MiB | 26.33 MiB | **5.9x less RAM** |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 4.43 ms | 39.11 ms | **8.8x faster / lower** |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.048s (1,037,292 IPs/s) | 1.322s (37,819 IPs/s) | **27.4x faster / lower** |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.19 MiB | 72.55 MiB | **7.9x less RAM** |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 510.0 ms | ∞ (0 ms) |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` (10k matches) | 0.022s (4,464,286 lines/s) | 1.219s (82,041 lines/s) | **54.4x higher** |
| **2k High-Cardinality Bans** | Wall time / Total CPU (2,000 live IPv4 bans) | 0.083s / 20 ms | 9.775s / 12360 ms | **117.6x faster / lower** |
| **2k High-Cardinality Bans** | `nft -j` dump size / CLI `status` latency | 170.0 KiB / 20.64 ms | 31.1 KiB / 40.16 ms | **1.9x faster / lower** |
| **IPv6 `/48` Rotation Flood** | Wall time / Kernel IPv6 elements (256 `/64`s) | 0.009s / **1 elem** | 1.560s / 256 elems | **256.0x faster / lower** |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.39 MiB` stripped static-ish Rust binary, `11.49 ms` median cold start, `3.27 MiB` RSS (`3.26 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `183.05 ms` median cold start, `17.63 MiB` RSS (`15.05 MiB` PSS), `5` OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `5.22 ms`, p50 `8.7 ms`, mean `8.86 ms`, p95 `12.1 ms`, max `14.68 ms`.
- **`fail2ban`**: min `153.53 ms`, p50 `154.96 ms`, mean `167.1 ms`, p95 `156.08 ms`, max `399.59 ms`.

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.019s` (`5,151,955 lines/s`), daemon CPU `10.0 ms`, child CPU `0.0 ms`, peak RSS `3.50 MiB`.
- **`fail2ban`**: `1.201s` (`83,270 lines/s`), daemon CPU `1060.0 ms`, child CPU `0.0 ms`, peak RSS `19.42 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.016s` (`12373.0 bans/s`), daemon CPU `0.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `0.0 ms`, peak RSS `4.48 MiB`, steady RSS `4.48 MiB`.
- **`fail2ban`**: `1.358s` (`147.3 bans/s`), daemon CPU `710.0 ms`, child (`sh`/`nft`) CPU `760.0 ms`, total CPU `1470.0 ms`, peak RSS `26.33 MiB`, steady RSS `26.33 MiB`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions, amortizing Linux kernel `nf_tables` netlink commit overhead across bursts while preserving immediate single-IP flush latency.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.048s` (`1,037,292 unique IPs/s`), daemon CPU `30.0 ms`, peak RSS `9.19 MiB`.
- **`fail2ban`**: `1.322s` (`37,819 unique IPs/s`), daemon CPU `1330.0 ms`, peak RSS `72.55 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.03s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `4.96s` with **`140.0 ms` daemon CPU** and **`370.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex`, 100k lines / 10k matches)
- **`spritz test`**: median `0.022s` (`4,464,286 lines/s`, runs: `[0.0223, 0.0224, 0.0224]`).
- **`fail2ban-regex`**: median `1.219s` (`82,041 lines/s`, runs: `[1.2288, 1.2189, 1.2151]`).

### 8. High-Cardinality Ban Flood (2,000 live IPv4 bans across distinct `/24`s)
Measures kernel set insertion, `nft -j` wire/JSON overhead, and `status` latency at 2,000 concurrent bans:
- **`spritz`**: `0.083s` (`24,066.6 bans/s`), total CPU `20.0 ms`, peak RSS `4.49 MiB`, `nft -j` dump `170.0 KiB` (per-element counters: `False`), CLI `status` median `20.64 ms`.
- **`fail2ban`**: `9.775s` (`204.6 bans/s`), total CPU `12360.0 ms`, peak RSS `27.93 MiB`, `nft -j` dump `31.1 KiB` (per-element counters: `False`), CLI `status` median `40.16 ms`.

### 9. IPv6 `/48` Prefix-Rotation Flood (256 distinct `/64` prefixes inside one `/48`)
Tests kernel set cardinality resilience when an attacker rotates across 256 `/64` subnets inside a single `/48` allocation:
- **`spritz`**: `0.009s`, total CPU `0.0 ms`, peak RSS `3.46 MiB`, **`1` kernel IPv6 element(s)** (coalesced into `banned_v6_48`), `nft -j` dump `3.1 KiB`.
- **`fail2ban`**: `1.560s`, total CPU `1510.0 ms`, peak RSS `20.55 MiB`, **`256` kernel IPv6 element(s)**, `nft -j` dump `6.9 KiB`.
