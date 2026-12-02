# Benchmark Results: `spritz` vs `fail2ban` vs `CrowdSec`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend) and official **`CrowdSec` Community Edition** (`crowdsec` + `crowdsec-firewall-bouncer-nftables`).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `2026-12-02T04:38:30Z` |
| **Host CPU** | `11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz` (8 vCPUs, `x86_64`) |
| **Linux Kernel** | `6.17.0-40-generic` |
| **Container Runtime** | Docker `29.6.1` (`--cap-add=NET_ADMIN`, `debian:bookworm-slim`) |
| **`spritz`** | `spritz 2.0.0` (`nftables v1.0.6 (Lester Gooch #5)`) |
| **`fail2ban`** | `Fail2Ban v1.0.2 (Python 3.11.2)` (`nftables v1.0.6 (Lester Gooch #5)`) |
| **`CrowdSec`** | `CrowdSec v1.8.2 + firewall-bouncer v0.0.38` (`nftables v1.0.6 (Lester Gooch #5)`) |

**Apples-to-apples controls**:
- All three run in identical isolated `debian:bookworm-slim` containers with the exact same `nftables` (`1.0.6`) userspace and host Linux kernel.
- Minimal runtime image sizes exclude the benchmark harness (`python3` is layered only in the harness stage for `spritz` and `CrowdSec`).
- All three use **inotify** file watching (not polling) and enforce **all-port `nftables` `drop`** rules (`table inet spritz`, `table inet f2b-table`, and `table ip crowdsec` + `table ip6 crowdsec6`).
- All three use the **exact same single SSH `Failed password` regex** (`usedns = no` and single-pattern custom filter for `fail2ban`; minimal single-parser/single-scenario config with CAPI disabled, `use_wal: true`, and no GeoIP/rDNS enrichment for `CrowdSec` so neither is penalized by unused default rules or external network lookups).
- `CrowdSec` firewall bouncer `update_frequency` is tuned down 20x from its `10s` default to **`500ms`** so LAPI polling does not add ~5s to every trial while keeping polling CPU minimal.
- `CrowdSec` memory and CPU metrics sum **both** required runtime daemons (`crowdsec` engine/LAPI + `crowdsec-firewall-bouncer`), and `cscli decisions list -l 0` removes the default 100-row truncation limit to match `spritz status` and `fail2ban-client status sshd`.
- All three are warmed up with 1 initial ban before timed bursts so lazy table/set initialization is excluded from steady-state timings.

---

## Summary Comparison

| Benchmark | Metric | `spritz` | `fail2ban` | `CrowdSec` | `spritz` Advantage |
|---|---|---:|---:|---:|---|
| **Disk / Binary** | Binary vs package footprint | 3.39 MiB | 22.84 MiB | 345.35 MiB | **6.7x** vs f2b · **101.9x** vs CS |
| **Container Image** | Minimal runtime Docker image | 14.07 MiB | 118.81 MiB | 499.37 MiB | **8.4x** vs f2b · **35.5x** vs CS |
| **Cold Startup** | Median boot-to-ready (5 runs) | 14.56 ms | 229.49 ms | 1309.32 ms | **15.8x** vs f2b · **89.9x** vs CS |
| **Idle Memory** | Steady RSS (`VmRSS`) | 3.22 MiB | 17.64 MiB | 180.42 MiB | **5.5x** vs f2b · **56.0x** vs CS |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | 10.22 ms | 154.16 ms | 949.64 ms | **15.1x** vs f2b · **92.9x** vs CS |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | 14.0 ms | 156.39 ms | 952.19 ms | **11.2x** vs f2b · **68.0x** vs CS |
| **100k Noise Ingestion** | Live throughput | 3,668,822 lines/s | 39,639 lines/s | 20,906 lines/s | **92.6x** vs f2b · **175.5x** vs CS |
| **100k Noise Ingestion** | Wall time / Peak RSS | 0.027s / 3.52 MiB | 2.523s / 19.27 MiB | 4.783s / 160.50 MiB | **92.4x** vs f2b · **175.2x** vs CS |
| **200-Ban Attack Burst** | Wall time (200 bans + 5k scanners + 10k noise) | 0.025s (8164.1/s) | 2.084s (95.9/s) | 1.798s (111.2/s) | **85.1x** vs f2b · **73.4x** vs CS |
| **200-Ban Attack Burst** | Total CPU (daemons + `nft` children) | 10 ms | 1980 ms | 2070 ms | **198.0x** vs f2b · **207.0x** vs CS |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | 4.44 MiB | 25.51 MiB | 267.45 MiB | **5.7x** vs f2b · **60.2x** vs CS |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | 5.48 ms | 66.56 ms | 167.06 ms | **12.1x** vs f2b · **30.5x** vs CS |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | 0.080s (621,985/s) | 3.828s (13,063/s) | 6.721s (7,439/s) | **47.6x** vs f2b · **83.6x** vs CS |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | 9.44 MiB | 69.18 MiB | 1036.21 MiB | **7.3x** vs f2b · **109.8x** vs CS |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | 0.0 ms | 430.0 ms | 30.0 ms | ∞ (0) vs f2b · ∞ (0) vs CS |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` vs `crowdsec -dsn` | 0.037s (2,695,418/s) | 2.526s (39,587/s) | 6.133s (16,306/s) | **68.1x** vs f2b · **165.3x** vs CS |
| **2k High-Cardinality Bans** | Wall time / Total CPU (2,000 live IPv4 bans) | 0.096s / 30 ms | 9.906s / 12080 ms | 1.820s / 2880 ms | **103.5x** vs f2b · **19.0x** vs CS |
| **2k High-Cardinality Bans** | `nft -j` dump size / CLI `status` latency | 170.0 KiB / 29.49 ms | 31.1 KiB / 67.27 ms | 132.6 KiB / 536.43 ms | **2.3x** vs f2b · **18.2x** vs CS |
| **IPv6 `/48` Rotation Flood** | Wall time / Kernel IPv6 elements (256 `/64`s) | 0.010s / **1 elem** | 1.660s / 256 elems | 0.804s / 256 elems | **256.0x** vs f2b · **256.0x** vs CS |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `3.39 MiB` stripped static musl Rust binary, `14.56 ms` median cold start, `3.22 MiB` RSS (`3.21 MiB` PSS), `4` OS threads.
- **`fail2ban`**: `22.84 MiB` installed package footprint (fail2ban + Python 3.11 + pyinotify), `229.49 ms` median cold start, `17.64 MiB` RSS (`14.66 MiB` PSS), `5` OS threads.
- **`CrowdSec`**: `345.35 MiB` installed package footprint (`crowdsec` + `crowdsec-firewall-bouncer-nftables`), `1309.32 ms` median cold start (engine + LAPI + bouncer), `180.42 MiB` combined RSS (`180.41 MiB` PSS), `23` combined OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `4.8 ms`, p50 `10.22 ms`, mean `10.11 ms`, p95 `14.0 ms`, max `14.95 ms`.
- **`fail2ban`**: min `151.83 ms`, p50 `154.16 ms`, mean `166.57 ms`, p95 `156.39 ms`, max `405.16 ms`.
- **`CrowdSec`**: min `794.66 ms`, p50 `949.64 ms`, mean `942.14 ms`, p95 `952.19 ms`, max `952.57 ms` (`update_frequency: 500ms`).

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `0.027s` (`3,668,822 lines/s`), daemon CPU `10.0 ms`, child CPU `0.0 ms`, peak RSS `3.52 MiB`.
- **`fail2ban`**: `2.523s` (`39,639 lines/s`), daemon CPU `2310.0 ms`, child CPU `10.0 ms`, peak RSS `19.27 MiB`.
- **`CrowdSec`**: `4.783s` (`20,906 lines/s`), combined daemon CPU `6450.0 ms`, peak RSS `160.50 MiB`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `0.025s` (`8164.1 bans/s`), daemon CPU `10.0 ms`, child (`nft`) CPU `0.0 ms`, total CPU `10.0 ms`, peak RSS `4.44 MiB`, CLI `status` median `5.48 ms`.
- **`fail2ban`**: `2.084s` (`95.9 bans/s`), daemon CPU `1160.0 ms`, child (`sh`/`nft`) CPU `820.0 ms`, total CPU `1980.0 ms`, peak RSS `25.51 MiB`, CLI `status` median `66.56 ms`.
- **`CrowdSec`**: `1.798s` (`111.2 bans/s`), combined CPU `2070.0 ms`, peak RSS `267.45 MiB`, CLI `cscli decisions list -l 0` median `167.06 ms`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions; `CrowdSec` streams alerts to LAPI/SQLite and its bouncer syncs decisions via netlink on `update_frequency`.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `0.080s` (`621,985 unique IPs/s`), daemon CPU `70.0 ms`, peak RSS `9.44 MiB`.
- **`fail2ban`**: `3.828s` (`13,063 unique IPs/s`), daemon CPU `3540.0 ms`, peak RSS `69.18 MiB`.
- **`CrowdSec`**: `6.721s` (`7,439 unique IPs/s`), combined CPU `11220.0 ms`, peak RSS `1036.21 MiB`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `5.04s` with **`0.0 ms` daemon CPU** and **`0.0 ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `5.08s` with **`130.0 ms` daemon CPU** and **`300.0 ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).
- **`CrowdSec`**: drained in `4.03s` with **`30.0 ms` combined CPU** (`crowdsec-firewall-bouncer` also uses kernel `nftables` `flags timeout` sets, with residual CPU from LAPI polling and SQLite decision expiration).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex` vs `crowdsec -dsn`, 100k lines / 10k matches)
- **`spritz test`**: median `0.037s` (`2,695,418 lines/s`, runs: `[0.0376, 0.0353, 0.0371]`).
- **`fail2ban-regex`**: median `2.526s` (`39,587 lines/s`, runs: `[2.4141, 2.559, 2.5261]`).
- **`crowdsec -dsn`**: median `6.133s` (`16,306 lines/s`, runs: `[6.1327, 6.2684, 5.544]`).

### 8. High-Cardinality Ban Flood (2,000 live IPv4 bans across distinct `/24`s)
Measures kernel set insertion, `nft -j` wire/JSON overhead, and `status` latency at 2,000 concurrent bans:
- **`spritz`**: `0.096s` (`20,889.5 bans/s`), total CPU `30.0 ms`, peak RSS `4.47 MiB`, `nft -j` dump `170.0 KiB` (per-element counters: `False`), CLI `status` median `29.49 ms`.
- **`fail2ban`**: `9.906s` (`201.9 bans/s`), total CPU `12080.0 ms`, peak RSS `24.85 MiB`, `nft -j` dump `31.1 KiB` (per-element counters: `False`), CLI `status` median `67.27 ms`.
- **`CrowdSec`**: `1.820s` (`1,098.7 bans/s`), combined CPU `2880.0 ms`, peak RSS `233.13 MiB`, `nft -j` dump `132.6 KiB` (per-element counters: `False`), CLI `cscli decisions list -l 0` median `536.43 ms`.

### 9. IPv6 `/48` Prefix-Rotation Flood (256 distinct `/64` prefixes inside one `/48`)
Tests kernel set cardinality resilience when an attacker rotates across 256 `/64` subnets inside a single `/48` allocation:
- **`spritz`**: `0.010s`, total CPU `0.0 ms`, peak RSS `3.55 MiB`, **`1` kernel IPv6 element(s)** (coalesced into `banned_v6_48`), `nft -j` dump `3.1 KiB`.
- **`fail2ban`**: `1.660s`, total CPU `1560.0 ms`, peak RSS `20.38 MiB`, **`256` kernel IPv6 element(s)**, `nft -j` dump `6.9 KiB`.
- **`CrowdSec`**: `0.804s`, combined CPU `260.0 ms`, peak RSS `200.78 MiB`, **`256` kernel IPv6 element(s)**, `nft -j` dump `22.1 KiB`.
