#!/usr/bin/env bash
set -euo pipefail
export DOCKER_BUILDKIT=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BENCH_DIR="${ROOT_DIR}/benchmarks"
RESULTS_JSON="${BENCH_DIR}/results.json"
RESULTS_MD="${BENCH_DIR}/RESULTS.md"

SPRITZ_RUNTIME_IMAGE="spritz:latest"
SPRITZ_BENCH_IMAGE="spritz-e2e:test"
FAIL2BAN_BENCH_IMAGE="fail2ban-runtime:bench"
CROWDSEC_RUNTIME_IMAGE="crowdsec-runtime:bench"
CROWDSEC_BENCH_IMAGE="crowdsec-bench:bench"

echo "==> [1/5] Building Docker images (release spritz + Debian fail2ban + CrowdSec CE)..."
docker build --target runtime --build-arg "SPRITZ_VERSION=${SPRITZ_VERSION:-}" -t "${SPRITZ_RUNTIME_IMAGE}" "${ROOT_DIR}" >/dev/null
docker build --target e2e --build-arg "SPRITZ_VERSION=${SPRITZ_VERSION:-}" -t "${SPRITZ_BENCH_IMAGE}" "${ROOT_DIR}" >/dev/null
docker build -f "${BENCH_DIR}/Dockerfile.fail2ban" -t "${FAIL2BAN_BENCH_IMAGE}" "${BENCH_DIR}" >/dev/null
docker build --target runtime -f "${BENCH_DIR}/Dockerfile.crowdsec" -t "${CROWDSEC_RUNTIME_IMAGE}" "${BENCH_DIR}" >/dev/null
docker build --target bench -f "${BENCH_DIR}/Dockerfile.crowdsec" -t "${CROWDSEC_BENCH_IMAGE}" "${BENCH_DIR}" >/dev/null

SPRITZ_IMG_BYTES="$(docker image inspect -f '{{.Size}}' "${SPRITZ_RUNTIME_IMAGE}")"
FAIL2BAN_IMG_BYTES="$(docker image inspect -f '{{.Size}}' "${FAIL2BAN_BENCH_IMAGE}")"
CROWDSEC_IMG_BYTES="$(docker image inspect -f '{{.Size}}' "${CROWDSEC_RUNTIME_IMAGE}")"

echo "==> [2/5] Running live container benchmark suite for spritz..."
TMP_SPRITZ="$(mktemp)"
TMP_FAIL2BAN="$(mktemp)"
TMP_CROWDSEC="$(mktemp)"
trap 'rm -f "${TMP_SPRITZ}" "${TMP_FAIL2BAN}" "${TMP_CROWDSEC}"' EXIT

docker run --rm \
  --cap-add=NET_ADMIN \
  --entrypoint python3 \
  -v "${BENCH_DIR}/bench_harness.py:/bench_harness.py:ro" \
  "${SPRITZ_BENCH_IMAGE}" \
  /bench_harness.py spritz > "${TMP_SPRITZ}"

echo "==> [3/5] Running live container benchmark suite for fail2ban..."
docker run --rm \
  --cap-add=NET_ADMIN \
  --entrypoint python3 \
  -v "${BENCH_DIR}/bench_harness.py:/bench_harness.py:ro" \
  "${FAIL2BAN_BENCH_IMAGE}" \
  /bench_harness.py fail2ban > "${TMP_FAIL2BAN}"

echo "==> [4/5] Running live container benchmark suite for CrowdSec Community Edition..."
docker run --rm \
  --cap-add=NET_ADMIN \
  --entrypoint python3 \
  -v "${BENCH_DIR}/bench_harness.py:/bench_harness.py:ro" \
  "${CROWDSEC_BENCH_IMAGE}" \
  /bench_harness.py crowdsec > "${TMP_CROWDSEC}"

echo "==> [5/5] Aggregating and storing benchmark results in benchmarks/results.json and benchmarks/RESULTS.md..."
python3 - "${TMP_SPRITZ}" "${TMP_FAIL2BAN}" "${TMP_CROWDSEC}" "${RESULTS_JSON}" "${RESULTS_MD}" "${SPRITZ_IMG_BYTES}" "${FAIL2BAN_IMG_BYTES}" "${CROWDSEC_IMG_BYTES}" << 'PY'
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone

rb_path, f2b_path, cs_path, out_json, out_md, rb_img_bytes, f2b_img_bytes, cs_img_bytes = sys.argv[1:9]
rb_img_bytes = int(rb_img_bytes)
f2b_img_bytes = int(f2b_img_bytes)
cs_img_bytes = int(cs_img_bytes)

with open(rb_path) as f:
    rb = json.load(f)
with open(f2b_path) as f:
    f2b = json.load(f)
with open(cs_path) as f:
    cs = json.load(f)

rb["meta"]["runtime_image_bytes"] = rb_img_bytes
f2b["meta"]["runtime_image_bytes"] = f2b_img_bytes
cs["meta"]["runtime_image_bytes"] = cs_img_bytes

cpu_model = "unknown"
try:
    out = subprocess.check_output(["lscpu"], text=True)
    for line in out.splitlines():
        if line.startswith("Model name:"):
            cpu_model = line.split(":", 1)[1].strip()
            break
except Exception:
    pass

docker_ver = subprocess.check_output(["docker", "version", "--format", "{{.Server.Version}}"], text=True).strip()

combined = {
    "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "environment": {
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_model": cpu_model,
        "cpu_cores": int(subprocess.check_output(["nproc"], text=True).strip()),
        "docker_version": docker_ver,
        "container_base": "debian:bookworm-slim",
    },
    "spritz": rb,
    "fail2ban": f2b,
    "crowdsec": cs,
}

with open(out_json, "w") as f:
    json.dump(combined, f, indent=2)
    f.write("\n")

def fmt_mb(b: int) -> str:
    return f"{b / (1024 * 1024):.2f} MiB"

def fmt_kib_mb(kib: int) -> str:
    return f"{kib / 1024:.2f} MiB"

def fmt_kib(b: int) -> str:
    return f"{b / 1024:.1f} KiB"

def ratio_lower(a: float, b: float) -> str:
    if a <= 0 and b <= 0:
        return "tie (0)"
    if a <= 0:
        return "∞ (0)"
    r = b / a
    return f"**{r:.1f}x**" if r >= 1.05 else (f"{1/r:.1f}x slower" if r <= 0.95 else "~1.0x")

def ratio_higher(a: float, b: float) -> str:
    if b <= 0:
        return "—"
    r = a / b
    return f"**{r:.1f}x**" if r >= 1.05 else (f"{1/r:.1f}x lower" if r <= 0.95 else "~1.0x")

def vs_both_lower(a: float, b: float, c: float) -> str:
    return f"{ratio_lower(a, b)} vs f2b · {ratio_lower(a, c)} vs CS"

def vs_both_higher(a: float, b: float, c: float) -> str:
    return f"{ratio_higher(a, b)} vs f2b · {ratio_higher(a, c)} vs CS"

env = combined["environment"]
rb_s, f2b_s, cs_s = rb["startup_and_idle"], f2b["startup_and_idle"], cs["startup_and_idle"]
rb_lat, f2b_lat, cs_lat = rb["single_ip_latency"], f2b["single_ip_latency"], cs["single_ip_latency"]
rb_n, f2b_n, cs_n = rb["noise_throughput_100k"], f2b["noise_throughput_100k"], cs["noise_throughput_100k"]
rb_b, f2b_b, cs_b = rb["attack_burst_200"], f2b["attack_burst_200"], cs["attack_burst_200"]
rb_f, f2b_f, cs_f = rb["spoofed_ip_flood_50k"], f2b["spoofed_ip_flood_50k"], cs["spoofed_ip_flood_50k"]
rb_e, f2b_e, cs_e = rb["ban_expiration_100"], f2b["ban_expiration_100"], cs["ban_expiration_100"]
rb_o, f2b_o, cs_o = rb["offline_regex_100k"], f2b["offline_regex_100k"], cs["offline_regex_100k"]
rb_hc, f2b_hc, cs_hc = rb["high_cardinality_2k"], f2b["high_cardinality_2k"], cs["high_cardinality_2k"]
rb_v6, f2b_v6, cs_v6 = rb["ipv6_48_flood_256"], f2b["ipv6_48_flood_256"], cs["ipv6_48_flood_256"]

md = f"""# Benchmark Results: `spritz` vs `fail2ban` vs `CrowdSec`

Reproducible head-to-head benchmark comparing **`spritz`** (release build compiled inside Docker) against official Debian Bookworm **`fail2ban`** (`nftables` all-ports drop action + `pyinotify` backend) and official **`CrowdSec` Community Edition** (`crowdsec` + `crowdsec-firewall-bouncer-nftables`).

> Re-run anytime with `./scripts/bench-docker.sh`. Raw machine-readable metrics are stored in [`results.json`](./results.json).

## Test Environment & Fairness Controls

| Property | Value |
|---|---|
| **Date (UTC)** | `{combined['generated_at_utc']}` |
| **Host CPU** | `{env['cpu_model']}` ({env['cpu_cores']} vCPUs, `{env['arch']}`) |
| **Linux Kernel** | `{env['kernel']}` |
| **Container Runtime** | Docker `{env['docker_version']}` (`--cap-add=NET_ADMIN`, `{env['container_base']}`) |
| **`spritz`** | `{rb['meta']['tool_version']}` (`{rb['meta']['nft_version']}`) |
| **`fail2ban`** | `{f2b['meta']['tool_version']}` (`{f2b['meta']['nft_version']}`) |
| **`CrowdSec`** | `{cs['meta']['tool_version']}` (`{cs['meta']['nft_version']}`) |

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
| **Disk / Binary** | Binary vs package footprint | {fmt_mb(rb['meta']['binary_bytes'])} | {fmt_mb(f2b['meta']['installed_pkg_bytes'])} | {fmt_mb(cs['meta']['installed_pkg_bytes'])} | {vs_both_lower(rb['meta']['binary_bytes'], f2b['meta']['installed_pkg_bytes'], cs['meta']['installed_pkg_bytes'])} |
| **Container Image** | Minimal runtime Docker image | {fmt_mb(rb_img_bytes)} | {fmt_mb(f2b_img_bytes)} | {fmt_mb(cs_img_bytes)} | {vs_both_lower(rb_img_bytes, f2b_img_bytes, cs_img_bytes)} |
| **Cold Startup** | Median boot-to-ready (5 runs) | {rb_s['cold_startup_ms_median']} ms | {f2b_s['cold_startup_ms_median']} ms | {cs_s['cold_startup_ms_median']} ms | {vs_both_lower(rb_s['cold_startup_ms_median'], f2b_s['cold_startup_ms_median'], cs_s['cold_startup_ms_median'])} |
| **Idle Memory** | Steady RSS (`VmRSS`) | {fmt_kib_mb(rb_s['idle_memory']['rss_kib'])} | {fmt_kib_mb(f2b_s['idle_memory']['rss_kib'])} | {fmt_kib_mb(cs_s['idle_memory']['rss_kib'])} | {vs_both_lower(rb_s['idle_memory']['rss_kib'], f2b_s['idle_memory']['rss_kib'], cs_s['idle_memory']['rss_kib'])} |
| **Single-IP Ban Latency** | p50 detection → kernel `nft` (20 trials) | {rb_lat['p50_ms']} ms | {f2b_lat['p50_ms']} ms | {cs_lat['p50_ms']} ms | {vs_both_lower(rb_lat['p50_ms'], f2b_lat['p50_ms'], cs_lat['p50_ms'])} |
| **Single-IP Ban Latency** | p95 detection → kernel `nft` (20 trials) | {rb_lat['p95_ms']} ms | {f2b_lat['p95_ms']} ms | {cs_lat['p95_ms']} ms | {vs_both_lower(rb_lat['p95_ms'], f2b_lat['p95_ms'], cs_lat['p95_ms'])} |
| **100k Noise Ingestion** | Live throughput | {rb_n['lines_per_sec']:,.0f} lines/s | {f2b_n['lines_per_sec']:,.0f} lines/s | {cs_n['lines_per_sec']:,.0f} lines/s | {vs_both_higher(rb_n['lines_per_sec'], f2b_n['lines_per_sec'], cs_n['lines_per_sec'])} |
| **100k Noise Ingestion** | Wall time / Peak RSS | {rb_n['wall_secs']:.3f}s / {fmt_kib_mb(rb_n['memory']['hwm_kib'])} | {f2b_n['wall_secs']:.3f}s / {fmt_kib_mb(f2b_n['memory']['hwm_kib'])} | {cs_n['wall_secs']:.3f}s / {fmt_kib_mb(cs_n['memory']['hwm_kib'])} | {vs_both_lower(rb_n['wall_secs'], f2b_n['wall_secs'], cs_n['wall_secs'])} |
| **200-Ban Attack Burst** | Wall time (200 bans + 5k scanners + 10k noise) | {rb_b['wall_secs']:.3f}s ({rb_b['bans_per_sec']:.1f}/s) | {f2b_b['wall_secs']:.3f}s ({f2b_b['bans_per_sec']:.1f}/s) | {cs_b['wall_secs']:.3f}s ({cs_b['bans_per_sec']:.1f}/s) | {vs_both_lower(rb_b['wall_secs'], f2b_b['wall_secs'], cs_b['wall_secs'])} |
| **200-Ban Attack Burst** | Total CPU (daemons + `nft` children) | {rb_b['cpu']['total_cpu_ms']:.0f} ms | {f2b_b['cpu']['total_cpu_ms']:.0f} ms | {cs_b['cpu']['total_cpu_ms']:.0f} ms | {vs_both_lower(rb_b['cpu']['total_cpu_ms'], f2b_b['cpu']['total_cpu_ms'], cs_b['cpu']['total_cpu_ms'])} |
| **200-Ban Attack Burst** | Peak RSS (`VmHWM`) | {fmt_kib_mb(rb_b['memory']['hwm_kib'])} | {fmt_kib_mb(f2b_b['memory']['hwm_kib'])} | {fmt_kib_mb(cs_b['memory']['hwm_kib'])} | {vs_both_lower(rb_b['memory']['hwm_kib'], f2b_b['memory']['hwm_kib'], cs_b['memory']['hwm_kib'])} |
| **CLI Status (201 bans)** | Median `status` query latency (10 runs) | {rb_b['cli_status_ms_median']} ms | {f2b_b['cli_status_ms_median']} ms | {cs_b['cli_status_ms_median']} ms | {vs_both_lower(rb_b['cli_status_ms_median'], f2b_b['cli_status_ms_median'], cs_b['cli_status_ms_median'])} |
| **50k Spoofed-IP Flood** | Wall time (50k unique IPs × 1 failure) | {rb_f['wall_secs']:.3f}s ({rb_f['ips_per_sec']:,.0f}/s) | {f2b_f['wall_secs']:.3f}s ({f2b_f['ips_per_sec']:,.0f}/s) | {cs_f['wall_secs']:.3f}s ({cs_f['ips_per_sec']:,.0f}/s) | {vs_both_lower(rb_f['wall_secs'], f2b_f['wall_secs'], cs_f['wall_secs'])} |
| **50k Spoofed-IP Flood** | Peak RSS (`VmHWM`) | {fmt_kib_mb(rb_f['memory']['hwm_kib'])} | {fmt_kib_mb(f2b_f['memory']['hwm_kib'])} | {fmt_kib_mb(cs_f['memory']['hwm_kib'])} | {vs_both_lower(rb_f['memory']['hwm_kib'], f2b_f['memory']['hwm_kib'], cs_f['memory']['hwm_kib'])} |
| **100-Ban Expiration (5s TTL)** | Userspace + child CPU during expiration | {rb_e['expiration_cpu']['total_cpu_ms']:.1f} ms | {f2b_e['expiration_cpu']['total_cpu_ms']:.1f} ms | {cs_e['expiration_cpu']['total_cpu_ms']:.1f} ms | {vs_both_lower(rb_e['expiration_cpu']['total_cpu_ms'], f2b_e['expiration_cpu']['total_cpu_ms'], cs_e['expiration_cpu']['total_cpu_ms'])} |
| **Offline Regex (100k lines)** | `spritz test` vs `fail2ban-regex` vs `crowdsec -dsn` | {rb_o['median_secs']:.3f}s ({rb_o['lines_per_sec']:,.0f}/s) | {f2b_o['median_secs']:.3f}s ({f2b_o['lines_per_sec']:,.0f}/s) | {cs_o['median_secs']:.3f}s ({cs_o['lines_per_sec']:,.0f}/s) | {vs_both_higher(rb_o['lines_per_sec'], f2b_o['lines_per_sec'], cs_o['lines_per_sec'])} |
| **2k High-Cardinality Bans** | Wall time / Total CPU (2,000 live IPv4 bans) | {rb_hc['wall_secs']:.3f}s / {rb_hc['cpu']['total_cpu_ms']:.0f} ms | {f2b_hc['wall_secs']:.3f}s / {f2b_hc['cpu']['total_cpu_ms']:.0f} ms | {cs_hc['wall_secs']:.3f}s / {cs_hc['cpu']['total_cpu_ms']:.0f} ms | {vs_both_lower(rb_hc['wall_secs'], f2b_hc['wall_secs'], cs_hc['wall_secs'])} |
| **2k High-Cardinality Bans** | `nft -j` dump size / CLI `status` latency | {fmt_kib(rb_hc['nft_json_bytes'])} / {rb_hc['cli_status_ms_median']} ms | {fmt_kib(f2b_hc['nft_json_bytes'])} / {f2b_hc['cli_status_ms_median']} ms | {fmt_kib(cs_hc['nft_json_bytes'])} / {cs_hc['cli_status_ms_median']} ms | {vs_both_lower(rb_hc['cli_status_ms_median'], f2b_hc['cli_status_ms_median'], cs_hc['cli_status_ms_median'])} |
| **IPv6 `/48` Rotation Flood** | Wall time / Kernel IPv6 elements (256 `/64`s) | {rb_v6['wall_secs']:.3f}s / **{rb_v6['kernel_v6_elements']} elem** | {f2b_v6['wall_secs']:.3f}s / {f2b_v6['kernel_v6_elements']} elems | {cs_v6['wall_secs']:.3f}s / {cs_v6['kernel_v6_elements']} elems | {vs_both_lower(rb_v6['kernel_v6_elements'], f2b_v6['kernel_v6_elements'], cs_v6['kernel_v6_elements'])} |

---

## Detailed Breakdown

### 1. Startup & Idle Footprint
- **`spritz`**: `{fmt_mb(rb['meta']['binary_bytes'])}` stripped static musl Rust binary, `{rb_s['cold_startup_ms_median']} ms` median cold start, `{fmt_kib_mb(rb_s['idle_memory']['rss_kib'])}` RSS (`{fmt_kib_mb(rb_s['idle_memory']['pss_kib'])}` PSS), `{rb_s['idle_memory']['threads']}` OS threads.
- **`fail2ban`**: `{fmt_mb(f2b['meta']['installed_pkg_bytes'])}` installed package footprint (fail2ban + Python 3.11 + pyinotify), `{f2b_s['cold_startup_ms_median']} ms` median cold start, `{fmt_kib_mb(f2b_s['idle_memory']['rss_kib'])}` RSS (`{fmt_kib_mb(f2b_s['idle_memory']['pss_kib'])}` PSS), `{f2b_s['idle_memory']['threads']}` OS threads.
- **`CrowdSec`**: `{fmt_mb(cs['meta']['installed_pkg_bytes'])}` installed package footprint (`crowdsec` + `crowdsec-firewall-bouncer-nftables`), `{cs_s['cold_startup_ms_median']} ms` median cold start (engine + LAPI + bouncer), `{fmt_kib_mb(cs_s['idle_memory']['rss_kib'])}` combined RSS (`{fmt_kib_mb(cs_s['idle_memory']['pss_kib'])}` PSS), `{cs_s['idle_memory']['threads']}` combined OS threads.

### 2. Single-IP Detection-to-Kernel-Ban Latency (20 live trials)
Time from writing 3 matching auth-failure log lines until the attacker IP is actively enforced inside the Linux kernel `nftables` set:
- **`spritz`**: min `{rb_lat['min_ms']} ms`, p50 `{rb_lat['p50_ms']} ms`, mean `{rb_lat['mean_ms']} ms`, p95 `{rb_lat['p95_ms']} ms`, max `{rb_lat['max_ms']} ms`.
- **`fail2ban`**: min `{f2b_lat['min_ms']} ms`, p50 `{f2b_lat['p50_ms']} ms`, mean `{f2b_lat['mean_ms']} ms`, p95 `{f2b_lat['p95_ms']} ms`, max `{f2b_lat['max_ms']} ms`.
- **`CrowdSec`**: min `{cs_lat['min_ms']} ms`, p50 `{cs_lat['p50_ms']} ms`, mean `{cs_lat['mean_ms']} ms`, p95 `{cs_lat['p95_ms']} ms`, max `{cs_lat['max_ms']} ms` (`update_frequency: 500ms`).

### 3. High-Volume Noise Log Ingestion (100,000 non-matching lines + 1 sentinel ban)
- **`spritz`**: `{rb_n['wall_secs']:.3f}s` (`{rb_n['lines_per_sec']:,.0f} lines/s`), daemon CPU `{rb_n['cpu']['self_cpu_ms']:.1f} ms`, child CPU `{rb_n['cpu']['child_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(rb_n['memory']['hwm_kib'])}`.
- **`fail2ban`**: `{f2b_n['wall_secs']:.3f}s` (`{f2b_n['lines_per_sec']:,.0f} lines/s`), daemon CPU `{f2b_n['cpu']['self_cpu_ms']:.1f} ms`, child CPU `{f2b_n['cpu']['child_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(f2b_n['memory']['hwm_kib'])}`.
- **`CrowdSec`**: `{cs_n['wall_secs']:.3f}s` (`{cs_n['lines_per_sec']:,.0f} lines/s`), combined daemon CPU `{cs_n['cpu']['self_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(cs_n['memory']['hwm_kib'])}`.

### 4. Distributed Attack Burst (200 real `nftables` bans + 5,000 scanners + 10,000 noise lines)
- **`spritz`**: `{rb_b['wall_secs']:.3f}s` (`{rb_b['bans_per_sec']:.1f} bans/s`), daemon CPU `{rb_b['cpu']['self_cpu_ms']:.1f} ms`, child (`nft`) CPU `{rb_b['cpu']['child_cpu_ms']:.1f} ms`, total CPU `{rb_b['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(rb_b['memory']['hwm_kib'])}`, CLI `status` median `{rb_b['cli_status_ms_median']} ms`.
- **`fail2ban`**: `{f2b_b['wall_secs']:.3f}s` (`{f2b_b['bans_per_sec']:.1f} bans/s`), daemon CPU `{f2b_b['cpu']['self_cpu_ms']:.1f} ms`, child (`sh`/`nft`) CPU `{f2b_b['cpu']['child_cpu_ms']:.1f} ms`, total CPU `{f2b_b['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(f2b_b['memory']['hwm_kib'])}`, CLI `status` median `{f2b_b['cli_status_ms_median']} ms`.
- **`CrowdSec`**: `{cs_b['wall_secs']:.3f}s` (`{cs_b['bans_per_sec']:.1f} bans/s`), combined CPU `{cs_b['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(cs_b['memory']['hwm_kib'])}`, CLI `cscli decisions list -l 0` median `{cs_b['cli_status_ms_median']} ms`.
- *Note*: `spritz` drains queued events and coalesces concurrent bans into atomic batched `nft -f -` transactions; `CrowdSec` streams alerts to LAPI/SQLite and its bouncer syncs decisions via netlink on `update_frequency`.

### 5. High-Cardinality Spoofed-IP Flood (50,000 unique IPs × 1 failure + 1 sentinel ban)
Tests memory bounding and tracking overhead under distributed botnet credential stuffing where IPs do not reach `max_retries`:
- **`spritz`**: `{rb_f['wall_secs']:.3f}s` (`{rb_f['ips_per_sec']:,.0f} unique IPs/s`), daemon CPU `{rb_f['cpu']['self_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(rb_f['memory']['hwm_kib'])}`.
- **`fail2ban`**: `{f2b_f['wall_secs']:.3f}s` (`{f2b_f['ips_per_sec']:,.0f} unique IPs/s`), daemon CPU `{f2b_f['cpu']['self_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(f2b_f['memory']['hwm_kib'])}`.
- **`CrowdSec`**: `{cs_f['wall_secs']:.3f}s` (`{cs_f['ips_per_sec']:,.0f} unique IPs/s`), combined CPU `{cs_f['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(cs_f['memory']['hwm_kib'])}`.

### 6. Ban Expiration Overhead (100 active bans × 5s TTL)
Directly tests `spritz`'s core thesis — offloading ban expiration to the Linux kernel via `nftables` timeout sets:
- **`spritz`**: drained in `{rb_e['drain_wall_secs']:.2f}s` with **`{rb_e['expiration_cpu']['self_cpu_ms']:.1f} ms` daemon CPU** and **`{rb_e['expiration_cpu']['child_cpu_ms']:.1f} ms` child (`nft`) CPU** (zero userspace wakeups, zero `nft delete element` subprocesses).
- **`fail2ban`**: drained in `{f2b_e['drain_wall_secs']:.2f}s` with **`{f2b_e['expiration_cpu']['self_cpu_ms']:.1f} ms` daemon CPU** and **`{f2b_e['expiration_cpu']['child_cpu_ms']:.1f} ms` child (`sh`/`nft`) CPU** (100 userspace unban timer wakeups + 100 `nft delete element` subprocesses + SQLite updates).
- **`CrowdSec`**: drained in `{cs_e['drain_wall_secs']:.2f}s` with **`{cs_e['expiration_cpu']['total_cpu_ms']:.1f} ms` combined CPU** (`crowdsec-firewall-bouncer` also uses kernel `nftables` `flags timeout` sets, with residual CPU from LAPI polling and SQLite decision expiration).

### 7. Offline Regex Engine (`spritz test` vs `fail2ban-regex` vs `crowdsec -dsn`, 100k lines / 10k matches)
- **`spritz test`**: median `{rb_o['median_secs']:.3f}s` (`{rb_o['lines_per_sec']:,.0f} lines/s`, runs: `{rb_o['runs_secs']}`).
- **`fail2ban-regex`**: median `{f2b_o['median_secs']:.3f}s` (`{f2b_o['lines_per_sec']:,.0f} lines/s`, runs: `{f2b_o['runs_secs']}`).
- **`crowdsec -dsn`**: median `{cs_o['median_secs']:.3f}s` (`{cs_o['lines_per_sec']:,.0f} lines/s`, runs: `{cs_o['runs_secs']}`).

### 8. High-Cardinality Ban Flood (2,000 live IPv4 bans across distinct `/24`s)
Measures kernel set insertion, `nft -j` wire/JSON overhead, and `status` latency at 2,000 concurrent bans:
- **`spritz`**: `{rb_hc['wall_secs']:.3f}s` (`{rb_hc['bans_per_sec']:,.1f} bans/s`), total CPU `{rb_hc['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(rb_hc['memory']['hwm_kib'])}`, `nft -j` dump `{fmt_kib(rb_hc['nft_json_bytes'])}` (per-element counters: `{rb_hc['nft_has_elem_counters']}`), CLI `status` median `{rb_hc['cli_status_ms_median']} ms`.
- **`fail2ban`**: `{f2b_hc['wall_secs']:.3f}s` (`{f2b_hc['bans_per_sec']:,.1f} bans/s`), total CPU `{f2b_hc['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(f2b_hc['memory']['hwm_kib'])}`, `nft -j` dump `{fmt_kib(f2b_hc['nft_json_bytes'])}` (per-element counters: `{f2b_hc['nft_has_elem_counters']}`), CLI `status` median `{f2b_hc['cli_status_ms_median']} ms`.
- **`CrowdSec`**: `{cs_hc['wall_secs']:.3f}s` (`{cs_hc['bans_per_sec']:,.1f} bans/s`), combined CPU `{cs_hc['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(cs_hc['memory']['hwm_kib'])}`, `nft -j` dump `{fmt_kib(cs_hc['nft_json_bytes'])}` (per-element counters: `{cs_hc['nft_has_elem_counters']}`), CLI `cscli decisions list -l 0` median `{cs_hc['cli_status_ms_median']} ms`.

### 9. IPv6 `/48` Prefix-Rotation Flood (256 distinct `/64` prefixes inside one `/48`)
Tests kernel set cardinality resilience when an attacker rotates across 256 `/64` subnets inside a single `/48` allocation:
- **`spritz`**: `{rb_v6['wall_secs']:.3f}s`, total CPU `{rb_v6['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(rb_v6['memory']['hwm_kib'])}`, **`{rb_v6['kernel_v6_elements']}` kernel IPv6 element(s)** (coalesced into `banned_v6_48`), `nft -j` dump `{fmt_kib(rb_v6['nft_json_bytes'])}`.
- **`fail2ban`**: `{f2b_v6['wall_secs']:.3f}s`, total CPU `{f2b_v6['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(f2b_v6['memory']['hwm_kib'])}`, **`{f2b_v6['kernel_v6_elements']}` kernel IPv6 element(s)**, `nft -j` dump `{fmt_kib(f2b_v6['nft_json_bytes'])}`.
- **`CrowdSec`**: `{cs_v6['wall_secs']:.3f}s`, combined CPU `{cs_v6['cpu']['total_cpu_ms']:.1f} ms`, peak RSS `{fmt_kib_mb(cs_v6['memory']['hwm_kib'])}`, **`{cs_v6['kernel_v6_elements']}` kernel IPv6 element(s)**, `nft -j` dump `{fmt_kib(cs_v6['nft_json_bytes'])}`.
"""

with open(out_md, "w") as f:
    f.write(md)

print(md)
PY

echo "==> Stored benchmark results in:"
echo "    - ${RESULTS_JSON}"
echo "    - ${RESULTS_MD}"
