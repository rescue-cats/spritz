<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.svg" />
    <img src="assets/logo.svg" alt="spritz logo" width="140" />
  </picture>
</p>

<h1 align="center">spritz</h1>

<p align="center">
  <a href="https://github.com/rescue-cats/spritz/actions/workflows/ci.yml"><img src="https://github.com/rescue-cats/spritz/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/rescue-cats/spritz/actions/workflows/release.yml"><img src="https://github.com/rescue-cats/spritz/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
  <a href="https://github.com/rescue-cats/spritz/releases"><img src="https://img.shields.io/github/v/release/rescue-cats/spritz" alt="Release Version" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
</p>

<p align="center">
  Lightweight Fail2Ban replacement in Rust that offloads ban expiration to Linux <code>nftables</code> timeout sets — zero database, zero timers, lockout-proof.
</p>

```text
$ sudo spritz status
Table: inet spritz
Ignored CIDRs: 6 IPv4, 3 IPv6
Total dropped: 965 IPv4 pkts (66884 B), 63 IPv6 pkts (4536 B)
Active bans: 3
IP / PREFIX                            REASON           EXPIRES      TIMEOUT
198.51.100.77                          sshd             57m38s       1h0m0s
2001:db8:cafe:1234::/64                sshd             23h41m12s    1d
203.0.113.42                           nginx-botsearch  29d23h1m4s   30d
```

## Why `spritz`?

- **Kernel-owned bans**: Active bans live directly in `nftables` O(1) memory-optimized timeout sets (`banned_v4` `/32`, `banned_v4_24` `/24`, `banned_v6` `/64`, `banned_v6_48` `/48`) with zero per-element counter overhead and monotonic `prerouting` rule drop counters. Expiration happens inside the Linux kernel at **0 ms userspace CPU** — no SQLite, no unban timers, no `tokio`, no C FFI.
- **Flood-resilient kernel sets**: Four-layer defense against kernel slab exhaustion — `policy memory;` with zero per-element counters, automatic IPv6 `/64` -> `/48` prefix coalescing (and opt-in IPv4 `/24`) with strict ignore-overlap refusal, high-watermark pressure shedding (comment drop + first-strike TTL scaling while preserving repeat-offender escalations), and fail-closed soonest-to-expire eviction at `max_active_bans`.
- **Lockout-proof by default**: Hooks `prerouting` at `raw` priority (`-300`) to drop traffic before `conntrack` (immediately severing established TCP sessions and protecting Docker/Podman/LXC containers), while enforcing loopback, link-local (`169.254.0.0/16`, `fe80::/10`), `ignore_self` host interface IPs, `ignore_ips`, and `ignore_interfaces` in both userspace and kernel `return` rules.
- **Resilient & stateless**: Active bans survive daemon restarts, package upgrades, and `SIGHUP` reloads without interruption; external `nft flush ruleset` is auto-recovered; opt-in zero-DB progressive ban escalation (`ban_time_multiplier`) scales repeat offenders automatically.
- **Fast, safe log ingestion & curated jails**: Tails files (rotation & `copytruncate`) and `systemd-journald` (including Docker/Podman `journald_matches` container selectors) with bounded buffers, non-blocking regular-file checks, linear-time ReDoS-safe regexes, 16 CI-audited drop-in jail profiles (`spritz init`, `spritz jail list|enable|disable`), and optional `jails_dir` drop-ins ([`spritz.toml.example`](spritz.toml.example) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)).
- **Privilege-separated feeds, webhooks & fleet telemetry (`[feeds]` + optional `spritz-cloud`)**: Load public or Ed25519-signed CIDR blocklists (`mode = "block"`) into dedicated kernel `feed_v4` / `feed_v6` interval sets and dynamic CDN/edge allowlists (`mode = "allow"`) into `ignore_v4` / `ignore_v6` with hard prefix floors, staleness expiry, and live inotify reload — while keeping `spritz` core 100% network-free and running HTTPS feed syncing (`bearer_token_file` + `RedirectAuthHeaders::Never`), Slack/Discord/`ntfy`/JSON ban webhooks, batched HTTPS `[upstream]` signal sharing (over local `AF_UNIX` `signal_socket` IPC with `Idempotency-Key`, `Retry-After`, and optional `gzip`), and zero-port JSON/Prometheus observability (`spritz-cloud status`) inside the optional zero-capability `spritz-cloud` companion ([`cloud.toml.example`](cloud.toml.example) · [`docs/PROTOCOL.md`](docs/PROTOCOL.md)).

## Benchmarks (`spritz` vs `fail2ban` vs `CrowdSec`)

Head-to-head Docker benchmarks against Debian Bookworm `fail2ban` (`pyinotify` + `nftables` all-ports drop) and `CrowdSec` Community Edition (`crowdsec` + `crowdsec-firewall-bouncer-nftables`, CAPI disabled, `update_frequency: 500ms`) with apples-to-apples single-pattern SSH rules. Full methodology and raw data: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) · [`benchmarks/SECURITY_COMPARISON.md`](benchmarks/SECURITY_COMPARISON.md).

| Workload | `spritz` | `fail2ban` | `CrowdSec` | `spritz` Advantage |
|---|---:|---:|---:|---|
| Binary / package footprint | 3.39 MiB | 22.84 MiB | 345.35 MiB | **6.7x** vs f2b · **101.9x** vs CS |
| Minimal runtime Docker image | 14.07 MiB | 118.81 MiB | 499.37 MiB | **8.4x** vs f2b · **35.5x** vs CS |
| Cold startup (median) | 14.56 ms | 229.49 ms | 1,309.32 ms | **15.8x** vs f2b · **89.9x** vs CS |
| Idle RAM (`VmRSS`) | 3.22 MiB | 17.64 MiB | 180.42 MiB | **5.5x** vs f2b · **56.0x** vs CS |
| Single-IP ban latency (p50) | 10.22 ms | 154.16 ms | 949.64 ms | **15.1x** vs f2b · **92.9x** vs CS |
| 100k noise log ingestion | 3.67M lines/s | 39.6k lines/s | 20.9k lines/s | **92.6x** vs f2b · **175.5x** vs CS |
| 200-ban attack burst (wall / CPU) | 0.025s / 10 ms | 2.084s / 1,980 ms | 1.798s / 2,070 ms | **85.1x** vs f2b · **73.4x** vs CS |
| 50k spoofed-IP flood (wall / peak RSS) | 0.080s / 9.44 MiB | 3.828s / 69.18 MiB | 6.721s / 1,036.21 MiB | **7.3x** less RAM vs f2b · **109.8x** vs CS |
| 100-ban expiration (5s TTL) CPU | 0.0 ms (kernel TTL) | 430.0 ms | 30.0 ms | **Zero userspace CPU** |
| Offline regex (100k lines, 10k matches) | 0.037s (2.70M/s) | 2.526s (39.6k/s) | 6.133s (16.3k/s) | **68.1x** vs f2b · **165.3x** vs CS |
| 2k high-cardinality bans (wall / CPU) | 0.096s / 30 ms | 9.906s / 12,080 ms | 1.820s / 2,880 ms | **103.5x** vs f2b · **19.0x** vs CS |
| IPv6 `/48` rotation flood (256 `/64`s) | 0.010s / **1 elem** | 1.660s / 256 elems | 0.804s / 256 elems | **256x fewer kernel elems** |
| Live 18-vector exploit suite | **18/18 protected** | **7/17 applicable** | **9/18 protected** | f2b: 7 vuln / 3 partial / 1 N/A · CS: 7 vuln / 2 partial |

## Quick Start

### Debian / Ubuntu (APT)

Install from the GPG-signed APT repository (`amd64` & `arm64`), or download a `.deb` directly from [Releases](https://github.com/rescue-cats/spritz/releases):

```bash
curl -fsSL https://rescue-cats.github.io/spritz/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/spritz.gpg
echo "deb [signed-by=/usr/share/keyrings/spritz.gpg] https://rescue-cats.github.io/spritz stable main" \
  | sudo tee /etc/apt/sources.list.d/spritz.list
sudo apt-get update && sudo apt-get install -y spritz
# Optional zero-capability HTTPS feed sync, webhook & upstream companion:
# sudo apt-get install -y spritz-cloud
sudo systemctl enable --now spritz
```

### RHEL / Fedora / AlmaLinux / Rocky (DNF / RPM)

Install from the GPG-signed RPM repository (`x86_64` & `aarch64`), or download `.rpm` packages directly from [Releases](https://github.com/rescue-cats/spritz/releases):

```bash
sudo curl -fsSL https://rescue-cats.github.io/spritz/rpm/spritz.repo -o /etc/yum.repos.d/spritz.repo
sudo dnf install -y spritz
# Optional zero-capability HTTPS feed sync, webhook & upstream companion:
# sudo dnf install -y spritz-cloud
sudo systemctl enable --now spritz
```

### Containers (GHCR, `linux/amd64` & `linux/arm64`)

Pre-built minimal Alpine images are published to GitHub Container Registry for each release, with hardened deployment templates in [`deploy/docker-compose.yml`](deploy/docker-compose.yml) and [`deploy/kubernetes-daemonset.yaml`](deploy/kubernetes-daemonset.yaml):

- `ghcr.io/rescue-cats/spritz:latest` (`CAP_NET_ADMIN` + `nftables`, standalone offline core)
- `ghcr.io/rescue-cats/spritz-cloud:latest` (non-root, zero-capability HTTPS feed sync, webhook & upstream sidecar)

### Static Binary (Any Linux + Systemd)

Download a static `musl` binary from [Releases](https://github.com/rescue-cats/spritz/releases) (or build via `./scripts/build-docker.sh --extract`), then install with the hardened non-root systemd unit ([`contrib/spritz.service`](contrib/spritz.service)):

```bash
sudo install -m 0755 dist/spritz /usr/local/bin/spritz
sudo install -d /etc/spritz /etc/spritz/jails.d
sudo install -m 0644 spritz.toml.example /etc/spritz/spritz.toml
sudo install -m 0644 contrib/spritz.service /etc/systemd/system/spritz.service
sudo systemctl daemon-reload
sudo systemctl enable --now spritz
```

## Configuration

A single readable TOML file at `/etc/spritz/spritz.toml` (with optional `jails_dir = "/etc/spritz/jails.d"` drop-ins for per-service jails). See [`spritz.toml.example`](spritz.toml.example) for ready-to-use OpenSSH, Nginx, Caddy, and Postfix jails, and [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) for the full reference.

```toml
[global]
ban_time = "1h"
ban_time_multiplier = 2.0        # Progressive ban escalation (1h -> 2h -> 4h -> ...)
ban_time_max = "24h"
ignore_interfaces = ["wg0"]      # Optional trusted VPN / internal interfaces
ignore_ips = ["10.0.0.0/8"]      # Loopback, link-local & host IPs are already ignored

[jails.sshd]
systemd_units = ["ssh.service", "sshd.service"]
max_retries = 5
find_time = "10m"
fail_regexes = [
    '^Failed (?:password|publickey) for (?:invalid user )?.* from <HOST> port \d+ ssh2$',
    '^Invalid user .* from <HOST> port \d+$',
]
```

## Day-2 Operations & CLI

Test regex changes offline against live logs, validate strict anti-spoofing rules, and reload without dropping active bans (`systemctl reload spritz` runs `spritz check` before signaling `SIGHUP`, so invalid configs fail safely):

```bash
# Validate config and strict regex safety
sudo spritz check -c /etc/spritz/spritz.toml --strict

# Replay recent journald SSH logs offline and inspect unmatched lines
sudo journalctl --since "2 hours ago" --output=cat -u ssh.service -u sshd.service \
  | sudo spritz test -c /etc/spritz/spritz.toml -j sshd --strict --unmatched -

# Reload live config without restarting or losing active bans
sudo systemctl reload spritz

# Inspect active bans, kernel TTLs, and dropped packet/byte counters
sudo spritz status
```

All subcommands:

```bash
spritz init [-c /etc/spritz/spritz.toml] [--dry-run]                                 # Auto-detect services & generate config
spritz jail list | show <name> | enable <name> | disable <name>                      # Manage curated jails.d/ drop-ins
spritz check -c /etc/spritz/spritz.toml [--strict]                                   # Validate config, feeds & regex safety
spritz test -c /etc/spritz/spritz.toml [--strict] [--unmatched] [-j <jail>] <file|-> # Offline regex & hit-count tester
spritz run -c /etc/spritz/spritz.toml [--dry-run] [--log-format json]                # Run daemon (SIGHUP reloads)
spritz status [--json | --prometheus]                                                # Inspect bans, feeds & drop counters
spritz ban 203.0.113.42 -t 1h -r manual                                              # Manual IPv4 (/32, /24) or IPv6 (/64, /48) ban
spritz unban 203.0.113.42                                                            # Remove a ban
spritz flush                                                                         # Clear active bans
spritz teardown                                                                      # Remove table inet spritz
spritz-cloud check | sync | run -c /etc/spritz/cloud.toml                            # Optional zero-cap HTTPS feed sync, webhooks & upstream
spritz-cloud status [-c /etc/spritz/cloud.toml] [--json | --prometheus]              # Inspect feed sync, IPC, webhook & upstream health
spritz-cloud test-webhook <name> [-c /etc/spritz/cloud.toml]                         # Send synthetic test alert to a configured webhook
spritz-cloud keygen | sign | verify                                                  # Ed25519 feed signing & offline verification
```

## Build & Test (Docker)

All builds produce static Linux `musl` release binaries (`x86_64` / `aarch64`):

```bash
./scripts/build-docker.sh [--extract | --all-targets]  # Build static musl release & Alpine image
./scripts/test-docker.sh                               # Release unit, exploit & live nftables E2E tests
./scripts/test-deb-docker.sh                           # Build .deb & test signed APT install/upgrade/purge
./scripts/test-rpm-docker.sh                           # Build .rpm & test GPG-signed DNF repo install/upgrade/remove in AlmaLinux 9
./scripts/bench-docker.sh                              # Head-to-head benchmarks vs fail2ban & CrowdSec
./scripts/stress-docker.sh                             # 8-file concurrent scan stress test
./scripts/security-check-docker.sh                     # Live 24-vector security gate (24/24 protected)
./scripts/security-compare-docker.sh                   # Live 18-vector comparison vs fail2ban & CrowdSec
```

## Documentation & Stability

- **Configuration & Operations**: [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) (full `spritz.toml` & `cloud.toml` reference, `jails_dir`, `[feeds]`, `[webhooks]`, `[upstream]`, `raw` prerouting, `SIGHUP`, Prometheus & JSON schemas)
- **Wire & Feed Protocol Spec**: [`docs/PROTOCOL.md`](docs/PROTOCOL.md) (open `AF_UNIX` IPC v1, `SignalBatch` v1, HTTP retry/idempotency, and Ed25519 `.sig` v1 specification)
- **Example Configs & Deploy Templates**: [`spritz.toml.example`](spritz.toml.example) · [`cloud.toml.example`](cloud.toml.example) · [`deploy/docker-compose.yml`](deploy/docker-compose.yml) · [`deploy/kubernetes-daemonset.yaml`](deploy/kubernetes-daemonset.yaml)
- **Changelog**: [`CHANGELOG.md`](CHANGELOG.md)
- **Security Policy**: [`SECURITY.md`](SECURITY.md)
- **Versioning**: `spritz` and `spritz-cloud` are distributed as standalone binaries. Starting with `v1.0.0`, SemVer covers the CLI, `spritz.toml` / `cloud.toml` schemas, and machine-readable outputs (`--json`, `--prometheus`, `--log-format json`); internal Rust modules under `crates/*/src/` are not a public library API.

## License

Licensed under the [MIT License](LICENSE).
