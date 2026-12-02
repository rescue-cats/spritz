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
- **Fast, safe log ingestion**: Tails files (rotation & `copytruncate`) and `systemd-journald` with bounded buffers, non-blocking regular-file checks, linear-time ReDoS-safe regexes, and optional `jails_dir` drop-in files ([`spritz.toml.example`](spritz.toml.example) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)).

## Benchmarks (`spritz` vs `fail2ban`)

Head-to-head Docker benchmarks against Debian Bookworm `fail2ban` (`pyinotify` + `nftables` all-ports drop) with apples-to-apples single-pattern SSH rules. Full methodology and raw data: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) · [`benchmarks/SECURITY_COMPARISON.md`](benchmarks/SECURITY_COMPARISON.md).

| Workload | `spritz` | `fail2ban` | Difference |
|---|---:|---:|---|
| Binary / package footprint | 3.39 MiB | 22.84 MiB | **6.7x smaller** |
| Minimal runtime Docker image | 14.07 MiB | 118.81 MiB | **8.4x smaller** |
| Cold startup (median) | 22.35 ms | 435.94 ms | **19.5x faster** |
| Idle RAM (`VmRSS`) | 3.19 MiB | 17.44 MiB | **5.5x less RAM** |
| Single-IP ban latency (p50) | 15.30 ms | 157.70 ms | **10.3x faster** |
| 100k noise log ingestion | 1.94M lines/s | 28.5k lines/s | **68.1x faster** |
| 200-ban attack burst (wall / CPU) | 0.036s / 20 ms | 2.525s / 2,800 ms | **70.7x faster / 140x less CPU** |
| 50k spoofed-IP flood (wall / peak RSS) | 0.143s / 9.44 MiB | 5.818s / 69.16 MiB | **40.6x faster / 7.3x less RAM** |
| 100-ban expiration (5s TTL) CPU | 0.0 ms (kernel TTL) | 780.0 ms | **Zero userspace CPU** |
| Offline regex (100k lines, 10k matches) | 0.072s (1.40M lines/s) | 5.114s (19.6k lines/s) | **71.4x faster** |
| 2k high-cardinality bans (wall / CPU) | 0.159s / 70 ms | 17.830s / 21,970 ms | **112.1x faster / 314x less CPU** |
| IPv6 `/48` rotation flood (256 `/64`s) | 0.020s / **1 kernel elem** | 2.362s / 256 elems | **119x faster / 256x fewer elems** |
| Live 17-vector exploit suite | **17/17 protected** | **7/17 protected** | 7 vulnerable, 3 partial |

## Quick Start

### Debian / Ubuntu (APT)

Install from the GPG-signed APT repository (`amd64` & `arm64`), or download a `.deb` directly from [Releases](https://github.com/rescue-cats/spritz/releases):

```bash
curl -fsSL https://rescue-cats.github.io/spritz/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/spritz.gpg
echo "deb [signed-by=/usr/share/keyrings/spritz.gpg] https://rescue-cats.github.io/spritz stable main" \
  | sudo tee /etc/apt/sources.list.d/spritz.list
sudo apt-get update && sudo apt-get install -y spritz
sudo systemctl enable --now spritz
```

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
spritz check -c /etc/spritz/spritz.toml [--strict]                                   # Validate config & regex safety
spritz test -c /etc/spritz/spritz.toml [--strict] [--unmatched] [-j <jail>] <file|-> # Offline regex & hit-count tester
spritz run -c /etc/spritz/spritz.toml [--dry-run] [--log-format json]                # Run daemon (SIGHUP reloads)
spritz status [--json | --prometheus]                                                # Inspect bans & drop counters
spritz ban 203.0.113.42 -t 1h -r manual                                              # Manual IPv4 or IPv6 /64 ban
spritz unban 203.0.113.42                                                            # Remove a ban
spritz flush                                                                         # Clear active bans
spritz teardown                                                                      # Remove table inet spritz
```

## Build & Test (Docker)

All builds produce static Linux `musl` release binaries (`x86_64` / `aarch64`):

```bash
./scripts/build-docker.sh [--extract | --all-targets]  # Build static musl release & Alpine image
./scripts/test-docker.sh                               # Release unit, exploit & live nftables E2E tests
./scripts/test-deb-docker.sh                           # Build .deb & test signed APT install/upgrade/purge
./scripts/bench-docker.sh                              # Head-to-head benchmarks vs fail2ban
./scripts/stress-docker.sh                             # 8-file concurrent scan stress test
./scripts/security-check-docker.sh                     # Live 17-vector security gate (17/17 protected)
./scripts/security-compare-docker.sh                   # Live 17-vector comparison vs fail2ban
```

## Documentation & Stability

- **Configuration & Operations**: [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) (full `spritz.toml` reference, `jails_dir`, IPv6 `/64`, `raw` prerouting, `SIGHUP`, Prometheus & JSON schemas)
- **Example Config**: [`spritz.toml.example`](spritz.toml.example) (every `[global]` and `[jails.<name>]` option documented inline)
- **Changelog**: [`CHANGELOG.md`](CHANGELOG.md)
- **Security Policy**: [`SECURITY.md`](SECURITY.md)
- **Versioning**: `spritz` is distributed as a standalone binary. Starting with `v1.0.0`, SemVer covers the CLI, `spritz.toml` schema, and machine-readable outputs (`--json`, `--prometheus`, `--log-format json`); internal Rust modules in `src/lib.rs` are not a public library API.

## License

Licensed under the [MIT License](LICENSE).
