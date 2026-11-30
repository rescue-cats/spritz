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
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
</p>

<p align="center">
  Lightweight Fail2Ban replacement in Rust that offloads ban expiration to Linux <code>nftables</code> timeout sets — zero database, zero timers, lockout-proof.
</p>

## Highlights

- **Kernel-owned bans**: Active bans live in `nftables` O(1) timeout sets (`banned_v4` `/32`, `banned_v6` `/64`) with per-element and per-rule drop counters — no SQLite, no unban timers, no `tokio`, no C FFI.
- **Lockout-proof by default**: Hooks `prerouting` at `raw` priority (`-300`) to drop packets before `conntrack` (severing active TCP sessions and protecting containers), with loopback, link-local, `ignore_self` host IPs, `ignore_ips`, and `ignore_interfaces` enforced in both userspace and kernel `return` rules.
- **Resilient & stateless**: Preserves active bans across restarts and `SIGHUP` reloads, auto-recovers `table inet spritz` if flushed externally, and offers opt-in zero-DB progressive ban escalation (`ban_time_multiplier`).
- **Fast, safe log ingestion**: Tails files (rotation & `copytruncate`) and `systemd-journald` with bounded buffers and linear-time ReDoS-safe TOML regexes ([`spritz.toml.example`](spritz.toml.example) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)).

## Benchmarks (`spritz` vs `fail2ban`)

Head-to-head Docker benchmarks against Debian Bookworm `fail2ban` (`pyinotify` + `nftables` all-ports drop). Full methodology and raw data: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) · [`benchmarks/SECURITY_COMPARISON.md`](benchmarks/SECURITY_COMPARISON.md).

| Workload | `spritz` | `fail2ban` | Difference |
|---|---:|---:|---|
| Binary / package footprint | 3.28 MiB | 22.84 MiB | **7.0x smaller** |
| Cold startup (median) | 14.03 ms | 188.87 ms | **13.5x faster** |
| Idle RAM (`VmRSS`) | 3.28 MiB | 17.43 MiB | **5.3x less RAM** |
| Single-IP ban latency (p50) | 11.13 ms | 153.42 ms | **13.8x faster** |
| 100k noise log ingestion | 4,554,763 lines/s | 54,453 lines/s | **83.6x faster** |
| 200-ban attack burst (wall / CPU) | 0.021s / 10 ms | 1.075s / 1,200 ms | **50.2x faster / 120x less CPU** |
| 50k spoofed-IP flood (wall / peak RSS) | 0.068s / 9.30 MiB | 2.299s / 69.93 MiB | **33.8x faster / 7.5x less RAM** |
| 100-ban expiration (5s TTL) CPU | 0.0 ms (kernel TTL) | 370.0 ms | **Zero userspace CPU** |
| Offline regex (100k lines, 10k matches) | 0.034s (2.99M lines/s) | 2.112s (47.4k lines/s) | **63.0x faster** |
| Live 13-vector exploit suite | **13/13 protected** | **7/13 protected** | 5 vulnerable, 1 partial |

## Quick Start

### Debian / Ubuntu (APT)

Install from the signed APT repository (`amd64` & `arm64`), or download a `.deb` directly from [Releases](https://github.com/rescue-cats/spritz/releases):

```bash
curl -fsSL https://rescue-cats.github.io/spritz/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/spritz.gpg
echo "deb [signed-by=/usr/share/keyrings/spritz.gpg] https://rescue-cats.github.io/spritz stable main" \
  | sudo tee /etc/apt/sources.list.d/spritz.list
sudo apt-get update && sudo apt-get install -y spritz
sudo systemctl enable --now spritz
```

### Static Binary (Any Linux + Systemd)

Download a static `musl` binary from [Releases](https://github.com/rescue-cats/spritz/releases) (or build via `./scripts/build-docker.sh --extract`), then install with the hardened non-root unit ([`contrib/spritz.service`](contrib/spritz.service)):

```bash
sudo install -m 0755 dist/spritz /usr/local/bin/spritz
sudo install -d /etc/spritz /etc/spritz/jails.d
sudo install -m 0644 spritz.toml.example /etc/spritz/spritz.toml
sudo install -m 0644 contrib/spritz.service /etc/systemd/system/spritz.service
sudo systemctl daemon-reload
sudo systemctl enable --now spritz
```

## CLI

```bash
spritz check -c /etc/spritz/spritz.toml [--strict]                  # Validate config & regex safety
spritz run -c /etc/spritz/spritz.toml [--dry-run] [--log-format json] # Run daemon (SIGHUP reloads)
spritz status [--json | --prometheus]                                # Inspect bans & drop counters
spritz ban 203.0.113.42 -t 1h -r manual                              # Manual IPv4 or IPv6 /64 ban
spritz unban 203.0.113.42                                            # Remove a ban
spritz flush                                                         # Clear active bans
spritz teardown                                                      # Remove table inet spritz
spritz test -c /etc/spritz/spritz.toml [--strict] [--unmatched] /var/log/auth.log  # Offline regex test (or '-' stdin)
```

## Build & Test (Docker)

All builds produce static Linux `musl` release binaries (`x86_64` / `aarch64`):

```bash
./scripts/build-docker.sh [--extract | --all-targets]  # Build static musl release & Alpine image
./scripts/test-docker.sh                               # Release unit, exploit & live nftables E2E tests
./scripts/test-deb-docker.sh                           # Build .deb & test signed APT install/upgrade/purge
./scripts/bench-docker.sh                              # Head-to-head benchmarks vs fail2ban
./scripts/stress-docker.sh                             # 8-file concurrent scan stress test
./scripts/security-check-docker.sh                     # Live 13-vector security gate (13/13 protected)
./scripts/security-compare-docker.sh                   # Live 13-vector comparison vs fail2ban
```

## Documentation & Stability

- **Configuration & Operations**: [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) (full `spritz.toml` reference, IPv6 `/64`, `raw` prerouting, `SIGHUP`, Prometheus & JSON schemas)
- **Changelog**: [`CHANGELOG.md`](CHANGELOG.md)
- **Security Policy**: [`SECURITY.md`](SECURITY.md)
- **Versioning**: `spritz` is distributed as a standalone binary. Starting with `v1.0.0`, SemVer covers the CLI, `spritz.toml` schema, and machine-readable outputs (`--json`, `--prometheus`, `--log-format json`); internal Rust modules in `src/lib.rs` are not a public library API.

## License

Licensed under the [MIT License](LICENSE).
