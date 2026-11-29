# spritz

[![CI](https://github.com/rescue-cats/spritz/actions/workflows/ci.yml/badge.svg)](https://github.com/rescue-cats/spritz/actions/workflows/ci.yml)
[![Release](https://github.com/rescue-cats/spritz/actions/workflows/release.yml/badge.svg)](https://github.com/rescue-cats/spritz/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Lightweight Fail2Ban replacement in Rust that offloads ban expiration to Linux `nftables` timeout sets — zero database, zero timers, lockout-proof.

## Design

- **Kernel as the sole active-ban store**: zero SQLite database, zero background unban timers, zero Unix socket IPC, zero async runtime (`tokio`), and zero C FFI dependencies.
- **Ephemeral in-memory failure windows & opt-in escalation**: each jail tracks only unbanned failing IPs inside `find_time` (with O(1) bounded memory caps). Once an IP reaches `max_retries`, `spritz` writes it to `nftables` with `timeout <ban_time>` and immediately forgets it. Optional per-jail progressive escalation (`ban_time_multiplier`, `ban_time_max`, `ban_time_window`) scales repeat offenders without a database and incurs zero overhead when disabled.
- **Lockout-proof `nftables` schema (`table inet spritz`)**:
  - Hooks `prerouting` at `raw` priority (`-300`), dropping offending packets before `conntrack`, severing active TCP sessions immediately, and protecting both host services and Docker/Podman port-forwarded containers.
  - Enforces `ignore_ips` (defaulting to `127.0.0.0/8`, `::1/128`, `fe80::/10`, plus `ignore_self` local interface IPs, with opt-in `ignore_self_refresh` and opt-in `ignore_interfaces`) in both userspace **and** kernel `return` rules evaluated before the drop rules.
  - Uses O(1) timeout hash sets (`banned_v4` `/32` hosts and `banned_v6` `/64` prefixes via `ip6 saddr & ffff:ffff:ffff:ffff:: @banned_v6 drop`) with kernel per-element packet/byte `counter` and jail `comment`.
  - Survives daemon restarts, stops, and live `SIGHUP` config reloads (`table inet spritz` and remaining kernel TTLs stay intact until explicitly cleared with `flush` or `teardown`).
- **Dual log sources & explicit TOML regexes**: tails plain log files (handling inode rotation and `copytruncate`) and `systemd-journald` units/identifiers (`systemd_unit`, `systemd_units`, `syslog_identifier`) with bounded line buffers, matching with Rust's linear-time ReDoS-safe `regex` crate.

## Building (Docker Static `musl` Release Only)

All compilation runs in release mode inside Docker producing fully static Linux `musl` binaries (zero `glibc` dependency) packaged in a minimal Alpine `nftables` runtime image:

```bash
./scripts/build-docker.sh
```

To extract the compiled static `musl` release binary into `./dist/spritz`, or cross-compile both Linux release targets (`x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`):

```bash
./scripts/build-docker.sh --extract
./scripts/build-docker.sh --all-targets
./scripts/build-docker.sh --target aarch64-unknown-linux-musl
```

## Testing Locally Against Docker

Run the full release unit test suite inside Docker **and** a live end-to-end banning test from your host against a running `spritz` container (proving real Linux kernel `nftables` packet drops, per-IP drop counters, automatic kernel timeout unbanning, IPv6 `/64` masking, whitelist protection, restart preservation, and CLI subcommands):

```bash
./scripts/test-docker.sh
```

## Benchmarks & Live Security Comparison (`spritz` vs `fail2ban`)

Reproducible head-to-head Docker benchmarks and live exploit tests comparing `spritz` (release) against Debian Bookworm `fail2ban` (`pyinotify` + `nftables` all-ports `drop` action):

```bash
./scripts/bench-docker.sh             # Performance & resource benchmarks vs fail2ban
./scripts/stress-docker.sh            # 8-file concurrent distributed scan stress test (80k IPs, 408 bans)
./scripts/security-check-docker.sh    # Live 8-vector spritz-only security gate (asserts 8/8 protected)
./scripts/security-compare-docker.sh  # Live 8-vector security comparison vs fail2ban
```

Stored results are published in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md) ([`results.json`](benchmarks/results.json)) and [`benchmarks/SECURITY_COMPARISON.md`](benchmarks/SECURITY_COMPARISON.md) ([`security_results.json`](benchmarks/security_results.json)):

| Workload | `spritz` | `fail2ban` | Difference |
|---|---:|---:|---|
| Binary / package footprint | 2.38 MiB | 22.84 MiB | **9.6x smaller** |
| Cold startup (median) | 16.35 ms | 186.26 ms | **11.4x faster** |
| Idle RAM (`VmRSS`) | 2.29 MiB | 17.39 MiB | **7.6x less RAM** |
| Single-IP ban latency (p50) | 11.34 ms | 153.36 ms | **13.5x faster** |
| 100k noise log ingestion | 3,272,629 lines/s | 53,518 lines/s | **61.1x faster** |
| 200-ban attack burst (wall / total CPU) | 0.026s (7,548 bans/s) / 10 ms | 1.050s (190 bans/s) / 1,180 ms | **39.6x faster / 118.0x less CPU** |
| 50k spoofed-IP flood (wall / peak RSS) | 0.110s / 8.46 MiB | 3.805s / 68.89 MiB | **34.6x faster / 8.1x less RAM** |
| 100-ban expiration (5s TTL) CPU | 0.0 ms (kernel TTL) | 420.0 ms (100× `nft delete`) | **Zero userspace CPU** |
| Offline regex (100k lines, 10k matches) | 0.040s (2.52M lines/s) | 3.277s (30.5k lines/s) | **82.6x faster** |
| Live 8-vector exploit suite | **8/8 protected** | **3/8 protected** (4 vulnerable, 1 partial) | See [`SECURITY_COMPARISON.md`](benchmarks/SECURITY_COMPARISON.md) |

## CLI Usage

```bash
# Validate configuration, regex safety, CIDRs, and external binaries
spritz check -c /etc/spritz/spritz.toml [--strict]

# Run daemon (--dry-run inspects nft scripts; --log-format json emits NDJSON; SIGHUP reloads live)
spritz run -c /etc/spritz/spritz.toml [--dry-run] [--log-format text|json]

# Inspect active kernel bans, remaining TTLs, and dropped packet counters
spritz status [--json | --prometheus]

# Manually ban / unban an IPv4 address or IPv6 /64 prefix
spritz ban 203.0.113.42 -t 1h -r manual
spritz unban 203.0.113.42

# Clear all active bans or completely remove table inet spritz
spritz flush
spritz teardown

# Validate config and test jail regexes offline against a log file or stdin
spritz test -c /etc/spritz/spritz.toml [--include-disabled] [--strict] /var/log/auth.log
```

## Systemd Deployment

1. Extract the release binary built in Docker and install it:
   ```bash
   ./scripts/build-docker.sh --extract
   sudo install -m 0755 dist/spritz /usr/local/bin/spritz
   sudo install -d /etc/spritz
   sudo install -m 0644 spritz.toml.example /etc/spritz/spritz.toml
   ```
2. Edit `/etc/spritz/spritz.toml`, test your rules with `spritz test`, and enable the hardened non-root service:
   ```bash
   sudo install -m 0644 contrib/spritz.service /etc/systemd/system/spritz.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now spritz
   ```

## License

Licensed under the [MIT License](LICENSE).
