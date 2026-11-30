# Changelog

All notable changes to `spritz` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and starting with `v1.0.0`, this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
for its CLI, `spritz.toml` configuration schema, and machine-readable outputs
(`status --json`, `status --prometheus`, and `--log-format json`).

## [Unreleased]

## [1.0.1] - 2026-11-30

### Fixed
- Resolved Rust 1.100 Clippy `clippy::useless_borrows_in_formatting` error in `src/config.rs` and removed redundant `package.homepage` warning in `Cargo.toml`.

### Changed
- Pinned the Rust toolchain to `1.100.1` across `rust-toolchain.toml`, `Dockerfile`, `.github/workflows/ci.yml`, `Cargo.toml` (`rust-version = "1.100.1"`), and `CONTRIBUTING.md`.

## [1.0.0] - 2026-11-29

First production-ready general availability release of `spritz`, establishing the SemVer 1.0 stability contract for the CLI, `spritz.toml` schema, and machine-readable outputs (`status --json`, `status --prometheus`, and `--log-format json`). Includes all changes validated across `v1.0.0-rc.1` through `v1.0.0-rc.3`.

### Changed
- Replaced the unmaintained `humantime` crate (`RUSTSEC-2026-0542`) with a zero-dependency, overflow-safe human duration parser in `src/config.rs`, eliminating the last `cargo audit` warning.
- Synced embedded `sshd` regexes in `benchmarks/security_compare.py` with `spritz.toml.example` and refreshed `benchmarks/SECURITY_COMPARISON.md` and `README.md` for `v1.0.0` GA.

## [1.0.0-rc.3] - 2026-11-29

### Fixed
- Default `[jails.sshd]` regexes in `spritz.toml.example` now use greedy `.*` instead of `.+` for username captures so empty-username SSH probes (e.g. `Invalid user  from <HOST>`, `Connection closed by invalid user  <HOST>`) are caught without weakening log-injection spoofing protection.

### Added
- Default `[jails.sshd]` pattern in `spritz.toml.example` for `banner exchange: Connection from <HOST> port \d+: invalid format$` scanners.

### Changed
- Expanded `README.md` with live `spritz status` output preview, minimal TOML configuration example, Day-2 operations workflow, release badge, and updated `v1.0.0-rc.2` benchmark figures.

## [1.0.0-rc.2] - 2026-11-29

### Added
- `spritz test --unmatched` flag to stream input lines that did not match any selected jail, plus per-IP hit counts sorted by frequency descending and a `>= max_retries` threshold indicator.
- Default `[jails.sshd]` patterns in `spritz.toml.example` for OpenSSH `Unable to negotiate ... [preauth]` and `Timeout before authentication for connection from ...` abuse.
- Pre-reload config validation (`ExecReload=/usr/local/bin/spritz check -c /etc/spritz/spritz.toml`) before `kill -HUP` in `contrib/spritz.service` (rewritten to `/usr/bin/spritz` in `.deb` packages) so `systemctl reload spritz` fails loudly on invalid configs.

### Changed
- `spritz status` human-readable table now formats multi-day durations in days (e.g. `30d`, `29d23h45m19s`) and labels counter columns `DROPPED PKTS` / `DROPPED BYTES` (`--json` and `--prometheus` outputs are unchanged).

## [1.0.0-rc.1] - 2026-11-29

### Added
- Debian/Ubuntu `.deb` packaging (`amd64` & `arm64`, built with `dpkg-deb` via `scripts/package-deb.sh`) attached to GitHub Releases, plus automated GPG-signed APT repository publishing to GitHub Pages (`gh-pages`, `scripts/build-apt-repo.sh`) and end-to-end Docker verification (`scripts/test-deb-docker.sh`).
- Optional `[global].jails_dir` drop-in directory support for loading per-service `*.toml` jail files (`[jails.<name>]` only, rejecting `[global]` tampering, duplicate jail names, and non-regular files like FIFOs/devices; live-reloaded on `SIGHUP`).
- Configuration and operations guide in [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md), including full `spritz.toml` reference, IPv6 `/64` semantics, `raw` prerouting behavior, `SIGHUP` reload semantics, Prometheus textfile collector setup, and SemVer stability contract.
- Full inline documentation and examples for all `[global]` and `[jails.<name>]` options in `spritz.toml.example`, plus an `Examples:` section in `spritz --help`.
- Adaptive light/dark SVG logo in `README.md`.
- Complete unit, security, targeted performance, and 9-stage live Docker E2E test coverage across all configuration options.
- Declared MSRV (`rust-version = "1.91"`) and package links in `Cargo.toml`.
- Explicit crate stability policy and `#[doc(hidden)]` internal module markers in `src/lib.rs`.
- `cargo audit`, live 13-vector security gate, and Debian `.deb`/APT E2E checks in `.github/workflows/ci.yml`.

### Changed
- **Breaking (pre-`1.0.0` config & output schema unification):**
  - Renamed `[global].include_default_ignores` → `ignore_defaults`, `[global].table_name` → `nft_table`, `ban_time_window` → `ban_time_decay`, `fail_regex` → `fail_regexes`, and `ignore_regex` → `ignore_regexes`.
  - Unified `systemd_unit` and `systemd_units` into a single `systemd_units` key accepting either a single string (`"postfix.service"`) or an array (`["ssh.service", "sshd.service"]`).
  - Unified Fail2Ban `ignore_*` vocabulary across nftables sets (`whitelist_v4`/`whitelist_v6` → `ignore_v4`/`ignore_v6`), `spritz status --json` (`ignore_v4`/`ignore_v6`), `spritz status --prometheus` (`spritz_whitelist_entries` → `spritz_ignore_entries`), and daemon JSON logs (`whitelisted_v4`/`whitelisted_v6` → `ignored_v4`/`ignored_v6`). *(Run `spritz teardown` once when upgrading from `0.4.x` to drop legacy `whitelist_v4`/`whitelist_v6` sets.)*
- Updated `spritz.toml.example` `[jails.sshd]` to watch both `ssh.service` and `sshd.service` via `systemd_units` for cross-distro compatibility.
- Updated `contrib/spritz.service` to use optional `ReadOnlyPaths=-/etc/spritz -/var/log` and document custom log-reading group membership.
- Aligned `CONTRIBUTING.md` pull request instructions with Gitflow (`develop`).

## [0.4.2] - 2026-11-29

### Security
- Start-anchored `postfix-sasl` (journald and syslog prefixes) and `caddy-botsearch` example patterns; extended regex safety linter to warn on unanchored starts with trailing wildcards after `<HOST>`.
- Raised default `max_line_bytes` from `4096` to `16384` and skipped `$`-anchored patterns when a line is truncated to prevent truncation-based IP spoofing.
- Opened log files with `O_NONBLOCK` + `fstat` regular-file checks (blocking FIFOs, sockets, and device files like `/dev/zero` while preserving symlinks to regular files) and added a 1 MiB per-pass round-robin read budget.
- Added burst deduplication and a 2 s per-`(jail, ip)` cooldown in the background `nft` writer.
- Streamed large `nft -f -` scripts concurrently with `stderr` draining to eliminate pipe deadlocks, discarded unused `nft` `stdout`, guaranteed `child.wait()`, and aborted per-entry fallback retries on systemic `nft` errors.
- Deduplicated compaction queues in `FailureTracker` and `EscalationTracker`.
- Expanded the live Docker security gate from 10 to **13 vectors** (`13/13 PROTECTED`).

### Performance
- Compiled multi-pattern `fail_regex` jails into a single combined alternation `Regex` with per-branch capture indices (1 scan, 0 heap allocations per line) with safe automatic fallback.
- Switched `[profile.release]` from `opt-level = "z"` to `opt-level = 3` (2.67× faster multi-pattern `sshd` throughput).
- Added O(1) `RouteIndex` dispatch, deduplicated parent-directory watch checks, and idle `stat` short-circuiting in the multiplexed file tailer.
- Generalized `NftClient::ban_batch` to borrow `Arc<str>` jail names without per-ban string clones.

## [0.4.1] - 2026-11-29

### Fixed
- Resolved 6 subtle edge cases across log tailing, `copytruncate` ordering, tracker eviction, and nftables recovery.

### Performance
- Introduced zero-allocation `LineChunker`, O(log N) binary-search `IgnoreList`, multiplexed single-thread file tailer, and asynchronous `NftWriter` batching thread.
- Expanded live Docker security gate to 10 vectors and hardened the 8-file concurrent stress test.

## [0.4.0] - 2026-11-29

### Changed
- Renamed project to `spritz` under `rescue-cats/spritz`.
- Hardened regex matching, structured logging, nftables table auto-recovery, and compact inline `FailureTracker` hit windows.
- Updated Alpine runtime base image and dependency lockfile.

## [0.3.0] - 2026-11-27

### Changed
- Standardized release artifacts and minimal Alpine runtime image on static Linux `musl` binaries (`x86_64` and `aarch64`).
- Added multi-file concurrent stress benchmark (`scripts/stress-docker.sh`).

## [0.2.0] - 2026-11-27

### Added
- `SIGHUP` live configuration reload without dropping active kernel bans.
- Opt-in `ignore_self_refresh` periodic host IP refresh and `ignore_interfaces` ingress allowlist.
- Opt-in zero-DB per-jail progressive ban escalation (`ban_time_multiplier`, `ban_time_max`, `ban_time_window`).
- Daemon NDJSON logging (`--log-format json` / `log_format = "json"`) and `spritz status --prometheus`.
- `spritz check [--strict]` config validator, regex safety linter, and multi-unit / `syslog_identifier` journald selectors.

## [0.1.0] - 2026-11-27

### Added
- Initial release: zero-DB, zero-timer Linux `nftables` timeout-set intrusion prevention daemon with lockout-proof `raw` prerouting hook, IPv4 `/32` & IPv6 `/64` banning, file & `systemd-journald` tailing, CLI management commands, and CI/release automation.

[Unreleased]: https://github.com/rescue-cats/spritz/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/rescue-cats/spritz/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/rescue-cats/spritz/compare/v1.0.0-rc.3...v1.0.0
[1.0.0-rc.3]: https://github.com/rescue-cats/spritz/compare/v1.0.0-rc.2...v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/rescue-cats/spritz/compare/v1.0.0-rc.1...v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/rescue-cats/spritz/compare/v0.4.2...v1.0.0-rc.1
[0.4.2]: https://github.com/rescue-cats/spritz/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/rescue-cats/spritz/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/rescue-cats/spritz/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/rescue-cats/spritz/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/rescue-cats/spritz/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/rescue-cats/spritz/releases/tag/v0.1.0
