# Changelog

All notable changes to `spritz` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and starting with `v1.0.0`, this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
for its CLI, `spritz.toml` configuration schema, and machine-readable outputs
(`status --json`, `status --prometheus`, and `--log-format json`).

## [Unreleased]

## [2.3.0] - 2026-12-14

Zero-friction SaaS hub enrollment release adding the authenticated Enrollment Manifest v1 protocol (`spritz-proto::manifest` + `docs/PROTOCOL.md`), the one-command `spritz-cloud enroll` onboarding CLI with Ed25519 `--pin-pubkey` support and privacy-by-default upstream opt-in, `401`/`403` feed entitlement diagnostics in `spritz-cloud status` and Prometheus metrics, and dependency security updates.

### Added
- **Enrollment Manifest v1 (`spritz-proto::manifest` & `docs/PROTOCOL.md` Section 5)**: Shared versioned JSON schema and strict validator (`version == 1`, `node_id`, unique `feed_id`s, relative `/`-anchored paths, Ed25519 public key checks, 256 KiB cap) matching `spritz-hub`'s `GET /v1/manifest`.
- **One-command `spritz-cloud enroll` CLI**: Fetches `GET <hub>/v1/manifest` over strict HTTPS-only + SSRF-safe transport with zero redirects, reads tokens safely from `--token-file`, `--token-env`, or stdin (never CLI argv), supports `--pin-pubkey <hex>` key pinning, keeps `[upstream].enabled = false` unless `--contribute` is explicitly passed, writes the mode-`0600` token file, self-validates and atomically installs `cloud.toml`, and emits the matching `spritz.toml` `[feeds.*]` snippet.
- **Feed entitlement `401`/`403` visibility**: Classifies HTTP `401`/`403` feed sync failures as `unauthorized`/`forbidden` in `CloudStatusSnapshot`, exports `spritz_cloud_feed_sync_total{feed="...",outcome="auth_error"}` in Prometheus, and prints actionable `[entitlement/auth error]` diagnostics in `spritz-cloud status`.
- **SaaS-aligned roadmap**: Added `docs/ROADMAP.md`.

### Security
- **Dependency security updates**: Upgraded `serde_json` (`1.0.154` → `1.0.157`, patching `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`), `ipnet` (`2.12.2` → `2.12.3`), `ureq` (`3.5.2` → `3.6.0`), and `rustls` (`0.23.47` → `0.23.48`, keeping `ring` for static `musl` cross-builds).

## [2.2.1] - 2026-12-03

Security hardening, performance optimization, and packaging/reliability patch release across `spritz`, `spritz-cloud`, `spritz-proto`, curated jails, container images, systemd units, and Debian/RPM packaging.

### Security
- **Curated jail regex hardening**: Fixed unauthenticated log-injection victim IP spoofing in `jails/postgresql.toml` and `jails/exim.toml`, fixed `apache-auth` unknown-user matching and IPv6 client port extraction, expanded `authelia` to cover `/api/secondfactor/*` and `{`/`}` usernames, and accepted HAProxy `-1` timers in `haproxy-botsearch`.
- **Regex parser & `spritz` core daemon hardening**: Fixed nested/POSIX character class parsing and top-level alternation handling in `matcher.rs`; eliminated sibling-jail starvation under noisy logs in `MultiplexedFileTailer`; protected per-jail `ignore_ips` from `/48`/`/24` prefix coalescing and fixed duplicate/expired child-count inflation; loaded allowlist feeds atomically before flushing kernel `ignore_*` sets; seeded anti-rollback feed serial watermarks from disk at `spritz` startup; forced `LC_ALL=C` on `nft` subprocesses for locale-independent recovery; guarded upgrade migration when `status()` fails and handled `BrokenPipe` cleanly in `apply_script`; rejected empty `nft_bin`/`journalctl_bin`/`log_path`; escaped `--jails-dir` in generated starter TOML; switched `generate_keypair()` to `libc::getrandom(2)` and hardened `init`/`jail`/`keygen` against symlink TOCTOU.
- **`spritz-cloud` & `spritz-proto` hardening**: Explicitly disabled env proxies (`.proxy(None)`) so `HTTPS_PROXY`/`ALL_PROXY` cannot bypass `SafeResolver` SSRF checks; added AWS IPv6 IMDS (`fd00:ec2::254`), NAT64, SIIT, and `::/96` embedded IPv4 blocks to `is_blocked_ssrf_ip`; disabled `ureq` auto-gzip wire-byte amplification and capped `max_file_bytes`; hardened `atomic_write_file_mode` with `O_EXCL` + mode creation and proper error propagation; verified `(dev, ino)` before unlinking `AF_UNIX` sockets on drop; redacted secret URLs across error paths, sanitized untrusted error logs, restricted cross-origin `signature_url` bearer tokens, rejected duplicate feed paths, and staged `.list` before renaming `.sig`.
- **Container, systemd & packaging hardening**: Hardened `spritz.service` and `spritz-cloud.service` (`SystemCallFilter`, `SystemCallArchitectures=native`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `ProtectProc`, `KeyringMode=private`, `UMask`, `RuntimeDirectoryPreserve=yes`, removed single-file `ReadOnlyPaths`); switched `runtime-cloud` to `FROM scratch`; fixed UID/GID `10001` shared-volume permissions, pinned versions, read-only `/run/spritz`, and valid `sshd` regexes in `deploy/docker-compose.yml` and `deploy/kubernetes-daemonset.yaml`; eliminated RPM spec macro/shell interpolation and validated `--repo-url` in repo builders; hardened Debian/RPM maintainer scripts against symlink traversal and `cloud.toml` ownership issues.

### Changed
- **Performance optimizations**: Decoupled `Dockerfile`'s `lint` stage with a cached toolchain layer and independent `cloud-rootfs` stage; added a lazy-tombstone min-heap for amortized $O(k \log N)$ ban eviction at `max_active_bans`; cached feed file fingerprints across 60s ticks; switched Ed25519 verification to streaming `verify_incremental()`; streamed `/proc/net/fib_trie` & `/proc/net/if_inet6` line-by-line and aggregated `IgnoreList` CIDRs; chunked `ignore_*` & migration `nft` scripts and deleted unused `feed_*` sets when disabled; buffered JSON/text stderr logging into a single syscall; capped initial `HitWindow` `VecDeque` allocation; drained short HTTP response bodies in `spritz-cloud` for TLS keep-alive reuse; decoupled `SIGHUP`/`SIGTERM` from bounded webhook/upstream queues and eliminated 4 Hz idle polling; streamed borrowed `SignalBatchRef` directly into gzip and removed intermediate webhook `Value` trees; moved `IpcHealth` counters to lock-free atomics; shared parsed `ca_cert` agents and preserved `ETag`/`Last-Modified` across `SIGHUP`; dropped redundant `ca-certificates` from `spritz-cloud` `.deb` and enabled incremental `createrepo_c --update`.

### Fixed
- **Log rotation, escalation & reload reliability**: Drained rotated log files > 1 MiB completely to EOF before switching descriptors; applied parent prefix `EscalationTracker` history when promoting `/48` & `/24` bans; cleared `feed_dirty` before `reload_all` and avoided double procfs reads on `ignore_self_refresh`; re-armed `CloudTelemetry` `dirty` on write failure and wrote `state_path`/`metrics_path` independently; bound replacement `signal_socket` before tearing down the active listener on `SIGHUP`; checked `reload_requested` and flushed telemetry between sequential feed syncs; propagated worker thread-spawn errors via `Result`; forced `-Zxz` compression, `/usr/lib/systemd/system` paths, `DEBIAN/md5sums`, RFC 5322 `Maintainer`, and safe `prerm` `deconfigure` handling in Debian packaging; fixed `gzip -n` and `gpg --dearmor --yes` in APT repo publishing.

## [2.2.0] - 2026-12-02

Feature and security-hardening release preparing `spritz-cloud` for production multi-node fleet hubs and zero-downtime secret rotation: adds `bearer_token_file` across `[feeds.*]`, `[webhooks.*]`, and `[upstream]`, hub-grade `[upstream]` HTTP semantics (`compress = "gzip"`, stable `Idempotency-Key`, clamped `Retry-After`, `400`/`413`/`422` poison-batch dropping), `ntfy` webhook formatting, `spritz-cloud test-webhook <name>`, formal `docs/PROTOCOL.md` wire-protocol specification, URL secret redaction and `POST` redirect disabling, child-ban suppression under active `/48`/`/24` prefix bans, and an expanded 24-vector live security gate.

### Added
- **Secret-file support (`bearer_token_file`) & redirect auth isolation in `spritz-cloud`**: Support `bearer_token_file` (mutually exclusive with inline `bearer_token`, bounded `O_NONBLOCK` + `S_ISREG` read, zero-downtime `SIGHUP` rotation, world-readable warning in `check`, and CRLF/control-char rejection) across `[feeds.*]`, `[webhooks.*]`, and `[upstream]`, and explicitly enforce `RedirectAuthHeaders::Never` so `Authorization: Bearer` tokens never leak across HTTP redirects.
- **Hub-grade `[upstream]` HTTP semantics (`compress = "gzip"`, `Idempotency-Key`, `Retry-After`, poison-batch dropping)**: Added opt-in `compress = "gzip"` (`Content-Encoding: gzip`, pure-Rust `flate2`), stable per-batch 128-bit `Idempotency-Key` headers preserved across retries and `SIGHUP` token rotation, clamped `Retry-After` handling on `429`/`503` (delta-seconds and RFC 7231 HTTP-date, `1s..=3600s`), and immediate dropping of permanently rejected `400`/`413`/`422` batches with `batches_rejected_total` / `spritz_cloud_upstream_batches_total{outcome="rejected"}` telemetry.
- **`ntfy` webhook formatter & `spritz-cloud test-webhook <name>`**: Added `format = "ntfy"` (plain-text body with `Title`, `Priority`, and `Tags` headers) and a one-shot `spritz-cloud test-webhook <name>` CLI subcommand for verifying webhook URLs, TLS, and auth before enabling.
- **Formal wire-protocol spec & 24-vector live security gate**: Added `docs/PROTOCOL.md` specifying `AF_UNIX` IPC v1, `SignalBatch` v1, HTTP retry/idempotency semantics, and Ed25519 `.sig` v1 feeds, and expanded `scripts/security-check-docker.sh` from 22 to **24 vectors** (adding Vector 23 for `bearer_token_file` FIFO/CRLF & cross-origin redirect auth stripping, and Vector 24 for `[upstream]` `Retry-After` capping, `Idempotency-Key` preservation, `400` poison-batch drop, and gzip delivery).

### Security
- **URL secret redaction & `POST` redirect hardening in `spritz-cloud`**: Redacted URL userinfo, paths, queries, and fragments to `scheme://host[:port]` across logs, error messages, `test-webhook` stdout, `Debug` output, and the `0640` `state_path` status snapshot (preventing secret-bearing webhook/topic URLs from crossing the `0600` -> `0640` boundary); disabled HTTP redirects (`max_redirects = 0`) on `[webhooks.*]` and `[upstream]` `POST` clients so `3xx` responses cannot silently drop or re-POST payloads; tightened `bearer_token` validation to printable ASCII (`0x21..=0x7E`), eliminated path-reopen TOCTOU on `bearer_token_file` permission checks via single-`fd` `fstat`, logged world-readable secret warnings during daemon startup and `SIGHUP` reloads, and enforced printable-ASCII sanitization on `ntfy` headers.

### Fixed
- Suppressed redundant child `/64` and `/32` kernel ban insertions while an enclosing `/48` or `/24` prefix ban is already active, preventing ongoing IPv6/IPv4 rotation floods from re-populating child sets after promotion.

## [2.1.1] - 2026-12-02

Patch release fixing `aarch64-unknown-linux-musl` cross-compilation of `spritz-cloud` in `Dockerfile`.

### Fixed
- Installed `libc6-dev-arm64-cross` and enabled `set -eu` in the `cross-builder` stage of `Dockerfile` so `aarch64-unknown-linux-musl` static musl builds of `spritz` and `spritz-cloud` compile cleanly and fail fast on build errors.

## [2.1.0] - 2026-12-02

Feature release introducing privilege-separated threat & allowlist feeds via the zero-capability `spritz-cloud` companion (`CapEff=0`, Ed25519 verification, strict HTTPS/SSRF guardrails), local `AF_UNIX` ban-signal IPC, opt-in alert webhooks and batched HTTPS upstream reporting, zero-port `spritz-cloud` observability (`status`, JSON, Prometheus textfile), 16 curated embedded jails (`spritz init` / `spritz jail`), container `journald_matches`, RPM/DNF signed repo & multi-arch GHCR packaging, and an expanded 22-vector live security gate.

### Added
- **Batched HTTPS fleet/upstream signal uploader (`[upstream]` in `spritz-cloud` + `spritz-proto::ipc::SignalBatch`)**: Opt-in bounded background uploader that batches validated local `AF_UNIX` `signal_socket` events (`max_batch_size`, `flush_interval`, `events`/`jails`/`min_strike` filters, optional `node_id` or anonymous mode) and posts versioned `SignalBatch` JSON envelopes over strict HTTPS-only + SSRF-safe transport with exponential retry backoff, oldest-event shedding under outages, `SIGHUP` reload, and graceful shutdown flushing.
- **Zero-port `spritz-cloud` observability (`state_path`, `metrics_path`, and `spritz-cloud status`)**: Atomic JSON status snapshot (`0640`) and Prometheus `node_exporter` textfile (`0644`) exporting feed sync health, IPC counters, webhook delivery/rate-limit counters, and upstream batch metrics, plus `spritz-cloud status [--json | --prometheus]`.
- **GPG-signed YUM/DNF RPM repository & container deployment templates**: Added `scripts/build-rpm-repo.sh` (signed `.rpm` headers via `rpmsign`, `createrepo_c` per-arch repodata, detached `repomd.xml.asc`, `rpm/gpg.key`, and `rpm/spritz.repo`), wired automated APT + RPM repository publishing to `gh-pages` in `.github/workflows/release.yml`, expanded `scripts/test-rpm-docker.sh` to verify `dnf install`/`upgrade` from a GPG-signed repo (`gpgcheck=1`, `repo_gpgcheck=1`), and added hardened `deploy/docker-compose.yml` and `deploy/kubernetes-daemonset.yaml` sidecar templates.
- **Expanded live security gate (19 -> 22 vectors)**: Added live verification of allowlist feed `/0` poisoning & Ed25519 tamper resistance (Vector 20), `spritz-cloud` webhook/upstream HTTPS-only + loopback/IMDS SSRF + `max_per_minute` rate-limit enforcement (Vector 21), and `AF_UNIX` IPC target spoofing & oversized datagram rejection (Vector 22).
- **Allowlist feeds (`[feeds.<name>].mode = "allow"`)**: Dynamic CIDR allowlists (e.g., Cloudflare, Fastly, office/VPN ranges) load verified CIDRs directly into kernel `ignore_v4` / `ignore_v6` `return` sets and userspace ignore protection (blocking reactive bans, prefix coalescing, and block-feed drops while still enforcing hard `/8` v4 and `/16` v6 prefix floors, Ed25519 verification, and `max_age` staleness expiry).
- **HTTPS/SSRF-safe alert webhooks (`[webhooks.<name>]` in `spritz-cloud`)**: Opt-in Slack, Discord, and generic JSON webhooks fed by local `AF_UNIX` `signal_socket` events with bounded async queuing, per-webhook sliding-window rate limiting (`max_per_minute`), `events` / `jails` / `min_strike` filters, optional `bearer_token`, and strict HTTPS-only + SSRF protection.
- **Container & custom journald field selectors (`[jails.<name>].journald_matches`)**: Support validated `FIELD=VALUE` `journalctl` match filters (e.g., `CONTAINER_NAME=my-nginx`) for Docker/Podman containers logging to `systemd-journald`.
- **RPM packaging & multi-arch GHCR container publishing**: Added `scripts/package-rpm.sh`, `scripts/test-rpm-docker.sh` (AlmaLinux 9 E2E), CI `test-rpm` job, `.rpm` release assets (`x86_64` & `aarch64`), and multi-arch `linux/amd64,linux/arm64` GHCR publishing for `spritz` and zero-capability `spritz-cloud` (`packaging/docker/Dockerfile.release` & `Dockerfile` `runtime-cloud` stage).
- **Privilege-separated threat feeds (`[feeds.<name>]`) & zero-capability `spritz-cloud` companion**:
  - Dedicated `feed_v4` / `feed_v6` `nftables` interval sets (`policy memory;`, evaluated after `ignore_*` allowlists) with hard prefix floors (`/8` IPv4, `/16` IPv6), special-range stripping, entry caps, `max_age` staleness fail-open, live inotify reload, and Prometheus/JSON metrics.
  - Cryptographic Ed25519 detached `.sig` verification (`spritz-proto`) binding `feed_id`, authenticated `key_id` (zero-downtime multi-key rotation via `public_keys = [...]`), monotonic `serial` (anti-rollback), and `expires_at` inside both `spritz-cloud` and offline `spritz` core, with anti-rollback serial seeding from verified on-disk `.sig` files across restarts and one-shot syncs.
  - Ed25519 feed publishing CLI (`spritz-cloud keygen`, `spritz-cloud sign`, `spritz-cloud verify`) that pre-validates feeds before signing and supports multi-key verification.
  - Opt-in versioned local `AF_UNIX` `SOCK_DGRAM` IPC (`spritz-proto::ipc`, `[global].signal_socket = "/run/spritz/signals.sock"`) enabling non-blocking, fire-and-forget delivery of committed ban signals and periodic status snapshots from offline `spritz` core to zero-capability `spritz-cloud`.
  - Strict HTTPS-only `spritz-cloud` companion (`CapEff=0`, SSRF blocking against loopback/link-local/IMDS, optional internal `ca_cert`, structured `--log-format json`, jittered exponential retry backoff, and Debian `spritz-cloud` `.deb` package with `spritz.service.d/10-spritz-cloud.conf` systemd drop-in).
- **Curated jail catalog & CLI workflow**: 16 CI-audited drop-in jail profiles embedded in `spritz` (`spritz init`, `spritz jail list|show|enable|disable`) and installed to `/usr/share/spritz/jails/`.
- **Expanded CrowdSec comparison & live 19-vector security gate**: Added CrowdSec Community Edition to head-to-head performance and 18-vector security comparison benchmarks, plus live feed packet-drop, Ed25519 substitution/rollback replay, and zero-cap isolation E2E gates.

### Fixed
- Fixed systemd group permission handoff between `spritz.service` (`DynamicUser=yes`) and `spritz-cloud` (`/var/lib/spritz/feeds`, `0750 spritz-cloud:spritz`) by shipping `spritz.service.d/10-spritz-cloud.conf` (`SupplementaryGroups=spritz`) in the `spritz-cloud` package.
- Added `spritz-cloud` static musl archives, `.deb`, and `.rpm` packages to automated GitHub Releases in `.github/workflows/release.yml`.
- Enforced bounded `O_NONBLOCK` + `S_ISREG` regular-file reads when loading `cloud.toml` and `ca_cert` in `spritz-cloud`.

### Changed
- Streamlined `.github/workflows/release.yml` to focus purely on building and publishing static binaries, `.deb`/`.rpm` packages, signed APT/RPM repositories, and multi-arch GHCR images—removing release-time benchmarks, duplicate security-gate runs (already enforced in `.github/workflows/ci.yml`), and the post-release `chore/release-sync-*` PR against `main`.
- Consolidated shared duration parsing, RFC 3339 timestamp formatting, bounded regular-file reading, and special/SSRF IP classification into `spritz-proto::util`, removed unused internal methods, gated feed-signing helpers behind the `signing` feature, and moved feed reloading off the main log-ingestion thread onto `nft-writer`.

## [2.0.0] - 2026-12-01

Major security hardening and kernel scalability release introducing 4-layer `nftables` ban-set flood protection, complete removal of per-element `nftables` counters (eliminating per-CPU slab allocation per banned IP), hardened shipped log-matching patterns, and expanded 9-workload performance and 17-vector live security suites.

### Breaking Changes
- **Removed per-element `nftables` counters (`counter;`)** from all ban sets to eliminate `16 B × nr_possible_cpus` kernel `alloc_percpu` slab overhead per banned IP:
  - Removed `packets` and `bytes` fields from each item in `spritz status --json` (`bans[]`).
  - Removed `spritz_active_ban_dropped_packets` and `spritz_active_ban_dropped_bytes` gauges from `spritz status --prometheus`.
  - Removed `DROPPED PKTS` and `DROPPED BYTES` columns from human-readable `spritz status` output, replacing them with a header summary of monotonic per-family drop totals (`Total dropped: ... IPv4 pkts (... B), ... IPv6 pkts (... B)`).
  - Exact monotonic drop totals (`total_dropped_{packets,bytes}_{v4,v6}` in `--json` and `spritz_dropped_{packets,bytes}_total` in `--prometheus`) remain maintained at O(1) cost by the `prerouting` drop rules.
  - **Seamless upgrade from `v1.0.x`**: existing `v1.0.x` tables whose ban sets still carry `counter;` are automatically migrated on startup while preserving all active kernel bans; existing `spritz.toml` files require no changes.

### Added
- **4-layer kernel ban-set flood protection** against distributed botnet and IPv6 prefix-rotation slab exhaustion:
  - **Layer 1 (always on)**: `policy memory;` on all 4 ban sets (`banned_v4`, `banned_v4_24`, `banned_v6`, `banned_v6_48`) with zero per-element counters.
  - **Layer 2 (prefix coalescing)**: automatic IPv6 `/64` → `/48` promotion (`[global].coalesce_v6_48_threshold`, default `16`, `0` disables) and opt-in IPv4 `/32` → `/24` promotion (`[global].coalesce_v4_24_threshold`, default `0`, `2..=256` enables) backed by O(1) masked `prerouting` drop rules, strictly refusing any prefix overlapping `ignore_ips`, `ignore_self`, or special/non-routable ranges. CLI `spritz ban` / `spritz unban` now also accept IPv4 `/24` and IPv6 `/48` prefixes.
  - **Layer 3 (high-watermark pressure shedding)**: above `[global].ban_pressure_watermark` (default `8192`), sheds element `comment` strings and linearly scales first-strike ban TTLs down to `[global].ban_pressure_min_time` (default `"5m"`), while repeat offenders (`strike > 1`) retain their full escalated duration.
  - **Layer 4 (fail-closed eviction cap)**: `[global].max_active_bans` (default `65536`) prunes expired entries and atomically evicts soonest-to-expire entries in the same `nft -f -` transaction so new attackers are always banned while kernel memory stays strictly bounded.
- Expanded live benchmark and security verification suites:
  - Performance suite expanded from 7 to **9 workloads** (adding 2,000 high-cardinality IPv4 bans with `nft -j` wire size / `status` latency and a 256-subnet IPv6 `/48` rotation flood).
  - Live security suite expanded from 13 to **17 vectors** (`17/17 PROTECTED`), adding OpenSSH `SSH2_MSG_DISCONNECT` & `KEXINIT` `[` spoofing, Nginx Basic Auth trailing `Referer:` spoofing, IPv6 `/48` coalescing + ignore-overlap safety, and kernel ban-set flood cap verification.

### Security
- **OpenSSH log-injection hardening**: `^`-anchored all shipped `[jails.sshd]` patterns in `spritz.toml.example` (supporting both journald and syslog/ISO-8601 prefixes) and replaced `[^\[]+` with `.+` on `Unable to negotiate` to block preauth `SSH2_MSG_DISCONNECT` and `KEXINIT` `[` victim-IP spoofing.
- **Nginx Basic Auth `Referer:` spoofing fix**: tightened shipped `[jails.nginx-auth]` patterns to bind usernames with `[^:]*` and match the real `, client: <HOST>, server: [^,]+, request: "` position before attacker-controlled trailing `referrer:` headers.
- **Regex safety linter**: extended `spritz check --strict` to warn on unanchored patterns without `^`/`\A`, unanchored `syslog_identifier`-only journald jails (forgeable by unprivileged local users), and risky trailing `.*$` after `<HOST>` on `^`-anchored patterns.
- **Cross-jail / delayed-log ban downgrade prevention**: tracked active ban deadlines in the writer so shorter jails or delayed auth logs (e.g. `LoginGraceTime`) cannot overwrite and shorten an active longer ban.
- **IPv4 link-local / cloud IMDS protection**: added `169.254.0.0/16` (including `169.254.169.254`) to `is_unbannable_special` and `ignore_defaults`, and rejected non-`/128` IPv4-mapped IPv6 CIDRs in CLI `ban`/`unban`.
- **CLI & config hardening**: sanitized ANSI/control sequences in `spritz test --unmatched` output, rejected non-regular files and >4 MiB inputs when reading `spritz.toml` and `jails_dir` drop-ins (`O_NONBLOCK` + `S_ISREG`), and bounded `systemd_units` / `ignore_interfaces` / comment inputs.
- **Supply-chain CI hardening**: pinned all GitHub Actions to full commit SHAs, pinned Docker base images to digests, scoped `release.yml` job permissions to least privilege, and avoided leaking git credentials in `gh-pages` push URLs.

### Performance
- Factored common regex prefixes in `compile_combined_fail` and used ASCII character classes in shipped `sshd` / `<HOST>` patterns, eliminating redundant prefix scans in multi-pattern jails.
- Dropping per-element `nftables` counters reduced `nft -j` dump payload size by ~31% and sped up `spritz status` by 1.34×–1.56× at 200–2,000 active bans.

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

[Unreleased]: https://github.com/rescue-cats/spritz/compare/v2.2.1...HEAD
[2.2.1]: https://github.com/rescue-cats/spritz/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/rescue-cats/spritz/compare/v2.1.1...v2.2.0
[2.1.1]: https://github.com/rescue-cats/spritz/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/rescue-cats/spritz/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/rescue-cats/spritz/compare/v1.0.1...v2.0.0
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
