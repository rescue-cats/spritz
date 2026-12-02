# Configuration & Operations Guide

This guide documents all `spritz.toml` options, firewall and IPv6 semantics, runtime operations (`SIGHUP`, systemd, observability), and the stability contract.

See [`spritz.toml.example`](../spritz.toml.example) for a complete, ready-to-use configuration.

---

## Configuration Schema (`spritz.toml`)

Unknown keys are rejected (`deny_unknown_fields`) to catch typos immediately during `spritz check` or startup.

All durations use human-readable syntax (`30s`, `10m`, `1h`, `24h`, `7d`) and must be at least `1s`.

### `[global]`

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `nft_bin` | path | `"/usr/sbin/nft"` | Path to the `nft` binary. |
| `journalctl_bin` | path | `"/usr/bin/journalctl"` | Path to the `journalctl` binary (only needed when at least one jail uses journald). |
| `nft_table` | string | `"spritz"` | `inet` nftables table name (`[A-Za-z][A-Za-z0-9_-]{0,63}`, excluding reserved nftables keywords). |
| `jails_dir` | path | omitted (disabled) | Optional directory of drop-in `*.toml` jail files (relative paths resolve against `spritz.toml`'s parent directory). |
| `find_time` | duration | `"10m"` | Default sliding window for counting failed attempts per IP. |
| `ban_time` | duration | `"1h"` | Default kernel nftables set element timeout for new bans. |
| `ban_time_multiplier` | float | omitted (disabled) | Optional progressive ban multiplier (`>= 1.0`; `1.0` or omitted disables escalation). |
| `ban_time_max` | duration | `"24h"` (or `ban_time` if larger) | Cap for progressive ban duration when escalation is enabled. Must be `>= ban_time`. |
| `ban_time_decay` | duration | `"24h"` | In-memory decay window for repeat-offender strikes (zero-DB). |
| `max_retries` | integer | `5` | Default failures within `find_time` required to trigger a ban (`>= 1`). |
| `max_tracked_ips` | integer | `65536` | Default per-jail memory cap on tracked IPs (`>= 1`). |
| `max_line_bytes` | integer | `16384` | Maximum log line length matched in full (`64..=65535`). Longer lines are safely truncated and skip `$`/`\z`-anchored patterns. |
| `coalesce_v6_48_threshold` | integer | `16` | Coalesce active IPv6 `/64` bans sharing a non-ignored `/48` into a single `banned_v6_48` element once this many distinct `/64`s trigger (`0` disables, else `>= 2`). |
| `coalesce_v4_24_threshold` | integer | `0` (disabled) | Opt-in IPv4 `/24` coalescing into `banned_v4_24` once this many distinct `/32`s in a non-ignored `/24` trigger (`0` disables, else `2..=256`). Disabled by default to avoid CGNAT/office collateral blocks. |
| `ban_pressure_watermark` | integer | `8192` | Active-ban count at which flood-pressure relief engages: sheds element comments and scales first-strike TTLs linearly down toward `ban_pressure_min_time` (repeat offenders keep full escalated TTLs). `0` disables. |
| `ban_pressure_min_time` | duration | `"5m"` | Floor TTL for first-strike bans under flood pressure (`>= 1s`). |
| `max_active_bans` | integer | `65536` | Hard fail-closed ceiling on active kernel ban entries (`0` disables; if both non-zero, must be `>= ban_pressure_watermark`). Evicts soonest-to-expire entries atomically so new attackers are always banned. |
| `log_format` | `"text"` \| `"json"` | `"text"` | Daemon log output format on `stderr` (overridable via `spritz run --log-format`). |
| `signal_socket` | path | omitted (disabled) | Optional local `AF_UNIX` `SOCK_DGRAM` path (e.g. `"/run/spritz/signals.sock"`) for non-blocking, fire-and-forget emission of committed ban signals and periodic status snapshots to zero-capability `spritz-cloud`. |
| `ignore_defaults` | bool | `true` | Automatically protects `127.0.0.0/8`, `169.254.0.0/16` (IPv4 link-local / cloud IMDS), `::1/128`, and `fe80::/10` in both userspace and kernel `return` rules. |
| `ignore_self` | bool | `true` | Auto-discovers this host's local interface IPs via `/proc/net/*` and protects them in userspace and kernel ignore sets. |
| `ignore_self_refresh` | duration | omitted (disabled) | Optional periodic re-scan interval for `ignore_self` (useful for DHCP, WireGuard, or Tailscale hosts). Zero overhead when omitted. |
| `ignore_interfaces` | list of strings | `[]` | Exact ingress interface names (`iifname`) ignored at the top of the `prerouting` chain (e.g. `["lo", "wg0", "tailscale0"]`). Emits zero rules when empty. |
| `ignore_ips` | list of CIDR/IP strings | `[]` | Global ignore list of IPv4/IPv6 addresses or CIDRs enforced in both userspace and kernel `return` rules. |

### `[jails.<name>]`

Jail names must match `[A-Za-z0-9_.:/ -]{1,64}` and are stored in the nftables element comment (`reason`).

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | bool | `true` | Set `false` to skip the jail (still inspectable with `--include-disabled` in `check` / `test`). |
| `log_path` | path | — | Plain log file to tail (supports rotation, `copytruncate`, and missing parent directories). Mutually exclusive with journald selectors. |
| `systemd_units` | string \| list of strings | `[]` | One or more systemd units passed to `journalctl -u` (e.g. `"postfix.service"` or `["ssh.service", "sshd.service"]`). Mutually exclusive with `log_path`. |
| `syslog_identifier` | string | — | Optional `journalctl -t` syslog identifier. Always pair with `systemd_units` or `journald_matches` on multi-user hosts (`SYSLOG_IDENTIFIER` alone is forgeable by unprivileged local users and triggers a `--strict` warning). |
| `journald_matches` | list of strings | `[]` | Optional raw `journalctl` `FIELD=VALUE` match filters (e.g. `["CONTAINER_NAME=my-nginx"]` or `["CONTAINER_TAG=edge-proxy"]` for Docker/Podman journald logging drivers). Keys must match `[A-Z_][A-Z0-9_]{0,63}` and values `[A-Za-z0-9._:@/-]{1,128}`. Mutually exclusive with `log_path`. |
| `fail_regexes` | list of strings | **required** | Linear-time Rust regex patterns. Each must contain `<HOST>` or a named `(?P<ip>...)` capture group. |
| `ignore_regexes` | list of strings | `[]` | Optional linear-time Rust regex patterns; matching lines are ignored for this jail. |
| `find_time` | duration | inherits `[global]` | Jail-specific failure window. |
| `ban_time` | duration | inherits `[global]` | Jail-specific base ban timeout. |
| `ban_time_multiplier` | float | inherits `[global]` | Jail-specific escalation multiplier (`1.0` disables inherited escalation). |
| `ban_time_max` | duration | inherits `[global]` | Jail-specific maximum escalated ban duration. |
| `ban_time_decay` | duration | inherits `[global]` | Jail-specific escalation strike decay window. |
| `max_retries` | integer | inherits `[global]` | Jail-specific failure threshold. |
| `max_tracked_ips` | integer | inherits `[global]` | Jail-specific tracked-IP memory cap. |
| `ignore_ips` | list of CIDR/IP strings | `[]` | Additional userspace ignore entries merged with `[global].ignore_ips`. |

### Drop-In Jail Files (`jails_dir`)

For multi-service servers or configuration management (Ansible, Nix, Puppet), you can split jails into separate files alongside or instead of inline `[jails.*]` blocks in `spritz.toml`:

```toml
# /etc/spritz/spritz.toml
[global]
jails_dir = "/etc/spritz/jails.d"
```

```toml
# /etc/spritz/jails.d/10-nginx.toml
[jails.nginx-botsearch]
log_path = "/var/log/nginx/access.log"
max_retries = 3
fail_regexes = ['^<HOST> \S+ \S+ \[[^\]]+\] "(?:GET|POST|HEAD) /(?:wp-login\.php|\.env)[^"]*" (?:403|404) ']
```

Rules for `jails_dir`:
- **Explicit opt-in:** Disabled when omitted; returns an error if the configured directory does not exist.
- **Deterministic & safe:** Loads non-hidden `*.toml` regular files (including symlinks to regular files) in lexicographical filename order, rejecting non-regular files (FIFOs, sockets, device nodes) and files exceeding 4 MiB.
- **No `[global]` tampering or silent overrides:** Drop-in files may only declare `[jails.<name>]` sections (any `[global]` or unknown key is rejected), and duplicate jail names across `spritz.toml` and `jails_dir` files return a hard error.
- **Live reload:** Adding, editing, or removing drop-in files takes effect cleanly on `SIGHUP` (`systemctl reload spritz`) and is validated by `spritz check --strict` and `spritz test`.

---

## Writing Safe `fail_regexes` Patterns

`spritz` uses Rust's `regex` engine (guaranteed linear time — immune to ReDoS/catastrophic backtracking) and compiles multi-pattern jails into a single combined alternation automaton whenever possible.

To prevent **log-injection IP spoofing** (where an attacker puts `from 1.2.3.4` inside a username, HTTP path, or SMTP parameter):

1. **Always anchor to the start of the line (`^`)** (with an optional syslog/daemon prefix if tailing plain files) so attacker-controlled text in other messages from the same service (such as OpenSSH `Received disconnect` or `Unable to negotiate ... Their offer:`) cannot match mid-line.
2. **Anchor to the end (`$`) when a wildcard (`.*` / `.+`) precedes `<HOST>`** and use greedy wildcards before `<HOST>` so attacker-controlled usernames/URIs cannot spoof an earlier victim IP. Avoid unnecessary trailing `.*$` on patterns where `<HOST>` is already locked to a bounded `^`-anchored prefix (e.g. Nginx/Caddy logs) so oversized trailing fields do not trigger truncation-skip evasion.
3. **Validate with strict linting before deploying:**
   ```bash
   spritz check -c /etc/spritz/spritz.toml --strict
   spritz test  -c /etc/spritz/spritz.toml --strict /var/log/auth.log
   ```

Note: When a log line exceeds `max_line_bytes`, `spritz` truncates it and automatically skips `$`/`\z`-anchored patterns on that line so a padded log entry cannot fabricate a fake line ending. For `journald` jails, note that `journalctl --output=cat` emits raw multi-line `MESSAGE` payloads verbatim; avoid monitoring services that log unsanitized multi-line user input to the journal.

---

## Firewall & IPv6 Semantics

### `inet` Table at `prerouting` / `raw` Priority (`-300`)
- `spritz` creates a dedicated `table inet <nft_table>` with a `prerouting` chain at priority `raw` (`-300`) and policy `accept`.
- Dropping at `raw` prerouting runs **before `conntrack`**, which immediately severs active TCP connections (such as long-lived SSH/HTTP sessions) and protects both host services and forwarded container traffic (Docker/Podman/LXC) without touching your existing firewall tables.
- **Rule order inside `prerouting`:**
  1. `iifname { ... } return` (only emitted when `ignore_interfaces` is non-empty)
  2. `ip saddr @ignore_v4 return` and `ip6 saddr @ignore_v6 return`
  3. `ip saddr @banned_v4 counter drop` and `ip saddr & 255.255.255.0 @banned_v4_24 counter drop`
  4. `ip6 saddr & ffff:ffff:ffff:ffff:: @banned_v6 counter drop` and `ip6 saddr & ffff:ffff:ffff:: @banned_v6_48 counter drop`
- **Kernel memory protection (4 layers):**
  1. All ban sets use `policy memory;` and omit per-element `counter` (saving `16 B × nr_possible_cpus` per banned IP; exact monotonic drop counters are maintained at O(1) cost by the `prerouting` drop rules).
  2. Dense IPv6 `/64` floods within one `/48` automatically coalesce into a single `banned_v6_48` element (opt-in for IPv4 `/24`), strictly refusing any prefix overlapping `ignore_ips`, `ignore_self`, or special ranges.
  3. Above `ban_pressure_watermark`, new bans shed element comments and shorten first-strike TTLs smoothly toward `ban_pressure_min_time`, while repeat offenders (`strike > 1`) retain full escalated TTLs.
  4. At `max_active_bans`, soonest-to-expire entries are atomically evicted in the same `nft -f -` transaction so new attackers are never ignored while kernel slab remains strictly bounded.
- **Container & VPN note:** Because `prerouting` sees packets before routing/NAT, add trusted VPN or internal management interfaces to `ignore_interfaces` (e.g. `wg0`, `tailscale0`) and trusted subnets to `ignore_ips`. `ignore_self = true` already protects the host's own interface addresses (including Docker bridge host IPs).

### IPv6 `/64` Prefix Normalization
- IPv6 attackers routinely rotate through addresses inside a single `/64` allocation. `spritz` normalizes all IPv6 addresses to their `/64` network prefix (zeroing the lower 64 bits) for tracking, banning, and manual `ban`/`unban` commands.
- IPv4-mapped IPv6 addresses (`::ffff:203.0.113.42`) are automatically unmapped to native IPv4 (`203.0.113.42`).
- Special/non-routable addresses (`0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, multicast, broadcast, `::/64`, `fe80::/10`, `ff00::/8`) are refused unconditionally.
- **Shared `/64` allowlist note:** To prevent collateral lockout, any `/128` IPv6 entry in `ignore_ips` (or discovered via `ignore_self = true`) protects its entire `/64` prefix in userspace `contains_key`. On multi-tenant networks where unrelated hosts share the same `/64` as the server or an ignored `/128`, neighbors in that `/64` will not be banned automatically.

---

## Runtime Operations

### Live Reload (`SIGHUP`)
Send `SIGHUP` (or run `sudo systemctl reload spritz`) after editing `/etc/spritz/spritz.toml`:
- Validates and compiles the new configuration **before** applying any changes; an invalid config leaves the running daemon untouched.
- Preserves all active kernel bans and in-memory failure/escalation trackers for surviving jails.
- Atomically updates kernel ignore sets (`ignore_v4`, `ignore_v6`) and rebuilds the chain if `ignore_interfaces` changed (`nft_table` requires a restart).

### Self-Healing nftables Recovery
If an external firewall script or `systemctl restart nftables` flushes `table inet spritz`, the next ban attempt detects the missing table/set and automatically re-initializes the table, ignore sets, and rules (rate-limited to avoid retry storms).

### Systemd Hardening & Log Permissions
[`contrib/spritz.service`](../contrib/spritz.service) runs unprivileged via `DynamicUser=yes` with only `CAP_NET_ADMIN` and `SupplementaryGroups=adm systemd-journal`:
- If you tail files owned by another group (e.g. `/var/log/nginx/error.log` readable by `nginx` or `www-data`, or `/var/log/caddy/access.log` readable by `caddy`), add that group via a systemd drop-in:
  ```bash
  sudo systemctl edit spritz
  ```
  ```ini
  [Service]
  SupplementaryGroups=adm systemd-journal nginx
  ```
- `spritz` opens log files with `O_NONBLOCK` and verifies `S_ISREG` (regular file), rejecting FIFOs, sockets, and device nodes so a misconfigured path can never block the daemon.

---

## Observability & Machine-Readable Schemas

### Prometheus Metrics (`node_exporter` Textfile Collector)
`spritz` intentionally opens no HTTP listener. Export metrics periodically via a systemd timer or cron into `node_exporter`'s textfile directory:

```bash
spritz status --prometheus > /var/lib/node_exporter/textfile_collector/spritz.prom.$$ \
  && mv /var/lib/node_exporter/textfile_collector/spritz.prom.$$ \
        /var/lib/node_exporter/textfile_collector/spritz.prom
```

Exported metrics:
- `spritz_table_exists{table}` (gauge)
- `spritz_active_bans{table,family}` (gauge)
- `spritz_ignore_entries{table,family}` (gauge)
- `spritz_dropped_packets_total{table,family}` (monotonic kernel rule counter)
- `spritz_dropped_bytes_total{table,family}` (monotonic kernel rule counter)
- `spritz_feed_entries{table,family}` (gauge — CIDR entries in `feed_v4` / `feed_v6`)
- `spritz_feed_dropped_packets_total{table,family}` (monotonic kernel feed rule counter)
- `spritz_feed_dropped_bytes_total{table,family}` (monotonic kernel feed rule counter)
- `spritz_active_bans_by_jail{table,jail}` (gauge)

### JSON Status (`spritz status --json`)
Returns a single JSON object containing `table`, `exists`, `ignore_v4`, `ignore_v6`, `bans` (each with `ip`, `family`, `timeout_secs`, `expires_secs`, `comment`), `total_dropped_{packets,bytes}_{v4,v6}`, `feed_{v4,v6}_count`, and `feed_dropped_{packets,bytes}_{v4,v6}`.

### Structured Daemon Logs (`--log-format json` / `log_format = "json"`)
Emits one NDJSON object per line to `stderr` with UTC RFC 3339 `ts`, `level`, `event`, and event-specific fields (e.g. `"event": "ban"` includes `jail`, `ip`, `timeout_secs`, `strike`).

---

## External Feeds (`[feeds.<name>]`), `spritz-cloud` & Webhooks

`spritz` core stays strictly offline (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`) and enforces local IP/CIDR files via inotify in two modes:
- **`mode = "block"` (default)**: populates dedicated `feed_v4` / `feed_v6` `nftables` interval sets (`flags interval; auto-merge; policy memory;`), evaluated **after** `ignore_interfaces` / `ignore_v4` / `ignore_v6` `return` rules and **before** reactive `banned_*` rules. When no block feeds are configured, zero feed sets or chain rules are emitted.
- **`mode = "allow"`**: merges verified CIDRs into kernel `ignore_v4` / `ignore_v6` `return` sets **and** userspace ignore protection (preventing reactive bans, prefix coalescing, and block-feed drops against dynamic CDN/edge/office IP lists such as Cloudflare or Fastly).

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | Toggle feed without deleting config. |
| `mode` | `"block"` | `"block"` (drop via `feed_v4`/`feed_v6`) or `"allow"` (allowlist via `ignore_v4`/`ignore_v6` and userspace ban protection). |
| `path` | *(required)* | Local CIDR file path (newline-delimited IPs/CIDRs; `#` and `;` inline comments supported, e.g. Spamhaus DROP or Cloudflare IP lists). Relative paths resolve against `spritz.toml`'s directory. |
| `min_v4_prefix` | `8` | Minimum allowed IPv4 CIDR prefix length (`8..=32`). Broader prefixes (e.g. `0.0.0.0/0`) reject the entire feed atomically in both `block` and `allow` modes. |
| `min_v6_prefix` | `16` | Minimum allowed IPv6 CIDR prefix length (`16..=128`). |
| `max_entries` | `100000` | Maximum parsed entries per feed. |
| `max_file_bytes` | `8388608` | Maximum feed file size in bytes (8 MiB, enforced with `O_NONBLOCK` regular-file check). |
| `max_age` | *(none)* | Optional staleness TTL (e.g. `"48h"`); expired feeds fail open cleanly. |
| `public_key` | *(none)* | Optional 64-char hex Ed25519 public key. When set, requires a valid, unexpired detached `<path>.sig` signature verified inside `spritz` core, cryptographically bound to `feed_id`, optional `key_id`, and monotonic `serial` (anti-rollback). Mutually exclusive with `public_keys`. |
| `public_keys` | `[]` | Optional list of up to 8 trusted 64-char hex Ed25519 public keys enabling zero-downtime key rotation (`[old_key, new_key]`), with O(1) authenticated `key_id` selection and anti-rollback serial carry-over across `SIGHUP`. Mutually exclusive with `public_key`. |
| `feed_id` | `<section name>` | Optional expected feed identifier bound into the Ed25519 `.sig` envelope (`feed:` field) to prevent cross-feed substitution under a shared signing key. |

Self-hosters and publishers can generate keys, validate & sign feeds, and verify `.sig` envelopes offline with `spritz-cloud`:

```bash
spritz-cloud keygen --out /root/feed-signing.seed
spritz-cloud sign --key /root/feed-signing.seed --feed-id my-feed --serial 1 --expires-in 48h my-feed.list
spritz-cloud verify --public-key <hex> --feed-id my-feed --min-serial 1 my-feed.list
```

To automatically sync public or signed HTTPS feeds and optionally forward local `AF_UNIX` ban & status events (`signal_socket = "/run/spritz/signals.sock"`) to Slack, Discord, or custom HTTPS webhooks with strict privilege separation, install the optional zero-capability companion **`spritz-cloud`** (`/etc/spritz/cloud.toml`, mode `0600` owned by `spritz-cloud:root`; see [`cloud.toml.example`](../cloud.toml.example)). Both the Debian (`.deb`) and RHEL/Fedora/AlmaLinux (`.rpm`) `spritz-cloud` packages automatically provision the `spritz-cloud` user, `spritz` group, `/var/lib/spritz/feeds` (`0750 spritz-cloud:spritz`), `/run/spritz` (`RuntimeDirectory=spritz`, mode `0750`), and the `spritz.service.d/10-spritz-cloud.conf` systemd drop-in ([`contrib/spritz-cloud-dropin.conf`](../contrib/spritz-cloud-dropin.conf)) granting `spritz.service` `SupplementaryGroups=spritz` and `ReadWritePaths=-/run/spritz`; static-binary installs should install that drop-in manually under `/etc/systemd/system/spritz.service.d/`. `spritz-cloud` strictly enforces HTTPS-only (plain `http://` URLs and HTTPS-to-HTTP redirect downgrades are never allowed), blocks SSRF connections to loopback/link-local/cloud-metadata ranges (supporting optional `global.ca_cert` for internal enterprise HTTPS mirrors), pre-validates syntax/prefix floors/signatures/serials (seeding anti-rollback serials from existing verified on-disk `.sig` files across restarts), and writes atomically into `/var/lib/spritz/feeds/`, where `spritz` reloads them live via inotify.

### Alert Webhooks (`[webhooks.<name>]` in `cloud.toml`)

Enabled `[webhooks.<name>]` targets require `[global].signal_socket` to be configured in both `spritz.toml` and `cloud.toml`. Deliveries run asynchronously from a bounded in-memory queue (never blocking feed syncs or `spritz` core) using the same HTTPS-only + SSRF-blocking HTTP client (with `RedirectAuthHeaders::Never`). You can verify any configured webhook before enabling it with `spritz-cloud test-webhook <name> -c /etc/spritz/cloud.toml`.

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | Toggle webhook without deleting config. |
| `url` | *(required)* | Strict `https://` destination URL (`http://` and SSRF destinations are rejected). |
| `format` | `"json"` | Payload format: `"json"` (versioned `spritz-proto::ipc` JSON), `"slack"` (`{"text": ...}`), `"discord"` (`{"content": ...}`), or `"ntfy"` (plain-text body with `Title`, `Priority`, and `Tags` headers). |
| `events` | `["ban"]` | Non-empty list of event types to deliver (`"ban"`, `"status"`). |
| `jails` | `[]` | Optional jail name filter for `ban` events (empty matches all jails). |
| `min_strike` | `1` | Minimum escalation strike count required to fire a `ban` webhook (`>= 1`). |
| `max_per_minute` | `30` | Per-webhook 60-second sliding-window rate limit (`1..=600`). |
| `bearer_token` | *(none)* | Optional `Authorization: Bearer <token>` header (mutually exclusive with `bearer_token_file`). |
| `bearer_token_file` | *(none)* | Path to a regular UTF-8 secret file (max 4 KiB, reloaded on `SIGHUP`, world-readable warning in `check`). Also supported on `[feeds.<name>]` and `[upstream]`. |

### Batched HTTPS Upstream Signal Uploader (`[upstream]` in `cloud.toml`)

Opt-in `[upstream]` collects validated `AF_UNIX` `signal_socket` events inside zero-capability `spritz-cloud`, batches them in a bounded queue (oldest-event shedding under prolonged outages so memory stays strictly capped), and posts versioned `spritz-proto::ipc::SignalBatch` JSON envelopes (`{"v": 1, "sent_at_unix": ..., "node_id": ..., "events": [...]}`) over the same HTTPS-only + SSRF-blocking transport with a stable per-batch `Idempotency-Key` across retries, `Retry-After` clamping on `429`/`503`, poison-batch dropping on `400`/`413`/`422`, exponential retry backoff, and graceful shutdown flushing. See [`docs/PROTOCOL.md`](PROTOCOL.md) for the complete wire specification.

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | Toggle upstream signal batching without deleting config. |
| `url` | *(required)* | Strict `https://` collector endpoint (`http://` and SSRF destinations are rejected). |
| `node_id` | *(none)* | Optional node identifier (`1..=64` ASCII alphanumeric, `-`, `_`, `.`). Omit for anonymous signal sharing. |
| `bearer_token` | *(none)* | Optional `Authorization: Bearer <token>` header (mutually exclusive with `bearer_token_file`). |
| `bearer_token_file` | *(none)* | Path to a regular UTF-8 secret file (max 4 KiB, reloaded on `SIGHUP`). |
| `compress` | `"none"` | Upload payload encoding: `"none"` (plain UTF-8 JSON) or `"gzip"` (`Content-Encoding: gzip`). |
| `events` | `["ban"]` | Non-empty list of event types to batch (`"ban"`, `"status"`). |
| `jails` | `[]` | Optional jail name filter for `ban` events (empty matches all jails). |
| `min_strike` | `1` | Minimum escalation strike count required to include a `ban` event (`>= 1`). |
| `flush_interval` | `"30s"` | Maximum time between batch flushes when events are queued. |
| `max_batch_size` | `50` | Maximum events per HTTPS POST (`1..=500`). |

### `spritz-cloud` Health & Prometheus Textfile Observability

Like `spritz` core, `spritz-cloud` opens **zero inbound TCP ports**. Configure optional `[global]` file paths in `/etc/spritz/cloud.toml` for atomic observability:
- `state_path = "/run/spritz/cloud-status.json"` — atomically written JSON health snapshot (`0640`), inspectable via `spritz-cloud status [-c /etc/spritz/cloud.toml] [--state <path>] [--json | --prometheus]`.
- `metrics_path = "/var/lib/node_exporter/textfile_collector/spritz-cloud.prom"` — atomically written Prometheus textfile (`0644`) exporting `spritz_cloud_up`, `spritz_cloud_feed_{v4,v6}_cidrs`, `spritz_cloud_feed_last_sync_timestamp_seconds`, `spritz_cloud_feed_consecutive_failures`, `spritz_cloud_feed_sync_total`, `spritz_cloud_ipc_events_total`, `spritz_cloud_webhook_deliveries_total`, and `spritz_cloud_upstream_{batches_total,events_sent_total,events_dropped_total,consecutive_failures}`.

---

## Curated Jail Profiles (`spritz init` & `spritz jail`)

`spritz` embeds 16 CI-audited jail profiles (also installed to `/usr/share/spritz/jails/` in `.deb` packages). There are no hidden runtime presets — `spritz init` and `spritz jail enable <name>` materialize explicit, human-editable `.toml` drop-in files into `jails_dir`:

```bash
sudo spritz init --dry-run                 # Preview auto-detected services & starter config
sudo spritz jail list                      # List all 16 curated profiles and enabled status
sudo spritz jail enable nginx-botsearch    # Write /etc/spritz/jails.d/nginx-botsearch.toml
sudo spritz check --strict                 # Validate config, regex safety, and feeds
```

---

## Stability & Versioning Policy

Starting with `v1.0.0`, `spritz` follows Semantic Versioning (`MAJOR.MINOR.PATCH`):
- **Covered by SemVer 1.0:** CLI subcommands/flags/exit codes, `spritz.toml` keys/defaults, `status --json` fields, `status --prometheus` metric/label names, and `--log-format json` core fields (`ts`, `level`, `event`, `ban` fields). New optional fields or metrics may be added in minor releases.
- **Not covered by SemVer:** Internal Rust modules under `crates/*/src/` (present solely for binary/integration tests) and human-readable text log formatting.
