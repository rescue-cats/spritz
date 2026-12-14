# `spritz` Wire & Feed Protocol Specification (`v1`)

This document specifies the open, versioned contracts implemented by `spritz`, `spritz-cloud`, and `spritz-proto`. Any independent or private hub/aggregator, feed publisher, or telemetry collector can implement these contracts without coupling to internal Rust APIs.

---

## 1. Local IPC (`AF_UNIX` `SOCK_DGRAM`, `v1`)

`spritz` core emits non-blocking, fire-and-forget JSON datagrams over a local Unix datagram socket (`[global].signal_socket`, default `/run/spritz/signals.sock`, socket mode `0620` owned by `spritz-cloud:spritz`).

- **Transport**: `AF_UNIX`, `SOCK_DGRAM`, non-blocking sender (`EAGAIN`/`ENOBUFS` dropped silently so firewall writes never stall).
- **Hard datagram limit**: `4096` bytes (`MAX_IPC_DATAGRAM_BYTES`). Oversized or malformed datagrams are rejected and counted in `ipc.invalid_datagrams_total`.
- **Protocol version**: `v = 1` (`IPC_PROTOCOL_VERSION`). Any other `v` is rejected.

### 1.1 `ban` Event

Emitted immediately after `spritz` commits a ban to kernel `nftables`:

```json
{
  "type": "ban",
  "v": 1,
  "ts_unix": 1796234400,
  "jail": "sshd",
  "target": "198.51.100.77",
  "family": "ipv4",
  "timeout_secs": 3600,
  "strike": 1,
  "coalesced": false
}
```

Validation rules enforced by `spritz_proto::ipc::validate_ipc_event`:
- `jail`: `1..=64` ASCII characters from `[A-Za-z0-9_.:/ -]`.
- `family`: `"ipv4"` or `"ipv6"`.
- `target`: valid IP or CIDR matching `family`, **strictly rejecting** special/non-routable ranges: IPv4 `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` (link-local / IMDS), `224.0.0.0/4` (multicast), and `240.0.0.0/4` (reserved/broadcast); IPv6 `::/64` (unspecified, loopback `::1`), `::ffff:0:0/96` (IPv4-mapped), `fe80::/10` (link-local), and `ff00::/8` (multicast).
- `timeout_secs >= 1`, `strike >= 1`.

### 1.2 `status_snapshot` Event

Emitted periodically (~60s) and on startup/reload so zero-capability consumers observe health without holding `CAP_NET_ADMIN`:

```json
{
  "type": "status_snapshot",
  "v": 1,
  "ts_unix": 1796234400,
  "table": "spritz",
  "active_bans": 12,
  "feed_v4_cidrs": 4200,
  "feed_v6_cidrs": 310,
  "jails_count": 4,
  "feeds_count": 2
}
```

---

## 2. Upstream Signal Ingest (`HTTPS POST`, `SignalBatch v1`)

Configured via `[upstream]` in `cloud.toml`. `spritz-cloud` batches validated `IpcEvent`s in bounded memory (`max_batch_size` `1..=500`, `flush_interval`, hard pending buffer cap `2048` with oldest-event shedding) and posts them over HTTPS.

### 2.1 Request Format

- **Method & URL**: `POST <upstream.url>` (`https://` strictly required; loopback, link-local, IMDS `169.254.169.254`, unspecified, and multicast targets are blocked by the SSRF resolver). HTTP redirects are **disabled** (`max_redirects = 0`; any `3xx` response is treated as a transient error so batches are never converted to `GET` or re-POSTed to another host).
- **Headers**:
  - `Content-Type: application/json`
  - `User-Agent: spritz-cloud/<version>`
  - `Idempotency-Key: <32-char lowercase hex>` — 128-bit per-batch identifier generated once when the batch is formed and **preserved identically across retries** of that batch (including across `SIGHUP` token rotation on the same URL). Receivers can deduplicate timed-out retries using `(authenticated_identity, Idempotency-Key)`.
  - `Content-Encoding: gzip` — present **only** when `[upstream].compress = "gzip"` (default is `"none"`, plain UTF-8 JSON).
  - `Authorization: Bearer <token>` — present when `bearer_token` or `bearer_token_file` is configured (defense-in-depth `RedirectAuthHeaders::Never` is also set).

### 2.2 JSON Body (`SignalBatch v1`)

```json
{
  "v": 1,
  "sent_at_unix": 1796234405,
  "node_id": "edge-eu-01.prod",
  "events": [
    {
      "type": "ban",
      "v": 1,
      "ts_unix": 1796234400,
      "jail": "sshd",
      "target": "198.51.100.77",
      "family": "ipv4",
      "timeout_secs": 3600,
      "strike": 1,
      "coalesced": false
    }
  ]
}
```

- `v`: integer, MUST be `1` (`SIGNAL_BATCH_VERSION`).
- `sent_at_unix`: UTC Unix timestamp (seconds) when the batch was transmitted.
- `node_id`: optional (`1..=64` ASCII `[A-Za-z0-9._-]`); omitted for anonymous uploads. Hub servers **should** bind each issued Bearer token to a canonical voter identity server-side rather than trusting a self-asserted `node_id` for quorum voting.
- `events`: non-empty array of `1..=500` validated `IpcEvent` objects (`MAX_SIGNAL_BATCH_EVENTS`).

### 2.3 HTTP Response & Retry Contract

| HTTP Status | Client Behavior (`spritz-cloud`) | Telemetry |
|---|---|---|
| `200`–`299` | Batch accepted; cleared from queue, backoff reset. | `batches_sent_total += 1`, `events_sent_total += N` |
| `400`, `413`, `422` | Permanent payload rejection; **batch is dropped immediately** so it cannot wedge newer batches, and draining continues. | `batches_rejected_total += 1`, `events_dropped_total += N` |
| `401`, `403` | Auth failure; batch is **retained** with identical `Idempotency-Key` and retried on exponential backoff (`5s`..`300s`). `SIGHUP` resets backoff immediately after rotating `bearer_token_file`. | `batches_failed_total += 1` |
| `429`, `503` | Backpressure; batch is **retained** with identical `Idempotency-Key`. Honors `Retry-After` (integer seconds or RFC 7231 IMF-fixdate), clamped to `1s..=3600s`; falls back to exponential backoff (`5s`..`300s`) if absent/invalid. | `batches_failed_total += 1` |
| Other `5xx` / network error | Transient error; batch is **retained** with identical `Idempotency-Key` and retried on exponential backoff (`5s`..`300s`). | `batches_failed_total += 1` |

---

## 3. Signed Threat & Allowlist Feeds (`HTTPS GET`, `.list` + `.sig` v1)

Configured via `[feeds.<name>]` in `cloud.toml` (synced by `spritz-cloud`) and loaded offline by `spritz` core (`mode = "block"` or `mode = "allow"`).

### 3.1 HTTP Polling Contract

- **Feed URL**: `GET <feeds.<name>.url>` (`https://` only, SSRF-checked).
- **Headers**:
  - `User-Agent: spritz-cloud/<version>`
  - `If-None-Match` / `If-Modified-Since` (cached per feed; `304 Not Modified` skips download and validation).
  - `Authorization: Bearer <token>` (optional, from `bearer_token` or `bearer_token_file`, sent to both `url` and `signature_url`). **Strictly stripped on HTTP redirects** (`RedirectAuthHeaders::Never`).
- **Redirects**: Maximum `3` redirects, all constrained to `https://` and SSRF-validated destination IPs.
- **Size ceiling**: Default `8 MiB` (`DEFAULT_MAX_FEED_BYTES`, configurable via `max_file_bytes >= 1024`), detached signature ceiling `4 KiB` (`MAX_SIG_DOWNLOAD_BYTES` / `MAX_SIG_FILE_BYTES`).

### 3.2 Canonical Feed File Format (`.list`)

UTF-8 plain text, one IPv4/IPv6 address or CIDR per line.
- Blank lines and `#` / `;` comments (including Spamhaus `; SBL...` inline comments) are stripped.
- Both `spritz-cloud` and `spritz` core enforce hard prefix floors (`/8` IPv4, `/16` IPv6; configurable stricter floors via `min_v4_prefix` / `min_v6_prefix`), strip special/non-routable ranges, aggregate overlapping subnets, and cap total entries (`max_entries`).

### 3.3 Detached Ed25519 Signature Format (`.sig`, `v1`)

Line-oriented colon-separated UTF-8 text (generated by `spritz-cloud sign` / `spritz_proto::feed::sign_feed_with_key_id`):

```text
# spritz-feed-sig v1
feed: fleet-blocklist
key_id: a1b2c3d4e5f60718
serial: 42
expires_at: 1796407200
sig: <128-char lowercase hex Ed25519 signature>
```

*(Blank lines and `#` comment lines are ignored; duplicate or unknown fields are rejected. Legacy `v1` signatures generated by `sign_feed` omit the `key_id:` line.)*

#### Signed Message Domain Separation
The Ed25519 signature is computed over the exact ASCII domain-separated header concatenated directly with the raw `.list` file bytes:

```text
spritz-feed-v1\nfeed:<feed_id>\nkey_id:<key_id>\nserial:<serial>\nexpires_at:<expires_at>\n<raw .list bytes>
```

*(Legacy `v1` signatures without `key_id` omit the `key_id:<key_id>\n` line.)*

#### Verification Rules (Enforced by Both `spritz-cloud` and Offline `spritz` Core)
1. The Ed25519 signature (`sig:`) MUST verify over the domain-separated header concatenated with the exact raw `.list` file bytes.
2. `feed:` (`feed_id`) MUST exactly match the configured `feed_id` (prevents cross-feed substitution).
3. `expires_at:` MUST be strictly in the future (`expires_at > now_unix`; `expires_at <= now_unix` is rejected as expired).
4. `serial:` MUST be `>= min_serial` (monotonic anti-rollback, seeded from verified on-disk `.sig` files across restarts).
5. `key_id:` is the first 16 lowercase hex characters (8 bytes) of the 32-byte Ed25519 public key (`key_id_for_public_key_hex`), authenticated inside the signed payload, and selects the matching trusted key from `public_keys = [...]` (up to `8` simultaneous keys) for zero-downtime key rotation.
6. Only after **both** signature verification and CIDR policy validation succeed does `spritz-cloud` atomically install `<feed>.list.sig` followed by `<feed>.list` on disk (mode `0640`).

---

## 5. Enrollment Manifest v1 (`GET /v1/manifest`)

To support one-command onboarding (`spritz-cloud enroll`), a `spritz-hub` server MAY expose an authenticated HTTPS endpoint at `GET /v1/manifest`.

### Request
- **Method & Path:** `GET /v1/manifest` over HTTPS (`http://` is refused by `spritz-cloud`).
- **Authentication:** `Authorization: Bearer <token>` (same subscriber/node token used for feeds/ingest). Missing, expired, or revoked tokens MUST return `401 Unauthorized`.
- **Redirects:** Clients MUST disable redirects (`max_redirects = 0`) and never forward `Authorization` headers across origins.

### Response (`200 OK`, `application/json`, `Cache-Control: no-store`)
Maximum response body size is **256 KiB** (`spritz_proto::manifest::MAX_MANIFEST_BYTES`).

```json
{
  "version": 1,
  "node_id": "cust-acme-01",
  "scopes": ["ingest", "tier:pro"],
  "upstream": {
    "enabled": true,
    "path": "/v1/signals",
    "compress": "gzip"
  },
  "feeds": [
    {
      "feed_id": "pro-ssh",
      "mode": "block",
      "tier": "pro",
      "auth_required": true,
      "list_path": "/v1/feeds/pro-ssh.list",
      "signature_path": "/v1/feeds/pro-ssh.list.sig",
      "public_keys": ["<64-char lowercase hex Ed25519 public key>"],
      "key_id": "<16-char lowercase hex key_id>",
      "recommended_interval_secs": 300
    }
  ]
}
```

### Security & Validation Rules
1. Servers MUST return **only** feeds the authenticated token is entitled to read (public feeds plus feeds matching `feed:read`, `feed:read:<feed_id>`, or `tier:<name>`).
2. All `path`, `list_path`, and `signature_path` values MUST be relative paths starting with a single `/` (no `//`, `..`, `?`, `#`, or control characters); clients join them against the user-supplied `--hub` HTTPS origin.
3. Clients MUST validate `version == 1`, `node_id`, `feed_id` uniqueness, `mode` (`"block"` or `"allow"`), and every Ed25519 public key before writing any configuration.
4. Clients SHOULD support `--pin-pubkey <hex>` to pin expected Ed25519 keys during enrollment and MUST keep `[upstream].enabled = false` unless the operator explicitly opts in (`--contribute`).
