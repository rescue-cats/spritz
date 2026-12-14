# `spritz` Roadmap

> **Strategic Role:** `spritz` (offline `nftables` sensor/enforcer) and `spritz-cloud` (zero-capability HTTPS bridge) form the open-source edge layer for a **Threat-Intelligence Feeds SaaS** backed by [`spritz-hub`](https://github.com/rescue-cats/spritz-hub).
>
> - **`spritz` core** remains 100% network-free, lockout-proof, zero-DB, and kernel-owned.
> - **`spritz-cloud`** connects edge nodes to tiered Ed25519-signed threat/allowlist feeds and opt-in community signal reporting over `docs/PROTOCOL.md`.
> - **`spritz-hub`** owns signal aggregation, weighted quorum consensus, per-feed entitlements, and feed publishing (see `spritz-hub/docs/ROADMAP.md`).

---

## Completed Foundation (`v2.2.1`)

- [x] Kernel-owned `nftables` timeout sets with 4-layer flood protection (`policy memory`, `/48` & `/24` coalescing, pressure shedding, `max_active_bans` eviction)
- [x] 16 CI-audited curated jails (`spritz init`, `spritz jail`), `journald_matches`, and ReDoS-safe matcher
- [x] Zero-capability `spritz-cloud` companion (`CapEff=0`), Ed25519 `.sig` v1 verification with multi-key `public_keys = [...]` and anti-rollback serials, allowlist feeds, Slack/Discord/`ntfy`/JSON webhooks, and gzip + `Idempotency-Key` `[upstream]` uploader
- [x] `bearer_token_file`, URL secret redaction, `RedirectAuthHeaders::Never`, and 24-vector live security gate
- [x] Signed APT & RPM repositories and multi-arch GHCR images (`amd64` / `arm64`)

---

## Milestone 1: Maintenance & Dependency Hygiene (`v2.2.2`)

- [x] Patch `serde_json` (`RUSTSEC-2026-0649`, `-0650`, `-0659`) and `ipnet` (`2.12.3`)
- [x] Upgrade `ureq` (`3.6.0`) and `rustls` (`0.23.48`), retaining `ring` for static `musl` cross-builds (`#[allow(deprecated)]` on test-only TLS helper)
- [ ] Cut `v2.2.2` patch release after `develop` → `main` sync

---

## Milestone 2: Zero-Friction SaaS Onboarding (`v2.3.0`)

Goal: Let any `spritz` user subscribe to free community or paid Pro threat feeds in one command without hand-editing TOML files or file permissions.

- [x] **Manifest / Enrollment Protocol (`spritz-proto` + `docs/PROTOCOL.md`)**
  - Define authenticated `GET /v1/manifest` (or `/v1/enroll`) response schema returning the subscriber's entitled feeds, URLs, Ed25519 `public_keys`, recommended sync intervals, and optional upstream reporting endpoint.
- [x] **One-Command CLI Enrollment (`spritz-cloud enroll`)**
  - `spritz-cloud enroll --hub <https-url> --token-file <path>` (or stdin/env token; never echo secrets in logs or CLI args where avoidable).
  - Supports `--pin-pubkey <hex>` and interactive/explicit fingerprint confirmation on first trust.
  - Atomically writes `0600` `spritz-cloud`-owned token file, generates/updates feed drop-ins for `cloud.toml` and `spritz.toml`, runs config validation, and reloads services cleanly.
  - **Privacy by default:** Upstream signal sharing (`[upstream]`) stays disabled unless explicitly opted in via `--contribute`.
- [x] **Feed Entitlement & Status Visibility**
  - Surface clear `401`/`403` entitlement expiry or revocation diagnostics in `spritz-cloud status` and Prometheus metrics so operators immediately see expired/revoked subscriptions.

---

## Milestone 3: Fleet-Scale Key Rotation & Ecosystem Polish (`v2.4.0`)

- [ ] **Staged Ed25519 Key Rotation UX**
  - `spritz-cloud enroll --refresh` (or manifest-assisted key sync with pinned root/current key verification) so fleets adopt new `spritz-hub` signing keys smoothly before old keys retire.
- [ ] **Curated Jail Taxonomy Alignment**
  - Document canonical jail names/categories (`ssh`, `web`, `mail`, `auth`) across `jails/*.toml` so community `spritz-cloud` reporters map cleanly onto `spritz-hub` tiered category feeds.
- [ ] **Post-Quantum TLS Re-evaluation**
  - Re-evaluate `aws-lc-rs` vs `ring` once static `musl` cross-compilation (`x86_64` + `aarch64`) has zero-friction C/cmake support in CI.
