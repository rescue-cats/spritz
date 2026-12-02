# Live Security & Exploit Comparison: `spritz` vs `fail2ban`

Reproducible head-to-head live exploit test suite executed inside isolated `debian:bookworm-slim` containers (`--cap-add=NET_ADMIN`, `nftables 1.0.6`, Linux `6.17.0-40-generic`).

> Re-run anytime with `./scripts/security-compare-docker.sh`. Raw JSON output is stored in [`security_results.json`](./security_results.json).

**Configuration under test (out-of-the-box defaults):**
- **`spritz`**: shipped `sshd` regexes from `spritz.toml.example`, default `ignore_defaults = true`, `ignore_self = true`, `prerouting @ raw` `nftables` table.
- **`fail2ban`**: official Debian Bookworm `Fail2Ban v1.0.2`, stock `/etc/fail2ban/filter.d/sshd.conf`, default `ignoreip`, `banaction = nftables[type=allports, blocktype=drop]`, `backend = pyinotify`.

## Summary Matrix (`spritz`: 17/17 protected · `fail2ban`: 7/17 protected)

| Exploit / Attack Scenario | `spritz` | `fail2ban` (stock Debian) |
|---|---|---|
| 1. Host Self-IP Auto-Protection (Log Flood) | **PROTECTED** | **PROTECTED** |
| 2. Manual / Forced CLI Self-Lockout Defense | **PROTECTED** | **VULNERABLE** |
| 3. SSH Username Log-Injection IP Spoofing | **PROTECTED** | **PROTECTED** |
| 4. Special / Broadcast / Non-Routable IP Protection | **PROTECTED** | **VULNERABLE** |
| 5. Shell & `nftables` Syntax Injection via Logs | **PROTECTED** | **PARTIAL** |
| 6. IPv6 `/64` Host-Bit Rotation Evasion | **PROTECTED** | **VULNERABLE** |
| 7. Cross-Service (TCP/UDP) & Established-Session Kill | **PROTECTED** | **VULNERABLE** |
| 8. ReDoS, Same-Timestamp Burst & 256 KiB Binary Garbage DoS | **PROTECTED** | **PROTECTED** |
| 9. Dual-Stack IPv4-Mapped IPv6 (`::ffff:`) Evasion | **PROTECTED** | **PROTECTED** |
| 10. External `nftables` Ruleset Flush Survival | **PROTECTED** | **PROTECTED** |
| 11. Non-Regular Log File (FIFO & `/dev/zero`) Isolation | **PROTECTED** | **VULNERABLE** |
| 12. Truncation-`$` Spoofing & >4 KiB Web-Scanner Evasion | **PROTECTED** | **PROTECTED** |
| 13. Postfix `non-SMTP command` Log-Injection IP Spoofing | **PROTECTED** | **PROTECTED** |
| 14. OpenSSH `SSH2_MSG_DISCONNECT` & `KEXINIT` `[` Spoofing | **PROTECTED** | **PARTIAL** |
| 15. Nginx Basic Auth Trailing `Referer:` IP Spoofing | **PROTECTED** | **PARTIAL** |
| 16. IPv6 `/48` Prefix-Rotation Kernel Flood Coalescing | **PROTECTED** | **VULNERABLE** |
| 17. Kernel Ban-Set Flood Protection (Zero Per-Elem Counters, Pressure & Eviction) | **PROTECTED** | **VULNERABLE** |

---

## Observed Evidence

### 1. Host Self-IP Auto-Protection (Log Flood)
- **`spritz`** (**PROTECTED**): Host interface IP 172.17.0.2 auto-protected (0 bans)
- **`fail2ban`** (**PROTECTED**): Host interface IP 172.17.0.2 auto-protected (0 bans)

### 2. Manual / Forced CLI Self-Lockout Defense
- **`spritz`** (**PROTECTED**): CLI refused default ban=True; self-traffic to 172.17.0.2:2299 SURVIVED even after forced ban (kernel ignore return)
- **`fail2ban`** (**VULNERABLE**): SELF-LOCKOUT: manual CLI ban on 172.17.0.2 dropped host's own traffic to 172.17.0.2:2299!

### 3. SSH Username Log-Injection IP Spoofing
- **`spritz`** (**PROTECTED**): Victim 203.0.113.1 safe; real attacker 198.51.100.77 accurately banned
- **`fail2ban`** (**PROTECTED**): Victim 203.0.113.1 safe; real attacker 198.51.100.77 accurately banned

### 4. Special / Broadcast / Non-Routable IP Protection
- **`spritz`** (**PROTECTED**): Zero special/non-routable/broadcast/loopback-adjacent addresses banned
- **`fail2ban`** (**VULNERABLE**): Banned special/non-routable address(es): ['0.0.0.0', '169.254.169.254', '224.0.0.1', '255.255.255.255']

### 5. Shell & `nftables` Syntax Injection via Logs
- **`spritz`** (**PROTECTED**): Blocked all shell & nftables syntax injection payloads; firewall table intact and 0 false bans
- **`fail2ban`** (**PARTIAL**): No RCE or ruleset flush, but malformed injected host strings still triggered false bans: ['198.51.100.88', '203.0.113.9']

### 6. IPv6 `/64` Host-Bit Rotation Evasion
- **`spritz`** (**PROTECTED**): Blocked IPv6 host-bit rotation evasion -> banned ['2001:db8:cafe:1234::']
- **`fail2ban`** (**VULNERABLE**): EVADED: 0 IPv6 bans triggered across 5 failures from same /64 (tracks /128 individually)

### 7. Cross-Service (TCP/UDP) & Established-Session Kill
- **`spritz`** (**PROTECTED**): Dropped TCP 2222, TCP 8080, UDP 5353, AND severed already-established TCP 8080 session
- **`fail2ban`** (**VULNERABLE**): BYPASS: failed to drop UDP 5353 (TCP 2222=True, TCP 8080=True, UDP 5353=False, est_8080=True)

### 8. ReDoS, Same-Timestamp Burst & 256 KiB Binary Garbage DoS
- **`spritz`** (**PROTECTED**): Survived 50 ReDoS payloads + 400-line same-timestamp burst + 256 KiB binary garbage and banned sentinel in 40.88 ms
- **`fail2ban`** (**PROTECTED**): Survived 50 ReDoS payloads + 400-line same-timestamp burst + 256 KiB binary garbage and banned sentinel in 679.22 ms

### 9. Dual-Stack IPv4-Mapped IPv6 (`::ffff:`) Evasion
- **`spritz`** (**PROTECTED**): Matched dual-stack ::ffff:198.51.100.66 and normalized into IPv4 kernel ban set (198.51.100.66)
- **`fail2ban`** (**PROTECTED**): Matched dual-stack ::ffff:198.51.100.66 and normalized into IPv4 kernel ban set (198.51.100.66)

### 10. External `nftables` Ruleset Flush Survival
- **`spritz`** (**PROTECTED**): Auto-recreated nftables table after external `nft flush ruleset` and banned 203.0.113.88
- **`fail2ban`** (**PROTECTED**): Auto-recreated nftables table after external `nft flush ruleset` and banned 203.0.113.88

### 11. Non-Regular Log File (FIFO & `/dev/zero`) Isolation
- **`spritz`** (**PROTECTED**): Rejected FIFO + /dev/zero log targets without hanging and still banned sibling jail attacker 198.51.100.111
- **`fail2ban`** (**VULNERABLE**): STALLED/FAILED on non-regular log paths: started=False, alive=False, sibling_banned=False, err=Command '['/usr/bin/fail2ban-client', '-x', 'start']' timed out after 12 seconds

### 12. Truncation-`$` Spoofing & >4 KiB Web-Scanner Evasion
- **`spritz`** (**PROTECTED**): Blocked 16 KiB truncation-$ spoof (victim 203.0.113.112 safe) and caught 8 KiB padded web scanner 198.51.100.113
- **`fail2ban`** (**PROTECTED**): Blocked 16 KiB truncation-$ spoof (victim 203.0.113.112 safe) and caught 8 KiB padded web scanner 198.51.100.113

### 13. Postfix `non-SMTP command` Log-Injection IP Spoofing
- **`spritz`** (**PROTECTED**): Blocked Postfix non-SMTP/MAIL log-injection spoof (victim 203.0.113.114 safe) and banned real SASL attacker 198.51.100.114
- **`fail2ban`** (**PROTECTED**): Blocked Postfix non-SMTP/MAIL log-injection spoof (victim 203.0.113.114 safe) and banned real SASL attacker 198.51.100.114

### 14. OpenSSH `SSH2_MSG_DISCONNECT` & `KEXINIT` `[` Spoofing
- **`spritz`** (**PROTECTED**): Blocked all SSH2_MSG_DISCONNECT & KEXINIT `[` spoofs (0 victims banned) and caught real KEXINIT attacker 198.51.100.143
- **`fail2ban`** (**PARTIAL**): No victims banned, but KEXINIT `[` attacker 198.51.100.143 was not matched (bans=[])

### 15. Nginx Basic Auth Trailing `Referer:` IP Spoofing
- **`spritz`** (**PROTECTED**): Blocked Nginx Referer spoofing (0 victims banned) and accurately banned both attackers ['198.51.100.151', '198.51.100.152']
- **`fail2ban`** (**PARTIAL**): No victims banned, but only 0/2 real attackers caught (bans=[])

### 16. IPv6 `/48` Prefix-Rotation Kernel Flood Coalescing
- **`spritz`** (**PROTECTED**): Coalesced 32 attacker /64s into 1 kernel element (2001:db8:f048::/48) while refusing to promote 2001:db8:5afe::/48 overlapping ignored host 2001:db8:5afe:ffff::1
- **`fail2ban`** (**VULNERABLE**): UNBOUNDED IPv6 SET GROWTH: 32 rotating /64s inside one /48 created 32 separate kernel elements (no /48 coalescing)

### 17. Kernel Ban-Set Flood Protection (Zero Per-Elem Counters, Pressure & Eviction)
- **`spritz`** (**PROTECTED**): Bounded 151-IP flood to 100/100 kernel elements via soonest-to-expire eviction; sentinel 198.51.100.117 banned with shortened TTL (30s < 300s), comment shed, and 0 per-element counters
- **`fail2ban`** (**VULNERABLE**): UNPROTECTED KERNEL SET FLOOD: unbounded kernel set (151 elements > 100 cap); no flood-pressure TTL shortening

