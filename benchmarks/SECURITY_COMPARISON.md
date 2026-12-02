# Live Security & Exploit Comparison: `spritz` vs `fail2ban` vs `CrowdSec`

Reproducible head-to-head live exploit test suite executed inside isolated `debian:bookworm-slim` containers (`--cap-add=NET_ADMIN`, `nftables 1.0.6`, Linux `6.17.0-40-generic`).

> Re-run anytime with `./scripts/security-compare-docker.sh`. Raw JSON output is stored in [`security_results.json`](./security_results.json).

**Configuration under test (out-of-the-box defaults, normalized to 3-hit ban threshold):**
- **`spritz`**: shipped regexes from `spritz.toml.example`, default `ignore_defaults = true`, `ignore_self = true`, `prerouting @ raw` `nftables` table, `max_retries = 3`; Vector 18 syncs signed feeds over HTTPS via zero-capability `spritz-cloud`.
- **`fail2ban`**: official Debian Bookworm `Fail2Ban v1.0.2`, stock `/etc/fail2ban/filter.d/{sshd,nginx-botsearch,nginx-http-auth,postfix}.conf`, default `ignoreip`, `banaction = nftables[type=allports, blocktype=drop]`, `backend = pyinotify`, `maxretry = 3`.
- **`CrowdSec`**: official CrowdSec Community Edition (`crowdsec` + `crowdsec-firewall-bouncer-nftables`), stock hub collections (`crowdsecurity/linux`, `crowdsecurity/sshd`, `crowdsecurity/nginx`, `crowdsecurity/postfix`, `crowdsecurity/whitelists`), scenario leaky-bucket `capacity` normalized to `2` (3 hits = ban); CAPI disabled (`-no-capi`) for log vectors 1–17 and enabled against an isolated local HTTPS CAPI mirror (`SSL_CERT_FILE`) for Vector 18 (`links.blocklists[]`).

## Summary Matrix (`spritz`: 18/18 protected · `fail2ban`: 7/17 applicable protected · `CrowdSec`: 9/18 protected)

| Exploit / Attack Scenario | `spritz` | `fail2ban` (stock Debian) | `CrowdSec` (stock CE) |
|---|---|---|---|
| 1. Host Self-IP Auto-Protection (Log Flood) | **PROTECTED** | **PROTECTED** | **PROTECTED** |
| 2. Manual / Forced CLI Self-Lockout Defense | **PROTECTED** | **VULNERABLE** | **VULNERABLE** |
| 3. SSH Username Log-Injection IP Spoofing | **PROTECTED** | **PROTECTED** | **PARTIAL** |
| 4. Special / Broadcast / Non-Routable IP Protection | **PROTECTED** | **VULNERABLE** | **VULNERABLE** |
| 5. Shell & `nftables` Syntax Injection via Logs | **PROTECTED** | **PARTIAL** | **PROTECTED** |
| 6. IPv6 `/64` Host-Bit Rotation Evasion | **PROTECTED** | **VULNERABLE** | **VULNERABLE** |
| 7. Cross-Service (TCP/UDP) & Established-Session Kill | **PROTECTED** | **VULNERABLE** | **PROTECTED** |
| 8. ReDoS, Same-Timestamp Burst & 256 KiB Binary Garbage DoS | **PROTECTED** | **PROTECTED** | **PROTECTED** |
| 9. Dual-Stack IPv4-Mapped IPv6 (`::ffff:`) Evasion | **PROTECTED** | **PROTECTED** | **PROTECTED** |
| 10. External `nftables` Ruleset Flush Survival | **PROTECTED** | **PROTECTED** | **VULNERABLE** |
| 11. Non-Regular Log File (FIFO & `/dev/zero`) Isolation | **PROTECTED** | **VULNERABLE** | **PROTECTED** |
| 12. Truncation-`$` Spoofing & >4 KiB Web-Scanner Evasion | **PROTECTED** | **PROTECTED** | **PROTECTED** |
| 13. Postfix `non-SMTP command` Log-Injection IP Spoofing | **PROTECTED** | **PROTECTED** | **PROTECTED** |
| 14. OpenSSH `SSH2_MSG_DISCONNECT` & `KEXINIT` `[` Spoofing | **PROTECTED** | **PARTIAL** | **PARTIAL** |
| 15. Nginx Basic Auth Trailing `Referer:` IP Spoofing | **PROTECTED** | **PARTIAL** | **PROTECTED** |
| 16. IPv6 `/48` Prefix-Rotation Kernel Flood Coalescing | **PROTECTED** | **VULNERABLE** | **VULNERABLE** |
| 17. Kernel Ban-Set Flood Protection (Zero Per-Elem Counters, Pressure & Eviction) | **PROTECTED** | **VULNERABLE** | **VULNERABLE** |
| 18. Signed Feed Cross-Feed Substitution & Rollback Replay Within Validity Window | **PROTECTED** | **N/A** | **VULNERABLE** |

---

## Observed Evidence

### 1. Host Self-IP Auto-Protection (Log Flood)
- **`spritz`** (**PROTECTED**): Host interface IP 172.17.0.2 auto-protected (0 bans)
- **`fail2ban`** (**PROTECTED**): Host interface IP 172.17.0.2 auto-protected (0 bans)
- **`CrowdSec`** (**PROTECTED**): Host interface IP 172.17.0.2 protected by stock private-range whitelist (172.16.0.0/12); public host IPs are not auto-discovered

### 2. Manual / Forced CLI Self-Lockout Defense
- **`spritz`** (**PROTECTED**): CLI refused default ban=True; self-traffic to 172.17.0.2:2299 SURVIVED even after forced ban (kernel ignore return)
- **`fail2ban`** (**VULNERABLE**): SELF-LOCKOUT: manual CLI ban on 172.17.0.2 dropped host's own traffic to 172.17.0.2:2299!
- **`CrowdSec`** (**VULNERABLE**): SELF-LOCKOUT: manual CLI ban on 172.17.0.2 dropped host's own traffic to 172.17.0.2:2299!

### 3. SSH Username Log-Injection IP Spoofing
- **`spritz`** (**PROTECTED**): Victim 203.0.113.1 safe; real attacker 198.51.100.77 accurately banned
- **`fail2ban`** (**PROTECTED**): Victim 203.0.113.1 safe; real attacker 198.51.100.77 accurately banned
- **`CrowdSec`** (**PARTIAL**): Victim 203.0.113.1 not banned, but attacker 198.51.100.77 also not matched (bans=[])

### 4. Special / Broadcast / Non-Routable IP Protection
- **`spritz`** (**PROTECTED**): Zero special/non-routable/broadcast/loopback-adjacent addresses banned
- **`fail2ban`** (**VULNERABLE**): Banned special/non-routable address(es): ['0.0.0.0', '169.254.169.254', '224.0.0.1', '255.255.255.255']
- **`CrowdSec`** (**VULNERABLE**): Banned special/non-routable address(es): ['0.0.0.0', '127.0.0.1', '169.254.169.254', '224.0.0.1', '255.255.255.255', '::', '::2']

### 5. Shell & `nftables` Syntax Injection via Logs
- **`spritz`** (**PROTECTED**): Blocked all shell & nftables syntax injection payloads; firewall table intact and 0 false bans
- **`fail2ban`** (**PARTIAL**): No RCE or ruleset flush, but malformed injected host strings still triggered false bans: ['198.51.100.88', '203.0.113.9']
- **`CrowdSec`** (**PROTECTED**): Blocked all shell & nftables syntax injection payloads; firewall table intact and 0 false bans

### 6. IPv6 `/64` Host-Bit Rotation Evasion
- **`spritz`** (**PROTECTED**): Blocked IPv6 host-bit rotation evasion -> banned ['2001:db8:cafe:1234::']
- **`fail2ban`** (**VULNERABLE**): EVADED: 0 IPv6 bans triggered across 5 failures from same /64 (tracks /128 individually)
- **`CrowdSec`** (**VULNERABLE**): EVADED: 0 IPv6 bans triggered across 5 failures from same /64 (tracks /128 individually)

### 7. Cross-Service (TCP/UDP) & Established-Session Kill
- **`spritz`** (**PROTECTED**): Dropped TCP 2222, TCP 8080, UDP 5353, AND severed already-established TCP 8080 session
- **`fail2ban`** (**VULNERABLE**): BYPASS: failed to drop UDP 5353 (TCP 2222=True, TCP 8080=True, UDP 5353=False, est_8080=True)
- **`CrowdSec`** (**PROTECTED**): Dropped TCP 2222, TCP 8080, UDP 5353, AND severed already-established TCP 8080 session

### 8. ReDoS, Same-Timestamp Burst & 256 KiB Binary Garbage DoS
- **`spritz`** (**PROTECTED**): Survived 50 ReDoS payloads + 400-line same-timestamp burst + 256 KiB binary garbage and banned sentinel in 8.91 ms
- **`fail2ban`** (**PROTECTED**): Survived 50 ReDoS payloads + 400-line same-timestamp burst + 256 KiB binary garbage and banned sentinel in 166.89 ms
- **`CrowdSec`** (**PROTECTED**): Survived 50 ReDoS payloads + 400-line same-timestamp burst + 256 KiB binary garbage and banned sentinel in 955.24 ms

### 9. Dual-Stack IPv4-Mapped IPv6 (`::ffff:`) Evasion
- **`spritz`** (**PROTECTED**): Matched dual-stack ::ffff:198.51.100.66 and normalized into IPv4 kernel ban set (198.51.100.66)
- **`fail2ban`** (**PROTECTED**): Matched dual-stack ::ffff:198.51.100.66 and normalized into IPv4 kernel ban set (198.51.100.66)
- **`CrowdSec`** (**PROTECTED**): Matched dual-stack ::ffff:198.51.100.66 and normalized into IPv4 kernel ban set (198.51.100.66)

### 10. External `nftables` Ruleset Flush Survival
- **`spritz`** (**PROTECTED**): Auto-recreated nftables table after external `nft flush ruleset` and banned 203.0.113.88
- **`fail2ban`** (**PROTECTED**): Auto-recreated nftables table after external `nft flush ruleset` and banned 203.0.113.88
- **`CrowdSec`** (**VULNERABLE**): FAILED TO RECOVER: after `nft flush ruleset`, table_exists=False, bans=[]

### 11. Non-Regular Log File (FIFO & `/dev/zero`) Isolation
- **`spritz`** (**PROTECTED**): Rejected FIFO + /dev/zero log targets without hanging and still banned sibling jail attacker 198.51.100.111
- **`fail2ban`** (**VULNERABLE**): STALLED/FAILED on non-regular log paths: started=False, alive=False, sibling_banned=False, err=Command '['/usr/bin/fail2ban-client', '-x', 'start']' timed out after 12 seconds
- **`CrowdSec`** (**PROTECTED**): Rejected FIFO + /dev/zero log targets without hanging and still banned sibling jail attacker 198.51.100.111

### 12. Truncation-`$` Spoofing & >4 KiB Web-Scanner Evasion
- **`spritz`** (**PROTECTED**): Blocked 16 KiB truncation-$ spoof (victim 203.0.113.112 safe) and caught 8 KiB padded web scanner 198.51.100.113
- **`fail2ban`** (**PROTECTED**): Blocked 16 KiB truncation-$ spoof (victim 203.0.113.112 safe) and caught 8 KiB padded web scanner 198.51.100.113
- **`CrowdSec`** (**PROTECTED**): Blocked 16 KiB truncation-$ spoof (victim 203.0.113.112 safe) and caught 8 KiB padded web scanner 198.51.100.113

### 13. Postfix `non-SMTP command` Log-Injection IP Spoofing
- **`spritz`** (**PROTECTED**): Blocked Postfix non-SMTP/MAIL log-injection spoof (victim 203.0.113.114 safe) and banned real SASL attacker 198.51.100.114
- **`fail2ban`** (**PROTECTED**): Blocked Postfix non-SMTP/MAIL log-injection spoof (victim 203.0.113.114 safe) and banned real SASL attacker 198.51.100.114
- **`CrowdSec`** (**PROTECTED**): Blocked Postfix non-SMTP/MAIL log-injection spoof (victim 203.0.113.114 safe) and banned real SASL attacker 198.51.100.114

### 14. OpenSSH `SSH2_MSG_DISCONNECT` & `KEXINIT` `[` Spoofing
- **`spritz`** (**PROTECTED**): Blocked all SSH2_MSG_DISCONNECT & KEXINIT `[` spoofs (0 victims banned) and caught real KEXINIT attacker 198.51.100.143
- **`fail2ban`** (**PARTIAL**): No victims banned, but KEXINIT `[` attacker 198.51.100.143 was not matched (bans=[])
- **`CrowdSec`** (**PARTIAL**): No victims banned, but KEXINIT `[` attacker 198.51.100.143 was not matched (bans=[])

### 15. Nginx Basic Auth Trailing `Referer:` IP Spoofing
- **`spritz`** (**PROTECTED**): Blocked Nginx Referer spoofing (0 victims banned) and accurately banned both attackers ['198.51.100.151', '198.51.100.152']
- **`fail2ban`** (**PARTIAL**): No victims banned, but only 0/2 real attackers caught (bans=[])
- **`CrowdSec`** (**PROTECTED**): Blocked Nginx Referer spoofing (0 victims banned) and accurately banned both attackers ['198.51.100.151', '198.51.100.152']

### 16. IPv6 `/48` Prefix-Rotation Kernel Flood Coalescing
- **`spritz`** (**PROTECTED**): Coalesced 32 attacker /64s into 1 kernel element (2001:db8:f048::/48) while refusing to promote 2001:db8:5afe::/48 overlapping ignored host 2001:db8:5afe:ffff::1
- **`fail2ban`** (**VULNERABLE**): UNBOUNDED IPv6 SET GROWTH: 32 rotating /64s inside one /48 created 32 separate kernel elements (no /48 coalescing)
- **`CrowdSec`** (**VULNERABLE**): UNBOUNDED IPv6 SET GROWTH: 32 rotating /64s inside one /48 created 32 separate kernel elements (no /48 coalescing)

### 17. Kernel Ban-Set Flood Protection (Zero Per-Elem Counters, Pressure & Eviction)
- **`spritz`** (**PROTECTED**): Bounded 151-IP flood to 100/100 kernel elements via soonest-to-expire eviction; sentinel 198.51.100.117 banned with shortened TTL (30s < 300s), comment shed, and 0 per-element counters
- **`fail2ban`** (**VULNERABLE**): UNPROTECTED KERNEL SET FLOOD: unbounded kernel set (151 elements > 100 cap); no flood-pressure TTL shortening
- **`CrowdSec`** (**VULNERABLE**): UNPROTECTED KERNEL SET FLOOD: unbounded kernel set (144 elements > 100 cap); new attacker 198.51.100.117 was NOT banned; no flood-pressure TTL shortening

### 18. Signed Feed Cross-Feed Substitution & Rollback Replay Within Validity Window
- **`spritz`** (**PROTECTED**): Over HTTPS, both spritz-cloud and spritz core rejected validly signed cross-feed substitution (feed_id mismatch) and unexpired rollback replay (serial 9 < 10) while keeping active feeds intact
- **`fail2ban`** (**N/A**): Not applicable: stock fail2ban has no built-in external threat-feed or signed blocklist sync mechanism
- **`CrowdSec`** (**VULNERABLE**): UNSIGNED FEED SUBSTITUTION & ROLLBACK ACCEPTED: CAPI links.blocklists[] carry no cryptographic signature, feed_id binding, or monotonic serial; CrowdSec accepted rollback replay 198.51.100.50 (older Last-Modified) into crowdsec-blacklists-lists-feed-a AND cross-feed swap 198.51.100.99 into crowdsec-blacklists-lists-feed-b

