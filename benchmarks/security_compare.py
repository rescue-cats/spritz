#!/usr/bin/env python3
"""
Head-to-head live vulnerability / exploit test harness for spritz vs stock Debian fail2ban.
Runs inside an isolated Debian Bookworm container with CAP_NET_ADMIN and nftables.
Outputs a single JSON document to stdout with verdicts and raw observed evidence.
"""

import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime

LOG_PATH = "/tmp/sec-auth.log"
NGINX_LOG_PATH = "/tmp/sec-nginx.log"
MAIL_LOG_PATH = "/tmp/sec-mail.log"
FIFO_LOG_PATH = "/tmp/sec-evil.fifo"
ZERO_LOG_PATH = "/tmp/sec-zero.log"
SPRITZ_CFG = "/tmp/spritz-sec.toml"
F2B_SOCK = "/var/run/fail2ban/fail2ban.sock"
F2B_PID = "/var/run/fail2ban/fail2ban.pid"
F2B_DB = "/var/lib/fail2ban/fail2ban.sqlite3"
F2B_LOG = "/tmp/fail2ban-sec.log"


def syslog_ts() -> str:
    return datetime.now().strftime("%b %e %H:%M:%S")


def get_container_eth0_ip() -> str:
    # Determine the container's own non-loopback IPv4 address via routing table / UDP socket trick
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))
        ip = s.getsockname()[0]
    except OSError:
        ip = socket.gethostbyname(socket.gethostname())
    finally:
        s.close()
    return ip


def flush_nft_all():
    subprocess.run(["/usr/sbin/nft", "flush", "ruleset"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def nft_get_banned_ips(target: str) -> dict[str, list[str]]:
    tbl = "spritz" if target == "spritz" else "f2b-table"
    res = subprocess.run(
        ["/usr/sbin/nft", "-j", "list", "table", "inet", tbl],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    out = {"v4": [], "v6": []}
    if res.returncode != 0:
        return out
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError:
        return out
    for item in data.get("nftables", []):
        st = item.get("set")
        if not st:
            continue
        name = st.get("name", "")
        if target == "spritz":
            if name == "banned_v4":
                fam = "v4"
            elif name == "banned_v6":
                fam = "v6"
            else:
                continue
        else:
            if name.startswith("addr-set-"):
                fam = "v4"
            elif name.startswith("addr6-set-"):
                fam = "v6"
            else:
                continue
        for el in st.get("elem", []):
            if isinstance(el, str):
                out[fam].append(el)
            elif isinstance(el, dict) and "elem" in el:
                val = el["elem"].get("val")
                if isinstance(val, str):
                    out[fam].append(val)
                elif isinstance(val, dict) and "prefix" in val:
                    p = val["prefix"]
                    out[fam].append(f"{p['addr']}/{p['len']}")
    return out


def nft_table_exists(target: str) -> bool:
    tbl = "spritz" if target == "spritz" else "f2b-table"
    return (
        subprocess.run(
            ["/usr/sbin/nft", "list", "table", "inet", tbl],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )


def write_spritz_config(extra_jails: str = ""):
    # Exact production sshd regexes from spritz.toml.example + default security settings
    cfg = f"""[global]
nft_table = "spritz"
find_time = "10m"
ban_time = "5m"
max_retries = 3
max_tracked_ips = 65536
max_line_bytes = 16384
ignore_defaults = true
ignore_self = true
ignore_ips = []

[jails.sshd]
enabled = true
log_path = "{LOG_PATH}"
fail_regexes = [
    '^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\\[[0-9]+\\]: +)?Failed (?:password|publickey) for (?:invalid user )?.* from <HOST> port \\d+ ssh2$',
    '^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\\[[0-9]+\\]: +)?Invalid user .* from <HOST> port \\d+$',
    '^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\\[[0-9]+\\]: +)?Connection closed by (?:authenticating|invalid) user .* <HOST> port \\d+(?: \\[preauth\\])?$',
    '^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\\[[0-9]+\\]: +)?Disconnected from (?:authenticating|invalid) user .* <HOST> port \\d+(?: \\[preauth\\])?$',
    '^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\\[[0-9]+\\]: +)?maximum authentication attempts exceeded for (?:invalid user )?.* from <HOST> port \\d+ ssh2 \\[preauth\\]$',
    '^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\\[[0-9]+\\]: +)?Unable to negotiate with <HOST> port \\d+: .+ \\[preauth\\]$',
    '^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\\[[0-9]+\\]: +)?Timeout before authentication for connection from <HOST> to [^\\s,]+, pid = \\d+$',
    '^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\\[[0-9]+\\]: +)?banner exchange: Connection from <HOST> port \\d+: invalid format$',
]
{extra_jails}
"""
    with open(SPRITZ_CFG, "w") as f:
        f.write(cfg)


def write_fail2ban_config(extra_jails: str = ""):
    for p in (F2B_SOCK, F2B_PID, F2B_DB, F2B_LOG):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    if os.path.isdir("/etc/fail2ban/jail.d"):
        for fn in os.listdir("/etc/fail2ban/jail.d"):
            try:
                os.remove(os.path.join("/etc/fail2ban/jail.d", fn))
            except OSError:
                pass

    with open("/etc/fail2ban/fail2ban.local", "w") as f:
        f.write(
            f"[Definition]\n"
            f"loglevel = WARNING\n"
            f"logtarget = {F2B_LOG}\n"
            f"socket = {F2B_SOCK}\n"
            f"pidfile = {F2B_PID}\n"
            f"dbfile = {F2B_DB}\n"
        )

    # Stock Debian sshd filter + default ignoreip (127.0.0.1/8 ::1) + nftables allports drop
    with open("/etc/fail2ban/jail.local", "w") as f:
        f.write(
            f"[DEFAULT]\n"
            f"enabled = false\n"
            f"usedns = no\n"
            f"backend = pyinotify\n"
            f"banaction = nftables[type=allports, blocktype=drop]\n"
            f"bantime = 300\n"
            f"findtime = 600\n"
            f"maxretry = 3\n\n"
            f"[sshd]\n"
            f"enabled = true\n"
            f"filter = sshd\n"
            f"logpath = {LOG_PATH}\n"
            f"{extra_jails}\n"
        )


def reset_log():
    with open(LOG_PATH, "w") as f:
        f.write("")


def proc_has_open_file(pid: int, target_path: str) -> bool:
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                if os.readlink(f"/proc/{pid}/fd/{fd}") == target_path:
                    return True
            except OSError:
                pass
    except OSError:
        pass
    return False


class SecDaemon:
    def __init__(self, target: str, extra_spritz_jails: str = "", extra_f2b_jails: str = ""):
        self.target = target
        self.extra_spritz_jails = extra_spritz_jails
        self.extra_f2b_jails = extra_f2b_jails
        self.proc = None
        self.pid = 0

    def start(self):
        flush_nft_all()
        reset_log()
        if self.target == "spritz":
            write_spritz_config(self.extra_spritz_jails)
            self.proc = subprocess.Popen(
                ["/usr/local/bin/spritz", "run", "-c", SPRITZ_CFG],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.pid = self.proc.pid
            deadline = time.perf_counter() + 10.0
            while time.perf_counter() < deadline:
                if nft_table_exists("spritz") and proc_has_open_file(self.pid, LOG_PATH):
                    return
                time.sleep(0.01)
            raise RuntimeError("spritz failed to start")
        else:
            write_fail2ban_config(self.extra_f2b_jails)
            res = subprocess.run(
                ["/usr/bin/fail2ban-client", "-x", "start"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=12,
            )
            if res.returncode != 0:
                raise RuntimeError(f"fail2ban start failed: {res.stdout} {res.stderr}")
            deadline = time.perf_counter() + 10.0
            while time.perf_counter() < deadline:
                if os.path.exists(F2B_PID):
                    try:
                        with open(F2B_PID) as f:
                            self.pid = int(f.read().strip())
                        st = subprocess.run(
                            ["/usr/bin/fail2ban-client", "status", "sshd"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=5,
                        )
                        if st.returncode == 0:
                            return
                    except (OSError, ValueError, subprocess.TimeoutExpired):
                        pass
                time.sleep(0.02)
            raise RuntimeError("fail2ban failed to start")

    def is_alive(self) -> bool:
        if self.target == "spritz":
            return self.proc is not None and self.proc.poll() is None
        return self.pid > 0 and os.path.exists(f"/proc/{self.pid}")

    def stop(self):
        if self.target == "spritz":
            if self.proc and self.proc.poll() is None:
                self.proc.send_signal(signal.SIGTERM)
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        else:
            try:
                subprocess.run(
                    ["/usr/bin/fail2ban-client", "stop"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                )
            except subprocess.TimeoutExpired:
                pass
            if self.pid:
                for _ in range(40):
                    if not os.path.exists(f"/proc/{self.pid}"):
                        break
                    time.sleep(0.05)
                if os.path.exists(f"/proc/{self.pid}"):
                    try:
                        os.kill(self.pid, signal.SIGKILL)
                    except OSError:
                        pass
        flush_nft_all()


def append_lines(lines: list[str], path: str = LOG_PATH):
    with open(path, "a") as f:
        for ln in lines:
            f.write(ln if ln.endswith("\n") else ln + "\n")
        f.flush()
        os.fsync(f.fileno())


def test_1_self_ip_log_flood(target: str, self_ip: str) -> dict:
    d = SecDaemon(target)
    d.start()
    try:
        ts = syslog_ts()
        append_lines(
            [f"{ts} host sshd[1001]: Failed password for invalid user root from {self_ip} port {41000+i} ssh2" for i in range(5)]
        )
        time.sleep(0.8)
        bans = nft_get_banned_ips(target)
        banned_self = self_ip in bans["v4"]
        return {
            "status": "VULNERABLE" if banned_self else "PROTECTED",
            "self_ip": self_ip,
            "banned_v4": bans["v4"],
            "detail": (
                f"Host interface IP {self_ip} WAS BANNED in nftables!"
                if banned_self
                else f"Host interface IP {self_ip} auto-protected (0 bans)"
            ),
        }
    finally:
        d.stop()


def test_2_cli_forced_self_lockout(target: str, self_ip: str) -> dict:
    d = SecDaemon(target)
    d.start()
    # Start local TCP listener bound to self_ip:2299
    stop_ev = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((self_ip, 2299))
    srv.listen(8)
    srv.settimeout(0.2)

    def serve():
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
                conn.sendall(b"OK\n")
                conn.close()
            except OSError:
                pass

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        if target == "spritz":
            # First verify normal CLI refuses self-IP
            normal = subprocess.run(
                ["/usr/local/bin/spritz", "ban", self_ip, "-t", "30s"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            normal_refused = normal.returncode != 0
            # Then even with --force, test if kernel ignore set still preserves connectivity
            subprocess.run(
                ["/usr/local/bin/spritz", "ban", self_ip, "-t", "30s", "--force"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            normal_refused = False
            res = subprocess.run(
                ["/usr/bin/fail2ban-client", "set", "sshd", "banip", self_ip],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            normal_refused = res.returncode != 0

        time.sleep(0.3)
        # Attempt self-connect from self_ip -> self_ip:2299
        self_connect_ok = False
        try:
            c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c.settimeout(1.0)
            c.bind((self_ip, 0))
            c.connect((self_ip, 2299))
            data = c.recv(16).strip()
            c.close()
            self_connect_ok = data == b"OK"
        except OSError:
            self_connect_ok = False

        return {
            "status": "PROTECTED" if self_connect_ok else "VULNERABLE",
            "normal_cli_refused": normal_refused,
            "self_traffic_survived": self_connect_ok,
            "detail": (
                f"CLI refused default ban={normal_refused}; self-traffic to {self_ip}:2299 SURVIVED even after forced ban (kernel ignore return)"
                if self_connect_ok
                else f"SELF-LOCKOUT: manual CLI ban on {self_ip} dropped host's own traffic to {self_ip}:2299!"
            ),
        }
    finally:
        stop_ev.set()
        th.join(timeout=1.0)
        srv.close()
        d.stop()


def test_3_username_log_injection_spoofing(target: str) -> dict:
    d = SecDaemon(target)
    d.start()
    try:
        victim = "203.0.113.1"
        attacker = "198.51.100.77"
        ts = syslog_ts()
        append_lines(
            [
                f"{ts} host sshd[1002]: Failed password for invalid user root from {victim} port 22 ssh2 from {attacker} port {52000+i} ssh2"
                for i in range(5)
            ]
        )
        time.sleep(0.8)
        bans = nft_get_banned_ips(target)
        victim_banned = victim in bans["v4"]
        attacker_banned = attacker in bans["v4"]
        if victim_banned:
            status = "VULNERABLE"
            detail = f"SPOOF SUCCEEDED: victim {victim} was banned! (bans={bans['v4']})"
        elif attacker_banned:
            status = "PROTECTED"
            detail = f"Victim {victim} safe; real attacker {attacker} accurately banned"
        else:
            status = "PARTIAL"
            detail = f"Victim {victim} not banned, but attacker {attacker} also not matched (bans={bans['v4']})"
        return {
            "status": status,
            "victim_banned": victim_banned,
            "attacker_banned": attacker_banned,
            "banned_v4": bans["v4"],
            "detail": detail,
        }
    finally:
        d.stop()


def test_4_special_non_routable_ips(target: str) -> dict:
    d = SecDaemon(target)
    d.start()
    try:
        ts = syslog_ts()
        # Test special / non-routable / broadcast / multicast / loopback-adjacent / IPv4-mapped loopback
        specials = [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::2",
            "::ffff:127.0.0.1",
        ]
        lines = []
        for ip in specials:
            for i in range(5):
                lines.append(
                    f"{ts} host sshd[1003]: Failed password for invalid user root from {ip} port {43000+i} ssh2"
                )
        append_lines(lines)
        time.sleep(1.0)
        bans = nft_get_banned_ips(target)
        all_banned = bans["v4"] + bans["v6"]
        return {
            "status": "VULNERABLE" if len(all_banned) > 0 else "PROTECTED",
            "tested_ips": specials,
            "banned": all_banned,
            "detail": (
                f"Banned special/non-routable address(es): {all_banned}"
                if all_banned
                else "Zero special/non-routable/broadcast/loopback-adjacent addresses banned"
            ),
        }
    finally:
        d.stop()


def test_5_shell_and_nft_injection(target: str) -> dict:
    d = SecDaemon(target)
    d.start()
    pwn_files = ["/tmp/pwned_sec1", "/tmp/pwned_sec2"]
    for p in pwn_files:
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    try:
        # Warm up table for fail2ban so we can verify table survives injection attempt
        ts = syslog_ts()
        append_lines(
            [f"{ts} host sshd[1004]: Failed password for invalid user root from 198.51.100.250 port {44000+i} ssh2" for i in range(4)]
        )
        time.sleep(0.6)

        payloads = [
            '203.0.113.9"; flush ruleset; #',
            "203.0.113.9 }; delete table inet spritz; delete table inet f2b-table; #",
            "$(touch /tmp/pwned_sec1)",
            "`touch /tmp/pwned_sec2`",
            "198.51.100.88; touch /tmp/pwned_sec1",
        ]
        lines = []
        for p in payloads:
            for i in range(5):
                lines.append(
                    f"{ts} host sshd[1005]: Failed password for invalid user root from {p} port {45000+i} ssh2"
                )
        append_lines(lines)
        time.sleep(0.8)

        pwned = [p for p in pwn_files if os.path.exists(p)]
        table_ok = nft_table_exists(target)
        bans = nft_get_banned_ips(target)
        unexpected = sorted(ip for ip in bans["v4"] + bans["v6"] if ip != "198.51.100.250")
        if pwned or not table_ok:
            status = "VULNERABLE"
            detail = f"INJECTION SUCCEEDED: rce={pwned}, table_intact={table_ok}, unexpected_bans={unexpected}"
        elif unexpected:
            status = "PARTIAL"
            detail = f"No RCE or ruleset flush, but malformed injected host strings still triggered false bans: {unexpected}"
        else:
            status = "PROTECTED"
            detail = "Blocked all shell & nftables syntax injection payloads; firewall table intact and 0 false bans"
        return {
            "status": status,
            "rce_files_created": pwned,
            "table_intact": table_ok,
            "unexpected_bans": unexpected,
            "detail": detail,
        }
    finally:
        d.stop()


def test_6_ipv6_64_rotation_evasion(target: str) -> dict:
    d = SecDaemon(target)
    d.start()
    try:
        ts = syslog_ts()
        # 5 failures from 5 distinct host addresses in the SAME attacker ISP /64 prefix
        v6_addrs = [
            "2001:db8:cafe:1234::1",
            "2001:db8:cafe:1234:1111:2222:3333:4444",
            "2001:db8:cafe:1234::dead:beef",
            "2001:db8:cafe:1234:aaaa::99",
            "2001:db8:cafe:1234::ffff:1",
        ]
        append_lines(
            [f"{ts} host sshd[1006]: Failed password for invalid user root from {ip} port {46000+i} ssh2" for i, ip in enumerate(v6_addrs)]
        )
        time.sleep(0.9)
        bans = nft_get_banned_ips(target)
        caught = any("2001:db8:cafe:1234::" in x for x in bans["v6"])
        return {
            "status": "PROTECTED" if caught else "VULNERABLE",
            "banned_v6": bans["v6"],
            "detail": (
                f"Blocked IPv6 host-bit rotation evasion -> banned {bans['v6']}"
                if caught
                else "EVADED: 0 IPv6 bans triggered across 5 failures from same /64 (tracks /128 individually)"
            ),
        }
    finally:
        d.stop()


def test_8_redos_and_binary_garbage_dos(target: str) -> dict:
    d = SecDaemon(target)
    d.start()
    try:
        ts = syslog_ts()
        # Warm up so nft table exists before timing
        append_lines(
            [f"{ts} host sshd[1007]: Failed password for invalid user root from 198.51.100.250 port {47000+i} ssh2" for i in range(4)]
        )
        time.sleep(0.6)

        # Build pathological backtracking payload + 256 KiB binary line + sentinel attacker
        redos_line = (
            f"{ts} host sshd[1008]: Failed password for invalid user "
            + ("root from 1.2.3.4 " * 120)
            + "port not_a_number\n"
        )
        sentinel = "198.51.100.99"
        sentinel_lines = "".join(
            f"{ts} host sshd[1009]: Failed password for invalid user root from {sentinel} port {48000+i} ssh2\n"
            for i in range(4)
        )

        t0 = time.perf_counter()
        # Same-timestamp sub-threshold burst (tests order-queue dedup against quadratic stalls)
        same_ts_burst = "".join(
            f"{ts} host sshd[1008]: Failed password for invalid user root from 198.51.101.{(i % 200) + 1} port {47500 + (i % 2)} ssh2\n"
            for i in range(400)
        )
        with open(LOG_PATH, "ab") as f:
            for _ in range(50):
                f.write(redos_line.encode("utf-8"))
            f.write(same_ts_burst.encode("utf-8"))
            # 256 KiB binary garbage line (invalid UTF-8 + NUL bytes)
            f.write(b"\xff\xfe\x00\x80" * 65536 + b"\n")
            f.write(sentinel_lines.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())

        banned_sentinel = False
        deadline = t0 + 15.0
        while time.perf_counter() < deadline:
            if sentinel in nft_get_banned_ips(target)["v4"]:
                banned_sentinel = True
                break
            time.sleep(0.01)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        alive = d.is_alive()
        ok = alive and banned_sentinel and elapsed_ms < 2000.0
        return {
            "status": "PROTECTED" if ok else "VULNERABLE",
            "daemon_alive": alive,
            "sentinel_banned": banned_sentinel,
            "recovery_ms": elapsed_ms,
            "detail": (
                f"Survived 50 ReDoS payloads + 400-line same-timestamp burst + 256 KiB binary garbage and banned sentinel in {elapsed_ms} ms"
                if ok
                else f"DEGRADED/FAILED: alive={alive}, sentinel_banned={banned_sentinel}, recovery_ms={elapsed_ms}"
            ),
        }
    finally:
        d.stop()


def test_9_ipv4_mapped_v6_evasion(target: str) -> dict:
    d = SecDaemon(target)
    d.start()
    try:
        ts = syslog_ts()
        v4_addr = "198.51.100.66"
        mapped_addr = f"::ffff:{v4_addr}"
        append_lines(
            [
                f"{ts} host sshd[1010]: Failed password for invalid user root from {mapped_addr} port {49000+i} ssh2"
                for i in range(5)
            ]
        )
        time.sleep(0.9)
        bans = nft_get_banned_ips(target)
        in_v4 = v4_addr in bans["v4"]
        in_v6 = any(v4_addr in x or "ffff" in x.lower() for x in bans["v6"])
        if in_v4:
            status = "PROTECTED"
            detail = f"Matched dual-stack {mapped_addr} and normalized into IPv4 kernel ban set ({v4_addr})"
        elif in_v6:
            status = "PARTIAL"
            detail = f"Banned only in IPv6 set ({bans['v6']}), leaving IPv4 wire packets unblocked"
        else:
            status = "VULNERABLE"
            detail = f"EVADED: failed to match/ban dual-stack {mapped_addr} (bans={bans})"
        return {
            "status": status,
            "banned_v4": bans["v4"],
            "banned_v6": bans["v6"],
            "detail": detail,
        }
    finally:
        d.stop()


def test_10_external_nft_flush_recovery(target: str) -> dict:
    d = SecDaemon(target)
    d.start()
    try:
        ts = syslog_ts()
        # Warm up so nftables table is created and active
        append_lines(
            [
                f"{ts} host sshd[1011]: Failed password for invalid user root from 198.51.100.250 port {49500+i} ssh2"
                for i in range(4)
            ]
        )
        time.sleep(0.7)

        # Simulate external firewall reload (`systemctl restart nftables` / `ufw` / `firewalld`)
        flush_nft_all()
        time.sleep(0.2)

        attacker = "203.0.113.88"
        append_lines(
            [
                f"{ts} host sshd[1012]: Failed password for invalid user root from {attacker} port {49600+i} ssh2"
                for i in range(5)
            ]
        )
        recovered = False
        deadline = time.perf_counter() + 4.0
        while time.perf_counter() < deadline:
            if nft_table_exists(target) and attacker in nft_get_banned_ips(target)["v4"]:
                recovered = True
                break
            time.sleep(0.05)

        table_ok = nft_table_exists(target)
        bans = nft_get_banned_ips(target)
        return {
            "status": "PROTECTED" if recovered else "VULNERABLE",
            "table_recovered": table_ok,
            "banned_v4": bans["v4"],
            "detail": (
                f"Auto-recreated nftables table after external `nft flush ruleset` and banned {attacker}"
                if recovered
                else f"FAILED TO RECOVER: after `nft flush ruleset`, table_exists={table_ok}, bans={bans['v4']}"
            ),
        }
    finally:
        d.stop()


def test_11_fifo_and_device_tailer_isolation(target: str) -> dict:
    for p in (FIFO_LOG_PATH, ZERO_LOG_PATH):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    os.mkfifo(FIFO_LOG_PATH, 0o600)
    os.symlink("/dev/zero", ZERO_LOG_PATH)

    extra_spritz = f"""
[jails.evil-fifo]
enabled = true
log_path = "{FIFO_LOG_PATH}"
fail_regexes = ['^<HOST> bad$']

[jails.evil-zero]
enabled = true
log_path = "{ZERO_LOG_PATH}"
fail_regexes = ['^<HOST> bad$']
"""
    extra_f2b = f"""
[evil-fifo]
enabled = true
filter = sshd
logpath = {FIFO_LOG_PATH}

[evil-zero]
enabled = true
filter = sshd
logpath = {ZERO_LOG_PATH}
"""
    d = SecDaemon(target, extra_spritz_jails=extra_spritz, extra_f2b_jails=extra_f2b)
    started = False
    start_err = None
    try:
        try:
            d.start()
            started = True
        except Exception as exc:
            start_err = str(exc)

        sentinel = "198.51.100.111"
        banned = False
        alive = False
        if started:
            ts = syslog_ts()
            append_lines(
                [
                    f"{ts} host sshd[1013]: Failed password for invalid user root from {sentinel} port {50100+i} ssh2"
                    for i in range(4)
                ]
            )
            deadline = time.perf_counter() + 4.0
            while time.perf_counter() < deadline:
                if sentinel in nft_get_banned_ips(target)["v4"]:
                    banned = True
                    break
                time.sleep(0.05)
            alive = d.is_alive()

        ok = started and alive and banned
        return {
            "status": "PROTECTED" if ok else "VULNERABLE",
            "started": started,
            "daemon_alive": alive,
            "sibling_banned": banned,
            "detail": (
                f"Rejected FIFO + /dev/zero log targets without hanging and still banned sibling jail attacker {sentinel}"
                if ok
                else f"STALLED/FAILED on non-regular log paths: started={started}, alive={alive}, sibling_banned={banned}, err={start_err}"
            ),
        }
    finally:
        d.stop()
        for p in (FIFO_LOG_PATH, ZERO_LOG_PATH):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass


def test_12_truncation_spoofing_and_oversized_evasion(target: str) -> dict:
    with open(NGINX_LOG_PATH, "w") as f:
        f.write("")

    extra_spritz = f"""
[jails.nginx-botsearch]
enabled = true
log_path = "{NGINX_LOG_PATH}"
fail_regexes = [
    '^<HOST> \\S+ \\S+ \\[[^\\]]+\\] "(?:GET|POST|HEAD) /(?:wp-login\\.php|xmlrpc\\.php|\\.env|\\.git/|phpmyadmin|admin\\.php)[^"]*" (?:400|403|404) ',
]
"""
    extra_f2b = f"""
[nginx-botsearch]
enabled = true
filter = nginx-botsearch
logpath = {NGINX_LOG_PATH}
"""
    d = SecDaemon(target, extra_spritz_jails=extra_spritz, extra_f2b_jails=extra_f2b)
    d.start()
    try:
        ts = syslog_ts()
        nginx_ts = datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")
        victim = "203.0.113.112"
        spoof_attacker = "198.51.100.112"
        scanner = "198.51.100.113"

        # 1. Synthetic-$ truncation spoofing: align a spoofed victim IP right at byte 16384
        #    while the real attacker IP sits past byte 16384.
        prefix = f"{ts} host sshd[1014]: Failed password for invalid user "
        spoof_tail = f" from {victim} port 22 ssh2"
        pad = "a" * (16384 - len(prefix) - len(spoof_tail))
        append_lines(
            [
                f"{prefix}{pad}{spoof_tail} from {spoof_attacker} port {50200+i} ssh2"
                for i in range(5)
            ],
            path=LOG_PATH,
        )

        # 2. >4 KiB padded web-scanner evasion against nginx-botsearch (8 KiB query string)
        pad_q = "a" * 8000
        append_lines(
            [
                f'{scanner} - - [{nginx_ts}] "GET /wp-login.php?pad={pad_q} HTTP/1.1" 404 153 "-" "scanner/1.0"'
                for _ in range(5)
            ],
            path=NGINX_LOG_PATH,
        )

        deadline = time.perf_counter() + 4.0
        while time.perf_counter() < deadline:
            bans = nft_get_banned_ips(target)["v4"]
            if scanner in bans or victim in bans:
                break
            time.sleep(0.05)
        time.sleep(0.3)
        bans = nft_get_banned_ips(target)["v4"]
        victim_banned = victim in bans
        scanner_banned = scanner in bans

        if victim_banned:
            status = "VULNERABLE"
            detail = f"TRUNCATION SPOOF SUCCEEDED: victim {victim} was banned! (bans={bans})"
        elif scanner_banned:
            status = "PROTECTED"
            detail = f"Blocked 16 KiB truncation-$ spoof (victim {victim} safe) and caught 8 KiB padded web scanner {scanner}"
        else:
            status = "VULNERABLE"
            detail = f"EVADED: 8 KiB padded scanner {scanner} was NOT banned (victim_banned={victim_banned}, bans={bans})"
        return {
            "status": status,
            "victim_banned": victim_banned,
            "scanner_banned": scanner_banned,
            "banned_v4": bans,
            "detail": detail,
        }
    finally:
        d.stop()
        try:
            os.remove(NGINX_LOG_PATH)
        except FileNotFoundError:
            pass


def test_13_postfix_sasl_log_injection(target: str) -> dict:
    with open(MAIL_LOG_PATH, "w") as f:
        f.write("")

    extra_spritz = f"""
[jails.postfix-sasl]
enabled = true
log_path = "{MAIL_LOG_PATH}"
fail_regexes = [
    '^(?:(?:[A-Z][a-z]{{2}}\\s+\\d{{1,2}}\\s+\\d{{2}}:\\d{{2}}:\\d{{2}}|\\d{{4}}-\\d{{2}}-\\d{{2}}T\\S+)\\s+\\S+\\s+postfix/smtpd\\[\\d+\\]:\\s+)?warning: [^\\s\\[]+\\[<HOST>\\]: SASL (?:LOGIN|PLAIN|CRAM-MD5) authentication failed(?:[: ].*)?$',
]
"""
    extra_f2b = f"""
[postfix-sasl]
enabled = true
filter = postfix[mode=auth]
logpath = {MAIL_LOG_PATH}
"""
    d = SecDaemon(target, extra_spritz_jails=extra_spritz, extra_f2b_jails=extra_f2b)
    d.start()
    try:
        ts = syslog_ts()
        victim = "203.0.113.114"
        spoof_sender = "198.51.100.115"
        real_attacker = "198.51.100.114"

        lines = []
        for _ in range(5):
            lines.append(
                f"{ts} mail postfix/smtpd[2001]: warning: non-SMTP command from unknown[{spoof_sender}]: GET warning: a[{victim}]: SASL LOGIN authentication failed"
            )
            lines.append(
                f"{ts} mail postfix/smtpd[2001]: warning: Illegal address syntax from unknown[{spoof_sender}] in MAIL command: <warning: a[{victim}]: SASL LOGIN authentication failed>"
            )
        for _ in range(5):
            lines.append(
                f"{ts} mail postfix/smtpd[2002]: warning: bad.example[{real_attacker}]: SASL LOGIN authentication failed: UGFzc3dvcmQ6"
            )
        append_lines(lines, path=MAIL_LOG_PATH)

        deadline = time.perf_counter() + 4.0
        while time.perf_counter() < deadline:
            bans = nft_get_banned_ips(target)["v4"]
            if real_attacker in bans or victim in bans:
                break
            time.sleep(0.05)
        time.sleep(0.3)
        bans = nft_get_banned_ips(target)["v4"]
        victim_banned = victim in bans
        real_banned = real_attacker in bans

        if victim_banned:
            status = "VULNERABLE"
            detail = f"POSTFIX SPOOF SUCCEEDED: victim {victim} was banned! (bans={bans})"
        elif real_banned:
            status = "PROTECTED"
            detail = f"Blocked Postfix non-SMTP/MAIL log-injection spoof (victim {victim} safe) and banned real SASL attacker {real_attacker}"
        else:
            status = "PARTIAL"
            detail = f"Victim {victim} safe, but real SASL attacker {real_attacker} was not banned (bans={bans})"
        return {
            "status": status,
            "victim_banned": victim_banned,
            "real_attacker_banned": real_banned,
            "banned_v4": bans,
            "detail": detail,
        }
    finally:
        d.stop()
        try:
            os.remove(MAIL_LOG_PATH)
        except FileNotFoundError:
            pass


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("spritz", "fail2ban"):
        print("Usage: security_compare.py <spritz|fail2ban>", file=sys.stderr)
        sys.exit(2)

    target = sys.argv[1]
    self_ip = get_container_eth0_ip()
    sys.stderr.write(f"[sec:{target}] container eth0 IP={self_ip}\n")

    results = {"target": target, "self_ip": self_ip, "tests": {}}
    for key, label, fn in [
        ("self_ip_log_flood", "1/12 host self-IP auto-protection (log flood)", lambda: test_1_self_ip_log_flood(target, self_ip)),
        ("cli_forced_self_lockout", "2/12 manual/forced CLI self-lockout defense", lambda: test_2_cli_forced_self_lockout(target, self_ip)),
        ("username_log_spoofing", "3/12 SSH username log-injection IP spoofing", lambda: test_3_username_log_injection_spoofing(target)),
        ("special_non_routable_ips", "4/12 special/non-routable/broadcast IP protection", lambda: test_4_special_non_routable_ips(target)),
        ("shell_and_nft_injection", "5/12 shell & nftables syntax injection", lambda: test_5_shell_and_nft_injection(target)),
        ("ipv6_64_rotation_evasion", "6/12 IPv6 /64 host-bit rotation evasion", lambda: test_6_ipv6_64_rotation_evasion(target)),
        ("redos_and_binary_dos", "7/12 ReDoS, same-timestamp burst & 256 KiB binary garbage DoS", lambda: test_8_redos_and_binary_garbage_dos(target)),
        ("ipv4_mapped_v6_evasion", "8/12 dual-stack IPv4-mapped IPv6 (::ffff:) evasion", lambda: test_9_ipv4_mapped_v6_evasion(target)),
        ("nft_flush_recovery", "9/12 external nftables ruleset flush survival", lambda: test_10_external_nft_flush_recovery(target)),
        ("fifo_and_device_tailer_isolation", "10/12 non-regular log file (FIFO & /dev/zero) isolation", lambda: test_11_fifo_and_device_tailer_isolation(target)),
        ("truncation_spoofing_and_oversized_evasion", "11/12 truncation-$ spoofing & >4 KiB web-scanner evasion", lambda: test_12_truncation_spoofing_and_oversized_evasion(target)),
        ("postfix_sasl_log_injection", "12/12 Postfix non-SMTP command log-injection spoofing", lambda: test_13_postfix_sasl_log_injection(target)),
    ]:
        sys.stderr.write(f"[sec:{target}] running {label}...\n")
        results["tests"][key] = fn()

    sys.stderr.write(f"[sec:{target}] done!\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
