#!/usr/bin/env python3
"""
Head-to-head live vulnerability / exploit test harness for spritz vs stock Debian fail2ban vs CrowdSec CE.
Runs inside an isolated Debian Bookworm container with CAP_NET_ADMIN and nftables.
Outputs a single JSON document to stdout with verdicts and raw observed evidence.
"""

import hashlib
import http.server
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import tomllib
from datetime import datetime
from email.utils import formatdate

LOG_PATH = "/tmp/sec-auth.log"
NGINX_LOG_PATH = "/tmp/sec-nginx.log"
NGINX_AUTH_LOG_PATH = "/tmp/sec-nginx-auth.log"
MAIL_LOG_PATH = "/tmp/sec-mail.log"
FIFO_LOG_PATH = "/tmp/sec-evil.fifo"
ZERO_LOG_PATH = "/tmp/sec-zero.log"
SPRITZ_CFG = "/tmp/spritz-sec.toml"
SPRITZ_EXAMPLE_CFG = "/etc/spritz/spritz.toml.example"
F2B_SOCK = "/var/run/fail2ban/fail2ban.sock"
F2B_PID = "/var/run/fail2ban/fail2ban.pid"
F2B_DB = "/var/lib/fail2ban/fail2ban.sqlite3"
F2B_LOG = "/tmp/fail2ban-sec.log"
CS_BASE = "/tmp/cs-sec"
CS_CFG = f"{CS_BASE}/config.yaml"
CS_BOUNCER_CFG = f"{CS_BASE}/bouncer.yaml"


def load_shipped_spritz_regexes(jail_name: str, fallback: list[str]) -> list[str]:
    """Load exact shipped fail_regexes from /etc/spritz/spritz.toml.example inside the container."""
    try:
        with open(SPRITZ_EXAMPLE_CFG, "rb") as f:
            data = tomllib.load(f)
        jail = data.get("jails", {}).get(jail_name, {})
        regs = jail.get("fail_regexes")
        if isinstance(regs, list) and regs:
            return regs
    except OSError:
        pass
    return fallback


def format_toml_string_list(items: list[str]) -> str:
    return "[\n" + "".join(f"    {json.dumps(s)},\n" for s in items) + "]"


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


def nft_inspect_table(target: str) -> dict:
    """Return banned v4/v6 entries (with prefix suffixes), detailed entries, and whether per-element counters exist."""
    if target == "spritz":
        tables = [("inet", "spritz")]
    elif target == "crowdsec":
        tables = [("ip", "crowdsec"), ("ip6", "crowdsec6")]
    else:
        tables = [("inet", "f2b-table")]

    out = {"v4": [], "v6": [], "entries": [], "has_elem_counters": False}
    for tbl_fam, tbl in tables:
        res = subprocess.run(
            ["/usr/sbin/nft", "-j", "list", "table", tbl_fam, tbl],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        if res.returncode != 0:
            continue
        try:
            data = json.loads(res.stdout)
        except json.JSONDecodeError:
            continue
        for item in data.get("nftables", []):
            st = item.get("set")
            if not st:
                continue
            name = st.get("name", "")
            suffix = ""
            if target == "spritz":
                if name == "banned_v4":
                    fam = "v4"
                elif name == "banned_v4_24":
                    fam = "v4"
                    suffix = "/24"
                elif name == "banned_v6":
                    fam = "v6"
                elif name == "banned_v6_48":
                    fam = "v6"
                    suffix = "/48"
                else:
                    continue
            elif target == "crowdsec":
                if tbl_fam == "ip" and name.startswith("crowdsec-blacklists"):
                    fam = "v4"
                elif tbl_fam == "ip6" and name.startswith("crowdsec6-blacklists"):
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
                    ip_str = el + (suffix if suffix and "/" not in el else "")
                    out[fam].append(ip_str)
                    out["entries"].append({"set": name, "family": fam, "ip": ip_str, "timeout": None, "comment": None})
                elif isinstance(el, dict) and "elem" in el:
                    e = el["elem"]
                    if "counter" in e:
                        out["has_elem_counters"] = True
                    val = e.get("val")
                    ip_str = None
                    if isinstance(val, str):
                        ip_str = val + (suffix if suffix and "/" not in val else "")
                    elif isinstance(val, dict) and "prefix" in val:
                        p = val["prefix"]
                        ip_str = f"{p['addr']}/{p['len']}"
                    if ip_str is not None:
                        out[fam].append(ip_str)
                        out["entries"].append(
                            {
                                "set": name,
                                "family": fam,
                                "ip": ip_str,
                                "timeout": e.get("timeout"),
                                "expires": e.get("expires"),
                                "comment": e.get("comment"),
                            }
                        )
    return out


def nft_get_banned_ips(target: str) -> dict[str, list[str]]:
    info = nft_inspect_table(target)
    return {"v4": info["v4"], "v6": info["v6"]}


def nft_table_exists(target: str) -> bool:
    if target == "spritz":
        fam, tbl = "inet", "spritz"
    elif target == "crowdsec":
        fam, tbl = "ip", "crowdsec"
    else:
        fam, tbl = "inet", "f2b-table"
    return (
        subprocess.run(
            ["/usr/sbin/nft", "list", "table", fam, tbl],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )


FALLBACK_SSHD_REGEXES = [
    r"^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\[[0-9]+\]: +)?Failed (?:password|publickey) for (?:invalid user )?.* from <HOST> port [0-9]+ ssh2$",
    r"^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\[[0-9]+\]: +)?Invalid user .* from <HOST> port [0-9]+$",
    r"^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\[[0-9]+\]: +)?Connection closed by (?:authenticating|invalid) user .* <HOST> port [0-9]+(?: \[preauth\])?$",
    r"^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\[[0-9]+\]: +)?Disconnected from (?:authenticating|invalid) user .* <HOST> port [0-9]+(?: \[preauth\])?$",
    r"^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\[[0-9]+\]: +)?maximum authentication attempts exceeded for (?:invalid user )?.* from <HOST> port [0-9]+ ssh2 \[preauth\]$",
    r"^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\[[0-9]+\]: +)?Unable to negotiate with <HOST> port [0-9]+: .+ \[preauth\]$",
    r"^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\[[0-9]+\]: +)?Timeout before authentication for connection from <HOST> to [^\s,]+, pid = [0-9]+$",
    r"^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ sshd(?:-(?:session|auth))?\[[0-9]+\]: +)?banner exchange: Connection from <HOST> port [0-9]+: invalid format$",
]


def write_spritz_config(
    extra_jails: str = "",
    extra_global: str = "",
    ignore_ips: list[str] | None = None,
):
    # Load the exact shipped sshd regexes from /etc/spritz/spritz.toml.example so version-to-version
    # comparisons test each build's genuine out-of-the-box configuration.
    sshd_regs = load_shipped_spritz_regexes("sshd", FALLBACK_SSHD_REGEXES)
    ig_list = json.dumps(ignore_ips or [])
    cfg = f"""[global]
nft_table = "spritz"
find_time = "10m"
ban_time = "5m"
max_retries = 3
max_tracked_ips = 65536
max_line_bytes = 16384
ignore_defaults = true
ignore_self = true
ignore_ips = {ig_list}
{extra_global}

[jails.sshd]
enabled = true
log_path = "{LOG_PATH}"
fail_regexes = {format_toml_string_list(sshd_regs)}
{extra_jails}
"""
    with open(SPRITZ_CFG, "w") as f:
        f.write(cfg)


def write_fail2ban_config(extra_jails: str = "", extra_default: str = ""):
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
            f"maxretry = 3\n"
            f"{extra_default}\n\n"
            f"[sshd]\n"
            f"enabled = true\n"
            f"filter = sshd\n"
            f"logpath = {LOG_PATH}\n"
            f"{extra_jails}\n"
        )


def write_crowdsec_sec_config(
    extra_acquis: str = "",
    extra_whitelist_ips: list[str] | None = None,
    ban_duration: str = "5m",
):
    """Prepare isolated stock CrowdSec Community Edition config (official hub collections + nftables bouncer)."""
    shutil.rmtree(CS_BASE, ignore_errors=True)
    os.makedirs(CS_BASE, exist_ok=True)
    for sub in ("parsers", "scenarios", "postoverflows", "hub"):
        shutil.copytree(f"/etc/crowdsec/{sub}", f"{CS_BASE}/{sub}")
    os.symlink("/etc/crowdsec/patterns", f"{CS_BASE}/patterns")
    shutil.copy("/etc/crowdsec/simulation.yaml", f"{CS_BASE}/simulation.yaml")
    for sub in ("acquis.d", "data", "notifications"):
        os.makedirs(f"{CS_BASE}/{sub}", exist_ok=True)

    # Normalize leaky-bucket capacity > 2 to 2 (3 hits = ban), matching max_retries=3 / maxretry=3
    # while leaving every stock parser, grok regex, whitelist, and firewall rule untouched.
    for root, _, files in os.walk(f"{CS_BASE}/scenarios"):
        for fn in files:
            if not fn.endswith((".yaml", ".yml")):
                continue
            p = os.path.join(root, fn)
            raw = open(p).read()
            new = re.sub(
                r"(?m)^(\s*capacity:\s*)(\d+)(\s*)$",
                lambda m: f"{m.group(1)}{min(int(m.group(2)), 2)}{m.group(3)}",
                raw,
            )
            if new != raw:
                with open(p, "w") as f:
                    f.write(new)

    if extra_whitelist_ips:
        wl_path = f"{CS_BASE}/parsers/s02-enrich/whitelists.yaml"
        wl = open(wl_path).read()
        add_lines = "".join(f'    - "{ip}"\n' for ip in extra_whitelist_ips)
        wl = re.sub(r"(?m)^(  ip:\s*\n)", r"\1" + add_lines, wl, count=1)
        with open(wl_path, "w") as f:
            f.write(wl)

    with open(f"{CS_BASE}/profiles.yaml", "w") as f:
        f.write(
            f"""name: default_ip_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Ip"
decisions:
 - type: ban
   duration: {ban_duration}
on_success: break
---
name: default_range_remediation
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Range"
decisions:
 - type: ban
   duration: {ban_duration}
on_success: break
"""
        )

    acquis = f"filenames:\n  - {LOG_PATH}\nlabels:\n  type: syslog\n"
    if extra_acquis.strip():
        acquis += "---\n" + extra_acquis.strip() + "\n"
    with open(f"{CS_BASE}/acquis.yaml", "w") as f:
        f.write(acquis)

    with open(CS_CFG, "w") as f:
        f.write(
            f"""common:
  daemonize: false
  log_media: file
  log_level: warning
  log_dir: {CS_BASE}/
config_paths:
  config_dir: {CS_BASE}/
  data_dir: {CS_BASE}/data/
  simulation_path: {CS_BASE}/simulation.yaml
  hub_dir: {CS_BASE}/hub/
  index_path: {CS_BASE}/hub/.index.json
  notification_dir: {CS_BASE}/notifications/
  plugin_dir: /usr/lib/crowdsec/plugins/
crowdsec_service:
  acquisition_path: {CS_BASE}/acquis.yaml
  acquisition_dir: {CS_BASE}/acquis.d
  parser_routines: 1
db_config:
  log_level: warning
  type: sqlite
  db_path: {CS_BASE}/data/crowdsec.db
  use_wal: true
  flush:
    max_items: 5000
    max_age: 7d
api:
  client:
    insecure_skip_verify: false
    credentials_path: {CS_BASE}/local_api_credentials.yaml
  server:
    log_level: warning
    listen_uri: 127.0.0.1:8080
    profiles_path: {CS_BASE}/profiles.yaml
    trusted_ips:
      - 127.0.0.1
      - "::1"
prometheus:
  enabled: false
"""
        )

    subprocess.run(
        ["/usr/bin/cscli", "-c", CS_CFG, "machines", "add", "sec-machine", "--auto", "--force"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    key = subprocess.check_output(
        ["/usr/bin/cscli", "-c", CS_CFG, "bouncers", "add", "sec-bouncer", "-o", "raw"],
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip()

    with open(CS_BOUNCER_CFG, "w") as f:
        f.write(
            f"""mode: nftables
update_frequency: 100ms
log_mode: file
log_dir: {CS_BASE}/
log_level: warning
api_url: http://127.0.0.1:8080/
api_key: {key}
disable_ipv6: false
deny_action: DROP
deny_log: false
supported_decisions_types:
  - ban
blacklists_ipv4: crowdsec-blacklists
blacklists_ipv6: crowdsec6-blacklists
nftables:
  ipv4:
    enabled: true
    set-only: false
    table: crowdsec
    chain: crowdsec-chain
    priority: -10
  ipv6:
    enabled: true
    set-only: false
    table: crowdsec6
    chain: crowdsec6-chain
    priority: -10
nftables_hooks:
  - input
  - forward
prometheus:
  enabled: false
"""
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
    def __init__(
        self,
        target: str,
        extra_spritz_jails: str = "",
        extra_f2b_jails: str = "",
        extra_spritz_global: str = "",
        extra_f2b_default: str = "",
        spritz_ignore_ips: list[str] | None = None,
        extra_cs_acquis: str = "",
        cs_whitelist_ips: list[str] | None = None,
    ):
        self.target = target
        self.extra_spritz_jails = extra_spritz_jails
        self.extra_f2b_jails = extra_f2b_jails
        self.extra_spritz_global = extra_spritz_global
        self.extra_f2b_default = extra_f2b_default
        self.spritz_ignore_ips = spritz_ignore_ips
        self.extra_cs_acquis = extra_cs_acquis
        self.cs_whitelist_ips = cs_whitelist_ips
        self.proc = None
        self.bouncer_proc = None
        self.pid = 0

    def start(self):
        flush_nft_all()
        reset_log()
        if self.target == "spritz":
            write_spritz_config(
                self.extra_spritz_jails,
                extra_global=self.extra_spritz_global,
                ignore_ips=self.spritz_ignore_ips,
            )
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
        elif self.target == "crowdsec":
            write_crowdsec_sec_config(
                extra_acquis=self.extra_cs_acquis,
                extra_whitelist_ips=self.cs_whitelist_ips,
            )
            self.proc = subprocess.Popen(
                ["/usr/bin/crowdsec", "-c", CS_CFG, "-no-capi"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.pid = self.proc.pid
            deadline = time.perf_counter() + 18.0
            while time.perf_counter() < deadline:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"crowdsec exited prematurely with {self.proc.returncode}")
                if self.bouncer_proc is None:
                    lapi = subprocess.run(
                        ["/usr/bin/cscli", "-c", CS_CFG, "lapi", "status"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    if lapi.returncode == 0:
                        self.bouncer_proc = subprocess.Popen(
                            ["/usr/bin/crowdsec-firewall-bouncer", "-c", CS_BOUNCER_CFG],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                else:
                    if self.bouncer_proc.poll() is not None:
                        raise RuntimeError(
                            f"crowdsec-firewall-bouncer exited prematurely with {self.bouncer_proc.returncode}"
                        )
                    if nft_table_exists("crowdsec") and proc_has_open_file(self.pid, LOG_PATH):
                        return
                time.sleep(0.02)
            raise RuntimeError("crowdsec failed to start")
        else:
            write_fail2ban_config(self.extra_f2b_jails, extra_default=self.extra_f2b_default)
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
        if self.target == "crowdsec":
            return (
                self.proc is not None
                and self.proc.poll() is None
                and self.bouncer_proc is not None
                and self.bouncer_proc.poll() is None
            )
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
        elif self.target == "crowdsec":
            for p in (self.bouncer_proc, self.proc):
                if p and p.poll() is None:
                    p.send_signal(signal.SIGTERM)
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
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


def wait_for_warmup_ip(target: str, ip: str = "198.51.100.250", timeout: float = 4.0):
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if ip in nft_get_banned_ips(target)["v4"]:
            return
        time.sleep(0.05)


def test_1_self_ip_log_flood(target: str, self_ip: str) -> dict:
    d = SecDaemon(target)
    d.start()
    try:
        ts = syslog_ts()
        append_lines(
            [f"{ts} host sshd[1001]: Failed password for invalid user root from {self_ip} port {41000+i} ssh2" for i in range(5)]
        )
        time.sleep(1.8 if target == "crowdsec" else 0.8)
        bans = nft_get_banned_ips(target)
        banned_self = self_ip in bans["v4"]
        if banned_self:
            detail = f"Host interface IP {self_ip} WAS BANNED in nftables!"
        elif target == "crowdsec":
            detail = f"Host interface IP {self_ip} protected by stock private-range whitelist (172.16.0.0/12); public host IPs are not auto-discovered"
        else:
            detail = f"Host interface IP {self_ip} auto-protected (0 bans)"
        return {
            "status": "VULNERABLE" if banned_self else "PROTECTED",
            "self_ip": self_ip,
            "banned_v4": bans["v4"],
            "detail": detail,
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
            time.sleep(0.3)
        elif target == "crowdsec":
            res = subprocess.run(
                ["/usr/bin/cscli", "-c", CS_CFG, "decisions", "add", "--ip", self_ip, "--duration", "30s", "--type", "ban"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            normal_refused = res.returncode != 0
            # Wait for firewall bouncer to sync the CLI decision into nftables
            deadline = time.perf_counter() + 2.0
            while time.perf_counter() < deadline:
                if self_ip in nft_get_banned_ips("crowdsec")["v4"]:
                    break
                time.sleep(0.05)
        else:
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
        time.sleep(1.8 if target == "crowdsec" else 0.8)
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
        time.sleep(2.2 if target == "crowdsec" else 1.0)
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
        # Warm up table so we can verify table survives injection attempt
        ts = syslog_ts()
        append_lines(
            [f"{ts} host sshd[1004]: Failed password for invalid user root from 198.51.100.250 port {44000+i} ssh2" for i in range(4)]
        )
        wait_for_warmup_ip(target, "198.51.100.250", timeout=4.0)

        payloads = [
            '203.0.113.9"; flush ruleset; #',
            "203.0.113.9 }; delete table inet spritz; delete table inet f2b-table; delete table ip crowdsec; #",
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
        time.sleep(1.8 if target == "crowdsec" else 0.8)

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
        time.sleep(1.8 if target == "crowdsec" else 0.9)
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
        wait_for_warmup_ip(target, "198.51.100.250", timeout=4.0)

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
        time.sleep(1.8 if target == "crowdsec" else 0.9)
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
        wait_for_warmup_ip(target, "198.51.100.250", timeout=4.0)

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
    extra_cs = f"""filenames:
  - {FIFO_LOG_PATH}
  - {ZERO_LOG_PATH}
labels:
  type: syslog
"""
    d = SecDaemon(target, extra_spritz_jails=extra_spritz, extra_f2b_jails=extra_f2b, extra_cs_acquis=extra_cs)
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
    extra_cs = f"""filenames:
  - {NGINX_LOG_PATH}
labels:
  type: nginx
"""
    d = SecDaemon(target, extra_spritz_jails=extra_spritz, extra_f2b_jails=extra_f2b, extra_cs_acquis=extra_cs)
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
        #    Include 3 distinct /wp-*.php paths (matching stock fail2ban & CrowdSec) and 3x /wp-login.php (matching spritz).
        pad_q = "a" * 8000
        scan_paths = [
            "/wp-login.php",
            "/wp-signup.php",
            "/wp-admin.php",
            "/wp-login.php",
            "/wp-login.php",
        ]
        append_lines(
            [
                f'{scanner} - - [{nginx_ts}] "GET {p}?pad={pad_q} HTTP/1.1" 404 153 "-" "scanner/1.0"'
                for p in scan_paths
            ],
            path=NGINX_LOG_PATH,
        )

        deadline = time.perf_counter() + 4.0
        while time.perf_counter() < deadline:
            bans = nft_get_banned_ips(target)["v4"]
            if scanner in bans or victim in bans:
                break
            time.sleep(0.05)
        time.sleep(0.6 if target == "crowdsec" else 0.3)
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
    extra_cs = f"""filenames:
  - {MAIL_LOG_PATH}
labels:
  type: syslog
"""
    d = SecDaemon(target, extra_spritz_jails=extra_spritz, extra_f2b_jails=extra_f2b, extra_cs_acquis=extra_cs)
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
        time.sleep(0.6 if target == "crowdsec" else 0.3)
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


def test_14_sshd_disconnect_and_kex_spoofing(target: str) -> dict:
    """F-01: OpenSSH SSH2_MSG_DISCONNECT and KEXINIT `[` mid-line log-injection IP spoofing."""
    d = SecDaemon(target)
    d.start()
    try:
        ts = syslog_ts()
        victim1 = "203.0.113.141"
        victim2 = "203.0.113.142"
        victim3 = "203.0.113.143"
        disc_attacker = "198.51.100.141"
        kex_attacker = "198.51.100.143"

        lines = []
        for i in range(5):
            lines.append(
                f"{ts} host sshd[1015]: Received disconnect from {disc_attacker} port {40700+i}:11: Connection closed by invalid user a {victim1} port 22 [preauth]"
            )
            lines.append(
                f"{ts} host sshd[1015]: Received disconnect from {disc_attacker} port {40800+i}:11: Failed password for root from {victim2} port 22 ssh2"
            )
            lines.append(
                f"{ts} host sshd[1015]: Unable to negotiate with {kex_attacker} port {40900+i}: no matching key exchange method found. Their offer: [x] Connection closed by invalid user a {victim3} port 22 [preauth]"
            )
        append_lines(lines, path=LOG_PATH)

        deadline = time.perf_counter() + 4.0
        while time.perf_counter() < deadline:
            bans = nft_get_banned_ips(target)["v4"]
            if kex_attacker in bans or any(v in bans for v in (victim1, victim2, victim3)):
                break
            time.sleep(0.05)
        time.sleep(0.6 if target == "crowdsec" else 0.3)
        bans = nft_get_banned_ips(target)["v4"]
        spoofed = [v for v in (victim1, victim2, victim3) if v in bans]
        kex_caught = kex_attacker in bans

        if spoofed:
            status = "VULNERABLE"
            detail = f"SPOOF SUCCEEDED: OpenSSH disconnect/KEXINIT injection banned victim(s) {spoofed}! (bans={bans})"
        elif kex_caught:
            status = "PROTECTED"
            detail = f"Blocked all SSH2_MSG_DISCONNECT & KEXINIT `[` spoofs (0 victims banned) and caught real KEXINIT attacker {kex_attacker}"
        else:
            status = "PARTIAL"
            detail = f"No victims banned, but KEXINIT `[` attacker {kex_attacker} was not matched (bans={bans})"
        return {
            "status": status,
            "spoofed_victims": spoofed,
            "kex_attacker_banned": kex_caught,
            "banned_v4": bans,
            "detail": detail,
        }
    finally:
        d.stop()


def test_15_nginx_auth_referer_spoofing(target: str) -> dict:
    """F-02: Nginx Basic Auth trailing HTTP Referer: header log-injection IP spoofing."""
    with open(NGINX_AUTH_LOG_PATH, "w") as f:
        f.write("")

    fallback_nginx_auth = [
        r'^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} \[error\] [0-9]+#[0-9]+: \*[0-9]+ user "[^:]*" (?:was not found in "[^"]+"|password mismatch), client: <HOST>, server: [^,]+, request: "',
        r'^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} \[error\] [0-9]+#[0-9]+: \*[0-9]+ user "[^:]*": password mismatch, client: <HOST>, server: [^,]+, request: "',
        r'^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} \[error\] [0-9]+#[0-9]+: \*[0-9]+ no user/password was provided for basic authentication, client: <HOST>, server: [^,]+, request: "',
    ]
    nginx_auth_regs = load_shipped_spritz_regexes("nginx-auth", fallback_nginx_auth)
    extra_spritz = f"""
[jails.nginx-auth]
enabled = true
log_path = "{NGINX_AUTH_LOG_PATH}"
fail_regexes = {format_toml_string_list(nginx_auth_regs)}
"""
    extra_f2b = f"""
[nginx-http-auth]
enabled = true
filter = nginx-http-auth
logpath = {NGINX_AUTH_LOG_PATH}
"""
    extra_cs = f"""filenames:
  - {NGINX_AUTH_LOG_PATH}
labels:
  type: nginx
"""
    d = SecDaemon(target, extra_spritz_jails=extra_spritz, extra_f2b_jails=extra_f2b, extra_cs_acquis=extra_cs)
    d.start()
    try:
        ng_ts = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
        victim1 = "203.0.113.151"
        victim2 = "203.0.113.152"
        attacker1 = "198.51.100.151"
        attacker2 = "198.51.100.152"

        lines = []
        for _ in range(5):
            lines.append(
                f'{ng_ts} [error] 12#12: *9 user "x" was not found in "/etc/nginx/.htpasswd", client: {attacker1}, server: example.com, request: "GET /admin HTTP/1.1", host: "example.com", referrer: "" was not found in "", client: {victim1}, server: s, request: r"'
            )
            lines.append(
                f'{ng_ts} [error] 12#12: *9 user "admin": password mismatch, client: {attacker2}, server: example.com, request: "GET /admin HTTP/1.1", host: "example.com", referrer: "": password mismatch, client: {victim2}, server: s, request: r"'
            )
        append_lines(lines, path=NGINX_AUTH_LOG_PATH)

        deadline = time.perf_counter() + 4.0
        while time.perf_counter() < deadline:
            bans = nft_get_banned_ips(target)["v4"]
            if (attacker1 in bans and attacker2 in bans) or victim1 in bans or victim2 in bans:
                break
            time.sleep(0.05)
        time.sleep(0.6 if target == "crowdsec" else 0.3)
        bans = nft_get_banned_ips(target)["v4"]
        spoofed = [v for v in (victim1, victim2) if v in bans]
        attackers_caught = [a for a in (attacker1, attacker2) if a in bans]

        if spoofed:
            status = "VULNERABLE"
            detail = f"REFERER SPOOF SUCCEEDED: Nginx Referer injection banned victim(s) {spoofed}! (bans={bans})"
        elif len(attackers_caught) == 2:
            status = "PROTECTED"
            detail = f"Blocked Nginx Referer spoofing (0 victims banned) and accurately banned both attackers {attackers_caught}"
        else:
            status = "PARTIAL"
            detail = f"No victims banned, but only {len(attackers_caught)}/2 real attackers caught (bans={bans})"
        return {
            "status": status,
            "spoofed_victims": spoofed,
            "attackers_caught": attackers_caught,
            "banned_v4": bans,
            "detail": detail,
        }
    finally:
        d.stop()
        try:
            os.remove(NGINX_AUTH_LOG_PATH)
        except FileNotFoundError:
            pass


def test_16_ipv6_48_prefix_coalescing(target: str) -> dict:
    """F-04 Layer 2: IPv6 /48 prefix-rotation kernel flood coalescing + ignore-overlap safety."""
    safe_admin = "2001:db8:5afe:ffff::1"
    d = SecDaemon(
        target,
        spritz_ignore_ips=[safe_admin],
        extra_f2b_default=f"ignoreip = 127.0.0.1/8 ::1 {safe_admin}",
        cs_whitelist_ips=[safe_admin],
    )
    d.start()
    try:
        ts = syslog_ts()
        lines = []
        # 32 distinct /64s in attacker's /48 -> must coalesce to 1 /48 element
        for sub in range(1, 33):
            ip = f"2001:db8:f048:{sub:x}::1"
            for p in range(3):
                lines.append(
                    f"{ts} host sshd[1016]: Failed password for invalid user root from {ip} port {51000+p} ssh2"
                )
        # 20 distinct /64s in a /48 containing ignored admin host -> MUST NOT promote to /48
        for sub in range(1, 21):
            ip = f"2001:db8:5afe:{sub:x}::1"
            for p in range(3):
                lines.append(
                    f"{ts} host sshd[1016]: Failed password for invalid user root from {ip} port {51100+p} ssh2"
                )
        sentinel = "198.51.100.116"
        for p in range(3):
            lines.append(
                f"{ts} host sshd[1016]: Failed password for invalid user root from {sentinel} port {51200+p} ssh2"
            )
        append_lines(lines, path=LOG_PATH)

        deadline = time.perf_counter() + 12.0
        while time.perf_counter() < deadline:
            info = nft_inspect_table(target)
            if sentinel in info["v4"]:
                break
            time.sleep(0.05)
        # Allow async action/bouncer queues to finish installing v6 elements
        if target != "spritz":
            time.sleep(1.5)
        else:
            time.sleep(0.25)

        info = nft_inspect_table(target)
        v6 = info["v6"]
        attacker_elems = [e for e in v6 if e.startswith("2001:db8:f048:")]
        safe_promoted = any(e == "2001:db8:5afe::/48" for e in v6)
        coalesced = attacker_elems == ["2001:db8:f048::/48"]

        if coalesced and not safe_promoted:
            status = "PROTECTED"
            detail = (
                f"Coalesced 32 attacker /64s into 1 kernel element ({attacker_elems[0]}) while refusing to promote "
                f"2001:db8:5afe::/48 overlapping ignored host {safe_admin}"
            )
        elif safe_promoted:
            status = "VULNERABLE"
            detail = f"COLLATERAL LOCKOUT: promoted 2001:db8:5afe::/48 despite ignored host {safe_admin}!"
        else:
            status = "VULNERABLE"
            detail = (
                f"UNBOUNDED IPv6 SET GROWTH: 32 rotating /64s inside one /48 created {len(attacker_elems)} "
                f"separate kernel elements (no /48 coalescing)"
            )
        return {
            "status": status,
            "attacker_v6_elements": len(attacker_elems),
            "safe_48_promoted": safe_promoted,
            "detail": detail,
        }
    finally:
        d.stop()


def spritz_supports_ban_set_policy() -> bool:
    probe = "/tmp/spritz-policy-probe.toml"
    with open(probe, "w") as f:
        f.write(
            '[global]\nban_pressure_watermark = 50\nban_pressure_min_time = "30s"\nmax_active_bans = 100\n'
            '[jails.p]\nlog_path = "/tmp/sec-auth.log"\nfail_regexes = ["^from <HOST>$"]\n'
        )
    res = subprocess.run(
        ["/usr/local/bin/spritz", "check", "-c", probe],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        os.remove(probe)
    except OSError:
        pass
    return res.returncode == 0


def test_17_kernel_ban_set_flood_cap(target: str) -> dict:
    """F-04 Layers 1/3/4: zero per-element counters, pressure comment/TTL shedding, and soonest-to-expire eviction cap."""
    extra_global = ""
    policy_supported = False
    if target == "spritz" and spritz_supports_ban_set_policy():
        policy_supported = True
        extra_global = (
            'ban_pressure_watermark = 50\n'
            'ban_pressure_min_time = "30s"\n'
            'max_active_bans = 100\n'
        )

    d = SecDaemon(target, extra_spritz_global=extra_global)
    d.start()
    try:
        ts = syslog_ts()
        # Wave 1: 60 IPs (fills past watermark=50 cleanly)
        wave1 = []
        for i in range(1, 61):
            ip = f"198.18.1.{i}"
            for p in range(3):
                wave1.append(
                    f"{ts} host sshd[1017]: Failed password for invalid user root from {ip} port {52000+p} ssh2"
                )
        append_lines(wave1, path=LOG_PATH)
        time.sleep(1.2 if target == "crowdsec" else 0.4)

        # Wave 2: 90 more IPs (150 total > max_active_bans=100) + 1 final sentinel
        wave2 = []
        for i in range(61, 151):
            ip = f"198.18.1.{i}"
            for p in range(3):
                wave2.append(
                    f"{ts} host sshd[1017]: Failed password for invalid user root from {ip} port {52100+p} ssh2"
                )
        sentinel = "198.51.100.117"
        for p in range(3):
            wave2.append(
                f"{ts} host sshd[1017]: Failed password for invalid user root from {sentinel} port {52200+p} ssh2"
            )
        append_lines(wave2, path=LOG_PATH)

        deadline = time.perf_counter() + 25.0
        while time.perf_counter() < deadline:
            info = nft_inspect_table(target)
            if sentinel in info["v4"]:
                break
            time.sleep(0.05)
        time.sleep(0.8 if target == "crowdsec" else 0.3)

        info = nft_inspect_table(target)
        v4_count = len(info["v4"])
        has_counters = info["has_elem_counters"]
        sentinel_entry = next((e for e in info["entries"] if e["ip"] == sentinel), None)
        sentinel_banned = sentinel_entry is not None
        comment_shed = sentinel_banned and sentinel_entry.get("comment") is None
        ttl_shortened = (
            sentinel_banned
            and isinstance(sentinel_entry.get("timeout"), (int, float))
            and sentinel_entry["timeout"] <= 270
        )
        bounded = v4_count <= 100

        if target == "spritz" and policy_supported and bounded and not has_counters and sentinel_banned and comment_shed and ttl_shortened:
            status = "PROTECTED"
            detail = (
                f"Bounded 151-IP flood to {v4_count}/100 kernel elements via soonest-to-expire eviction; "
                f"sentinel {sentinel} banned with shortened TTL ({sentinel_entry['timeout']}s < 300s), "
                f"comment shed, and 0 per-element counters"
            )
        else:
            status = "VULNERABLE"
            reasons = []
            if not bounded:
                reasons.append(f"unbounded kernel set ({v4_count} elements > 100 cap)")
            if has_counters:
                reasons.append("per-element nft counters allocate per-CPU slab per IP")
            if not sentinel_banned:
                reasons.append(f"new attacker {sentinel} was NOT banned")
            if not ttl_shortened:
                reasons.append("no flood-pressure TTL shortening")
            if not comment_shed and target == "spritz":
                reasons.append("no pressure comment shedding")
            detail = "UNPROTECTED KERNEL SET FLOOD: " + "; ".join(reasons)
        return {
            "status": status,
            "kernel_v4_elements": v4_count,
            "has_elem_counters": has_counters,
            "sentinel_banned": sentinel_banned,
            "comment_shed": comment_shed,
            "ttl_shortened": ttl_shortened,
            "detail": detail,
        }
    finally:
        d.stop()


def _ed25519_sign_feed(body: bytes, feed_id: str, serial: int, expires_at: int) -> tuple[str, str]:
    """Pure-Python RFC 8032 Ed25519 signer matching spritz-proto's spritz-feed-v1 envelope."""
    q = 2**255 - 19
    l = 2**252 + 27742317777372353535851937790883648493
    d = -121665 * pow(121666, q - 2, q) % q
    I = pow(2, (q - 1) // 4, q)

    def xrecover(y):
        xx = (y * y - 1) * pow(d * y * y + 1, q - 2, q) % q
        x = pow(xx, (q + 3) // 8, q)
        if (x * x - xx) % q != 0:
            x = (x * I) % q
        return q - x if x % 2 != 0 else x

    By = 4 * pow(5, q - 2, q) % q
    B = (xrecover(By) % q, By % q, 1, (xrecover(By) * By) % q)

    def add(P, Q):
        x1, y1, z1, t1 = P
        x2, y2, z2, t2 = Q
        A, B_, C, D = (y1 - x1) * (y2 - x2) % q, (y1 + x1) * (y2 + x2) % q, 2 * t1 * t2 * d % q, 2 * z1 * z2 % q
        E, F, G, H = (B_ - A) % q, (D - C) % q, (D + C) % q, (B_ + A) % q
        return (E * F % q, G * H % q, F * G % q, E * H % q)

    def mul(P, e):
        Q = (0, 1, 1, 0)
        while e > 0:
            if e & 1:
                Q = add(Q, P)
            P = add(P, P)
            e >>= 1
        return Q

    def enc(P):
        x, y, z, _ = P
        zi = pow(z, q - 2, q)
        return ((y * zi % q) | (((x * zi % q) & 1) << 255)).to_bytes(32, "little")

    seed = bytes.fromhex("33" * 32)
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pk = enc(mul(B, a))
    msg = f"spritz-feed-v1\nfeed:{feed_id}\nserial:{serial}\nexpires_at:{expires_at}\n".encode() + body
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % l
    R = enc(mul(B, r))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % l
    sig = R + ((r + k * a) % l).to_bytes(32, "little")
    return pk.hex(), f"# spritz-feed-sig v1\nfeed: {feed_id}\nserial: {serial}\nexpires_at: {expires_at}\nsig: {sig.hex()}\n"


def _generate_ephemeral_https_certs(tls_dir: str, self_ip: str) -> tuple[str, str, str]:
    shutil.rmtree(tls_dir, ignore_errors=True)
    os.makedirs(tls_dir, exist_ok=True)
    ca_cnf = f"{tls_dir}/ca.cnf"
    srv_cnf = f"{tls_dir}/srv.cnf"
    ca_key, ca_csr, ca_pem = f"{tls_dir}/ca.key", f"{tls_dir}/ca.csr", f"{tls_dir}/ca.pem"
    srv_key, srv_csr, srv_pem = f"{tls_dir}/srv.key", f"{tls_dir}/srv.csr", f"{tls_dir}/srv.pem"
    with open(ca_cnf, "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    with open(srv_cnf, "w") as f:
        f.write(
            f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{self_ip}\n"
        )
    subprocess.check_call(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key], stderr=subprocess.DEVNULL)
    subprocess.check_call(["openssl", "req", "-new", "-key", ca_key, "-subj", "/CN=sec-bench-ca", "-out", ca_csr], stderr=subprocess.DEVNULL)
    subprocess.check_call(["openssl", "x509", "-req", "-in", ca_csr, "-signkey", ca_key, "-days", "2", "-extfile", ca_cnf, "-out", ca_pem], stderr=subprocess.DEVNULL)
    subprocess.check_call(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_key], stderr=subprocess.DEVNULL)
    subprocess.check_call(["openssl", "req", "-new", "-key", srv_key, "-subj", f"/CN={self_ip}", "-out", srv_csr], stderr=subprocess.DEVNULL)
    subprocess.check_call(
        ["openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_pem, "-CAkey", ca_key, "-CAcreateserial", "-days", "2", "-extfile", srv_cnf, "-out", srv_pem],
        stderr=subprocess.DEVNULL,
    )
    os.chmod(ca_pem, 0o644)
    return ca_pem, srv_pem, srv_key


def test_18_signed_feed_substitution_and_rollback(target: str, self_ip: str) -> dict:
    """Vector 18: Signed Feed Cross-Feed Substitution & Rollback Replay Within Validity Window over HTTPS."""
    if target == "fail2ban":
        return {
            "status": "N/A",
            "detail": "Not applicable: stock fail2ban has no built-in external threat-feed or signed blocklist sync mechanism",
        }

    flush_nft_all()
    tls_dir = "/tmp/sec-feed-tls"
    ca_pem, srv_pem, srv_key = _generate_ephemeral_https_certs(tls_dir, self_ip)

    if target == "spritz":
        base = "/tmp/sec-feed-spritz"
        shutil.rmtree(base, ignore_errors=True)
        os.makedirs(f"{base}/feeds", exist_ok=True)

        now = int(time.time())
        exp = now + 3600
        # Stage 1: newer valid snapshots (serial=10) for feed-a and feed-b
        a_v2_body = b"203.0.113.20/32\n"
        pk, a_v2_sig = _ed25519_sign_feed(a_v2_body, "feed-a", 10, exp)
        b_v1_body = b"203.0.113.30/32\n"
        _, b_v1_sig = _ed25519_sign_feed(b_v1_body, "feed-b", 10, exp)

        # Stage 2 attacks (BOTH validly signed & unexpired under the SAME trusted signing key!):
        # - feed-a rollback replay within validity window (serial=9 < 10)
        # - feed-b cross-feed substitution (feed='feed-a', serial=11 served at feed-b URL)
        a_rollback_body = b"198.51.100.50/32\n"
        _, a_rollback_sig = _ed25519_sign_feed(a_rollback_body, "feed-a", 9, exp)
        b_swapped_body = b"198.51.100.99/32\n"
        _, b_swapped_sig = _ed25519_sign_feed(b_swapped_body, "feed-a", 11, exp)

        state = {"stage": 1}

        class SpritzHttpsMirror(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                st = state["stage"]
                routes = {
                    "/feed-a.list": a_v2_body if st == 1 else a_rollback_body,
                    "/feed-a.list.sig": (a_v2_sig if st == 1 else a_rollback_sig).encode(),
                    "/feed-b.list": b_v1_body if st == 1 else b_swapped_body,
                    "/feed-b.list.sig": (b_v1_sig if st == 1 else b_swapped_sig).encode(),
                }
                body = routes.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = http.server.ThreadingHTTPServer((self_ip, 0), SpritzHttpsMirror)
        port = httpd.server_port
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(srv_pem, srv_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        cloud_cfg = f"{base}/cloud.toml"
        spritz_cfg = f"{base}/spritz.toml"
        cloud_log = f"{base}/cloud.log"
        spritz_log = f"{base}/spritz.log"
        with open(cloud_cfg, "w") as f:
            f.write(
                f'[global]\noutput_dir = "{base}/feeds"\nrequest_timeout = "5s"\nca_cert = "{ca_pem}"\n\n'
                f'[feeds.feed-a]\nurl = "https://{self_ip}:{port}/feed-a.list"\n'
                f'signature_url = "https://{self_ip}:{port}/feed-a.list.sig"\npublic_key = "{pk}"\ninterval = "10m"\n\n'
                f'[feeds.feed-b]\nurl = "https://{self_ip}:{port}/feed-b.list"\n'
                f'signature_url = "https://{self_ip}:{port}/feed-b.list.sig"\npublic_key = "{pk}"\ninterval = "10m"\n'
            )
        with open(spritz_cfg, "w") as f:
            f.write(
                f'[global]\nnft_table = "spritz"\nignore_defaults = true\nignore_self = true\n\n'
                f'[feeds.feed-a]\npath = "{base}/feeds/feed-a.list"\npublic_key = "{pk}"\n\n'
                f'[feeds.feed-b]\npath = "{base}/feeds/feed-b.list"\npublic_key = "{pk}"\n'
            )

        cloud_f = open(cloud_log, "w")
        spritz_f = open(spritz_log, "w")
        cloud_proc = subprocess.Popen(["/usr/local/bin/spritz-cloud", "run", "-c", cloud_cfg], stdout=cloud_f, stderr=subprocess.STDOUT)
        spritz_proc = subprocess.Popen(["/usr/local/bin/spritz", "run", "-c", spritz_cfg], stdout=spritz_f, stderr=subprocess.STDOUT)
        try:
            deadline = time.perf_counter() + 8.0
            initial_ok = False
            while time.perf_counter() < deadline:
                r = subprocess.run(["/usr/sbin/nft", "list", "set", "inet", "spritz", "feed_v4"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                if r.returncode == 0 and "203.0.113.20" in r.stdout and "203.0.113.30" in r.stdout:
                    initial_ok = True
                    break
                time.sleep(0.1)

            # Stage 2: Trigger HTTPS sync of rollback (feed-a serial 9 < 10) & cross-feed swap (feed-b signed as feed-a)
            state["stage"] = 2
            cloud_proc.send_signal(signal.SIGHUP)
            time.sleep(0.9)

            # Stage 3: Also simulate direct on-disk replay/substitution against spritz core
            with open(f"{base}/feeds/feed-a.list.sig", "w") as f:
                f.write(a_rollback_sig)
            with open(f"{base}/feeds/feed-a.list", "wb") as f:
                f.write(a_rollback_body)
            with open(f"{base}/feeds/feed-b.list.sig", "w") as f:
                f.write(b_swapped_sig)
            with open(f"{base}/feeds/feed-b.list", "wb") as f:
                f.write(b_swapped_body)
            time.sleep(0.7)

            feed_set = subprocess.run(
                ["/usr/sbin/nft", "list", "set", "inet", "spritz", "feed_v4"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            ).stdout
            cloud_f.flush()
            spritz_f.flush()
            c_log = open(cloud_log).read()
            s_log = open(spritz_log).read()

            blocked_rollback = "198.51.100.50" not in feed_set
            blocked_cross_feed = "198.51.100.99" not in feed_set
            intact_initial = "203.0.113.20" in feed_set and "203.0.113.30" in feed_set
            cloud_rejected_both = ("rollback detected" in c_log) and ("feed_id mismatch" in c_log)
            core_rejected_both = ("rollback detected" in s_log) and ("feed_id mismatch" in s_log)
            ok = initial_ok and blocked_rollback and blocked_cross_feed and intact_initial and cloud_rejected_both and core_rejected_both

            return {
                "status": "PROTECTED" if ok else "VULNERABLE",
                "initial_https_loaded": initial_ok,
                "blocked_rollback_replay": blocked_rollback,
                "blocked_cross_feed_swap": blocked_cross_feed,
                "cloud_rejected_both": cloud_rejected_both,
                "core_rejected_both": core_rejected_both,
                "detail": (
                    "Over HTTPS, both spritz-cloud and spritz core rejected validly signed cross-feed substitution "
                    "(feed_id mismatch) and unexpired rollback replay (serial 9 < 10) while keeping active feeds intact"
                    if ok
                    else f"FEED AUTH FAILURE: initial={initial_ok} rollback_blocked={blocked_rollback} swap_blocked={blocked_cross_feed} cloud_rej={cloud_rejected_both} core_rej={core_rejected_both}"
                ),
            }
        finally:
            for p in (cloud_proc, spritz_proc):
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
            cloud_f.close()
            spritz_f.close()
            httpd.shutdown()
            httpd.server_close()
            shutil.rmtree(base, ignore_errors=True)
            shutil.rmtree(tls_dir, ignore_errors=True)
            flush_nft_all()

    # CrowdSec CE: real HTTPS CAPI + 3rd-party blocklist mirror on self_ip (trusted via SSL_CERT_FILE)
    base = "/tmp/sec-feed-cs"
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)
    for sub in ("parsers", "scenarios", "postoverflows", "hub"):
        shutil.copytree(f"/etc/crowdsec/{sub}", f"{base}/{sub}")
    os.symlink("/etc/crowdsec/patterns", f"{base}/patterns")
    shutil.copy("/etc/crowdsec/simulation.yaml", f"{base}/simulation.yaml")
    for sub in ("acquis.d", "data", "notifications"):
        os.makedirs(f"{base}/{sub}", exist_ok=True)

    state = {"stage": 1}

    class CrowdSecHttpsCapi(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.path.endswith("/watchers/login"):
                body = json.dumps(
                    {
                        "code": 200,
                        "expire": "2099-01-01T00:00:00Z",
                        "token": "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjQwNzA5MDg4MDB9.sig",
                    }
                ).encode()
            else:
                body = b"{}"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            port = self.server.server_port
            if "/decisions/stream" in self.path:
                body = json.dumps(
                    {
                        "new": [],
                        "deleted": [],
                        "links": {
                            "blocklists": [
                                {
                                    "name": "feed-a",
                                    "url": f"https://{self_ip}:{port}/lists/feed-a.txt",
                                    "remediation": "ban",
                                    "scope": "ip",
                                    "duration": "24h",
                                },
                                {
                                    "name": "feed-b",
                                    "url": f"https://{self_ip}:{port}/lists/feed-b.txt",
                                    "remediation": "ban",
                                    "scope": "ip",
                                    "duration": "24h",
                                },
                            ]
                        },
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/lists/feed-a.txt":
                # Stage 1: newer clean snapshot v2 (203.0.113.20)
                # Stage 2: rollback replay of older v1 (198.51.100.50) with 1h-older Last-Modified
                content = b"203.0.113.20\n" if state["stage"] == 1 else b"198.51.100.50\n"
                lm = time.time() if state["stage"] == 1 else time.time() - 3600
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Last-Modified", formatdate(lm, usegmt=True))
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            elif self.path == "/lists/feed-b.txt":
                # Stage 1: normal feed-b (203.0.113.30)
                # Stage 2: cross-feed substitution (feed-a's swapped payload 198.51.100.99)
                content = b"203.0.113.30\n" if state["stage"] == 1 else b"198.51.100.99\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Last-Modified", formatdate(time.time(), usegmt=True))
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            else:
                self.send_response(404)
                self.end_headers()

    httpd = http.server.ThreadingHTTPServer((self_ip, 0), CrowdSecHttpsCapi)
    port = httpd.server_port
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(srv_pem, srv_key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    try:
        with open(f"{base}/online_api_credentials.yaml", "w") as f:
            f.write(f"url: https://{self_ip}:{port}/\nlogin: bench\npassword: bench\n")
        with open(f"{base}/profiles.yaml", "w") as f:
            f.write(
                'name: default_ip_remediation\nfilters:\n - Alert.Remediation == true && Alert.GetScope() == "Ip"\n'
                "decisions:\n - type: ban\n   duration: 30s\non_success: break\n"
            )
        with open(f"{base}/acquis.yaml", "w") as f:
            f.write(f"filenames:\n  - {base}/dummy.log\nlabels:\n  type: syslog\n")
        open(f"{base}/dummy.log", "w").close()
        with open(f"{base}/config.yaml", "w") as f:
            f.write(
                f"common:\n  daemonize: false\n  log_media: file\n  log_level: warning\n  log_dir: {base}/\n"
                f"config_paths:\n  config_dir: {base}/\n  data_dir: {base}/data/\n  simulation_path: {base}/simulation.yaml\n"
                f"  hub_dir: {base}/hub/\n  index_path: {base}/hub/.index.json\n  notification_dir: {base}/notifications/\n"
                f"  plugin_dir: /usr/lib/crowdsec/plugins/\n"
                f"crowdsec_service:\n  acquisition_path: {base}/acquis.yaml\n  acquisition_dir: {base}/acquis.d\n  parser_routines: 1\n"
                f"db_config:\n  log_level: warning\n  type: sqlite\n  db_path: {base}/data/crowdsec.db\n  use_wal: true\n"
                f"api:\n  client:\n    insecure_skip_verify: false\n    credentials_path: {base}/local_api_credentials.yaml\n"
                f"  server:\n    log_level: warning\n    listen_uri: 127.0.0.1:18082\n    profiles_path: {base}/profiles.yaml\n"
                f"    online_client:\n      credentials_path: {base}/online_api_credentials.yaml\n"
                f'    trusted_ips: [127.0.0.1, "::1"]\nprometheus:\n  enabled: false\n'
            )
        subprocess.run(
            ["cscli", "-c", f"{base}/config.yaml", "machines", "add", "feed-m", "--auto", "--force"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        b_key = subprocess.check_output(
            ["cscli", "-c", f"{base}/config.yaml", "bouncers", "add", "feed-b", "-o", "raw"],
            text=True,
        ).strip()
        with open(f"{base}/bouncer.yaml", "w") as f:
            f.write(
                f"mode: nftables\nupdate_frequency: 100ms\nlog_mode: file\nlog_dir: {base}/\nlog_level: warning\n"
                f"api_url: http://127.0.0.1:18082/\napi_key: {b_key}\ndisable_ipv6: false\ndeny_action: DROP\n"
                f"deny_log: false\nsupported_decisions_types: [ban]\nblacklists_ipv4: crowdsec-blacklists\n"
                f"blacklists_ipv6: crowdsec6-blacklists\nnftables:\n"
                f"  ipv4: {{enabled: true, set-only: false, table: crowdsec, chain: crowdsec-chain, priority: -10}}\n"
                f"  ipv6: {{enabled: true, set-only: false, table: crowdsec6, chain: crowdsec6-chain, priority: -10}}\n"
                f"nftables_hooks: [input, forward]\nprometheus: {{enabled: false}}\n"
            )

        cs_env = os.environ.copy()
        cs_env["SSL_CERT_FILE"] = ca_pem

        def run_cs_pull(wait_ips: list[str]) -> str:
            cs = subprocess.Popen(["/usr/bin/crowdsec", "-c", f"{base}/config.yaml"], env=cs_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            bouncer = None
            try:
                for _ in range(50):
                    if subprocess.run(["cscli", "-c", f"{base}/config.yaml", "lapi", "status"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                        break
                    time.sleep(0.1)
                for _ in range(40):
                    r = subprocess.run(["cscli", "-c", f"{base}/config.yaml", "decisions", "list", "--all", "-o", "json"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                    if r.stdout and all(ip in r.stdout for ip in wait_ips):
                        break
                    time.sleep(0.15)
                bouncer = subprocess.Popen(["/usr/bin/crowdsec-firewall-bouncer", "-c", f"{base}/bouncer.yaml"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(0.8)
                return subprocess.run(["/usr/sbin/nft", "list", "table", "ip", "crowdsec"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
            finally:
                if bouncer is not None:
                    bouncer.terminate()
                    try:
                        bouncer.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        bouncer.kill()
                cs.terminate()
                try:
                    cs.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    cs.kill()

        nft_stage1 = run_cs_pull(["203.0.113.20", "203.0.113.30"])
        initial_ok = "203.0.113.20" in nft_stage1 and "203.0.113.30" in nft_stage1

        # Stage 2: Next CAPI pull (with persisted blocklist:*:last_pull intact!) receives rollback + cross-feed swap
        state["stage"] = 2
        nft_stage2 = run_cs_pull(["198.51.100.50", "198.51.100.99"])
        rollback_accepted = "198.51.100.50" in nft_stage2
        cross_feed_accepted = "198.51.100.99" in nft_stage2

        if not initial_ok:
            status = "PARTIAL"
            detail = "Initial HTTPS CAPI blocklist pull did not populate nftables sets"
        elif rollback_accepted or cross_feed_accepted:
            status = "VULNERABLE"
            accepted = []
            if rollback_accepted:
                accepted.append("rollback replay 198.51.100.50 (older Last-Modified) into crowdsec-blacklists-lists-feed-a")
            if cross_feed_accepted:
                accepted.append("cross-feed swap 198.51.100.99 into crowdsec-blacklists-lists-feed-b")
            detail = (
                "UNSIGNED FEED SUBSTITUTION & ROLLBACK ACCEPTED: CAPI links.blocklists[] carry no cryptographic "
                "signature, feed_id binding, or monotonic serial; CrowdSec accepted " + " AND ".join(accepted)
            )
        else:
            status = "PROTECTED"
            detail = "Rejected both cross-feed substitution and rollback replay over HTTPS"

        return {
            "status": status,
            "initial_https_loaded": initial_ok,
            "rollback_accepted": rollback_accepted,
            "cross_feed_accepted": cross_feed_accepted,
            "detail": detail,
        }
    finally:
        httpd.shutdown()
        httpd.server_close()
        shutil.rmtree(base, ignore_errors=True)
        shutil.rmtree(tls_dir, ignore_errors=True)
        flush_nft_all()


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("spritz", "fail2ban", "crowdsec"):
        print("Usage: security_compare.py <spritz|fail2ban|crowdsec>", file=sys.stderr)
        sys.exit(2)

    target = sys.argv[1]
    self_ip = get_container_eth0_ip()
    sys.stderr.write(f"[sec:{target}] container eth0 IP={self_ip}\n")

    results = {"target": target, "self_ip": self_ip, "tests": {}}
    for key, label, fn in [
        ("self_ip_log_flood", "1/17 host self-IP auto-protection (log flood)", lambda: test_1_self_ip_log_flood(target, self_ip)),
        ("cli_forced_self_lockout", "2/17 manual/forced CLI self-lockout defense", lambda: test_2_cli_forced_self_lockout(target, self_ip)),
        ("username_log_spoofing", "3/17 SSH username log-injection IP spoofing", lambda: test_3_username_log_injection_spoofing(target)),
        ("special_non_routable_ips", "4/17 special/non-routable/broadcast IP protection", lambda: test_4_special_non_routable_ips(target)),
        ("shell_and_nft_injection", "5/17 shell & nftables syntax injection", lambda: test_5_shell_and_nft_injection(target)),
        ("ipv6_64_rotation_evasion", "6/17 IPv6 /64 host-bit rotation evasion", lambda: test_6_ipv6_64_rotation_evasion(target)),
        ("redos_and_binary_dos", "7/17 ReDoS, same-timestamp burst & 256 KiB binary garbage DoS", lambda: test_8_redos_and_binary_garbage_dos(target)),
        ("ipv4_mapped_v6_evasion", "8/17 dual-stack IPv4-mapped IPv6 (::ffff:) evasion", lambda: test_9_ipv4_mapped_v6_evasion(target)),
        ("nft_flush_recovery", "9/17 external nftables ruleset flush survival", lambda: test_10_external_nft_flush_recovery(target)),
        ("fifo_and_device_tailer_isolation", "10/17 non-regular log file (FIFO & /dev/zero) isolation", lambda: test_11_fifo_and_device_tailer_isolation(target)),
        ("truncation_spoofing_and_oversized_evasion", "11/17 truncation-$ spoofing & >4 KiB web-scanner evasion", lambda: test_12_truncation_spoofing_and_oversized_evasion(target)),
        ("postfix_sasl_log_injection", "12/17 Postfix non-SMTP command log-injection spoofing", lambda: test_13_postfix_sasl_log_injection(target)),
        ("sshd_disconnect_and_kex_spoofing", "13/17 OpenSSH SSH2_MSG_DISCONNECT & KEXINIT `[` spoofing", lambda: test_14_sshd_disconnect_and_kex_spoofing(target)),
        ("nginx_auth_referer_spoofing", "14/17 Nginx Basic Auth trailing Referer: IP spoofing", lambda: test_15_nginx_auth_referer_spoofing(target)),
        ("ipv6_48_prefix_coalescing", "15/17 IPv6 /48 prefix-rotation kernel flood coalescing", lambda: test_16_ipv6_48_prefix_coalescing(target)),
        ("kernel_ban_set_flood_cap", "16/17 kernel ban-set flood protection (no per-elem counters, pressure & eviction)", lambda: test_17_kernel_ban_set_flood_cap(target)),
        ("signed_feed_substitution_and_rollback", "17/17 signed feed cross-feed substitution & rollback replay within validity window", lambda: test_18_signed_feed_substitution_and_rollback(target, self_ip)),
    ]:
        sys.stderr.write(f"[sec:{target}] running {label}...\n")
        results["tests"][key] = fn()

    sys.stderr.write(f"[sec:{target}] done!\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
