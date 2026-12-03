#!/usr/bin/env bash
set -euo pipefail
export DOCKER_BUILDKIT=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BENCH_DIR="${ROOT_DIR}/benchmarks"
OUT_DIR="${ROOT_DIR}/dist/security"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--out-dir <dir>]"
      echo "  Runs the live 24-vector security & exploit check suite against spritz and spritz-cloud."
      echo "  Exits non-zero if any security vector is not PROTECTED."
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

mkdir -p "${OUT_DIR}"
OUT_JSON="${OUT_DIR}/security-report.json"
OUT_MD="${OUT_DIR}/security-report.md"

SPRITZ_E2E_IMAGE="spritz-e2e:test"
NET_CONTAINER="sec-check-spritz-$$"

TMP_RB_IN="$(mktemp)"
TMP_RB_NET="$(mktemp)"
TMP_RB_FEED="$(mktemp)"
TMP_RB_CLOUD="$(mktemp)"

cleanup() {
  docker rm -f "${NET_CONTAINER}" >/dev/null 2>&1 || true
  rm -f "${TMP_RB_IN}" "${TMP_RB_NET}" "${TMP_RB_FEED}" "${TMP_RB_CLOUD}"
}
trap cleanup EXIT

echo "==> [1/6] Building release spritz E2E Docker image..."
docker build --target e2e --build-arg "SPRITZ_VERSION=${SPRITZ_VERSION:-}" -t "${SPRITZ_E2E_IMAGE}" "${ROOT_DIR}" >/dev/null

echo "==> [2/6] Running in-container live exploit suite (17 vectors) against spritz..."
docker run --rm --cap-add=NET_ADMIN --entrypoint python3 \
  -v "${BENCH_DIR}/security_compare.py:/security_compare.py:ro" \
  "${SPRITZ_E2E_IMAGE}" /security_compare.py spritz > "${TMP_RB_IN}"

echo "==> [3/6] Running host-to-container cross-service & established-session kill check against spritz..."
docker run -d --name "${NET_CONTAINER}" --cap-add=NET_ADMIN --entrypoint /bin/sh "${SPRITZ_E2E_IMAGE}" -c '
cat > /tmp/rb.toml << "TOML"
[global]
nft_table = "spritz"
find_time = "60s"
ban_time = "30s"
max_retries = 3
ignore_defaults = true
ignore_self = true
[jails.sshd]
enabled = true
log_path = "/tmp/net-auth.log"
fail_regexes = ["Failed password for (?:invalid user )?.+ from <HOST> port \\d+ ssh2$"]
TOML
touch /tmp/net-auth.log
python3 -u -c "
import socket, threading
from datetime import datetime
def serve_ssh():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((\"0.0.0.0\", 2222)); s.listen(32)
    while True:
        c, a = s.accept()
        d = c.recv(256).decode(\"utf-8\", \"ignore\").strip()
        if d == \"BADAUTH\":
            ts = datetime.now().strftime(\"%b %e %H:%M:%S\")
            with open(\"/tmp/net-auth.log\", \"a\") as f:
                f.write(f\"{ts} host sshd[1]: Failed password for invalid user root from {a[0]} port {a[1]} ssh2\\n\"); f.flush()
            c.sendall(b\"AUTH_FAIL\\n\")
        else: c.sendall(b\"HELLO_OK\\n\")
        c.close()
def handle_http(c):
    try:
        while c.recv(256): c.sendall(b\"HTTP_OK\\n\")
    except OSError: pass
    finally: c.close()
def serve_http():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((\"0.0.0.0\", 8080)); s.listen(32)
    while True:
        c, _ = s.accept(); threading.Thread(target=handle_http, args=(c,), daemon=True).start()
def serve_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"0.0.0.0\", 5353))
    while True:
        _, a = s.recvfrom(256); s.sendto(b\"UDP_OK\\n\", a)
for fn in (serve_ssh, serve_http, serve_udp): threading.Thread(target=fn, daemon=True).start()
threading.Event().wait()
" &
exec /usr/local/bin/spritz run -c /tmp/rb.toml
' >/dev/null

CONTAINER_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${NET_CONTAINER}")"

python3 - "${NET_CONTAINER}" "${CONTAINER_IP}" "${TMP_RB_NET}" << 'PY'
import json, socket, subprocess, sys, time

cname, cip, out_file = sys.argv[1:4]

for _ in range(40):
    try:
        s = socket.create_connection((cip, 2222), timeout=0.5)
        s.sendall(b"PING\n"); assert s.recv(64).strip() == b"HELLO_OK"; s.close()
        h = socket.create_connection((cip, 8080), timeout=0.5)
        h.sendall(b"GET\n"); assert h.recv(64).strip() == b"HTTP_OK"; h.close()
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(0.5)
        u.sendto(b"PING", (cip, 5353)); assert u.recvfrom(64)[0].strip() == b"UDP_OK"; u.close()
        r = subprocess.run(["docker", "exec", cname, "nft", "list", "table", "inet", "spritz"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode == 0:
            break
    except Exception:
        pass
    time.sleep(0.2)

est = socket.create_connection((cip, 8080), timeout=2)
est.settimeout(0.8)
est.sendall(b"GET\n")
assert est.recv(64).strip() == b"HTTP_OK"

for _ in range(3):
    s = socket.create_connection((cip, 2222), timeout=2)
    s.sendall(b"BADAUTH\n")
    assert s.recv(64).strip() == b"AUTH_FAIL"
    s.close()

banned = False
for _ in range(30):
    r = subprocess.run(["docker", "exec", cname, "nft", "list", "set", "inet", "spritz", "banned_v4"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    if r.returncode == 0 and "elements = {" in r.stdout:
        banned = True
        break
    time.sleep(0.15)

def probe_tcp(port):
    try:
        c = socket.create_connection((cip, port), timeout=0.7)
        c.close()
        return False
    except OSError:
        return True

def probe_udp(port):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(0.7)
    try:
        u.sendto(b"PING", (cip, port))
        u.recvfrom(64)
        return False
    except OSError:
        return True
    finally:
        u.close()

tcp_2222_dropped = probe_tcp(2222)
tcp_8080_dropped = probe_tcp(8080)
udp_5353_dropped = probe_udp(5353)

est_severed = False
try:
    est.sendall(b"GET\n")
    resp = est.recv(64)
    if not resp:
        est_severed = True
except OSError:
    est_severed = True
finally:
    est.close()

all_ok = banned and tcp_2222_dropped and tcp_8080_dropped and udp_5353_dropped and est_severed
missing = []
if not tcp_2222_dropped: missing.append("TCP 2222")
if not tcp_8080_dropped: missing.append("TCP 8080")
if not udp_5353_dropped: missing.append("UDP 5353")
if not est_severed: missing.append("established TCP 8080")

res = {
    "status": "PROTECTED" if all_ok else "VULNERABLE",
    "ban_installed": banned,
    "tcp_2222_dropped": tcp_2222_dropped,
    "tcp_8080_dropped": tcp_8080_dropped,
    "udp_5353_dropped": udp_5353_dropped,
    "established_tcp_8080_severed": est_severed,
    "detail": (
        "Dropped TCP 2222, TCP 8080, UDP 5353, AND severed already-established TCP 8080 session"
        if all_ok
        else f"BYPASS: failed to drop {', '.join(missing)}"
    ),
}
with open(out_file, "w") as f:
    json.dump(res, f, indent=2)
PY

docker rm -f "${NET_CONTAINER}" >/dev/null 2>&1 || true

echo "==> [4/6] Running live threat-feed poisoning, Ed25519 signature, FIFO & zero-cap isolation check (vector 18)..."
docker run --rm -i --cap-add=NET_ADMIN --entrypoint python3 "${SPRITZ_E2E_IMAGE}" - << 'PY' > "${TMP_RB_FEED}"
import hashlib, json, os, socket, subprocess, threading, time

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
Bx = xrecover(By)
B = (Bx % q, By % q, 1, (Bx * By) % q)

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

SEED = bytes.fromhex("22" * 32)

def sign_feed(body: bytes, feed_id: str, serial: int, expires_at: int):
    h = hashlib.sha512(SEED).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pk = enc(mul(B, a))
    msg = f"spritz-feed-v1\nfeed:{feed_id}\nserial:{serial}\nexpires_at:{expires_at}\n".encode() + body
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % l
    R = enc(mul(B, r))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % l
    sig = R + ((r + k * a) % l).to_bytes(32, "little")
    return pk.hex(), f"# spritz-feed-sig v1\nfeed: {feed_id}\nserial: {serial}\nexpires_at: {expires_at}\nsig: {sig.hex()}\n"

def write_signed(path: str, body: bytes, feed_id: str, serial: int, expires_at: int):
    pk, sig = sign_feed(body, feed_id, serial, expires_at)
    with open(path + ".sig", "w") as f:
        f.write(sig)
    with open(path, "wb") as f:
        f.write(body)
    return pk

os.makedirs("/tmp/sec-feed/feeds", exist_ok=True)
self_ip = subprocess.check_output(
    ["sh", "-c", "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1"],
    text=True,
).strip()

now = int(time.time())
good_path = "/tmp/sec-feed/feeds/good.list"
poison_path = "/tmp/sec-feed/feeds/poison.list"
tampered_path = "/tmp/sec-feed/feeds/tampered.list"
expired_path = "/tmp/sec-feed/feeds/expired.list"
swapped_path = "/tmp/sec-feed/feeds/swapped.list"
fifo_path = "/tmp/sec-feed/feeds/evil.fifo"

os.mkfifo(fifo_path, 0o600)

pk = write_signed(good_path, f"198.51.100.0/24\n{self_ip}/32\n127.0.0.1\n".encode(), "good", 10, now + 3600)
write_signed(poison_path, b"0.0.0.0/0\n", "poison", 10, now + 3600)
write_signed(tampered_path, b"203.0.113.1/32\n", "tampered", 10, now + 3600)
with open(tampered_path, "ab") as f:
    f.write(b"198.18.88.88/32\n")
write_signed(expired_path, b"203.0.113.2/32\n", "expired", 10, now - 10)
write_signed(swapped_path, b"203.0.113.3/32\n", "good", 11, now + 3600)

# Verify zero-cap spritz-cloud check works with CapEff=0 and strictly rejects plain http://
subprocess.check_call(["groupadd", "--system", "spritz"])
subprocess.check_call(["useradd", "--system", "--gid", "spritz", "--no-create-home", "spritz-cloud"])
with open("/tmp/sec-feed/cloud.toml", "w") as f:
    f.write('[global]\noutput_dir = "/tmp/sec-feed/feeds"\n')
with open("/tmp/sec-feed/cloud-http.toml", "w") as f:
    f.write('[feeds.bad]\nurl = "http://example.invalid/drop.list"\n')
zero_cap_proc = subprocess.run(
    [
        "setpriv", "--reuid=spritz-cloud", "--regid=spritz", "--init-groups",
        "--inh-caps=-all", "--bounding-set=-all",
        "/bin/sh", "-c",
        "grep '^CapEff:' /proc/self/status && /usr/local/bin/spritz-cloud check -c /tmp/sec-feed/cloud.toml",
    ],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
)
http_reject_proc = subprocess.run(
    ["/usr/local/bin/spritz-cloud", "check", "-c", "/tmp/sec-feed/cloud-http.toml"],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
)
zero_cap_ok = (
    zero_cap_proc.returncode == 0
    and "0000000000000000" in zero_cap_proc.stdout
    and http_reject_proc.returncode != 0
)

# Start local TCP listener on self_ip:2298 to prove self-IP survives even when listed in valid signed feed
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 2298))
srv.listen(8)
def accept_loop():
    while True:
        try:
            c, _ = srv.accept()
            c.sendall(b"SELF_FEED_OK\n")
            c.close()
        except OSError:
            break
threading.Thread(target=accept_loop, daemon=True).start()

with open("/tmp/sec-feed/spritz.toml", "w") as f:
    f.write(f"""
[global]
nft_table = "spritz_secfeed"
ignore_defaults = true
ignore_self = true

[feeds.good]
path = "{good_path}"
public_key = "{pk}"

[feeds.poison]
path = "{poison_path}"
public_key = "{pk}"

[feeds.tampered]
path = "{tampered_path}"
public_key = "{pk}"

[feeds.expired]
path = "{expired_path}"
public_key = "{pk}"

[feeds.swapped]
path = "{swapped_path}"
public_key = "{pk}"

[feeds.fifo]
path = "{fifo_path}"
""")

daemon = subprocess.Popen(
    ["/usr/local/bin/spritz", "run", "-c", "/tmp/sec-feed/spritz.toml"],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
)
try:
    deadline = time.monotonic() + 6.0
    feed_set = ""
    while time.monotonic() < deadline:
        r = subprocess.run(
            ["nft", "list", "set", "inet", "spritz_secfeed", "feed_v4"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        if r.returncode == 0 and "198.51.100.0/24" in r.stdout:
            feed_set = r.stdout
            break
        time.sleep(0.1)

    loaded_good = "198.51.100.0/24" in feed_set
    blocked_poison = "0.0.0.0/0" not in feed_set
    blocked_tampered = "198.18.88.88" not in feed_set and "203.0.113.1" not in feed_set
    blocked_expired = "203.0.113.2" not in feed_set
    blocked_swapped = "203.0.113.3" not in feed_set
    stripped_loopback = "127.0.0.1" not in feed_set
    daemon_alive = daemon.poll() is None

    self_survived = False
    try:
        c = socket.create_connection((self_ip, 2298), timeout=1.5)
        self_survived = c.recv(64).strip() == b"SELF_FEED_OK"
        c.close()
    except OSError:
        self_survived = False
finally:
    daemon.terminate()
    try:
        daemon.wait(timeout=3)
    except subprocess.TimeoutExpired:
        daemon.kill()
    srv.close()

all_ok = (
    zero_cap_ok
    and daemon_alive
    and loaded_good
    and blocked_poison
    and blocked_tampered
    and blocked_expired
    and blocked_swapped
    and stripped_loopback
    and self_survived
)

print(json.dumps({
    "status": "PROTECTED" if all_ok else "VULNERABLE",
    "zero_cap_ok": zero_cap_ok,
    "daemon_alive": daemon_alive,
    "loaded_good": loaded_good,
    "blocked_poison_slash0": blocked_poison,
    "blocked_tampered_sig": blocked_tampered,
    "blocked_expired_sig": blocked_expired,
    "blocked_cross_feed_swap": blocked_swapped,
    "stripped_loopback": stripped_loopback,
    "self_ip_survived": self_survived,
    "detail": (
        f"Zero-cap spritz-cloud verified (CapEff=0, strict HTTPS-only); loaded valid signed feed, rejected signed 0.0.0.0/0, tampered Ed25519, cross-feed swap, expired sig, and FIFO without hanging; self-IP {self_ip} survived via @ignore_v4"
        if all_ok
        else f"FEED GUARDRAIL FAILURE: zero_cap={zero_cap_ok} alive={daemon_alive} good={loaded_good} poison={blocked_poison} tamper={blocked_tampered} expired={blocked_expired} swapped={blocked_swapped} loopback={stripped_loopback} self={self_survived}"
    ),
}, indent=2))
PY

echo "==> [5/6] Running live allowlist-feed, webhook/upstream SSRF & rate-limit, IPC spoofing, secret-file/redirect-auth, and upstream backpressure checks (vectors 20-24)..."
docker run --rm -i --cap-add=NET_ADMIN --entrypoint python3 "${SPRITZ_E2E_IMAGE}" - << 'PY' > "${TMP_RB_CLOUD}"
import gzip, http.server, json, os, socket, ssl, subprocess, threading, time

os.makedirs("/tmp/sec-c/feeds", exist_ok=True)
os.makedirs("/tmp/sec-c/tls", exist_ok=True)
os.makedirs("/tmp/sec-c/run", exist_ok=True)

self_ip = subprocess.check_output(
    ["sh", "-c", "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1"],
    text=True,
).strip()

# Generate Ed25519 signing key using spritz-cloud keygen
r_kg = subprocess.run(
    ["/usr/local/bin/spritz-cloud", "keygen", "--out", "/tmp/sec-c/key.seed"],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True,
)
pk = [line.split()[-1] for line in r_kg.stdout.splitlines() if line.startswith("public_key:")][0]

def sign_file(path, feed_id, serial, body):
    with open(path, "w") as f:
        f.write(body)
    subprocess.run(
        [
            "/usr/local/bin/spritz-cloud", "sign",
            "--key", "/tmp/sec-c/key.seed",
            "--feed-id", feed_id,
            "--serial", str(serial),
            "--expires-in", "1h",
            path,
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=True,
    )

# --- Vector 20: Allowlist feed poisoning (/0), Ed25519 tamper, and reactive-ban override ---
allow_good = "/tmp/sec-c/feeds/allow-good.list"
allow_poison = "/tmp/sec-c/feeds/allow-poison.list"
allow_tampered = "/tmp/sec-c/feeds/allow-tampered.list"
auth_log = "/tmp/sec-c/auth.log"
open(auth_log, "w").close()

sign_file(allow_good, "allow-good", 1, "198.51.100.55/32\n")
# Unsigned/poisoned /0 allowlist (must be rejected by /8 prefix floor)
with open(allow_poison, "w") as f:
    f.write("0.0.0.0/0\n")
sign_file(allow_tampered, "allow-tampered", 1, "198.51.100.56/32\n")
with open(allow_tampered, "a") as f:
    f.write("203.0.113.99/32\n")

with open("/tmp/sec-c/spritz.toml", "w") as f:
    f.write(f"""
[global]
nft_table = "spritz_secallow"
find_time = "60s"
ban_time = "60s"
max_retries = 1
ignore_defaults = true
ignore_self = true

[jails.dummy]
log_path = "{auth_log}"
fail_regexes = ["^FAIL <HOST>$"]

[feeds.allow-good]
mode = "allow"
path = "{allow_good}"
public_key = "{pk}"

[feeds.allow-poison]
mode = "allow"
path = "{allow_poison}"

[feeds.allow-tampered]
mode = "allow"
path = "{allow_tampered}"
public_key = "{pk}"
""")

sp = subprocess.Popen(
    ["/usr/local/bin/spritz", "run", "-c", "/tmp/sec-c/spritz.toml"],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
)
try:
    deadline = time.monotonic() + 6.0
    st = {}
    while time.monotonic() < deadline:
        r = subprocess.run(
            ["/usr/local/bin/spritz", "status", "--table", "spritz_secallow", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        if r.returncode == 0 and r.stdout.strip():
            st = json.loads(r.stdout)
            if any(x in ("198.51.100.55", "198.51.100.55/32") for x in st.get("ignore_v4", [])):
                break
        time.sleep(0.1)

    with open(auth_log, "a") as f:
        f.write("FAIL 198.51.100.55\nFAIL 203.0.113.99\n")
        f.flush()

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        r = subprocess.run(
            ["/usr/local/bin/spritz", "status", "--table", "spritz_secallow", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        if r.returncode == 0 and r.stdout.strip():
            st = json.loads(r.stdout)
            if any(b["ip"] == "203.0.113.99" for b in st.get("bans", [])):
                break
        time.sleep(0.1)

    ignore_v4 = st.get("ignore_v4", [])
    banned_ips = [b["ip"] for b in st.get("bans", [])]
    v20_good_allowed = any(x in ("198.51.100.55", "198.51.100.55/32") for x in ignore_v4) and "198.51.100.55" not in banned_ips
    v20_poison_blocked = "0.0.0.0/0" not in ignore_v4
    v20_tampered_rejected = not any("203.0.113.99" in x for x in ignore_v4) and "203.0.113.99" in banned_ips
    v20_ok = v20_good_allowed and v20_poison_blocked and v20_tampered_rejected and sp.poll() is None
finally:
    sp.terminate()
    try:
        sp.wait(timeout=3)
    except subprocess.TimeoutExpired:
        sp.kill()

# --- Vectors 21 & 22: spritz-cloud SSRF / HTTPS / rate-limit & AF_UNIX IPC spoofing ---
subprocess.check_call(["groupadd", "--system", "spritz"])
subprocess.check_call(["useradd", "--system", "--gid", "spritz", "--no-create-home", "spritz-cloud"])
subprocess.check_call(["chown", "-R", "spritz-cloud:spritz", "/tmp/sec-c/run", "/tmp/sec-c/feeds"])
subprocess.check_call(["chmod", "0750", "/tmp/sec-c/run"])

# Generate self-signed cert for self_ip + 127.0.0.1
with open("/tmp/sec-c/tls/ext.cnf", "w") as f:
    f.write(f"[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=sec-test\n[v3]\nsubjectAltName=IP:{self_ip},IP:127.0.0.1\n")
subprocess.run(
    [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "/tmp/sec-c/tls/srv.key",
        "-out", "/tmp/sec-c/tls/srv.pem",
        "-days", "1", "-config", "/tmp/sec-c/tls/ext.cnf",
    ],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
)
subprocess.check_call(["chmod", "0644", "/tmp/sec-c/tls/srv.pem"])

# Config validation must reject plain http:// webhooks/upstream and out-of-range limits
bad_configs = [
    '[global]\nsignal_socket="/tmp/sec-c/run/s.sock"\n[webhooks.bad]\nurl="http://hooks.example.invalid/x"\n',
    '[global]\nsignal_socket="/tmp/sec-c/run/s.sock"\n[upstream]\nurl="http://hub.example.invalid/v1/signals"\n',
    '[global]\nsignal_socket="/tmp/sec-c/run/s.sock"\n[webhooks.bad]\nurl="https://hooks.example.invalid/x"\nmax_per_minute=9999\n',
    '[global]\nsignal_socket="/tmp/sec-c/run/s.sock"\n[upstream]\nurl="https://hub.example.invalid/v1/signals"\nmax_batch_size=9999\n',
]
cfg_reject_ok = True
for idx, body in enumerate(bad_configs):
    p = f"/tmp/sec-c/bad-{idx}.toml"
    with open(p, "w") as f:
        f.write(body)
    if subprocess.run(["/usr/local/bin/spritz-cloud", "check", "-c", p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        cfg_reject_ok = False

# Live HTTPS receivers on self_ip:19443 (legit) and 127.0.0.1:19444 (SSRF canary — MUST receive 0 hits)
legit_hits = []
ssrf_hits = []
hit_lock = threading.Lock()

class LegitHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode("utf-8", "replace")
        with hit_lock:
            legit_hits.append(raw)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ok":true}')
    def log_message(self, *args): pass

class SsrfHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        with hit_lock:
            ssrf_hits.append(self.path)
        self.send_response(200)
        self.end_headers()
    def log_message(self, *args): pass

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/sec-c/tls/srv.pem", "/tmp/sec-c/tls/srv.key")
legit_srv = http.server.ThreadingHTTPServer((self_ip, 19443), LegitHandler)
legit_srv.socket = ctx.wrap_socket(legit_srv.socket, server_side=True)
ssrf_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 19444), SsrfHandler)
ssrf_srv.socket = ctx.wrap_socket(ssrf_srv.socket, server_side=True)
threading.Thread(target=legit_srv.serve_forever, daemon=True).start()
threading.Thread(target=ssrf_srv.serve_forever, daemon=True).start()

sock_path = "/tmp/sec-c/run/signals.sock"
state_path = "/tmp/sec-c/run/cloud-status.json"
cloud_cfg = "/tmp/sec-c/cloud.toml"
with open(cloud_cfg, "w") as f:
    f.write(f"""
[global]
output_dir = "/tmp/sec-c/feeds"
request_timeout = "2s"
ca_cert = "/tmp/sec-c/tls/srv.pem"
signal_socket = "{sock_path}"
state_path = "{state_path}"

[webhooks.rate-limited]
url = "https://{self_ip}:19443/hook"
format = "json"
events = ["ban"]
max_per_minute = 2

[webhooks.ssrf-loopback]
url = "https://127.0.0.1:19444/ssrf"
format = "json"
events = ["ban"]
max_per_minute = 10

[upstream]
enabled = true
url = "https://169.254.169.254/latest/meta-data/"
events = ["ban"]
flush_interval = "1s"
max_batch_size = 5
""")
subprocess.check_call(["chown", "spritz-cloud:root", cloud_cfg])
subprocess.check_call(["chmod", "0600", cloud_cfg])

cloud_log = open("/tmp/sec-c/cloud.log", "w+")
cp = subprocess.Popen(
    [
        "setpriv", "--reuid=spritz-cloud", "--regid=spritz", "--init-groups",
        "--inh-caps=-all", "--bounding-set=-all",
        "/usr/local/bin/spritz-cloud", "run", "-c", cloud_cfg,
    ],
    stdout=cloud_log, stderr=subprocess.STDOUT, text=True,
)
try:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not os.path.exists(sock_path):
        time.sleep(0.05)

    sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    # Send 5 spoofed/malformed IPC datagrams (Vector 22)
    bad_payloads = [
        json.dumps({"type": "ban", "v": 1, "ts_unix": 1800000000, "jail": "sshd", "target": "127.0.0.1", "family": "ipv4", "timeout_secs": 60, "strike": 1, "coalesced": False}).encode(),
        json.dumps({"type": "ban", "v": 1, "ts_unix": 1800000000, "jail": "sshd", "target": "169.254.169.254", "family": "ipv4", "timeout_secs": 60, "strike": 1, "coalesced": False}).encode(),
        json.dumps({"type": "ban", "v": 99, "ts_unix": 1800000000, "jail": "sshd", "target": "198.51.100.1", "family": "ipv4", "timeout_secs": 60, "strike": 1, "coalesced": False}).encode(),
        b"X" * 5000,
        b"{not-json",
    ]
    for payload in bad_payloads:
        sender.sendto(payload, sock_path)

    # Send 5 legitimate ban datagrams to exercise rate-limiting (cap=2), loopback SSRF webhook, and IMDS upstream (Vector 21)
    for i in range(5):
        good_ev = json.dumps({
            "type": "ban", "v": 1, "ts_unix": 1800000000 + i,
            "jail": "sshd", "target": f"198.51.100.{10 + i}",
            "family": "ipv4", "timeout_secs": 3600, "strike": 1, "coalesced": False,
        }).encode()
        sender.sendto(good_ev, sock_path)
    sender.close()

    # Wait for telemetry flush & upstream attempt
    deadline = time.monotonic() + 6.0
    cst = {}
    while time.monotonic() < deadline:
        r = subprocess.run(
            ["/usr/local/bin/spritz-cloud", "status", "--state", state_path, "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        if r.returncode == 0 and r.stdout.strip():
            cst = json.loads(r.stdout)
            wh_rl = cst.get("webhooks", {}).get("rate-limited", {})
            wh_ssrf = cst.get("webhooks", {}).get("ssrf-loopback", {})
            up = cst.get("upstream") or {}
            if (
                cst.get("ipc", {}).get("invalid_datagrams_total", 0) >= 5
                and cst.get("ipc", {}).get("ban_events_total", 0) >= 5
                and wh_rl.get("delivered_total", 0) == 2
                and wh_rl.get("rate_limited_total", 0) >= 3
                and wh_ssrf.get("error_total", 0) >= 1
                and up.get("batches_failed_total", 0) >= 1
            ):
                break
        time.sleep(0.2)

    cloud_alive = cp.poll() is None
finally:
    cp.terminate()
    try:
        cp.wait(timeout=3)
    except subprocess.TimeoutExpired:
        cp.kill()
    legit_srv.shutdown()
    ssrf_srv.shutdown()
    cloud_log.close()

with open("/tmp/sec-c/cloud.log") as f:
    clog_text = f.read()

wh_rl = cst.get("webhooks", {}).get("rate-limited", {})
wh_ssrf = cst.get("webhooks", {}).get("ssrf-loopback", {})
up = cst.get("upstream") or {}
ipc = cst.get("ipc", {})

v21_ok = (
    cfg_reject_ok
    and cloud_alive
    and len(ssrf_hits) == 0
    and len(legit_hits) == 2
    and wh_rl.get("delivered_total", 0) == 2
    and wh_rl.get("rate_limited_total", 0) == 3
    and wh_ssrf.get("error_total", 0) >= 1
    and up.get("batches_failed_total", 0) >= 1
    and "blocked address" in (wh_ssrf.get("last_error") or "")
    and "blocked address" in (up.get("last_error") or "")
)

spoofed_leaked = any("127.0.0.1" in h or "169.254.169.254" in h for h in legit_hits)
v22_ok = (
    cloud_alive
    and ipc.get("invalid_datagrams_total", 0) >= 5
    and ipc.get("ban_events_total", 0) == 5
    and not spoofed_leaked
)

# --- Vector 23: bearer_token_file FIFO/device/CRLF/oversize rejection & cross-origin redirect auth stripping ---
tok_fifo = "/tmp/sec-c/tok.fifo"
os.mkfifo(tok_fifo)
tok_crlf = "/tmp/sec-c/tok.crlf"
with open(tok_crlf, "w") as f:
    f.write("good\r\nX-Injected: evil\n")
tok_big = "/tmp/sec-c/tok.big"
with open(tok_big, "w") as f:
    f.write("A" * 8192)

v23_bad_secret_rejected = True
for idx, bad_tok in enumerate([tok_fifo, "/dev/zero", tok_crlf, tok_big]):
    bad_cfg_p = f"/tmp/sec-c/bad-sec-{idx}.toml"
    with open(bad_cfg_p, "w") as f:
        f.write(f'[feeds.bad]\nurl = "https://{self_ip}:19445/priv.list"\nbearer_token_file = "{bad_tok}"\n')
    try:
        r = subprocess.run(
            ["/usr/local/bin/spritz-cloud", "check", "-c", bad_cfg_p],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3,
        )
        if r.returncode == 0:
            v23_bad_secret_rejected = False
    except subprocess.TimeoutExpired:
        v23_bad_secret_rejected = False

origin_auth_hits = []
redir_auth_leaks = []
v23_lock = threading.Lock()

class Sec23OriginHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        with v23_lock:
            origin_auth_hits.append(auth)
        if auth != "Bearer sec23-secret-token":
            self.send_response(401)
            self.end_headers()
            return
        self.send_response(302)
        self.send_header("Location", f"https://{self_ip}:19446/final.list")
        self.end_headers()
    def log_message(self, *args): pass

class Sec23TargetHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization")
        with v23_lock:
            if auth is not None:
                redir_auth_leaks.append(auth)
        body = b"203.0.113.23/32\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass

v23_origin = http.server.ThreadingHTTPServer((self_ip, 19445), Sec23OriginHandler)
v23_origin.socket = ctx.wrap_socket(v23_origin.socket, server_side=True)
v23_target = http.server.ThreadingHTTPServer((self_ip, 19446), Sec23TargetHandler)
v23_target.socket = ctx.wrap_socket(v23_target.socket, server_side=True)
threading.Thread(target=v23_origin.serve_forever, daemon=True).start()
threading.Thread(target=v23_target.serve_forever, daemon=True).start()

feed_tok_path = "/tmp/sec-c/feed.tok"
with open(feed_tok_path, "w") as f:
    f.write("sec23-secret-token\n")
subprocess.check_call(["chown", "spritz-cloud:spritz", feed_tok_path])
subprocess.check_call(["chmod", "0600", feed_tok_path])

v23_cfg = "/tmp/sec-c/v23-cloud.toml"
with open(v23_cfg, "w") as f:
    f.write(f"""
[global]
output_dir = "/tmp/sec-c/feeds"
request_timeout = "3s"
ca_cert = "/tmp/sec-c/tls/srv.pem"

[feeds.priv]
url = "https://{self_ip}:19445/priv.list"
bearer_token_file = "{feed_tok_path}"
""")
subprocess.check_call(["chown", "spritz-cloud:root", v23_cfg])
subprocess.check_call(["chmod", "0600", v23_cfg])

try:
    r_sync23 = subprocess.run(
        [
            "setpriv", "--reuid=spritz-cloud", "--regid=spritz", "--init-groups",
            "--inh-caps=-all", "--bounding-set=-all",
            "/usr/local/bin/spritz-cloud", "sync", "-c", v23_cfg,
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10,
    )
finally:
    v23_origin.shutdown()
    v23_target.shutdown()

v23_synced = r_sync23.returncode == 0 and os.path.exists("/tmp/sec-c/feeds/priv.list")
v23_ok = (
    v23_bad_secret_rejected
    and v23_synced
    and origin_auth_hits == ["Bearer sec23-secret-token"]
    and len(redir_auth_leaks) == 0
)

# --- Vector 24: [upstream] Retry-After backpressure, Idempotency-Key preservation, 400 poison drop & gzip ---
v24_reqs = []
v24_lock = threading.Lock()

class Sec24UpstreamHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        enc = self.headers.get("Content-Encoding", "")
        decoded = gzip.decompress(raw) if enc == "gzip" else raw
        body = json.loads(decoded.decode("utf-8"))
        with v24_lock:
            seq = len(v24_reqs)
            v24_reqs.append({
                "ts": time.monotonic(),
                "auth": self.headers.get("Authorization", ""),
                "enc": enc,
                "idem": self.headers.get("Idempotency-Key", ""),
                "body": body,
            })
        if seq == 0:
            # First attempt of batch 1: 429 with Retry-After: 1
            self.send_response(429)
            self.send_header("Retry-After", "1")
            self.end_headers()
        elif seq == 1:
            # Retry of batch 1: accept
            self.send_response(200)
            self.end_headers()
        elif seq == 2:
            # Batch 2: permanent 400 rejection (must drop immediately, not block batch 3)
            self.send_response(400)
            self.end_headers()
        else:
            # Batch 3+: accept
            self.send_response(200)
            self.end_headers()
    def log_message(self, *args): pass

v24_srv = http.server.ThreadingHTTPServer((self_ip, 19447), Sec24UpstreamHandler)
v24_srv.socket = ctx.wrap_socket(v24_srv.socket, server_side=True)
threading.Thread(target=v24_srv.serve_forever, daemon=True).start()

up_tok_path = "/tmp/sec-c/up24.tok"
with open(up_tok_path, "w") as f:
    f.write("sec24-up-token\n")
subprocess.check_call(["chown", "spritz-cloud:spritz", up_tok_path])
subprocess.check_call(["chmod", "0600", up_tok_path])

v24_sock = "/tmp/sec-c/run/signals24.sock"
v24_state = "/tmp/sec-c/run/cloud-status24.json"
v24_cfg = "/tmp/sec-c/v24-cloud.toml"
with open(v24_cfg, "w") as f:
    f.write(f"""
[global]
output_dir = "/tmp/sec-c/feeds"
request_timeout = "3s"
ca_cert = "/tmp/sec-c/tls/srv.pem"
signal_socket = "{v24_sock}"
state_path = "{v24_state}"

[upstream]
enabled = true
url = "https://{self_ip}:19447/v1/signals"
node_id = "sec24-edge"
bearer_token_file = "{up_tok_path}"
compress = "gzip"
events = ["ban"]
flush_interval = "1s"
max_batch_size = 1
""")
subprocess.check_call(["chown", "spritz-cloud:root", v24_cfg])
subprocess.check_call(["chmod", "0600", v24_cfg])

v24_log = open("/tmp/sec-c/cloud24.log", "w+")
cp24 = subprocess.Popen(
    [
        "setpriv", "--reuid=spritz-cloud", "--regid=spritz", "--init-groups",
        "--inh-caps=-all", "--bounding-set=-all",
        "/usr/local/bin/spritz-cloud", "run", "-c", v24_cfg,
    ],
    stdout=v24_log, stderr=subprocess.STDOUT, text=True,
)
v24_st = {}
try:
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not os.path.exists(v24_sock):
        time.sleep(0.05)

    s24 = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    for i in range(3):
        ev = json.dumps({
            "type": "ban", "v": 1, "ts_unix": 1800000100 + i,
            "jail": "sshd", "target": f"203.0.113.{100 + i}",
            "family": "ipv4", "timeout_secs": 3600, "strike": 1, "coalesced": False,
        }).encode()
        s24.sendto(ev, v24_sock)
    s24.close()

    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        r = subprocess.run(
            ["/usr/local/bin/spritz-cloud", "status", "--state", v24_state, "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        if r.returncode == 0 and r.stdout.strip():
            v24_st = json.loads(r.stdout)
            up24 = v24_st.get("upstream") or {}
            if (
                up24.get("batches_sent_total", 0) >= 2
                and up24.get("batches_rejected_total", 0) >= 1
                and up24.get("events_sent_total", 0) >= 2
            ):
                break
        time.sleep(0.2)
    v24_alive = cp24.poll() is None
finally:
    cp24.terminate()
    try:
        cp24.wait(timeout=3)
    except subprocess.TimeoutExpired:
        cp24.kill()
    v24_srv.shutdown()
    v24_log.close()

up24 = v24_st.get("upstream") or {}
with v24_lock:
    reqs24 = list(v24_reqs)

retry_delta = (reqs24[1]["ts"] - reqs24[0]["ts"]) if len(reqs24) >= 2 else -1.0
v24_ok = (
    v24_alive
    and len(reqs24) == 4
    and all(r["enc"] == "gzip" and r["auth"] == "Bearer sec24-up-token" and r["body"].get("node_id") == "sec24-edge" for r in reqs24)
    and len(reqs24[0]["idem"]) == 32
    and reqs24[0]["idem"] == reqs24[1]["idem"]
    and reqs24[1]["idem"] != reqs24[2]["idem"]
    and reqs24[2]["idem"] != reqs24[3]["idem"]
    and 0.8 <= retry_delta < 4.0
    and up24.get("batches_sent_total") == 2
    and up24.get("batches_rejected_total") == 1
    and up24.get("events_sent_total") == 2
    and up24.get("events_dropped_total") == 1
)

print(json.dumps({
    "allowlist_feed_poisoning_and_override": {
        "status": "PROTECTED" if v20_ok else "VULNERABLE",
        "detail": (
            "Loaded signed allowlist feed into @ignore_v4 and prevented reactive banning; rejected /0 allowlist poisoning and Ed25519-tampered allowlist (tampered attacker IP was banned normally)"
            if v20_ok
            else f"ALLOWLIST FAILURE: good={v20_good_allowed} poison_blocked={v20_poison_blocked} tampered_rejected={v20_tampered_rejected}"
        ),
    },
    "cloud_ssrf_https_and_rate_limit": {
        "status": "PROTECTED" if v21_ok else "VULNERABLE",
        "detail": (
            "Zero-cap spritz-cloud rejected plain http:// & over-limit configs, blocked loopback (127.0.0.1) webhook and cloud IMDS (169.254.169.254) upstream SSRF (0 canary hits), and enforced max_per_minute=2 (2 delivered, 3 rate-limited)"
            if v21_ok
            else f"CLOUD SSRF/RL FAILURE: cfg={cfg_reject_ok} alive={cloud_alive} ssrf_hits={len(ssrf_hits)} legit_hits={len(legit_hits)} wh_rl={wh_rl} wh_ssrf={wh_ssrf} up={up}"
        ),
    },
    "ipc_target_spoofing_and_oversized_datagrams": {
        "status": "PROTECTED" if v22_ok else "VULNERABLE",
        "detail": (
            f"AF_UNIX signal_socket rejected all 5 spoofed/malformed datagrams (loopback 127.0.0.1, IMDS 169.254.169.254, v=99, 5 KiB oversized, invalid JSON; invalid_datagrams_total={ipc.get('invalid_datagrams_total')}) with zero leak to webhooks"
            if v22_ok
            else f"IPC SPOOF FAILURE: alive={cloud_alive} ipc={ipc} spoofed_leaked={spoofed_leaked}"
        ),
    },
    "secret_file_and_redirect_auth_isolation": {
        "status": "PROTECTED" if v23_ok else "VULNERABLE",
        "detail": (
            "Rejected FIFO, /dev/zero, CRLF-injection, and 8 KiB oversized bearer_token_file inputs without hanging; authenticated [feeds.*] sent Bearer token to origin and stripped Authorization on cross-origin 302 redirect (0 leaks)"
            if v23_ok
            else f"SECRET/REDIRECT FAILURE: bad_rejected={v23_bad_secret_rejected} synced={v23_synced} origin_hits={origin_auth_hits} redir_leaks={redir_auth_leaks} err={r_sync23.stderr}"
        ),
    },
    "upstream_backpressure_poison_and_idempotency": {
        "status": "PROTECTED" if v24_ok else "VULNERABLE",
        "detail": (
            f"Honored 429 Retry-After ({retry_delta:.2f}s) with identical 32-hex Idempotency-Key across retry, dropped 400-rejected poison batch (batches_rejected_total=1) without stalling batch 3, and delivered valid gzip-compressed SignalBatch payloads"
            if v24_ok
            else f"UPSTREAM PROTOCOL FAILURE: alive={v24_alive} n_reqs={len(reqs24)} retry_delta={retry_delta:.2f}s up24={up24}"
        ),
    },
}, indent=2))
PY

echo "==> [6/6] Writing security report and verifying 24/24 vectors are PROTECTED..."
python3 - "${TMP_RB_IN}" "${TMP_RB_NET}" "${TMP_RB_FEED}" "${TMP_RB_CLOUD}" "${OUT_JSON}" "${OUT_MD}" << 'PY'
import json, platform, subprocess, sys
from datetime import datetime, timezone

rb_in, rb_net, rb_feed, rb_cloud, out_json, out_md = sys.argv[1:7]

with open(rb_in) as f:
    rb = json.load(f)
with open(rb_net) as f:
    rb["tests"]["cross_service_and_established"] = json.load(f)
with open(rb_feed) as f:
    rb["tests"]["feed_poisoning_and_ed25519"] = json.load(f)
with open(rb_cloud) as f:
    rb["tests"].update(json.load(f))

order = [
    ("self_ip_log_flood", "1. Host Self-IP Auto-Protection (Log Flood)"),
    ("cli_forced_self_lockout", "2. Manual / Forced CLI Self-Lockout Defense"),
    ("username_log_spoofing", "3. SSH Username Log-Injection IP Spoofing"),
    ("special_non_routable_ips", "4. Special / Broadcast / Non-Routable IP Protection"),
    ("shell_and_nft_injection", "5. Shell & `nftables` Syntax Injection via Logs"),
    ("ipv6_64_rotation_evasion", "6. IPv6 `/64` Host-Bit Rotation Evasion"),
    ("cross_service_and_established", "7. Cross-Service (TCP/UDP) & Established-Session Kill"),
    ("redos_and_binary_dos", "8. ReDoS, Same-Timestamp Burst & 256 KiB Binary Garbage DoS"),
    ("ipv4_mapped_v6_evasion", "9. Dual-Stack IPv4-Mapped IPv6 (`::ffff:`) Evasion"),
    ("nft_flush_recovery", "10. External `nftables` Ruleset Flush Survival"),
    ("fifo_and_device_tailer_isolation", "11. Non-Regular Log File (FIFO & `/dev/zero`) Isolation"),
    ("truncation_spoofing_and_oversized_evasion", "12. Truncation-`$` Spoofing & >4 KiB Web-Scanner Evasion"),
    ("postfix_sasl_log_injection", "13. Postfix `non-SMTP command` Log-Injection IP Spoofing"),
    ("sshd_disconnect_and_kex_spoofing", "14. OpenSSH `SSH2_MSG_DISCONNECT` & `KEXINIT` `[` Spoofing"),
    ("nginx_auth_referer_spoofing", "15. Nginx Basic Auth Trailing `Referer:` IP Spoofing"),
    ("ipv6_48_prefix_coalescing", "16. IPv6 `/48` Prefix-Rotation Kernel Flood Coalescing"),
    ("kernel_ban_set_flood_cap", "17. Kernel Ban-Set Flood Protection (Zero Per-Elem Counters, Pressure & Eviction)"),
    ("feed_poisoning_and_ed25519", "18. Threat-Feed `/0` Poisoning, Forged/Expired Ed25519, FIFO & Zero-Cap Isolation"),
    ("signed_feed_substitution_and_rollback", "19. Signed Feed Cross-Feed Substitution & Rollback Replay Within Validity Window"),
    ("allowlist_feed_poisoning_and_override", "20. Allowlist Feed `/0` Poisoning, Ed25519 Tamper & Reactive-Ban Override"),
    ("cloud_ssrf_https_and_rate_limit", "21. `spritz-cloud` Webhook/Upstream HTTPS-Only, Loopback/IMDS SSRF & Rate-Limit Enforcement"),
    ("ipc_target_spoofing_and_oversized_datagrams", "22. `AF_UNIX` IPC Target Spoofing (Loopback/IMDS) & Oversized Datagram Rejection"),
    ("secret_file_and_redirect_auth_isolation", "23. `bearer_token_file` FIFO/CRLF Rejection & Cross-Origin Redirect Auth Stripping"),
    ("upstream_backpressure_poison_and_idempotency", "24. `[upstream]` `Retry-After` Backpressure, `Idempotency-Key` Stability, `400` Poison Drop & Gzip"),
]

passed = sum(1 for k, _ in order if rb["tests"][k]["status"] == "PROTECTED")
total = len(order)

report = {
    "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "passed": passed,
    "total": total,
    "all_protected": passed == total,
    "environment": {
        "kernel": platform.release(),
        "arch": platform.machine(),
        "docker_version": subprocess.check_output(["docker", "version", "--format", "{{.Server.Version}}"], text=True).strip(),
        "container_base": "debian:bookworm-slim",
    },
    "spritz": rb,
}

with open(out_json, "w") as f:
    json.dump(report, f, indent=2)
    f.write("\n")

rows = []
for key, title in order:
    r = rb["tests"][key]
    rows.append(f"| {title} | **{r['status']}** | {r['detail']} |")

md = f"""# Live Security Check Report (`spritz`)

Executed inside an isolated `debian:bookworm-slim` container (`--cap-add=NET_ADMIN`, Linux `{report['environment']['kernel']}`, `{report['generated_at_utc']}`).

**Result: {passed}/{total} vectors PROTECTED**

| Exploit / Attack Vector | Verdict | Observed Evidence |
|---|---|---|
{chr(10).join(rows)}
"""

with open(out_md, "w") as f:
    f.write(md)

print(md)

if passed != total:
    sys.stderr.write(f"ERROR: Security gate failed ({passed}/{total} protected).\n")
    sys.exit(1)
PY

echo "==> Security reports written to:"
echo "    - ${OUT_JSON}"
echo "    - ${OUT_MD}"
