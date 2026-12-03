#!/usr/bin/env bash
set -euo pipefail
export DOCKER_BUILDKIT=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINER_NAME="spritz-e2e-$$"
FEED_CONTAINER="spritz-feed-e2e-$$"
E2E_IMAGE="spritz-e2e:test"
TESTER_IMAGE="spritz-tester:test"
RUNTIME_IMAGE="${SPRITZ_IMAGE:-spritz:latest}"
CLOUD_RUNTIME_IMAGE="${SPRITZ_CLOUD_IMAGE:-spritz-cloud:latest}"

cleanup() {
  docker rm -f "${CONTAINER_NAME}" "${FEED_CONTAINER}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  echo "--- container logs ---" >&2
  docker logs "${CONTAINER_NAME}" 2>&1 || true
  exit 1
}

echo "==> [1/9] Compiling static musl release binary and running Cargo release + security exploit tests inside Docker..."
docker build --target tester -t "${TESTER_IMAGE}" "${ROOT_DIR}"
docker build --target runtime -t "${RUNTIME_IMAGE}" "${ROOT_DIR}"
docker build --target runtime-cloud -t "${CLOUD_RUNTIME_IMAGE}" "${ROOT_DIR}"
docker build --target e2e -t "${E2E_IMAGE}" "${ROOT_DIR}"

echo "    Smoke-testing Alpine runtime image (${RUNTIME_IMAGE}) and scratch cloud runtime image (${CLOUD_RUNTIME_IMAGE})..."
docker run --rm --entrypoint /bin/sh "${RUNTIME_IMAGE}" -c '
  set -e
  /usr/local/bin/spritz --version
  /usr/sbin/nft --version
  /usr/local/bin/spritz check -c /etc/spritz/spritz.toml.example
' >/dev/null || fail "Alpine runtime image smoke test failed"
docker run --rm "${CLOUD_RUNTIME_IMAGE}" --version >/dev/null \
  && docker run --rm "${CLOUD_RUNTIME_IMAGE}" check -c /etc/spritz/cloud.toml.example >/dev/null \
  || fail "Scratch runtime-cloud image smoke test failed"

echo "==> [2/9] Starting isolated spritz container (CAP_NET_ADMIN) with live TCP responder..."
docker run -d \
  --name "${CONTAINER_NAME}" \
  --cap-add=NET_ADMIN \
  --entrypoint /bin/sh \
  "${E2E_IMAGE}" \
  -c '
cat > /tmp/spritz-e2e.toml << "TOML"
[global]
nft_table = "spritz"
find_time = "30s"
ban_time = "5s"
max_retries = 3
ignore_defaults = true
ignore_self = true
ignore_ips = []

[jails.test-sshd]
enabled = true
log_path = "/tmp/test-auth.log"
fail_regexes = [
  "^Failed password for (?:invalid user )?.+ from <HOST> port \\d+ ssh2$"
]
TOML

touch /tmp/test-auth.log

python3 -u -c "
import socket, threading

def serve_ssh():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((\"0.0.0.0\", 2222))
    s.listen(64)
    while True:
        conn, addr = s.accept()
        ip, port = addr[0], addr[1]
        data = conn.recv(512).decode(\"utf-8\", \"ignore\").strip()
        if data == \"BADAUTH\":
            with open(\"/tmp/test-auth.log\", \"a\") as f:
                f.write(f\"Failed password for invalid user root from {ip} port {port} ssh2\\n\")
                f.flush()
            conn.sendall(b\"AUTH_FAIL\\n\")
        elif data.startswith(\"BADUSER:\"):
            user = data[len(\"BADUSER:\"):]
            with open(\"/tmp/test-auth.log\", \"a\") as f:
                f.write(f\"Failed password for invalid user {user} from {ip} port {port} ssh2\\n\")
                f.flush()
            conn.sendall(b\"AUTH_FAIL\\n\")
        else:
            conn.sendall(b\"HELLO_OK\\n\")
        conn.close()

def handle_http_client(conn):
    try:
        while True:
            data = conn.recv(256)
            if not data:
                break
            conn.sendall(b\"HTTP_OK\\n\")
    except OSError:
        pass
    finally:
        conn.close()

def serve_http():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((\"0.0.0.0\", 8080))
    s.listen(64)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handle_http_client, args=(conn,), daemon=True).start()

def serve_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((\"0.0.0.0\", 5353))
    while True:
        _, addr = s.recvfrom(512)
        s.sendto(b\"UDP_OK\\n\", addr)

for fn in (serve_ssh, serve_http, serve_udp):
    threading.Thread(target=fn, daemon=True).start()
threading.Event().wait()
" &

exec /usr/local/bin/spritz run -c /tmp/spritz-e2e.toml
' >/dev/null

CONTAINER_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CONTAINER_NAME}")"
if [[ -z "${CONTAINER_IP}" ]]; then
  fail "Could not determine container IP address"
fi
echo "    Container IP: ${CONTAINER_IP}"

# Wait for spritz nftables table and all 3 service listeners (TCP 2222, TCP 8080, UDP 5353)
for _ in $(seq 1 30); do
  STATUS_OUT="$(docker exec "${CONTAINER_NAME}" spritz status --json 2>/dev/null || true)"
  if grep -Fq '"exists": true' <<< "${STATUS_OUT}"; then
    if python3 -c "
import socket
s = socket.create_connection(('${CONTAINER_IP}', 2222), timeout=1)
s.sendall(b'PING\n'); assert s.recv(64).strip() == b'HELLO_OK'; s.close()
h = socket.create_connection(('${CONTAINER_IP}', 8080), timeout=1)
h.sendall(b'GET\n'); assert h.recv(64).strip() == b'HTTP_OK'; h.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1)
u.sendto(b'PING', ('${CONTAINER_IP}', 5353)); assert u.recvfrom(64)[0].strip() == b'UDP_OK'; u.close()
" 2>/dev/null; then
      break
    fi
  fi
  sleep 0.2
done

echo "==> [3/9] Verifying pre-ban connectivity on all services (TCP 2222, TCP 8080, UDP 5353)..."
python3 -c "
import socket
s = socket.create_connection(('${CONTAINER_IP}', 2222), timeout=2)
s.sendall(b'PING\n'); assert s.recv(64).strip() == b'HELLO_OK'; s.close()
h = socket.create_connection(('${CONTAINER_IP}', 8080), timeout=2)
h.sendall(b'GET\n'); assert h.recv(64).strip() == b'HTTP_OK'; h.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
u.sendto(b'PING', ('${CONTAINER_IP}', 5353)); assert u.recvfrom(64)[0].strip() == b'UDP_OK'; u.close()
print('    All 3 services reachable pre-ban: TCP 2222, TCP 8080, UDP 5353')
" || fail "Pre-ban multi-service connectivity failed"

echo "==> [4/9 & 5/9] Triggering ban via test-sshd (TCP 2222) and proving ALL ports/protocols & established sessions are dropped..."
python3 -c "
import json, socket, subprocess, time

container_ip = '${CONTAINER_IP}'
container_name = '${CONTAINER_NAME}'

# 1. Open an ALREADY-ESTABLISHED TCP session to unrelated service on port 8080 before the ban
est = socket.create_connection((container_ip, 8080), timeout=2)
est.settimeout(0.7)
est.sendall(b'GET\n')
assert est.recv(64).strip() == b'HTTP_OK', 'established session failed pre-ban'

# 2. Trigger 3 failed auth attempts on test-sshd (TCP 2222)
for i in range(3):
    s = socket.create_connection((container_ip, 2222), timeout=2)
    s.sendall(b'BADAUTH\n')
    assert s.recv(64).strip() == b'AUTH_FAIL', f'attempt {i+1} did not reach sshd mock'
    s.close()

# 3. Wait for spritz to install the kernel nftables ban
status = None
for _ in range(25):
    raw = subprocess.check_output(['docker', 'exec', container_name, 'spritz', 'status', '--json'])
    d = json.loads(raw)
    if len(d.get('bans', [])) >= 1:
        status = d
        break
    time.sleep(0.2)
assert status is not None, 'expected host IP to be banned in nftables'
b = status['bans'][0]
assert b['comment'] == 'test-sshd', f'unexpected comment: {b}'
assert (b['expires_secs'] or 0) > 0, f'expected positive expires_secs: {b}'
ip, jail, exp = b['ip'], b['comment'], b['expires_secs']
print(f'    Kernel nftables ban active: ip={ip} jail={jail} expires={exp}s')

# 4. Prove NEW connections to TCP 2222 (triggering service) and TCP 8080 (unrelated service) are DROPPED
for port, label in ((2222, 'TCP 2222 (test-sshd)'), (8080, 'TCP 8080 (unrelated HTTP)')):
    blocked = False
    try:
        s = socket.create_connection((container_ip, port), timeout=0.7)
        s.close()
    except (TimeoutError, socket.timeout, OSError):
        blocked = True
    assert blocked, f'Connection to {label} succeeded while IP was banned!'

# 5. Prove UDP 5353 (unrelated UDP service) is DROPPED
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(0.7)
u.sendto(b'PING', (container_ip, 5353))
udp_blocked = False
try:
    u.recvfrom(64)
except (TimeoutError, socket.timeout, OSError):
    udp_blocked = True
finally:
    u.close()
assert udp_blocked, 'UDP 5353 packet succeeded while IP was banned!'

# 6. Prove the ALREADY-ESTABLISHED TCP session on port 8080 is immediately severed (prerouting @ raw)
est_severed = False
try:
    est.sendall(b'GET\n')
    resp = est.recv(64)
    if not resp:
        est_severed = True
except (TimeoutError, socket.timeout, OSError):
    est_severed = True
finally:
    est.close()
assert est_severed, 'Already-established TCP 8080 session stayed alive while IP was banned!'
print('    Verified kernel dropped TCP 2222, TCP 8080, UDP 5353, AND severed established TCP 8080 session')
" || fail "Multi-service/port or established-session drop check failed"

docker exec "${CONTAINER_NAME}" spritz status --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
bans = d.get("bans", [])
assert len(bans) == 1, f"expected ban still active when checking counter: {bans}"
pkts = d.get("total_dropped_packets_v4", 0)
nbytes = d.get("total_dropped_bytes_v4", 0)
assert pkts > 0 and nbytes > 0, f"expected dropped packet rule counter > 0, got: {d}"
assert "packets" not in bans[0] and "bytes" not in bans[0], f"unexpected per-element counter fields: {bans[0]}"
print(f"    Kernel prerouting drop counter verified: packets={pkts} bytes={nbytes}")
' || fail "Kernel packet drop counter did not increment"

echo "==> [6/9] Waiting for kernel nftables timeout (5s) to expire automatically..."
EXPIRED=0
for _ in $(seq 1 40); do
  if docker exec "${CONTAINER_NAME}" spritz status --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if len(d.get("bans", [])) == 0 else 1)
'; then
    EXPIRED=1
    break
  fi
  sleep 0.25
done
if [[ "${EXPIRED}" -ne 1 ]]; then
  fail "Kernel nftables ban did not expire within expected window"
fi

python3 -c "
import socket
s = socket.create_connection(('${CONTAINER_IP}', 2222), timeout=2)
s.sendall(b'PING\n'); assert s.recv(64).strip() == b'HELLO_OK'; s.close()
h = socket.create_connection(('${CONTAINER_IP}', 8080), timeout=2)
h.sendall(b'GET\n'); assert h.recv(64).strip() == b'HTTP_OK'; h.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
u.sendto(b'PING', ('${CONTAINER_IP}', 5353)); assert u.recvfrom(64)[0].strip() == b'UDP_OK'; u.close()
" || fail "All services did not recover after kernel timeout expiration"
echo "    Auto-unban verified: TCP 2222, TCP 8080, and UDP 5353 all recovered after kernel TTL expiry!"

echo "==> [7/9] Running LIVE exploit attempts against the container (host-IP self-ban, log spoofing, injection, IPv6 rotation)..."

# 7a. Verify container's own IP is automatically in kernel ignore_v4 (ignore_self = true)
docker exec "${CONTAINER_NAME}" spritz status --json | python3 -c "
import json, sys
d = json.load(sys.stdin)
ig = d.get('ignore_v4', [])
assert '${CONTAINER_IP}' in ig or '${CONTAINER_IP}/32' in ig, f'host self IP ${CONTAINER_IP} missing from ignore_v4: {ig}'
print('    Verified ignore_self populated kernel ignore_v4 with container IP (${CONTAINER_IP})')
" || fail "ignore_self did not protect container IP in ignore_v4"

# 7b. Exploit attempt: username log-injection trying to frame container's own IP AND a victim IP (203.0.113.1)
for i in 1 2 3; do
  python3 -c "
import socket
s = socket.create_connection(('${CONTAINER_IP}', 2222), timeout=2)
s.sendall(b'BADUSER:root from 203.0.113.1 port 22 ssh2\n')
resp = s.recv(64).strip()
s.close()
assert resp == b'AUTH_FAIL'
" || fail "Spoofed username probe #${i} failed"
done

python3 -c "
import json, subprocess, time
ips = []
for _ in range(25):
    raw = subprocess.check_output(['docker', 'exec', '${CONTAINER_NAME}', 'spritz', 'status', '--json'])
    d = json.loads(raw)
    ips = [b['ip'] for b in d.get('bans', [])]
    if ips:
        break
    time.sleep(0.2)
assert '203.0.113.1' not in ips, f'EXPLOIT SUCCEEDED: spoofed victim IP 203.0.113.1 was banned! bans={ips}'
assert '${CONTAINER_IP}' not in ips, f'EXPLOIT SUCCEEDED: container self IP was banned! bans={ips}'
assert len(ips) == 1, f'expected attacker bridge IP to be banned instead of victim, got: {ips}'
print(f'    Blocked log-injection IP spoofing: victim 203.0.113.1 safe, real attacker {ips[0]} banned')
" || fail "Username log-injection exploit check failed"

# Clear attacker ban so subsequent host checks run cleanly
docker exec "${CONTAINER_NAME}" spritz flush >/dev/null

# 7c. Exploit attempt: direct log flood attempting to ban the container's own IP, 0.0.0.0, ::1, ::2, 255.255.255.255, and nft syntax injection
docker exec "${CONTAINER_NAME}" /bin/sh -c "
for ip in '${CONTAINER_IP}' '0.0.0.0' '127.0.0.1' '224.0.0.1' '255.255.255.255' '::' '::1' '::2' '::ffff:127.0.0.1' '203.0.113.5\"; flush ruleset; #'; do
  for n in 1 2 3 4; do
    echo \"Failed password for invalid user root from \${ip} port 2222 ssh2\" >> /tmp/test-auth.log
  done
done
"
sleep 0.6
docker exec "${CONTAINER_NAME}" spritz status --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
bans = d.get("bans", [])
assert d["exists"] is True, "table inet spritz disappeared after nft injection attempt!"
assert len(bans) == 0, f"EXPLOIT SUCCEEDED: forbidden/self IP was banned! bans={bans}"
print("    Blocked self-IP, special-range, ::/64 bypass, and nft-syntax log injection attempts")
' || fail "Direct self-IP / special-range / injection exploit check failed"

# 7d. Exploit attempt: CLI ban of container self-IP, ::1, ::2, and --reason/--table injection
for bad_cmd in \
  "spritz ban ${CONTAINER_IP} -t 30s" \
  "spritz ban ::1 -t 30s --force" \
  "spritz ban ::2 -t 30s --force" \
  "spritz ban 0.0.0.0 -t 30s --force" \
  "spritz ban 203.0.113.9 -t 30s -r 'x\"}; flush ruleset; #'" \
  "spritz status --table 'spritz; flush ruleset'"
do
  if docker exec "${CONTAINER_NAME}" /bin/sh -c "${bad_cmd}" >/dev/null 2>&1; then
    fail "EXPLOIT SUCCEEDED: dangerous CLI command was accepted: ${bad_cmd}"
  fi
done

# 7e. Defense-in-depth proof: even if admin runs `--force` on container's own IP, kernel ignore_v4 `return` STILL prevents self-lockout!
docker exec "${CONTAINER_NAME}" spritz ban "${CONTAINER_IP}" -t 30s --force >/dev/null
docker exec "${CONTAINER_NAME}" python3 -c "
import socket
s = socket.create_connection(('${CONTAINER_IP}', 2222), timeout=2)
s.sendall(b'PING\n')
assert s.recv(64).strip() == b'HELLO_OK'
s.close()
" || fail "Kernel ignore_v4 failed to prevent self-lockout under --force!"
docker exec "${CONTAINER_NAME}" spritz flush >/dev/null
echo "    Verified kernel ignore_v4 prevents self-lockout even under --force"

# 7f. Exploit attempt: IPv6 host-bit rotation evasion across 3 distinct hosts in same /64
docker exec "${CONTAINER_NAME}" /bin/sh -c '
echo "Failed password for root from 2001:db8:cafe:1234::1 port 40001 ssh2" >> /tmp/test-auth.log
echo "Failed password for root from 2001:db8:cafe:1234:1111:2222:3333:4444 port 40002 ssh2" >> /tmp/test-auth.log
echo "Failed password for root from 2001:db8:cafe:1234::dead:beef port 40003 ssh2" >> /tmp/test-auth.log
'
python3 -c "
import json, subprocess, time
ips = []
for _ in range(25):
    raw = subprocess.check_output(['docker', 'exec', '${CONTAINER_NAME}', 'spritz', 'status', '--json'])
    d = json.loads(raw)
    ips = [b['ip'] for b in d.get('bans', [])]
    if '2001:db8:cafe:1234::/64' in ips:
        break
    time.sleep(0.2)
assert '2001:db8:cafe:1234::/64' in ips, f'IPv6 /64 rotation evaded ban! bans={ips}'
print('    Blocked IPv6 host-bit rotation evasion -> banned 2001:db8:cafe:1234::/64')
" || fail "IPv6 rotation evasion check failed"
docker exec "${CONTAINER_NAME}" spritz flush >/dev/null

echo "==> [8/9] Verifying CLI ban/unban/flush/test/teardown..."
docker exec "${CONTAINER_NAME}" spritz ban 2001:db8:abcd:1234:dead:beef::9 -t 30s -r manual >/dev/null
docker exec "${CONTAINER_NAME}" spritz unban 2001:db8:abcd:1234::/64 >/dev/null
docker exec "${CONTAINER_NAME}" spritz status --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert len(d["bans"]) == 0, f"expected empty bans after unban, got: {d}"
' || fail "Manual unban failed"

TEST_OUT="$(docker exec "${CONTAINER_NAME}" spritz test -c /tmp/spritz-e2e.toml /tmp/test-auth.log)"
grep -Fq "matches=" <<< "${TEST_OUT}" || fail "spritz test output unexpected: ${TEST_OUT}"

CHECK_OUT="$(docker exec "${CONTAINER_NAME}" spritz check -c /tmp/spritz-e2e.toml --strict)"
grep -Fq "Config OK:" <<< "${CHECK_OUT}" || fail "spritz check output unexpected: ${CHECK_OUT}"

# Verify SIGHUP live reload preserves active kernel bans, updates ignore sets & ignore_interfaces, and rejects broken config safely
docker exec "${CONTAINER_NAME}" spritz ban 198.51.100.42 -t 60s -r pre-reload >/dev/null
docker exec "${CONTAINER_NAME}" /bin/sh -c 'cat > /tmp/spritz-e2e.toml << "TOML"
[global]
nft_table = "spritz"
find_time = "30s"
ban_time = "5s"
ban_time_multiplier = 2.0
ban_time_max = "20s"
ban_time_decay = "60s"
max_retries = 3
ignore_defaults = true
ignore_self = true
ignore_self_refresh = "30s"
ignore_ips = ["198.51.100.200/32"]
ignore_interfaces = ["lo"]

[jails.test-sshd]
enabled = true
log_path = "/tmp/test-auth.log"
fail_regexes = [
  "^Failed password for (?:invalid user )?.+ from <HOST> port \\d+ ssh2$"
]
TOML'
docker exec "${CONTAINER_NAME}" /bin/sh -c 'kill -HUP 1'
python3 -c "
import json, subprocess, time
last_status = None
last_logs = ''
reloaded = False
for _ in range(25):
    raw = subprocess.check_output(['docker', 'exec', '${CONTAINER_NAME}', 'spritz', 'status', '--json'])
    d = json.loads(raw)
    last_status = d
    ips = [b['ip'] for b in d.get('bans', [])]
    ig = d.get('ignore_v4', [])
    logs = subprocess.check_output(['docker', 'logs', '${CONTAINER_NAME}'], stderr=subprocess.STDOUT, text=True)
    last_logs = logs
    if (
        '198.51.100.42' in ips
        and ('198.51.100.200' in ig or '198.51.100.200/32' in ig)
        and 'reloaded config' in logs
        and logs.count(\"tailing file '/tmp/test-auth.log'\") >= 2
    ):
        reloaded = True
        break
    time.sleep(0.2)
assert reloaded, f'SIGHUP reload did not complete in time: status={last_status} logs={last_logs!r}'
print('    Verified SIGHUP reload updated ignore_v4 and preserved active kernel ban')
" || fail "SIGHUP reload verification failed"
PREROUTING_CHAIN="$(docker exec "${CONTAINER_NAME}" nft list chain inet spritz prerouting)"
grep -Fq 'iifname' <<< "${PREROUTING_CHAIN}" || fail "SIGHUP did not install iifname rule: ${PREROUTING_CHAIN}"

# Verify progressive ban escalation (5s -> 10s -> SIGHUP preserving strikes & rule counters -> 20s)
# and confirm that a single 6-line burst (2x max_retries) stays at strike 1 (5s) instead of jumping to 10s.
for expected_ttl in 5 10; do
  if [[ "${expected_ttl}" == "5" ]]; then
    docker exec "${CONTAINER_NAME}" /bin/sh -c '
      for p in 50001 50002 50003 50004 50005 50006; do
        echo "Failed password for invalid user root from 198.51.100.88 port ${p} ssh2" >> /tmp/test-auth.log
      done
    '
  else
    # Wait past the 2s burst-dedup cooldown before simulating a distinct repeat offense.
    sleep 2.2
    docker exec "${CONTAINER_NAME}" /bin/sh -c '
      for p in 50007 50008 50009; do
        echo "Failed password for invalid user root from 198.51.100.88 port ${p} ssh2" >> /tmp/test-auth.log
      done
    '
  fi
  python3 -c "
import json, subprocess, time
last_status = None
matched = False
for _ in range(25):
    raw = subprocess.check_output(['docker', 'exec', '${CONTAINER_NAME}', 'spritz', 'status', '--json'])
    d = json.loads(raw)
    last_status = d
    matches = [b for b in d.get('bans', []) if b['ip'] == '198.51.100.88']
    if len(matches) == 1 and matches[0]['timeout_secs'] == ${expected_ttl}:
        matched = True
        break
    time.sleep(0.2)
assert matched, f'expected 198.51.100.88 banned with timeout=${expected_ttl}s, got: {last_status}'
" || fail "Progressive ban escalation failed for expected timeout=${expected_ttl}s"
done

# Reload config with unchanged ignore_interfaces: must preserve prerouting rule handles/counters AND EscalationTracker strikes
PRE_HANDLE="$(docker exec "${CONTAINER_NAME}" nft -a list chain inet spritz prerouting | grep '@banned_v4' | awk '{print $NF}')"
docker exec "${CONTAINER_NAME}" /bin/sh -c 'sed -i "s/198.51.100.200\/32/198.51.100.200\/32\", \"198.51.100.210\/32/" /tmp/spritz-e2e.toml && kill -HUP 1'
python3 -c "
import json, subprocess, time
ok = False
for _ in range(25):
    raw = subprocess.check_output(['docker', 'exec', '${CONTAINER_NAME}', 'spritz', 'status', '--json'])
    d = json.loads(raw)
    ig = d.get('ignore_v4', [])
    logs = subprocess.check_output(['docker', 'logs', '${CONTAINER_NAME}'], stderr=subprocess.STDOUT, text=True)
    if ('198.51.100.210' in ig or '198.51.100.210/32' in ig) and logs.count(\"tailing file '/tmp/test-auth.log'\") >= 3:
        ok = True
        break
    time.sleep(0.2)
assert ok, 'Stateful SIGHUP ignore_v4 reload did not complete'
" || fail "Stateful SIGHUP ignore_v4 reload failed"
POST_HANDLE="$(docker exec "${CONTAINER_NAME}" nft -a list chain inet spritz prerouting | grep '@banned_v4' | awk '{print $NF}')"
[[ "${PRE_HANDLE}" == "${POST_HANDLE}" ]] || fail "SIGHUP with unchanged ignore_interfaces flushed prerouting chain (handle ${PRE_HANDLE} -> ${POST_HANDLE})"

# 3rd offense after SIGHUP must still escalate straight to 20s (proving EscalationTracker survived reload)
docker exec "${CONTAINER_NAME}" /bin/sh -c '
  for p in 50004 50005 50006; do
    echo "Failed password for invalid user root from 198.51.100.88 port ${p} ssh2" >> /tmp/test-auth.log
  done
'
python3 -c "
import json, subprocess, time
last_status = None
matched = False
for _ in range(25):
    raw = subprocess.check_output(['docker', 'exec', '${CONTAINER_NAME}', 'spritz', 'status', '--json'])
    d = json.loads(raw)
    last_status = d
    matches = [b for b in d.get('bans', []) if b['ip'] == '198.51.100.88']
    if len(matches) == 1 and matches[0]['timeout_secs'] == 20:
        matched = True
        break
    time.sleep(0.2)
assert matched, f'expected 198.51.100.88 to escalate to 20s across SIGHUP, got: {last_status}'
" || fail "EscalationTracker did not survive SIGHUP reload"
echo "    Verified progressive ban escalation (5s -> 10s -> 20s) and stateful SIGHUP (rule counters & strikes preserved)"

# Verify Prometheus exposition output from CLI status
PROM_OUT="$(docker exec "${CONTAINER_NAME}" spritz status --prometheus)"
grep -Fq 'spritz_table_exists{table="spritz"} 1' <<< "${PROM_OUT}" || fail "Prometheus output missing table_exists: ${PROM_OUT}"
grep -Fq 'spritz_active_bans{table="spritz",family="ipv4"}' <<< "${PROM_OUT}" || fail "Prometheus output missing active_bans: ${PROM_OUT}"
grep -Fq 'spritz_ignore_entries{table="spritz",family="ipv4"}' <<< "${PROM_OUT}" || fail "Prometheus output missing ignore_entries: ${PROM_OUT}"
grep -Fq 'spritz_dropped_packets_total{table="spritz",family="ipv4"}' <<< "${PROM_OUT}" || fail "Prometheus output missing monotonic dropped_packets_total: ${PROM_OUT}"
grep -Fq 'spritz_dropped_bytes_total{table="spritz",family="ipv4"}' <<< "${PROM_OUT}" || fail "Prometheus output missing monotonic dropped_bytes_total: ${PROM_OUT}"
grep -Fq 'spritz_active_bans_by_jail{table="spritz",jail="test-sshd"}' <<< "${PROM_OUT}" || fail "Prometheus output missing active_bans_by_jail: ${PROM_OUT}"
! grep -Fq 'spritz_active_ban_dropped_packets' <<< "${PROM_OUT}" || fail "Unexpected removed per-element metric in Prometheus output: ${PROM_OUT}"
echo "    Verified spritz status --prometheus metrics output"

# Verify zero per-element counter overhead & policy memory on all 4 ban sets
NFT_DUMP="$(docker exec "${CONTAINER_NAME}" nft list table inet spritz)"
grep -Fq 'set banned_v4 {' <<< "${NFT_DUMP}" || fail "missing banned_v4 set"
grep -Fq 'set banned_v4_24 {' <<< "${NFT_DUMP}" || fail "missing banned_v4_24 set"
grep -Fq 'set banned_v6 {' <<< "${NFT_DUMP}" || fail "missing banned_v6 set"
grep -Fq 'set banned_v6_48 {' <<< "${NFT_DUMP}" || fail "missing banned_v6_48 set"
grep -Fq 'policy memory' <<< "${NFT_DUMP}" || fail "missing policy memory on ban sets"
! grep -Fq 'flags timeout; counter;' <<< "${NFT_DUMP}" || fail "unexpected per-element counter on ban set"
echo "    Verified 4 memory-optimized ban sets (banned_v4, banned_v4_24, banned_v6, banned_v6_48; zero per-element counters)"

# Verify live IPv6 /48 coalescing (16 distinct /64s in 2001:db8:feed::/48 -> 1 /48 element)
docker exec "${CONTAINER_NAME}" /bin/sh -c '
  {
    for sub in $(seq 1 18); do
      hex=$(printf "%x" "$sub")
      for p in 51001 51002 51003; do
        echo "Failed password for invalid user root from 2001:db8:feed:${hex}::1 port ${p} ssh2"
      done
    done
  } >> /tmp/test-auth.log
'
python3 -c "
import json, subprocess, time
ok = False
last = None
for _ in range(30):
    raw = subprocess.check_output(['docker', 'exec', '${CONTAINER_NAME}', 'spritz', 'status', '--json'])
    d = json.loads(raw)
    last = d
    feed = [b['ip'] for b in d.get('bans', []) if b['ip'].startswith('2001:db8:feed:')]
    if feed == ['2001:db8:feed::/48']:
        ok = True
        break
    time.sleep(0.2)
assert ok, f'expected 2001:db8:feed::/48 coalesced ban, got: {last}'
print('    Verified live IPv6 /48 coalescing (18 /64s collapsed to 1 /48 element)')
" || fail "Live IPv6 /48 coalescing check failed"

# Verify seamless upgrade migration from v1.0.x table (with `counter;` on banned_v4) preserves active bans
docker exec "${CONTAINER_NAME}" /bin/sh -c '
  nft delete table inet spritz_mig 2>/dev/null || true
  nft -f - <<EOF
add table inet spritz_mig
add set inet spritz_mig ignore_v4 { type ipv4_addr; flags interval; auto-merge; }
add set inet spritz_mig ignore_v6 { type ipv6_addr; flags interval; auto-merge; }
add set inet spritz_mig banned_v4 { type ipv4_addr; flags timeout; counter; }
add set inet spritz_mig banned_v6 { type ipv6_addr; flags timeout; counter; }
add element inet spritz_mig banned_v4 { 203.0.113.199 timeout 120s comment "legacy" }
EOF
  cat > /tmp/spritz-mig.toml <<EOF
[global]
nft_table = "spritz_mig"
[jails.dummy]
log_path = "/tmp/test-auth.log"
fail_regexes = ["^from <HOST>$"]
EOF
  timeout 1s spritz run -c /tmp/spritz-mig.toml >/dev/null 2>&1 || true
'
docker exec "${CONTAINER_NAME}" spritz status --table spritz_mig --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
ips = [b["ip"] for b in d.get("bans", [])]
assert "203.0.113.199" in ips, f"legacy ban lost during v1.0.x table migration: {d}"
print("    Verified seamless v1.0.x table migration (removed per-element counters, preserved active ban)")
' || fail "v1.0.x table migration check failed"
docker exec "${CONTAINER_NAME}" spritz teardown --table spritz_mig >/dev/null

# Verify --log-format json emits 100% valid NDJSON on stderr (zero leaked plain-text lines)
docker exec "${CONTAINER_NAME}" /bin/sh -c 'timeout 1s spritz run -c /tmp/spritz-e2e.toml --dry-run --log-format json 2>&1 || true' | python3 -c '
import json, sys
events = []
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    events.append(json.loads(line))
assert any(e.get("event") == "init" and e.get("table") == "spritz" for e in events), f"missing JSON init event: {events}"
assert any(e.get("event") == "tail_file" for e in events), f"missing JSON tail_file event: {events}"
print(f"    Verified --log-format json pure NDJSON daemon logging ({len(events)} JSON lines, 0 plain-text leaks)")
' || fail "JSON log format verification failed"

# Verify self-healing nftables recovery when table is externally removed while daemon is running
docker exec "${CONTAINER_NAME}" spritz teardown >/dev/null
docker exec "${CONTAINER_NAME}" /bin/sh -c '
  for p in 60001 60002 60003; do
    echo "Failed password for invalid user root from 198.51.100.99 port ${p} ssh2" >> /tmp/test-auth.log
  done
'
python3 -c "
import json, subprocess, time
recovered = False
last_status = None
for _ in range(25):
    raw = subprocess.check_output(['docker', 'exec', '${CONTAINER_NAME}', 'spritz', 'status', '--json'])
    d = json.loads(raw)
    last_status = d
    ips = [b['ip'] for b in d.get('bans', [])]
    if d.get('exists') and '198.51.100.99' in ips:
        recovered = True
        break
    time.sleep(0.2)
assert recovered, f'Daemon did not auto-recover missing nftables table: status={last_status}'
print('    Verified self-healing nftables recovery after external table teardown')
" || fail "Self-healing nftables recovery check failed"

# Verify invalid config on SIGHUP is rejected without killing the daemon
docker exec "${CONTAINER_NAME}" spritz ban 198.51.100.42 -t 60s -r pre-bad-sighup >/dev/null
docker exec "${CONTAINER_NAME}" /bin/sh -c 'echo "not = [valid toml" > /tmp/spritz-e2e.toml && kill -HUP 1'
python3 -c "
import subprocess, time
rejected = False
for _ in range(25):
    logs = subprocess.check_output(['docker', 'logs', '${CONTAINER_NAME}'], stderr=subprocess.STDOUT, text=True)
    if 'SIGHUP reload rejected' in logs:
        rejected = True
        break
    time.sleep(0.2)
assert rejected, 'daemon did not log SIGHUP reload rejection for invalid config'
" || fail "Daemon did not process invalid SIGHUP config"
docker exec "${CONTAINER_NAME}" /bin/sh -c 'kill -0 1' || fail "Daemon exited after invalid SIGHUP config!"
docker exec "${CONTAINER_NAME}" spritz status --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert any(b["ip"] == "198.51.100.42" for b in d.get("bans", [])), f"Daemon lost state after bad SIGHUP: {d}"
print("    Verified invalid SIGHUP config rejected while keeping daemon & bans alive")
' || fail "Invalid SIGHUP config check failed"

docker exec "${CONTAINER_NAME}" spritz teardown >/dev/null
docker exec "${CONTAINER_NAME}" spritz status --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d["exists"] is False, f"expected table removed after teardown, got: {d}"
' || fail "Teardown failed"

echo "==> [9/9] Verifying full config-option E2E matrix (custom nft_table/nft_bin, journald, ignore_regexes, ignore_defaults/self=false, ignore_interfaces, per-jail overrides, ban_time_decay, ignore_self_refresh, TOML log_format=json)..."
docker exec "${CONTAINER_NAME}" /bin/sh -c '
set -eu

cat > /tmp/nft-wrapper.sh << "SH"
#!/bin/sh
echo "nft $*" >> /tmp/nft-wrapper.calls
exec /usr/sbin/nft "$@"
SH
chmod 0755 /tmp/nft-wrapper.sh
rm -f /tmp/nft-wrapper.calls /tmp/fake-journalctl.args /tmp/cfg-daemon.log

cat > /tmp/fake-journalctl.sh << "SH"
#!/bin/sh
echo "$*" >> /tmp/fake-journalctl.args
case "$*" in
  *"--unit=mock-ssh.service"*)
    echo "Failed password for root from 198.51.100.64 port 41001 ssh2"
    ;;
  *"--unit=svc-a.service"*"--unit=svc-b.service"*"--identifier=mockd"*)
    echo "Failed password for root from 198.51.100.65 port 41002 ssh2"
    ;;
esac
exec sleep 30
SH
chmod 0755 /tmp/fake-journalctl.sh

touch /tmp/cfg-a.log /tmp/cfg-b.log /tmp/cfg-disabled.log /tmp/cfg-dropin.log /tmp/cfg-added.log
rm -rf /tmp/cfg-jails.d
mkdir -p /tmp/cfg-jails.d
cat > /tmp/cfg-jails.d/10-dropin.toml << "TOML"
[jails.jail-dropin]
enabled = true
log_path = "/tmp/cfg-dropin.log"
ban_time = "10s"
max_retries = 1
fail_regexes = ["^<HOST> DROPIN$"]
TOML

cat > /tmp/cfg-matrix.toml << "TOML"
[global]
nft_bin = "/tmp/nft-wrapper.sh"
journalctl_bin = "/tmp/fake-journalctl.sh"
nft_table = "spritz_cfgtest"
jails_dir = "/tmp/cfg-jails.d"
find_time = "30s"
ban_time = "4s"
ban_time_multiplier = 2.0
ban_time_max = "16s"
ban_time_decay = "3s"
max_retries = 2
max_tracked_ips = 128
max_line_bytes = 256
ignore_defaults = false
ignore_self = false
log_format = "json"
ignore_ips = []
ignore_interfaces = ["lo"]

[jails.jail-a]
enabled = true
log_path = "/tmp/cfg-a.log"
fail_regexes = ["^<HOST> FAIL"]
ignore_regexes = ["skip-me"]
ignore_ips = ["198.51.100.61/32"]

[jails.jail-b]
enabled = true
log_path = "/tmp/cfg-b.log"
ban_time = "7s"
ban_time_multiplier = 1.0
max_retries = 1
fail_regexes = ["^<HOST> FAIL$"]

[jails.jail-disabled]
enabled = false
log_path = "/tmp/cfg-disabled.log"
max_retries = 1
fail_regexes = ["^<HOST> FAIL$"]

[jails.jail-journal-str]
enabled = true
systemd_units = "mock-ssh.service"
ban_time = "10s"
max_retries = 1
fail_regexes = ["Failed password for .+ from <HOST> port \\d+ ssh2$"]

[jails.jail-journal-list]
enabled = true
systemd_units = ["svc-b.service", "svc-a.service"]
syslog_identifier = "mockd"
ban_time = "10s"
max_retries = 1
fail_regexes = ["Failed password for .+ from <HOST> port \\d+ ssh2$"]
TOML

# Add a non-loopback IP to lo so we can test live ignore_interfaces=["lo"] packet survival
# even when ignore_defaults=false and ignore_self=false (ignore_v4 is completely empty).
ip addr add 198.51.100.250/32 dev lo

spritz run -c /tmp/cfg-matrix.toml 2>/tmp/cfg-daemon.log &
CFG_PID=$!
trap "kill ${CFG_PID} 2>/dev/null || true; wait ${CFG_PID} 2>/dev/null || true; spritz teardown --table spritz_cfgtest >/dev/null 2>&1 || true; ip addr del 198.51.100.250/32 dev lo 2>/dev/null || true; ip addr del 198.51.100.251/32 dev lo 2>/dev/null || true" EXIT

# Wait for custom table initialization + journald mock bans
python3 - << "PY"
import json, subprocess, time

deadline = time.monotonic() + 8.0
status = None
while time.monotonic() < deadline:
    raw = subprocess.check_output(["spritz", "status", "--table", "spritz_cfgtest", "--json"])
    status = json.loads(raw)
    ips = {b["ip"] for b in status.get("bans", [])}
    if status.get("exists") and {"198.51.100.64", "198.51.100.65"}.issubset(ips):
        break
    time.sleep(0.1)

assert status and status["exists"], f"custom nft_table spritz_cfgtest not created: {status}"
assert status["ignore_v4"] == [], f"ignore_defaults=false & ignore_self=false should yield empty ignore_v4: {status}"
assert status["ignore_v6"] == [], f"ignore_defaults=false & ignore_self=false should yield empty ignore_v6: {status}"
ips = {b["ip"] for b in status["bans"]}
assert "198.51.100.64" in ips, f"journald single-string systemd_units did not ban 198.51.100.64: {status}"
assert "198.51.100.65" in ips, f"journald list systemd_units + syslog_identifier did not ban 198.51.100.65: {status}"
PY

# Verify custom nft_bin wrapper & fake journalctl CLI arguments
test -s /tmp/nft-wrapper.calls || { echo "nft_bin wrapper was never invoked" >&2; exit 1; }
grep -Fq -- "--unit=mock-ssh.service" /tmp/fake-journalctl.args || { echo "missing single-unit journalctl arg" >&2; exit 1; }
grep -Fq -- "--unit=svc-a.service --unit=svc-b.service --identifier=mockd" /tmp/fake-journalctl.args || { echo "missing sorted multi-unit + identifier journalctl args" >&2; exit 1; }

# Verify TOML log_format = "json" emitted valid NDJSON without --log-format CLI flag
python3 - << "PY"
import json
with open("/tmp/cfg-daemon.log") as f:
    events = [json.loads(line) for line in f if line.strip()]
assert any(e.get("event") == "init" and e.get("table") == "spritz_cfgtest" for e in events), events
assert any(e.get("event") == "ban" and e.get("ip") == "198.51.100.64" for e in events), events
PY

# Live proof of ignore_interfaces = ["lo"]: ban 198.51.100.250 using -c (inherits nft_table, nft_bin,
# and ignore_self=false so ignore_v4 is empty!) and confirm traffic on lo still survives via iifname return.
spritz ban 198.51.100.250 -c /tmp/cfg-matrix.toml -t 30s >/dev/null
python3 - << "PY"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.0)
s.bind(("198.51.100.250", 0))
s.connect(("198.51.100.250", 2222))
s.sendall(b"PING\n")
assert s.recv(64).strip() == b"HELLO_OK"
s.close()
PY

# Exercise ignore_regexes, per-jail ignore_ips, enabled=false, per-jail ban_time/max_retries/multiplier=1.0, and ban_time_decay
# Wait briefly so the file tailer has opened /tmp/cfg-*.log at EOF before appending
sleep 0.2
cat >> /tmp/cfg-a.log << "EOF"
198.51.100.60 FAIL skip-me
198.51.100.60 FAIL skip-me
198.51.100.61 FAIL real
198.51.100.61 FAIL real
198.51.100.62 FAIL real
198.51.100.62 FAIL real
EOF
echo "198.51.100.61 FAIL" >> /tmp/cfg-b.log
echo "198.51.100.63 FAIL" >> /tmp/cfg-disabled.log
echo "198.51.100.66 DROPIN" >> /tmp/cfg-dropin.log

python3 - << "PY"
import json, subprocess, time

deadline = time.monotonic() + 5.0
by_ip = {}
while time.monotonic() < deadline:
    raw = subprocess.check_output(["spritz", "status", "--table", "spritz_cfgtest", "--json"])
    d = json.loads(raw)
    by_ip = {b["ip"]: b for b in d.get("bans", [])}
    if {"198.51.100.62", "198.51.100.61", "198.51.100.66"}.issubset(by_ip):
        break
    time.sleep(0.1)

assert "198.51.100.60" not in by_ip, f"ignore_regexes failed to suppress 198.51.100.60: {by_ip}"
assert "198.51.100.63" not in by_ip, f"enabled=false jail banned 198.51.100.63: {by_ip}"
assert by_ip["198.51.100.61"]["comment"] == "jail-b", f"per-jail ignore_ips failed on jail-a: {by_ip}"
assert by_ip["198.51.100.61"]["timeout_secs"] == 7, f"per-jail ban_time=7s not applied: {by_ip}"
assert by_ip["198.51.100.62"]["comment"] == "jail-a", f"expected jail-a ban for 198.51.100.62: {by_ip}"
assert by_ip["198.51.100.62"]["timeout_secs"] == 4, f"expected strike-1 4s ban: {by_ip}"
assert by_ip["198.51.100.66"]["comment"] == "jail-dropin", f"jails_dir drop-in did not ban 198.51.100.66: {by_ip}"
PY

# Wait past ban_time_decay=3s (also > 2s dedup cooldown):
# - 198.51.100.62 in jail-a must decay back to strike 1 (4s, NOT 8s!)
# - 198.51.100.61 in jail-b (ban_time_multiplier = 1.0) must stay at 7s
sleep 3.3
printf "198.51.100.62 FAIL real\n198.51.100.62 FAIL real\n" >> /tmp/cfg-a.log
echo "198.51.100.61 FAIL" >> /tmp/cfg-b.log

python3 - << "PY"
import json, subprocess, time

deadline = time.monotonic() + 5.0
ok = False
last = None
while time.monotonic() < deadline:
    raw = subprocess.check_output(["spritz", "status", "--table", "spritz_cfgtest", "--json"])
    d = json.loads(raw)
    by_ip = {b["ip"]: b for b in d.get("bans", [])}
    last = by_ip
    b62 = by_ip.get("198.51.100.62")
    b61 = by_ip.get("198.51.100.61")
    if b62 and b62["timeout_secs"] == 4 and (b62.get("expires_secs") or 0) >= 2 and b61 and b61["timeout_secs"] == 7:
        ok = True
        break
    time.sleep(0.1)
assert ok, f"ban_time_decay or per-jail multiplier=1.0 failed: {last}"
PY

# Verify SIGHUP rejects nft_table change cleanly while keeping daemon alive
sed -i "s/nft_table = \"spritz_cfgtest\"/nft_table = \"spritz_other\"/" /tmp/cfg-matrix.toml
kill -HUP "${CFG_PID}"
python3 - << "PY"
import json, time
deadline = time.monotonic() + 5.0
found = False
while time.monotonic() < deadline:
    with open("/tmp/cfg-daemon.log") as f:
        events = [json.loads(line) for line in f if line.strip()]
    if any(e.get("event") == "reload_error" and "nft_table" in e.get("error", "") for e in events):
        found = True
        break
    time.sleep(0.1)
assert found, "SIGHUP did not log reload_error for nft_table change"
PY
kill -0 "${CFG_PID}"

# Restore nft_table, enable ignore_self + ignore_self_refresh="1s", add a new jails_dir drop-in, reload,
# then verify the new drop-in bans live AND ignore_self_refresh auto-discovers a new local IP!
sed -i "s/nft_table = \"spritz_other\"/nft_table = \"spritz_cfgtest\"/" /tmp/cfg-matrix.toml
sed -i "s/ignore_self = false/ignore_self = true\nignore_self_refresh = \"1s\"/" /tmp/cfg-matrix.toml
cat > /tmp/cfg-jails.d/20-added.toml << "TOML"
[jails.jail-added]
log_path = "/tmp/cfg-added.log"
ban_time = "10s"
max_retries = 1
fail_regexes = ["^<HOST> ADDED$"]
TOML
kill -HUP "${CFG_PID}"
python3 - << "PY"
import json, subprocess, time
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    raw = subprocess.check_output(["spritz", "status", "--table", "spritz_cfgtest", "--json"])
    d = json.loads(raw)
    with open("/tmp/cfg-daemon.log") as f:
        events = [json.loads(line) for line in f if line.strip()]
    if (
        ("198.51.100.250" in d.get("ignore_v4", []) or "198.51.100.250/32" in d.get("ignore_v4", []))
        and any(e.get("event") == "tail_file" and e.get("path") == "/tmp/cfg-added.log" for e in events)
    ):
        break
    time.sleep(0.1)
else:
    raise AssertionError("SIGHUP did not enable ignore_self and load new jails_dir drop-in")
PY

echo "198.51.100.67 ADDED" >> /tmp/cfg-added.log
python3 - << "PY"
import json, subprocess, time
deadline = time.monotonic() + 5.0
by_ip = {}
while time.monotonic() < deadline:
    raw = subprocess.check_output(["spritz", "status", "--table", "spritz_cfgtest", "--json"])
    by_ip = {b["ip"]: b for b in json.loads(raw).get("bans", [])}
    if "198.51.100.67" in by_ip:
        break
    time.sleep(0.1)
assert by_ip.get("198.51.100.67", {}).get("comment") == "jail-added", f"SIGHUP drop-in did not ban 198.51.100.67: {by_ip}"
PY

ip addr add 198.51.100.251/32 dev lo
python3 - << "PY"
import ipaddress, json, subprocess, time
target = ipaddress.ip_address("198.51.100.251")
deadline = time.monotonic() + 5.0
last = None
while time.monotonic() < deadline:
    raw = subprocess.check_output(["spritz", "status", "--table", "spritz_cfgtest", "--json"])
    last = json.loads(raw)
    ig = last.get("ignore_v4", [])
    if any(target in ipaddress.ip_network(entry, strict=False) for entry in ig):
        break
    time.sleep(0.1)
else:
    raise AssertionError(f"ignore_self_refresh=1s did not auto-discover 198.51.100.251: {last}")
PY

echo "    Verified full config-option E2E matrix (custom nft_table/nft_bin, jails_dir drop-ins + SIGHUP, journald selectors, ignore_regexes, ignore_defaults/self=false, live ignore_interfaces, per-jail overrides, ban_time_decay, SIGHUP nft_table guard, ignore_self_refresh, TOML log_format=json)"
' || fail "Full config-option E2E matrix failed"

echo "==> [10/10] Verifying live [feeds] packet drops, zero-cap spritz-cloud run, Ed25519 + /0 guardrails, nft flush self-healing, max_age expiry, and spritz init/jail CLI..."
docker run -d --name "${FEED_CONTAINER}" --cap-add=NET_ADMIN --entrypoint /bin/bash "${E2E_IMAGE}" -euo pipefail -c '
  mkdir -p /tmp/feed-e2e/jails.d /tmp/feed-e2e/srv /var/lib/spritz/feeds /etc/spritz

  # 1. Verify `spritz init` and `spritz jail` CLI inside container
  spritz init -c /tmp/feed-e2e/init.toml --jails-dir /tmp/feed-e2e/jails.d >/dev/null
  spritz jail enable nginx-botsearch -c /tmp/feed-e2e/init.toml --force >/dev/null
  test -f /tmp/feed-e2e/jails.d/nginx-botsearch.toml
  spritz jail disable nginx-botsearch -c /tmp/feed-e2e/init.toml >/dev/null
  test ! -f /tmp/feed-e2e/jails.d/nginx-botsearch.toml

  # 2. Provision dedicated unprivileged `spritz-cloud` user & group `spritz`
  groupadd --system spritz
  useradd --system --gid spritz --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin spritz-cloud
  chown spritz-cloud:spritz /var/lib/spritz/feeds
  chmod 0750 /var/lib/spritz/feeds

  # 3. Install pure-Python RFC 8032 Ed25519 signer helper so E2E tests real dynamic signatures
  cat > /tmp/feed-e2e/sign_feed.py << "PY"
import hashlib, sys, time
q = 2**255 - 19
l = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, q - 2, q) % q
I = pow(2, (q - 1) // 4, q)
def xrecover(y):
    xx = (y * y - 1) * pow(d * y * y + 1, q - 2, q) % q
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0: x = (x * I) % q
    return q - x if x % 2 != 0 else x
By = 4 * pow(5, q - 2, q) % q
B = (xrecover(By) % q, By % q, 1, (xrecover(By) * By) % q)
def add(P, Q):
    x1, y1, z1, t1 = P; x2, y2, z2, t2 = Q
    A, B_, C, D = (y1-x1)*(y2-x2)%q, (y1+x1)*(y2+x2)%q, 2*t1*t2*d%q, 2*z1*z2%q
    E, F, G, H = (B_-A)%q, (D-C)%q, (D+C)%q, (B_+A)%q
    return (E*F%q, G*H%q, F*G%q, E*H%q)
def mul(P, e):
    Q = (0, 1, 1, 0)
    while e > 0:
        if e & 1: Q = add(Q, P)
        P = add(P, P); e >>= 1
    return Q
def enc(P):
    x, y, z, _ = P; zi = pow(z, q - 2, q)
    return ((y*zi%q) | (((x*zi%q) & 1) << 255)).to_bytes(32, "little")
SEED = bytes.fromhex("11" * 32)
def sign_bytes(data: bytes, feed_id: str, serial: int, expires_at: int):
    h = hashlib.sha512(SEED).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pk = enc(mul(B, a))
    msg = f"spritz-feed-v1\nfeed:{feed_id}\nserial:{serial}\nexpires_at:{expires_at}\n".encode() + data
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % l
    R = enc(mul(B, r))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % l
    sig = R + ((r + k * a) % l).to_bytes(32, "little")
    return pk.hex(), f"# spritz-feed-sig v1\nfeed: {feed_id}\nserial: {serial}\nexpires_at: {expires_at}\nsig: {sig.hex()}\n"
if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "pubkey":
        pk, _ = sign_bytes(b"", "init", 0, 0)
        print(pk)
    elif mode == "write":
        path, feed_id, serial, expires_offset = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
        body = sys.stdin.buffer.read()
        exp = int(time.time()) + expires_offset
        _, sig_text = sign_bytes(body, feed_id, serial, exp)
        with open(path + ".sig", "w") as f: f.write(sig_text)
        with open(path, "wb") as f: f.write(body)
PY

  PUBKEY="$(python3 /tmp/feed-e2e/sign_feed.py pubkey)"
  SELF_IP="$(ip -4 -o addr show eth0 | awk "{print \$4}" | cut -d/ -f1 | head -n1)"
  GW_IP="$(ip route show default | awk "{print \$3; exit}")"

  # Generate ephemeral CA + TLS server certificate for HTTPS feed mirror on SELF_IP:18443
  # (Using non-loopback SELF_IP exercises production SafeResolver with zero loopback bypass!)
  mkdir -p /tmp/feed-e2e/tls
  cat > /tmp/feed-e2e/tls/ca.cnf << "EOF"
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EOF
  cat > /tmp/feed-e2e/tls/srv.cnf << EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:${SELF_IP}
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out /tmp/feed-e2e/tls/ca.key 2>/dev/null
  openssl req -new -key /tmp/feed-e2e/tls/ca.key -subj "/CN=spritz-e2e-ca" -out /tmp/feed-e2e/tls/ca.csr 2>/dev/null
  openssl x509 -req -in /tmp/feed-e2e/tls/ca.csr -signkey /tmp/feed-e2e/tls/ca.key -days 2 \
    -extfile /tmp/feed-e2e/tls/ca.cnf -out /tmp/feed-e2e/tls/ca.pem 2>/dev/null
  openssl ecparam -name prime256v1 -genkey -noout -out /tmp/feed-e2e/tls/srv.key 2>/dev/null
  openssl req -new -key /tmp/feed-e2e/tls/srv.key -subj "/CN=${SELF_IP}" -out /tmp/feed-e2e/tls/srv.csr 2>/dev/null
  openssl x509 -req -in /tmp/feed-e2e/tls/srv.csr -CA /tmp/feed-e2e/tls/ca.pem -CAkey /tmp/feed-e2e/tls/ca.key \
    -CAcreateserial -days 2 -extfile /tmp/feed-e2e/tls/srv.cnf -out /tmp/feed-e2e/tls/srv.pem 2>/dev/null
  chmod 0644 /tmp/feed-e2e/tls/ca.pem

  # Initial signed feed (serial=10) blocks host gateway GW_IP, lists SELF_IP (must be overridden by @ignore_v4!),
  # adds IPv6 CIDR, and includes loopback 127.0.0.1 (must be stripped).
  printf "; Signed live test feed\n%s/32 ; host gateway\n%s/32 ; self IP must survive\n2001:db8:feed::/48\n127.0.0.1 ; stripped\n" \
    "${GW_IP}" "${SELF_IP}" \
    | python3 /tmp/feed-e2e/sign_feed.py write /tmp/feed-e2e/srv/signed-drop.list signed-drop 10 3600

  # Initial allowlist feed protecting 198.51.100.55/32
  printf "# Trusted edge allowlist\n198.51.100.55/32\n" > /var/lib/spritz/feeds/trusted-edge.list
  chown spritz-cloud:spritz /var/lib/spritz/feeds/trusted-edge.list
  chmod 0640 /var/lib/spritz/feeds/trusted-edge.list

  # Start real HTTPS feed + webhook receiver server on SELF_IP:18443 + TCP 8088 / UDP 5354 responders
  python3 -u -c "
import functools, gzip, http.server, json, ssl
class FeedAndWebhookHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        expected = \"Bearer \" + open(\"/etc/spritz/feed.tok\").read().strip()
        if self.headers.get(\"Authorization\", \"\") != expected:
            self.send_response(401)
            self.end_headers()
            return
        super().do_GET()
    def do_POST(self):
        length = int(self.headers.get(\"Content-Length\", \"0\"))
        raw_bytes = self.rfile.read(length)
        enc = self.headers.get(\"Content-Encoding\", \"\")
        if enc == \"gzip\":
            raw_bytes = gzip.decompress(raw_bytes)
        raw = raw_bytes.decode(\"utf-8\", errors=\"replace\")
        ct = self.headers.get(\"Content-Type\", \"\")
        rec = {
            \"path\": self.path,
            \"auth\": self.headers.get(\"Authorization\", \"\"),
            \"content_type\": ct,
            \"content_encoding\": enc,
            \"idempotency_key\": self.headers.get(\"Idempotency-Key\", \"\"),
            \"title\": self.headers.get(\"Title\", \"\"),
            \"priority\": self.headers.get(\"Priority\", \"\"),
            \"tags\": self.headers.get(\"Tags\", \"\"),
            \"body\": json.loads(raw) if (raw and \"application/json\" in ct) else {},
            \"text\": raw if \"text/plain\" in ct else \"\",
        }
        with open(\"/tmp/feed-e2e/webhooks.jsonl\", \"a\") as f:
            f.write(json.dumps(rec) + \"\\n\")
        self.send_response(200)
        self.send_header(\"Content-Type\", \"application/json\")
        self.end_headers()
        self.wfile.write(b\"{\\\"ok\\\":true}\")
handler = functools.partial(FeedAndWebhookHandler, directory=\"/tmp/feed-e2e/srv\")
httpd = http.server.ThreadingHTTPServer((\"${SELF_IP}\", 18443), handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(\"/tmp/feed-e2e/tls/srv.pem\", \"/tmp/feed-e2e/tls/srv.key\")
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
" >/tmp/feed-e2e/https.log 2>&1 &
  python3 -u -c "
import socket, threading
def serve_tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((\"0.0.0.0\", 8088)); s.listen(32)
    while True:
        c, _ = s.accept()
        try:
            if c.recv(64): c.sendall(b\"HTTP_FEED_OK\\n\")
        except OSError: pass
        finally: c.close()
def serve_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"0.0.0.0\", 5354))
    while True:
        _, a = s.recvfrom(64); s.sendto(b\"UDP_FEED_OK\\n\", a)
threading.Thread(target=serve_tcp, daemon=True).start()
threading.Thread(target=serve_udp, daemon=True).start()
threading.Event().wait()
" >/tmp/feed-e2e/responders.log 2>&1 &

  mkdir -p /run/spritz
  chown spritz-cloud:spritz /run/spritz
  chmod 0750 /run/spritz

  echo "e2e-feed-token" > /etc/spritz/feed.tok
  echo "e2e-upstream-token" > /etc/spritz/upstream.tok
  chown spritz-cloud:spritz /etc/spritz/feed.tok /etc/spritz/upstream.tok
  chmod 0600 /etc/spritz/feed.tok /etc/spritz/upstream.tok

  cat > /etc/spritz/cloud.toml << EOF
[global]
output_dir = "/var/lib/spritz/feeds"
request_timeout = "5s"
ca_cert = "/tmp/feed-e2e/tls/ca.pem"
signal_socket = "/run/spritz/signals.sock"
state_path = "/run/spritz/cloud-status.json"
metrics_path = "/run/spritz/spritz-cloud.prom"

[feeds.signed-drop]
url = "https://${SELF_IP}:18443/signed-drop.list"
signature_url = "https://${SELF_IP}:18443/signed-drop.list.sig"
public_key = "${PUBKEY}"
bearer_token_file = "/etc/spritz/feed.tok"
interval = "10m"

[webhooks.ops-slack]
url = "https://${SELF_IP}:18443/webhook"
format = "slack"
events = ["ban"]
jails = ["dummy"]
min_strike = 1
max_per_minute = 30
bearer_token = "e2e-webhook-token"

[webhooks.ops-ntfy]
enabled = false
url = "https://${SELF_IP}:18443/ntfy"
format = "ntfy"
bearer_token_file = "/etc/spritz/feed.tok"

[upstream]
enabled = true
url = "https://${SELF_IP}:18443/upstream"
node_id = "e2e-edge-01"
bearer_token_file = "/etc/spritz/upstream.tok"
compress = "gzip"
events = ["ban", "status"]
flush_interval = "1s"
max_batch_size = 10
EOF
  chown spritz-cloud:root /etc/spritz/cloud.toml
  chmod 0600 /etc/spritz/cloud.toml

  touch /tmp/feed-e2e/auth.log
  cat > /tmp/feed-e2e/spritz.toml << EOF
[global]
nft_table = "spritz_feeds"
find_time = "60s"
ban_time = "30s"
max_retries = 1
ignore_defaults = true
ignore_self = true
signal_socket = "/run/spritz/signals.sock"

[jails.dummy]
log_path = "/tmp/feed-e2e/auth.log"
fail_regexes = ["^FAIL <HOST>$"]

[feeds.signed-drop]
path = "/var/lib/spritz/feeds/signed-drop.list"
public_key = "${PUBKEY}"
max_age = "1h"

[feeds.trusted-edge]
mode = "allow"
path = "/var/lib/spritz/feeds/trusted-edge.list"
max_age = "1h"
EOF

  sleep 0.3
  # Start `spritz-cloud run` with ZERO capabilities as unprivileged `spritz-cloud`!
  setpriv --reuid=spritz-cloud --regid=spritz --init-groups --inh-caps=-all --bounding-set=-all \
    /usr/local/bin/spritz-cloud run -c /etc/spritz/cloud.toml >/tmp/feed-e2e/cloud.log 2>&1 &
  echo $! > /tmp/feed-e2e/cloud.pid
  sleep 0.3

  # Start `spritz run`
  /usr/local/bin/spritz run -c /tmp/feed-e2e/spritz.toml >/tmp/feed-e2e/spritz.log 2>&1 &
  echo $! > /tmp/feed-e2e/spritz.pid

  wait
' >/dev/null || fail "Failed to start live feed E2E container"

FEED_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${FEED_CONTAINER}")"

python3 - "${FEED_CONTAINER}" "${FEED_IP}" << 'PY'
import json, socket, subprocess, sys, time

cname, cip = sys.argv[1:3]

def dexec(*cmd, input_data=None):
    return subprocess.run(
        ["docker", "exec", "-i", cname, *cmd],
        input=input_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

def get_status():
    r = dexec("spritz", "status", "--table", "spritz_feeds", "--json")
    assert r.returncode == 0, f"spritz status failed: {r.stderr}"
    return json.loads(r.stdout)

# 1. Verify `spritz-cloud run` has ZERO effective capabilities and synced initial signed feed
deadline = time.monotonic() + 10.0
st = None
while time.monotonic() < deadline:
    st = get_status()
    if st.get("exists") and st.get("feed_v4_count", 0) >= 2 and st.get("feed_v6_count") == 1:
        break
    time.sleep(0.15)
else:
    cloud_log = dexec("cat", "/tmp/feed-e2e/cloud.log").stdout
    spritz_log = dexec("cat", "/tmp/feed-e2e/spritz.log").stdout
    raise AssertionError(f"signed feed did not load via zero-cap spritz-cloud run: {st}\ncloud={cloud_log}\nspritz={spritz_log}")

cap_check = dexec("bash", "-c", 'grep -E "^CapEff:" /proc/$(cat /tmp/feed-e2e/cloud.pid)/status')
assert "0000000000000000" in cap_check.stdout, f"spritz-cloud must have zero capabilities, got: {cap_check.stdout}"

# 2. Prove REAL host-to-container TCP 8088 & UDP 5354 packets are dropped by @feed_v4
def probe_tcp():
    try:
        s = socket.create_connection((cip, 8088), timeout=0.8)
        s.sendall(b"HI\n")
        resp = s.recv(64)
        s.close()
        return resp.strip() == b"HTTP_FEED_OK"
    except OSError:
        return False

def probe_udp():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(0.8)
    try:
        u.sendto(b"HI", (cip, 5354))
        resp, _ = u.recvfrom(64)
        return resp.strip() == b"UDP_FEED_OK"
    except OSError:
        return False
    finally:
        u.close()

assert not probe_tcp(), "host TCP 8088 MUST be dropped by @feed_v4"
assert not probe_udp(), "host UDP 5354 MUST be dropped by @feed_v4"

st = get_status()
assert st["feed_dropped_packets_v4"] > 0 and st["feed_dropped_bytes_v4"] > 0, f"expected feed drop counters > 0: {st}"
assert st["total_dropped_packets_v4"] == 0, f"expected reactive ban counter == 0 (drop came from feed_v4): {st}"
prom = dexec("spritz", "status", "--table", "spritz_feeds", "--prometheus").stdout
assert 'spritz_feed_entries{table="spritz_feeds",family="ipv4"}' in prom
assert 'spritz_feed_dropped_packets_total{table="spritz_feeds",family="ipv4"}' in prom

# 3. Prove self-IP traffic SURVIVES even though cip was explicitly in the signed feed (@ignore_v4 return wins)
self_ok = dexec("python3", "-c", f"""
import socket
s = socket.create_connection(("{cip}", 8088), timeout=1.5)
s.sendall(b"SELF\\n")
assert s.recv(64).strip() == b"HTTP_FEED_OK"
s.close()
""")
assert self_ok.returncode == 0, f"self-IP traffic was blocked by feed despite @ignore_v4: {self_ok.stderr}"

# 4. Serve a validly-signed poisoned `0.0.0.0/0` feed (serial=11) and send SIGHUP to `spritz-cloud run`
#    -> spritz-cloud MUST reject it and preserve the healthy on-disk feed (and serial watermark 10)
r = dexec("python3", "/tmp/feed-e2e/sign_feed.py", "write", "/tmp/feed-e2e/srv/signed-drop.list", "signed-drop", "11", "3600", input_data="0.0.0.0/0\n")
assert r.returncode == 0, r.stderr
dexec("bash", "-c", 'kill -HUP $(cat /tmp/feed-e2e/cloud.pid)')
time.sleep(0.8)
assert not probe_tcp(), "poisoned /0 update must NOT wipe previously active healthy feed"
nft_feed = dexec("nft", "list", "set", "inet", "spritz_feeds", "feed_v4").stdout
assert "0.0.0.0/0" not in nft_feed

# 4b. Cross-feed substitution (valid signature for feed='other-feed', serial=12) MUST be rejected
r = dexec("python3", "/tmp/feed-e2e/sign_feed.py", "write", "/tmp/feed-e2e/srv/signed-drop.list", "other-feed", "12", "3600", input_data="198.51.100.0/24\n")
assert r.returncode == 0, r.stderr
dexec("bash", "-c", 'kill -HUP $(cat /tmp/feed-e2e/cloud.pid)')
time.sleep(0.8)
cloud_log = dexec("cat", "/tmp/feed-e2e/cloud.log").stdout
assert "feed_id mismatch" in cloud_log, f"expected cross-feed rejection in cloud.log: {cloud_log}"
assert not probe_tcp(), "cross-feed substitution must NOT replace active feed"

# 4c. Rollback replay (valid unexpired signature with serial=9 < 10) MUST be rejected across SIGHUP
r = dexec("python3", "/tmp/feed-e2e/sign_feed.py", "write", "/tmp/feed-e2e/srv/signed-drop.list", "signed-drop", "9", "3600", input_data="198.51.100.0/24\n")
assert r.returncode == 0, r.stderr
dexec("bash", "-c", 'kill -HUP $(cat /tmp/feed-e2e/cloud.pid)')
time.sleep(0.8)
cloud_log = dexec("cat", "/tmp/feed-e2e/cloud.log").stdout
assert "rollback detected" in cloud_log, f"expected rollback rejection in cloud.log: {cloud_log}"
assert not probe_tcp(), "rollback replay must NOT replace active feed"

# 5. Simulate compromised spritz-cloud tampering /var/lib/spritz/feeds/signed-drop.list directly
#    -> spritz core Ed25519 verifier MUST reject the forged CIDR (198.18.99.99)
dexec("bash", "-c", 'echo "198.18.99.99/32" >> /var/lib/spritz/feeds/signed-drop.list')
time.sleep(0.6)
nft_feed = dexec("nft", "list", "set", "inet", "spritz_feeds", "feed_v4").stdout
assert "198.18.99.99" not in nft_feed, f"spritz loaded unsigned tampered feed entry: {nft_feed}"
spritz_log = dexec("cat", "/tmp/feed-e2e/spritz.log").stdout
assert "feed signature verification failed" in spritz_log, f"expected signature rejection log: {spritz_log}"

# 6. External `nft flush ruleset` self-healing MUST restore BOTH table AND feed_v4/feed_v6
assert dexec("nft", "flush", "ruleset").returncode == 0
dexec("bash", "-c", 'echo "FAIL 198.51.100.77" >> /tmp/feed-e2e/auth.log')
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    st = get_status()
    if st.get("exists") and st.get("feed_v4_count", 0) >= 2 and st.get("feed_v6_count") == 1:
        break
    time.sleep(0.15)
else:
    raise AssertionError(f"nft flush ruleset did not restore feed_v4/feed_v6: {st}")

# 6b. Verify live `mode = "allow"` feed:
#     (a) protects 198.51.100.55 in ignore_v4 AND prevents reactive jail bans even with max_retries=1
#     (b) dynamically adding GW_IP to trusted-edge.list immediately overrides @feed_v4 drop (TCP recovers),
#         and reverting trusted-edge.list re-blocks GW_IP!
st = get_status()
assert any(x in ("198.51.100.55", "198.51.100.55/32") for x in st.get("ignore_v4", [])), f"allowlist feed missing from ignore_v4: {st}"
dexec("bash", "-c", 'echo "FAIL 198.51.100.55" >> /tmp/feed-e2e/auth.log')
time.sleep(0.4)
st = get_status()
assert "198.51.100.55" not in [b["ip"] for b in st.get("bans", [])], f"allowlist feed IP was reactively banned: {st}"

gw_ip = dexec("sh", "-c", "ip route show default | awk '{print $3; exit}'").stdout.strip()
dexec("bash", "-c", f'printf "198.51.100.55/32\\n{gw_ip}/32\\n" > /var/lib/spritz/feeds/trusted-edge.list.tmp && mv /var/lib/spritz/feeds/trusted-edge.list.tmp /var/lib/spritz/feeds/trusted-edge.list')
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    if probe_tcp():
        break
    time.sleep(0.15)
else:
    raise AssertionError("allowlist feed adding GW_IP did not override @feed_v4 drop in time")

dexec("bash", "-c", 'printf "198.51.100.55/32\\n" > /var/lib/spritz/feeds/trusted-edge.list.tmp && mv /var/lib/spritz/feeds/trusted-edge.list.tmp /var/lib/spritz/feeds/trusted-edge.list')
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    if not probe_tcp():
        break
    time.sleep(0.15)
else:
    raise AssertionError("removing GW_IP from allowlist feed did not restore @feed_v4 drop in time")

# 7. Publish a new valid signed feed (serial=20) removing host gateway IP and send SIGHUP to `spritz-cloud run`
#    -> host TCP 8088 & UDP 5354 connectivity MUST recover automatically!
r = dexec(
    "python3", "/tmp/feed-e2e/sign_feed.py", "write", "/tmp/feed-e2e/srv/signed-drop.list", "signed-drop", "20", "3600",
    input_data="198.51.100.0/24\n203.0.113.0/24\n2001:db8:feed::/48\n"
)
assert r.returncode == 0, r.stderr
dexec("bash", "-c", 'kill -HUP $(cat /tmp/feed-e2e/cloud.pid)')
deadline = time.monotonic() + 6.0
while time.monotonic() < deadline:
    if probe_tcp() and probe_udp():
        break
    time.sleep(0.15)
else:
    raise AssertionError("host connectivity did not recover after SIGHUP feed update removing host IP")

st = get_status()
assert st["feed_v4_count"] == 2 and st["feed_v6_count"] == 1, f"expected updated feed counts (2, 1): {st}"

# 7b. Simulate compromised spritz-cloud replaying an older valid serial (serial=15 < 20) directly to disk
#     -> spritz core MUST reject the rollback and keep host connectivity open!
gw_ip = dexec("sh", "-c", "ip route show default | awk '{print $3; exit}'").stdout.strip()
r = dexec(
    "python3", "/tmp/feed-e2e/sign_feed.py", "write", "/var/lib/spritz/feeds/signed-drop.list", "signed-drop", "15", "3600",
    input_data=f"{gw_ip}/32\n"
)
assert r.returncode == 0, r.stderr
time.sleep(0.6)
assert probe_tcp(), "spritz core accepted rollback serial=15 < 20!"
spritz_log = dexec("cat", "/tmp/feed-e2e/spritz.log").stdout
assert "rollback detected" in spritz_log, f"expected core rollback rejection log: {spritz_log}"

# 8. Backdate feed file mtime past max_age (1h) and SIGHUP spritz -> MUST fail open (0 feed entries)
assert dexec("touch", "-d", "2 hours ago", "/var/lib/spritz/feeds/signed-drop.list").returncode == 0
dexec("bash", "-c", 'kill -HUP $(cat /tmp/feed-e2e/spritz.pid)')
deadline = time.monotonic() + 5.0
while time.monotonic() < deadline:
    st = get_status()
    if st["feed_v4_count"] == 0 and st["feed_v6_count"] == 0:
        break
    time.sleep(0.15)
else:
    raise AssertionError(f"stale feed past max_age did not fail open: {st}")

# 9. Verify live AF_UNIX SOCK_DGRAM IPC ban & status snapshot delivery AND live HTTPS webhook POST
sock_mode = dexec("stat", "-c", "%a", "/run/spritz/signals.sock").stdout.strip()
assert sock_mode == "620", f"expected signal_socket mode 620, got {sock_mode}"
cloud_log = dexec("cat", "/tmp/feed-e2e/cloud.log").stdout
assert "IPC BAN jail=dummy target=198.51.100.77" in cloud_log, f"missing IPC BAN in cloud.log: {cloud_log}"
assert "IPC STATUS table=spritz_feeds" in cloud_log, f"missing IPC STATUS in cloud.log: {cloud_log}"

deadline = time.monotonic() + 5.0
webhook_records = []
while time.monotonic() < deadline:
    r = dexec("cat", "/tmp/feed-e2e/webhooks.jsonl")
    if r.returncode == 0 and r.stdout.strip():
        webhook_records = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
        if any("198.51.100.77" in rec.get("body", {}).get("text", "") for rec in webhook_records):
            break
    time.sleep(0.15)
else:
    raise AssertionError(f"expected live HTTPS Slack webhook for 198.51.100.77, got records={webhook_records} cloud_log={cloud_log}")
matched_wh = [rec for rec in webhook_records if "198.51.100.77" in rec.get("body", {}).get("text", "")][0]
assert matched_wh["path"] == "/webhook", f"unexpected webhook path: {matched_wh}"
assert matched_wh["auth"] == "Bearer e2e-webhook-token", f"missing bearer auth on webhook: {matched_wh}"
assert "dummy" in matched_wh["body"]["text"], f"missing jail name in Slack webhook text: {matched_wh}"

# 9b. Verify batched HTTPS [upstream] signal upload AND spritz-cloud observability (status + Prometheus textfile)
deadline = time.monotonic() + 6.0
upstream_records = []
while time.monotonic() < deadline:
    r = dexec("cat", "/tmp/feed-e2e/webhooks.jsonl")
    if r.returncode == 0 and r.stdout.strip():
        all_recs = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
        upstream_records = [rec for rec in all_recs if rec.get("path") == "/upstream"]
        if any(
            any(ev.get("type") == "ban" and ev.get("target") == "198.51.100.77" for ev in rec.get("body", {}).get("events", []))
            for rec in upstream_records
        ):
            break
    time.sleep(0.15)
else:
    raise AssertionError(f"expected live HTTPS upstream batch with 198.51.100.77, got upstream={upstream_records} cloud_log={cloud_log}")
matched_up = [
    rec for rec in upstream_records
    if any(ev.get("type") == "ban" and ev.get("target") == "198.51.100.77" for ev in rec.get("body", {}).get("events", []))
][0]
assert matched_up["auth"] == "Bearer e2e-upstream-token", f"missing bearer auth on upstream: {matched_up}"
assert matched_up["content_encoding"] == "gzip", f"expected gzip content_encoding on upstream: {matched_up}"
assert len(matched_up.get("idempotency_key", "")) == 32, f"missing 32-hex Idempotency-Key: {matched_up}"
assert matched_up["body"].get("v") == 1, f"unexpected upstream batch version: {matched_up}"
assert matched_up["body"].get("node_id") == "e2e-edge-01", f"unexpected upstream node_id: {matched_up}"

# 9c. Verify `spritz-cloud test-webhook` with disabled ntfy webhook + bearer_token_file, and SIGHUP token rotation
rtw = dexec(
    "setpriv", "--reuid=spritz-cloud", "--regid=spritz", "--init-groups", "--inh-caps=-all", "--bounding-set=-all",
    "/usr/local/bin/spritz-cloud", "test-webhook", "-c", "/etc/spritz/cloud.toml", "ops-ntfy",
)
assert rtw.returncode == 0 and "format=ntfy" in rtw.stdout, f"test-webhook failed: {rtw.stdout} {rtw.stderr}"
all_recs = [json.loads(line) for line in dexec("cat", "/tmp/feed-e2e/webhooks.jsonl").stdout.splitlines() if line.strip()]
ntfy_recs = [rec for rec in all_recs if rec.get("path") == "/ntfy"]
assert len(ntfy_recs) == 1, f"expected 1 ntfy test webhook, got: {ntfy_recs}"
assert ntfy_recs[0]["auth"] == "Bearer e2e-feed-token", ntfy_recs[0]
assert ntfy_recs[0]["title"] == "spritz ban: 198.51.100.1", ntfy_recs[0]
assert ntfy_recs[0]["priority"] == "default", ntfy_recs[0]
assert ntfy_recs[0]["tags"] == "shield,rotating_light", ntfy_recs[0]
assert "198.51.100.1" in ntfy_recs[0]["text"], ntfy_recs[0]

# Rotate /etc/spritz/feed.tok, publish serial=21, and SIGHUP spritz-cloud to verify secret-file reload
assert dexec("bash", "-c", 'printf "e2e-feed-token-rotated\\n" > /etc/spritz/feed.tok && chown spritz-cloud:spritz /etc/spritz/feed.tok && chmod 0600 /etc/spritz/feed.tok').returncode == 0
r21 = dexec(
    "python3", "/tmp/feed-e2e/sign_feed.py", "write", "/tmp/feed-e2e/srv/signed-drop.list", "signed-drop", "21", "3600",
    input_data="198.51.100.0/24\n"
)
assert r21.returncode == 0, r21.stderr
dexec("bash", "-c", 'kill -HUP $(cat /tmp/feed-e2e/cloud.pid)')
deadline = time.monotonic() + 6.0
while time.monotonic() < deadline:
    r = dexec("/usr/local/bin/spritz-cloud", "status", "-c", "/etc/spritz/cloud.toml", "--json")
    if r.returncode == 0 and r.stdout.strip():
        st21 = json.loads(r.stdout)
        if st21.get("feeds", {}).get("signed-drop", {}).get("signature_serial") == 21:
            break
    time.sleep(0.2)
else:
    raise AssertionError(f"SIGHUP rotated bearer_token_file did not sync serial=21: {dexec('cat', '/tmp/feed-e2e/cloud.log').stdout}")

# Wait for periodic telemetry flush (every 2s) and verify `spritz-cloud status` + Prometheus textfile
deadline = time.monotonic() + 5.0
cloud_st = None
while time.monotonic() < deadline:
    r = dexec("/usr/local/bin/spritz-cloud", "status", "-c", "/etc/spritz/cloud.toml", "--json")
    if r.returncode == 0 and r.stdout.strip():
        cloud_st = json.loads(r.stdout)
        if (
            cloud_st.get("ipc", {}).get("ban_events_total", 0) >= 1
            and cloud_st.get("webhooks", {}).get("ops-slack", {}).get("delivered_total", 0) >= 1
            and (cloud_st.get("upstream") or {}).get("events_sent_total", 0) >= 1
        ):
            break
    time.sleep(0.25)
else:
    raise AssertionError(f"spritz-cloud status did not observe IPC/webhook/upstream counters: {cloud_st}")

assert cloud_st["feeds"]["signed-drop"]["sync_updated_total"] >= 1, f"missing feed sync metric: {cloud_st}"
r_txt = dexec("/usr/local/bin/spritz-cloud", "status", "-c", "/etc/spritz/cloud.toml")
assert r_txt.returncode == 0 and "signed-drop" in r_txt.stdout and "e2e-edge-01" in r_txt.stdout, r_txt.stdout
r_prom = dexec("/usr/local/bin/spritz-cloud", "status", "-c", "/etc/spritz/cloud.toml", "--prometheus")
assert r_prom.returncode == 0 and "spritz_cloud_upstream_events_sent_total" in r_prom.stdout, r_prom.stdout
prom_file = dexec("cat", "/run/spritz/spritz-cloud.prom").stdout
assert 'spritz_cloud_feed_sync_total{feed="signed-drop",outcome="updated"}' in prom_file, prom_file
assert 'spritz_cloud_webhook_deliveries_total{webhook="ops-slack",outcome="ok"}' in prom_file, prom_file

# 10. Verify `spritz-cloud keygen`, `sign`, and multi-key `verify` CLI workflow end-to-end
r1 = dexec("/usr/local/bin/spritz-cloud", "keygen", "--out", "/tmp/feed-e2e/rot1.seed")
assert r1.returncode == 0, r1.stderr
pk1 = [l.split()[-1] for l in r1.stdout.splitlines() if l.startswith("public_key:")][0]
r2 = dexec("/usr/local/bin/spritz-cloud", "keygen", "--out", "/tmp/feed-e2e/rot2.seed")
assert r2.returncode == 0, r2.stderr
pk2 = [l.split()[-1] for l in r2.stdout.splitlines() if l.startswith("public_key:")][0]
assert dexec("bash", "-c", 'printf "198.51.100.0/24\n2001:db8:cafe::/48\n" > /tmp/feed-e2e/cli.list').returncode == 0
rs = dexec("/usr/local/bin/spritz-cloud", "sign", "--key", "/tmp/feed-e2e/rot2.seed", "--feed-id", "cli-test", "--serial", "7", "--expires-in", "24h", "/tmp/feed-e2e/cli.list")
assert rs.returncode == 0, rs.stderr
rv = dexec("/usr/local/bin/spritz-cloud", "verify", "--public-key", pk1, "--public-key", pk2, "--feed-id", "cli-test", "--min-serial", "7", "/tmp/feed-e2e/cli.list")
assert rv.returncode == 0 and "Feed signature OK" in rv.stdout, f"verify failed: {rv.stdout} {rv.stderr}"
PY

docker rm -f "${FEED_CONTAINER}" >/dev/null 2>&1 || true
echo "    Verified live [feeds] TCP/UDP packet drops & counters, self-IP @ignore_v4 override, zero-cap spritz-cloud run + SIGHUP, Ed25519 tamper & /0 rejection, nft flush feed self-healing, max_age fail-open, and spritz init/jail CLI!"

echo ""
echo "ALL TESTS & EXPLOIT CHECKS PASSED! spritz built in Docker (--release), passed all Cargo + exploit tests, and resisted all live container exploit attempts."
