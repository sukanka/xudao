#!/bin/sh
# Network-namespace end-to-end test for process/UID attribution.
#
# Requires root, nftables, iproute2, Python 3, and a kernel with TUN support.
# Run:
#
#   cargo build -p xudao
#   sudo -n tests/netns/process_uid.sh
#
# or through the ignored Rust test:
#
#   sudo env XUDAO_NETNS_E2E=1 cargo test -p xudao-core --test netns_process -- --ignored
#
# IPv4 local output REDIRECT and IPv6 local output REDIRECT TCP clients are
# rejected by their UID rule, proving SOCK_DIAG attribution for both families.
# A local IPv6 UDP client is captured by the TUN; its first datagram is
# attributed to the local UID and rejected. Local TCP and UDP control flows
# from a UID outside the rule echo. Forwarded IPv4/IPv6 TCP and IPv6 UDP
# clients cross a veth into the proxy namespace and have no socket there.
# The UID rule is false and MATCH routes them DIRECT. The echoed flows also
# check their ingress type in the controller.
#
# PROCESS-NAME/PROCESS-PATH are intentionally not asserted: both depend on
# /proc readability and the bounded scan deadline, so a busy host may return
# UID-only metadata. UID from SOCK_DIAG is the stable contract under test.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BIN=${XUDAO_BIN:-"$ROOT/target/debug/xudao"}
NS="xudao-pid-$$"
CLIENT_NS="xudao-pid-$$-c"
ECHO_NS="xudao-pid-$$-e"
TUN=xde2e1
TARGET_IP=198.51.100.2
TARGET_IP6=2001:db8:2::2
TARGET_PORT=19003
TMP=$(mktemp -d /tmp/xudao-pid.XXXXXX)
LOG="$TMP/xudao.log"

fail() {
    echo "FAIL: $*" >&2
    if [ -f "$LOG" ]; then
        echo "--- xudao log ---" >&2
        tail -80 "$LOG" >&2 || true
    fi
    for log in "$TMP"/*.log; do
        [ "$log" = "$LOG" ] && continue
        echo "--- $(basename "$log") ---" >&2
        tail -20 "$log" >&2 || true
    done
    exit 1
}

cleanup() {
    if [ -n "${XUDAO_PID:-}" ]; then
        kill -KILL "$XUDAO_PID" 2>/dev/null || true
    fi
    if [ -n "${ECHO_PID:-}" ]; then
        kill -KILL "$ECHO_PID" 2>/dev/null || true
    fi
    if [ -n "${ECHO6_PID:-}" ]; then
        kill -KILL "$ECHO6_PID" 2>/dev/null || true
    fi
    for ns in "$NS" "$CLIENT_NS" "$ECHO_NS"; do
        for pid in $(ip netns pids "$ns" 2>/dev/null); do
            kill -KILL "$pid" 2>/dev/null || true
        done
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

[ "$(id -u)" -eq 0 ] || fail "run with sudo: root is required for nftables, TUN, and network namespaces"
[ -x "$BIN" ] || fail "xudao binary not found at $BIN; run cargo build -p xudao first"
command -v nft >/dev/null 2>&1 || fail "nft is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"

# Run the local client as an unprivileged user when possible. The proxy still
# runs as root, so a UID rule that matches proves the lookup found the client's
# socket rather than the root-owned accepted proxy socket.
CLIENT_UID=$(id -u)
CLIENT_GID=
if command -v setpriv >/dev/null 2>&1; then
    if NOBODY_UID=$(id -u nobody 2>/dev/null) && NOBODY_GID=$(id -g nobody 2>/dev/null); then
        CLIENT_UID=$NOBODY_UID
        CLIENT_GID=$NOBODY_GID
    fi
fi

cp "$ROOT/tests/netns/process_uid_client.py" "$TMP/process_uid_client.py"
chmod 755 "$TMP"
chmod 644 "$TMP/process_uid_client.py"

# Only the root-owned probes need credentials. The UID rejection clients do not.
umask 077
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$TMP/controller.secret"
cat >"$TMP/config.yaml" <<YAML
mode: rule
log-level: debug
mixed-port: 17890
external-controller: 10.99.0.1:17891
secret: '$(cat "$TMP/controller.secret")'

tun:
  enable: true
  device: $TUN
  stack: mips
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true
  strict-route: false

find-process-mode: strict

rules:
  - UID,$CLIENT_UID,REJECT
  - MATCH,DIRECT
YAML

for ns in "$NS" "$CLIENT_NS" "$ECHO_NS"; do
    ip netns del "$ns" 2>/dev/null || true
done

ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.accept_dad=0
ip netns exec "$NS" sysctl -qw net.ipv6.conf.default.accept_dad=0
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.forwarding=1
ip netns exec "$NS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec "$NS" sysctl -qw net.ipv4.conf.default.rp_filter=0

ip netns add "$CLIENT_NS"
ip netns exec "$CLIENT_NS" ip link set lo up
ip netns exec "$CLIENT_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
ip netns exec "$CLIENT_NS" sysctl -qw net.ipv6.conf.all.accept_dad=0
ip netns exec "$CLIENT_NS" sysctl -qw net.ipv6.conf.default.accept_dad=0
ip netns exec "$CLIENT_NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec "$CLIENT_NS" sysctl -qw net.ipv4.conf.default.rp_filter=0
ip netns exec "$NS" ip link add veth-s type veth peer name veth-c
ip netns exec "$NS" ip link set veth-c netns "$CLIENT_NS"
ip netns exec "$NS" ip addr add 10.99.0.1/24 dev veth-s
ip netns exec "$NS" ip -6 addr add 2001:db8:1::1/64 dev veth-s
ip netns exec "$NS" ip link set veth-s up
ip netns exec "$NS" sysctl -qw net.ipv4.conf.veth-s.rp_filter=0
ip netns exec "$CLIENT_NS" ip addr add 10.99.0.2/24 dev veth-c
ip netns exec "$CLIENT_NS" ip -6 addr add 2001:db8:1::2/64 dev veth-c
ip netns exec "$CLIENT_NS" ip link set veth-c up
ip netns exec "$CLIENT_NS" ip route add default via 10.99.0.1 dev veth-c
ip netns exec "$CLIENT_NS" ip -6 route add default via 2001:db8:1::1 dev veth-c

ip netns add "$ECHO_NS"
ip netns exec "$ECHO_NS" ip link set lo up
ip netns exec "$ECHO_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv6.conf.all.accept_dad=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv6.conf.default.accept_dad=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.default.rp_filter=0
ip netns exec "$NS" ip link add veth-o type veth peer name veth-e
ip netns exec "$NS" ip link set veth-e netns "$ECHO_NS"
ip netns exec "$NS" ip addr add 198.51.100.1/24 dev veth-o
ip netns exec "$NS" ip -6 addr add 2001:db8:2::1/64 dev veth-o
ip netns exec "$NS" ip link set veth-o up
ip netns exec "$NS" sysctl -qw net.ipv4.conf.veth-o.rp_filter=0
ip netns exec "$ECHO_NS" ip addr add "$TARGET_IP/24" dev veth-e
ip netns exec "$ECHO_NS" ip -6 addr add "$TARGET_IP6/64" dev veth-e
ip netns exec "$ECHO_NS" ip link set veth-e up
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.veth-e.rp_filter=0
ip netns exec "$ECHO_NS" ip route add default via 198.51.100.1 dev veth-e
ip netns exec "$ECHO_NS" ip -6 route add default via 2001:db8:2::1 dev veth-e

ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" "$TARGET_IP" \
    >"$TMP/echo.log" 2>&1 &
ECHO_PID=$!
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" "$TARGET_IP6" \
    >"$TMP/echo6.log" 2>&1 &
ECHO6_PID=$!
sleep 1

ip netns exec "$NS" "$BIN" run -f "$TMP/config.yaml" >"$LOG" 2>&1 &
XUDAO_PID=$!

ready=0
attempt=0
while [ "$attempt" -lt 100 ]; do
    if ! kill -0 "$XUDAO_PID" 2>/dev/null; then
        break
    fi
    if ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1 &&
        ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1 &&
        ip netns exec "$NS" ip -6 rule show | grep -Eq 'fwmark 0x2/(0x)?2.*2024' &&
        ip netns exec "$NS" python3 "$TMP/process_uid_client.py" ready 2>/dev/null; then
        ready=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$ready" -eq 1 ] || fail "xudao did not start the hybrid datapath with the IPv6 UDP policy rule"

ip netns exec "$CLIENT_NS" python3 "$TMP/process_uid_client.py" unauthenticated ||
    fail "controller must return HTTP 401 for /connections without a bearer token"

run_as_client() {
    if [ -n "$CLIENT_GID" ]; then
        ip netns exec "$NS" setpriv --reuid="$CLIENT_UID" --regid="$CLIENT_GID" --clear-groups \
            "$@"
    else
        ip netns exec "$NS" "$@"
    fi
}

# Local output REDIRECT: the client socket lives in this namespace and its UID
# matches the rule, so the connection must be rejected.
run_as_client python3 "$TMP/process_uid_client.py" local ||
    fail "local REDIRECT client was not rejected by its UID rule"

# Forwarded TPROXY: the client socket is in another namespace, so metadata is
# unavailable and MATCH,DIRECT must still deliver the connection.
ip netns exec "$CLIENT_NS" python3 "$TMP/process_uid_client.py" forwarded ||
    fail "forwarded TPROXY client without a local socket did not succeed"

# IPv6 local output REDIRECT: the same UID lookup must work for IPv6 client
# sockets, so the rule rejects this connection as well.
run_as_client python3 "$TMP/process_uid_client.py" local6 ||
    fail "local IPv6 REDIRECT client was not rejected by its UID rule"

# Local TCP and IPv6 TUN UDP controls run as root to verify capture and DIRECT
# delivery. These controls require separate UIDs for the reject and echo cases.
if [ -n "$CLIENT_GID" ]; then
    ip netns exec "$NS" python3 "$TMP/process_uid_client.py" local-echo ||
        fail "local REDIRECT TCP control failed delivery or ingress reporting"
    ip netns exec "$NS" python3 "$TMP/process_uid_client.py" local-udp6-echo ||
        fail "local IPv6 TUN UDP control failed delivery or ingress reporting"
fi

# The first datagram from the unprivileged client must be attributed and
# dropped by the UID rule. A missing attribution would fall through to
# MATCH,DIRECT and the datagram above (control) proves that would echo.
log_offset=$(wc -l <"$LOG")
run_as_client python3 "$TMP/process_uid_client.py" local-udp6-reject ||
    fail "local IPv6 TUN UDP was not attributed and rejected"
rejected=0
attempt=0
while [ "$attempt" -lt 20 ]; do
    if tail -n "+$((log_offset + 1))" "$LOG" | grep -q "UDP outbound unavailable" &&
        tail -n "+$((log_offset + 1))" "$LOG" | grep -q "outbound=REJECT"; then
        rejected=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$rejected" -eq 1 ] || fail "IPv6 TUN UDP flow did not select the UID REJECT rule"

# Forwarded IPv6: TCP crosses the veth and is TPROXYed, UDP is captured by the
# TUN. Neither has a client socket in this namespace, so both must fall
# through to MATCH,DIRECT and echo.
ip netns exec "$CLIENT_NS" python3 "$TMP/process_uid_client.py" forwarded6 ||
    fail "forwarded IPv6 client without a local socket did not succeed"

kill -TERM "$XUDAO_PID" 2>/dev/null || true
attempt=0
while [ "$attempt" -lt 100 ] && kill -0 "$XUDAO_PID" 2>/dev/null; do
    attempt=$((attempt + 1))
    sleep 0.1
done
if kill -0 "$XUDAO_PID" 2>/dev/null; then
    kill -KILL "$XUDAO_PID" 2>/dev/null || true
    fail "xudao did not exit after SIGTERM"
fi
wait "$XUDAO_PID" 2>/dev/null || true
XUDAO_PID=

kill -KILL "$ECHO_PID" 2>/dev/null || true
wait "$ECHO_PID" 2>/dev/null || true
ECHO_PID=

kill -KILL "$ECHO6_PID" 2>/dev/null || true
wait "$ECHO6_PID" 2>/dev/null || true
ECHO6_PID=

if ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1; then
    fail "nft table inet xudao still exists after shutdown"
fi
if ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1; then
    fail "TUN device $TUN still exists after shutdown"
fi
if ip netns exec "$NS" ip rule show | grep -Eq 'fwmark 0x(1|2|4)/(0x)?(1|2|4)'; then
    fail "policy routing rules still exist after shutdown"
fi
if ip netns exec "$NS" ip -6 rule show | grep -Eq 'fwmark 0x(1|2|4)/(0x)?(1|2|4)'; then
    fail "IPv6 policy routing rules still exist after shutdown"
fi
if [ -n "$(ip netns exec "$NS" ip route show table 2023)" ] ||
    [ -n "$(ip netns exec "$NS" ip route show table 2024)" ] ||
    [ -n "$(ip netns exec "$NS" ip -6 route show table 2023)" ] ||
    [ -n "$(ip netns exec "$NS" ip -6 route show table 2024)" ]; then
    fail "policy routing tables are not empty after shutdown"
fi

echo "PASS: IPv4/IPv6 local UID attribution and forwarded fallback without metadata"
