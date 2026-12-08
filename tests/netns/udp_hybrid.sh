#!/bin/sh
# Network-namespace end-to-end test for the hybrid Linux datapath.
#
# Requires root, nftables, iproute2, and Python 3. Run:
#
#   cargo build -p xudao
#   sudo tests/netns/udp_hybrid.sh
#
# or through the ignored Rust test:
#
#   sudo env XUDAO_NETNS_E2E=1 cargo test -p xudao-core --test netns_udp -- --ignored
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BIN=${XUDAO_BIN:-"$ROOT/target/debug/xudao"}
NS="xudao-e2e-$$"
CLIENT_NS="xudao-e2e-$$-c"
ECHO_NS="xudao-e2e-$$-e"
TUN=xde2e0
TMP=$(mktemp -d /tmp/xudao-e2e.XXXXXX)
LOG="$TMP/xudao.log"

fail() {
    echo "FAIL: $*" >&2
    if [ -f "$LOG" ]; then
        echo "--- xudao log ---" >&2
        tail -60 "$LOG" >&2 || true
    fi
    exit 1
}

cleanup() {
    if [ -n "${XUDAO_PID:-}" ]; then
        kill -KILL "$XUDAO_PID" 2>/dev/null || true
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

cat >"$TMP/config.yaml" <<'YAML'
mode: rule
log-level: debug
allow-lan: true
mixed-port: 17890

tun:
  enable: true
  device: xde2e0
  stack: mips
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true
  strict-route: false
  dns-hijack:
    - any:53
  route-exclude-address:
    - 203.0.113.200/32

dns:
  enable: true
  listen: 127.0.0.1:11053
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
  nameserver:
    - 127.0.0.1:15353

proxies:
  - name: PROXY
    type: socks5
    server: 127.0.0.1
    port: 11080

rules:
  - DOMAIN,proxy.test,PROXY
  - IP-CIDR,203.0.113.0/24,PROXY
  - MATCH,DIRECT
YAML

cleanup_before_start() {
    ip netns del "$CLIENT_NS" 2>/dev/null || true
    ip netns del "$ECHO_NS" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
}
cleanup_before_start

ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip link add dummy0 type dummy
ip netns exec "$NS" ip addr add 10.11.0.2/24 dev dummy0
ip netns exec "$NS" ip link set dummy0 up
ip netns exec "$NS" ip route add default dev dummy0
ip netns exec "$NS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
# Reproduce the host defaults: `default` is 2 and `all` is 0, so a newly
# created TUN inherits rp_filter=2. Injected UDP replies are then dropped by
# the kernel's reverse-path check before local delivery (NTP, DNS, and other
# UDP flows time out). xudao must disable rp_filter on its own TUN; the test
# must not do that for it.
ip netns exec "$NS" sysctl -qw net.ipv4.conf.default.rp_filter=2

ip netns add "$CLIENT_NS"
ip netns exec "$CLIENT_NS" ip link set lo up
ip netns exec "$NS" ip link add veth-s type veth peer name veth-c
ip netns exec "$NS" ip link set veth-c netns "$CLIENT_NS"
ip netns exec "$NS" ip addr add 10.99.0.1/24 dev veth-s
ip netns exec "$NS" ip link set veth-s up
ip netns exec "$NS" sysctl -qw net.ipv4.conf.veth-s.rp_filter=0
ip netns exec "$CLIENT_NS" ip addr add 10.99.0.2/24 dev veth-c
ip netns exec "$CLIENT_NS" ip link set veth-c up
ip netns exec "$CLIENT_NS" ip route add default via 10.99.0.1 dev veth-c

# A separate namespace provides a non-loopback TCP/UDP echo destination. The
# 198.51.100.0/24 TEST-NET-2 range is outside the datapath bypass ranges and the
# fake-IP range, so transparent TCP and UDP flows must traverse the veth path.
ip netns add "$ECHO_NS"
ip netns exec "$ECHO_NS" ip link set lo up
ip netns exec "$NS" ip link add veth-o type veth peer name veth-e
ip netns exec "$NS" ip link set veth-e netns "$ECHO_NS"
ip netns exec "$NS" ip addr add 198.51.100.1/24 dev veth-o
ip netns exec "$NS" ip link set veth-o up
ip netns exec "$NS" sysctl -qw net.ipv4.conf.veth-o.rp_filter=0
ip netns exec "$ECHO_NS" ip addr add 198.51.100.2/24 dev veth-e
ip netns exec "$ECHO_NS" ip link set veth-e up
ip netns exec "$ECHO_NS" ip route add default via 198.51.100.1 dev veth-e
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.default.rp_filter=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.veth-e.rp_filter=0

ip netns exec "$NS" python3 "$ROOT/tests/netns/mock_dns.py" >"$TMP/dns.log" 2>&1 &
ip netns exec "$NS" python3 "$ROOT/tests/netns/mock_socks5.py" >"$TMP/socks.log" 2>&1 &
ip netns exec "$NS" python3 "$ROOT/tests/netns/echo_servers.py" >"$TMP/echo.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" 198.51.100.2 >"$TMP/echo-veth.log" 2>&1 &
sleep 0.5

ip netns exec "$NS" "$BIN" run -f "$TMP/config.yaml" >"$LOG" 2>&1 &
XUDAO_PID=$!

ready=0
attempt=0
while [ "$attempt" -lt 100 ]; do
    if ! kill -0 "$XUDAO_PID" 2>/dev/null; then
        break
    fi
    if ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1 &&
        ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1; then
        ready=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$ready" -eq 1 ] || fail "xudao did not start the hybrid datapath"
if ip netns exec "$NS" ip rule show | grep -Eq 'fwmark 0x4/(0x)?4'; then
    fail "OUTBOUND_MARK must not have a policy-routing rule"
fi
# With the namespace defaults above (default=2, all=0), a TUN left at
# rp_filter=2 silently drops replies injected by the userspace UDP relay, so
# the local and forwarded UDP checks below would time out.
tun_rp_filter=$(ip netns exec "$NS" cat "/proc/sys/net/ipv4/conf/$TUN/rp_filter" 2>/dev/null) ||
    tun_rp_filter=missing
if [ "$tun_rp_filter" != "0" ]; then
    fail "TUN $TUN rp_filter is '$tun_rp_filter', expected 0; injected UDP replies would be dropped"
fi

ip netns exec "$NS" python3 "$ROOT/tests/netns/client.py" || fail "local client failed"
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/client_forwarded.py" ||
    fail "forwarded client failed"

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

if ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1; then
    fail "nft table inet xudao still exists after shutdown"
fi
if ip netns exec "$NS" ip rule show | grep -Eq 'fwmark 0x(1|2|4)/(0x)?(1|2|4)'; then
    fail "policy routing rules still exist after shutdown"
fi
if [ -n "$(ip netns exec "$NS" ip route show table 2023)" ]; then
    fail "TCP policy routing table 2023 is not empty"
fi
if [ -n "$(ip netns exec "$NS" ip route show table 2024)" ]; then
    fail "UDP policy routing table 2024 is not empty"
fi
if ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1; then
    fail "TUN device $TUN still exists after shutdown"
fi

echo "PASS: hybrid TCP TPROXY + UDP TUN network-namespace e2e"
