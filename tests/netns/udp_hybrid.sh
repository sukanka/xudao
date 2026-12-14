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
FAIL_NS="xudao-e2e-$$-f"
TUN=xde2e0
TRANSPARENT_PORT=7893
FAIL_PORT=17893
TMP=$(mktemp -d /tmp/xudao-e2e.XXXXXX)
LOG="$TMP/xudao.log"

fail() {
    echo "FAIL: $*" >&2
    if [ -f "$LOG" ]; then
        echo "--- xudao log ---" >&2
        tail -60 "$LOG" >&2 || true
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
    if [ -n "${FAIL_PID:-}" ]; then
        kill -KILL "$FAIL_PID" 2>/dev/null || true
    fi
    for ns in "$NS" "$CLIENT_NS" "$ECHO_NS" "$FAIL_NS"; do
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
command -v ss >/dev/null 2>&1 || fail "ss from iproute2 is required"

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
  auto-detect-interface: false
  strict-route: false
  dns-hijack:
    - any:53
    - tcp://any:53
  route-exclude-address:
    - 203.0.113.200/32
    - 2001:db8:3::/64

dns:
  enable: true
  listen: 127.0.0.1:11053
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
  fake-ip-filter: [policy.test]
  nameserver-policy:
    policy.test: tcp://198.51.100.2:53
  nameserver:
    - 127.0.0.1:15353

proxies:
  - name: PROXY
    type: socks5
    server: 127.0.0.1
    port: 11080
  - name: hy2-v4-first
    type: hysteria2
    server: "192.0.2.80"
    port: 19110
    ports: 19111
    password: netns-quic-test
  - name: hy2-v6-first
    type: hysteria2
    server: "2001:db8:4::80"
    port: 19110
    ports: 19111
    password: netns-quic-test
  - name: hy2-v4-moved
    type: hysteria2
    server: "192.0.2.80"
    port: 19110
    ports: 19112
    password: netns-quic-test
  - name: hy2-v6-moved
    type: hysteria2
    server: "2001:db8:4::80"
    port: 19110
    ports: 19112
    password: netns-quic-test

rules:
  - DOMAIN,hy2-v4-first.invalid,hy2-v4-first
  - DOMAIN,hy2-v6-first.invalid,hy2-v6-first
  - DOMAIN,hy2-v4-moved.invalid,hy2-v4-moved
  - DOMAIN,hy2-v6-moved.invalid,hy2-v6-moved
  - DOMAIN,proxy.test,PROXY
  - IP-CIDR,203.0.113.0/24,PROXY
  - MATCH,DIRECT
YAML

cleanup_before_start() {
    ip netns del "$CLIENT_NS" 2>/dev/null || true
    ip netns del "$ECHO_NS" 2>/dev/null || true
    ip netns del "$FAIL_NS" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
}
cleanup_before_start

ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
# Disable IPv6 duplicate-address detection in the test namespaces. With DAD
# enabled the first TCP SYN can race the address becoming usable, which looks
# like a datapath failure.
# Keep the namespace-wide value at 1 while enabling IPv6 on its real links.
# A startup probe must use the per-interface state.
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
ip netns exec "$NS" sysctl -qw net.ipv6.conf.default.disable_ipv6=0
ip netns exec "$NS" sysctl -qw net.ipv6.conf.lo.disable_ipv6=0
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.accept_dad=0
ip netns exec "$NS" sysctl -qw net.ipv6.conf.default.accept_dad=0
ip netns exec "$NS" ip link add dummy0 type dummy
ip netns exec "$NS" ip addr add 10.11.0.2/24 dev dummy0
ip netns exec "$NS" ip link set dummy0 up
ip netns exec "$NS" ip route add default dev dummy0 metric 4000
ip netns exec "$NS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.forwarding=1
ip netns exec "$NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
# Reproduce the host defaults: `default` is 2 and `all` is 0, so a newly
# created TUN inherits rp_filter=2. Injected UDP replies are then dropped by
# the kernel's reverse-path check before local delivery (NTP, DNS, and other
# UDP flows time out). xudao must disable rp_filter on its own TUN; the test
# must not do that for it.
ip netns exec "$NS" sysctl -qw net.ipv4.conf.default.rp_filter=2

ip netns add "$CLIENT_NS"
ip netns exec "$CLIENT_NS" ip link set lo up
ip netns exec "$CLIENT_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
ip netns exec "$CLIENT_NS" sysctl -qw net.ipv6.conf.all.accept_dad=0
ip netns exec "$CLIENT_NS" sysctl -qw net.ipv6.conf.default.accept_dad=0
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

# A separate namespace provides a non-loopback TCP/UDP echo destination. The
# 198.51.100.0/24 TEST-NET-2 range is outside the datapath bypass ranges and the
# fake-IP range, so transparent TCP and UDP flows must traverse the veth path.
ip netns add "$ECHO_NS"
ip netns exec "$ECHO_NS" ip link set lo up
ip netns exec "$ECHO_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv6.conf.all.accept_dad=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv6.conf.default.accept_dad=0
ip netns exec "$NS" ip link add veth-o type veth peer name veth-e
ip netns exec "$NS" ip link set veth-e netns "$ECHO_NS"
ip netns exec "$NS" ip addr add 198.51.100.1/24 dev veth-o
ip netns exec "$NS" ip -6 addr add 2001:db8:2::1/64 dev veth-o
ip netns exec "$NS" ip link set veth-o up
ip netns exec "$NS" sysctl -qw net.ipv4.conf.veth-o.rp_filter=0
ip netns exec "$ECHO_NS" ip addr add 198.51.100.2/24 dev veth-e
ip netns exec "$ECHO_NS" ip -6 addr add 2001:db8:2::2/64 dev veth-e
ip netns exec "$ECHO_NS" ip link set veth-e up
ip netns exec "$ECHO_NS" ip route add default via 198.51.100.1 dev veth-e
ip netns exec "$ECHO_NS" ip -6 route add default via 2001:db8:2::1 dev veth-e
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.default.rp_filter=0
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.veth-e.rp_filter=0

# Private LAN and route-excluded DNS destinations behind the same WAN peer.
ip netns exec "$ECHO_NS" ip addr add 192.168.33.2/32 dev lo
ip netns exec "$ECHO_NS" ip -6 addr add 2001:db8:3::2/128 dev lo nodad
ip netns exec "$NS" ip route add 192.168.33.2/32 via 198.51.100.2
ip netns exec "$NS" ip -6 route add 2001:db8:3::2/128 via 2001:db8:2::2

ip netns exec "$NS" python3 "$ROOT/tests/netns/mock_dns.py" >"$TMP/dns.log" 2>&1 &
ip netns exec "$NS" python3 "$ROOT/tests/netns/mock_socks5.py" >"$TMP/socks.log" 2>&1 &
ip netns exec "$NS" python3 "$ROOT/tests/netns/echo_servers.py" >"$TMP/echo.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" 198.51.100.2 >"$TMP/echo-veth.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" 2001:db8:2::2 >"$TMP/echo-v6.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/mock_dns.py" 198.51.100.2 53 >"$TMP/dns-v4.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/mock_dns.py" 198.51.100.2 53 tcp >"$TMP/dns-tcp.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/mock_dns.py" 2001:db8:2::2 53 >"$TMP/dns-v6.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/mock_dns.py" 2001:db8:2::2 53 tcp >"$TMP/dns-tcp-v6.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/mock_dns.py" 192.168.33.2 53 >"$TMP/dns-lan.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/mock_dns.py" 2001:db8:3::2 53 >"$TMP/dns-excluded.log" 2>&1 &
sleep 1

start_hybrid() {
    ip netns exec "$NS" "$BIN" run -f "$TMP/config.yaml" >"$LOG" 2>&1 &
    XUDAO_PID=$!
    attempt=0
    while [ "$attempt" -lt 100 ] && kill -0 "$XUDAO_PID" 2>/dev/null; do
        if grep -Fq "xudao is running" "$LOG"; then
            return
        fi
        attempt=$((attempt + 1))
        sleep 0.1
    done
    fail "xudao did not start the hybrid datapath"
}

stop_hybrid() {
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
}

assert_hybrid_cleanup() {
    if ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1; then
        fail "nft table inet xudao still exists after shutdown"
    fi
    if ip netns exec "$NS" ip rule show | grep -Eq 'fwmark 0x(1|2|4)/(0x)?(1|2|4)'; then
        fail "policy routing rules still exist after shutdown"
    fi
    if ip netns exec "$NS" ip -6 rule show | grep -Eq 'fwmark 0x(1|2|4)/(0x)?(1|2|4)'; then
        fail "IPv6 policy routing rules still exist after shutdown"
    fi
    if [ -n "$(ip netns exec "$NS" ip route show table 2023)" ]; then
        fail "TCP policy routing table 2023 is not empty"
    fi
    if [ -n "$(ip netns exec "$NS" ip route show table 2024)" ]; then
        fail "UDP policy routing table 2024 is not empty"
    fi
    if [ -n "$(ip netns exec "$NS" ip -6 route show table 2023)" ]; then
        fail "IPv6 TCP policy routing table 2023 is not empty"
    fi
    if [ -n "$(ip netns exec "$NS" ip -6 route show table 2024)" ]; then
        fail "IPv6 UDP policy routing table 2024 is not empty"
    fi
    if ip netns exec "$NS" ss -H -ltn "sport = :$TRANSPARENT_PORT" | grep -q .; then
        fail "transparent TCP listeners on port $TRANSPARENT_PORT still exist after shutdown"
    fi
    if ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1; then
        fail "TUN device $TUN still exists after shutdown"
    fi
}

# A foreign default with a lower metric can win even if adding our UDP default
# succeeds. The failure must roll back owned state and keep the foreign route.
[ "$(ip netns exec "$NS" sysctl -n net.ipv6.conf.all.disable_ipv6)" = 1 ] ||
    fail "namespace-wide IPv6 flag did not retain its value"
ip netns exec "$NS" ip -6 route add default dev veth-o table 2024 metric 42 proto static
foreign_route=$(ip netns exec "$NS" ip -6 route show table 2024)
if timeout 10s ip netns exec "$NS" "$BIN" run -f "$TMP/config.yaml" >"$TMP/conflict.log" 2>&1; then
    fail "hybrid startup accepted a conflicting IPv6 UDP route"
fi
grep -Fq "IPv6 UDP policy routing conflict: table 2024 already contains routes" "$TMP/conflict.log" ||
    fail "startup failed for a reason other than the IPv6 UDP route conflict"
[ "$(ip netns exec "$NS" ip -6 route show table 2024)" = "$foreign_route" ] ||
    fail "rollback changed the foreign IPv6 UDP route table"
ip netns exec "$NS" ip -6 route del default dev veth-o table 2024 metric 42 proto static
assert_hybrid_cleanup

# A disjoint rule can share priority 110. An inverted mark that matches 0x2
# must still block startup and survive rollback along with the disjoint rule.
ip netns exec "$NS" ip -6 rule add pref 110 fwmark 0x4/0x6 lookup main protocol static
disjoint_rule=$(ip netns exec "$NS" ip -6 -j rule show pref 110)
ip netns exec "$NS" ip -6 rule add pref 110 not fwmark 0x4/0x4 lookup main protocol static
foreign_rules=$(ip netns exec "$NS" ip -6 -j rule show pref 110)
if timeout 10s ip netns exec "$NS" "$BIN" run -f "$TMP/config.yaml" >"$TMP/rule-conflict.log" 2>&1; then
    fail "hybrid startup accepted an overlapping IPv6 UDP rule"
fi
grep -Fq "a rule at priority 110 may match mark 0x2" "$TMP/rule-conflict.log" ||
    fail "startup did not report the IPv6 UDP rule conflict"
[ "$(ip netns exec "$NS" ip -6 -j rule show pref 110)" = "$foreign_rules" ] ||
    fail "rollback changed the foreign IPv6 UDP rules"
ip netns exec "$NS" ip -6 rule del pref 110 not fwmark 0x4/0x4 lookup main protocol static
assert_hybrid_cleanup
start_hybrid
if ip netns exec "$NS" ip rule show | grep -Eq 'fwmark 0x4/(0x)?4'; then
    fail "OUTBOUND_MARK must not have a policy-routing rule"
fi

# The implicit hybrid listener must serve both families on the same port. A
# dual-stack wildcard is not enough: the two sockets must be family-specific so
# TPROXY and REDIRECT select the right one.
listeners=$(ip netns exec "$NS" ss -H -ltn "sport = :$TRANSPARENT_PORT")
printf '%s\n' "$listeners" | grep -Fq "0.0.0.0:$TRANSPARENT_PORT" ||
    fail "IPv4 transparent listener on port $TRANSPARENT_PORT is missing"
printf '%s\n' "$listeners" | grep -Fq "[::]:$TRANSPARENT_PORT" ||
    fail "IPv6 transparent listener on port $TRANSPARENT_PORT is missing"

# Forwarded IPv6 TPROXY requires the IPv6 policy route and rule, and both
# families of TCP must be captured by family-qualified rules.
if ! ip netns exec "$NS" ip -6 rule show | grep -Eq 'fwmark 0x1/(0x)?1.*2023'; then
    fail "IPv6 fwmark 0x1 policy rule is missing"
fi
if ! ip netns exec "$NS" ip -6 route show table 2023 | grep -Eq '(^| )local (default|::/0)( |$)'; then
    fail "IPv6 local ::/0 policy route is missing"
fi
if ! ip netns exec "$NS" ip rule show | grep -Eq 'fwmark 0x1/(0x)?1.*2023'; then
    fail "IPv4 fwmark 0x1 policy rule is missing"
fi
if ! ip netns exec "$NS" ip route show table 2023 | grep -Eq '(^| )local (default|0\.0\.0\.0/0)( |$)'; then
    fail "IPv4 local default policy route is missing"
fi
if ! ip netns exec "$NS" ip -6 route get 2001:db8:2::2 mark 0x2 | grep -Fq "dev $TUN table 2024"; then
    fail "IPv6 UDP mark does not route to the TUN"
fi

nft_rules=$(ip netns exec "$NS" nft list table inet xudao)
printf '%s\n' "$nft_rules" | grep -Fq "tproxy ip to :$TRANSPARENT_PORT" ||
    fail "IPv4 TPROXY rule is missing"
printf '%s\n' "$nft_rules" | grep -Fq "tproxy ip6 to :$TRANSPARENT_PORT" ||
    fail "IPv6 TPROXY rule is missing"
printf '%s\n' "$nft_rules" | grep -Fq "2001:db8:3::/64" ||
    fail "IPv6 route-exclude address is missing from the bypass sets"
output_nat=$(ip netns exec "$NS" nft list chain inet xudao output_nat)
if printf '%s\n' "$output_nat" | grep -Fq "meta nfproto ipv6 return"; then
    fail "output_nat still returns unconditionally for IPv6"
fi
printf '%s\n' "$output_nat" | grep -Fq "meta nfproto ipv6 tcp dport 53 redirect to :11053" ||
    fail "IPv6 TCP DNS redirect to the loopback sibling is missing from output_nat"

assert_egress() {
    target_v4=${4:-$egress_v4}
    # The server accepts the off-link traffic only on the expected peer links.
    # A route-get check alone would miss a socket using a different interface.
    ip netns exec "$ECHO_NS" nft -f - <<NFT
flush chain inet xudao_egress input
add rule inet xudao_egress input ip daddr $target_v4 iifname != "$1" drop
add rule inet xudao_egress input ip6 daddr $egress_v6 iifname != "$2" drop
NFT
    ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/client_forwarded.py" \
        egress "$3" "$target_v4" "$egress_v6" || fail "expected IPv4 on $1 and IPv6 on $2"
}

assert_hy2_egress() {
    # assert_egress already installed the expected peer-interface filters.
    ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/hy2_egress.py" \
        "$NS" "$egress_v4" "$egress_v6" "$1" "$2" || fail "Hysteria2 QUIC egress failed after $2"
}

check_outbound_routes() {
    egress_v4=192.0.2.80
    egress_v6=2001:db8:4::80
    explicit_v4=192.0.2.81
    ip netns exec "$ECHO_NS" ip addr add "$egress_v4/32" dev lo
    ip netns exec "$ECHO_NS" ip addr add "$explicit_v4/32" dev lo
    ip netns exec "$ECHO_NS" ip -6 addr add "$egress_v6/128" dev lo
    ip netns exec "$NS" ip link add veth-alt type veth peer name veth-peer
    ip netns exec "$NS" ip link set veth-peer netns "$ECHO_NS"
    ip netns exec "$NS" ip addr add 10.12.0.1/24 dev veth-alt
    ip netns exec "$NS" ip -6 addr add 2001:db8:5::1/64 dev veth-alt
    ip netns exec "$NS" ip link set veth-alt up
    ip netns exec "$ECHO_NS" ip addr add 10.12.0.2/24 dev veth-peer
    ip netns exec "$ECHO_NS" ip -6 addr add 2001:db8:5::2/64 dev veth-peer
    ip netns exec "$ECHO_NS" ip link set veth-peer up
    ip netns exec "$ECHO_NS" nft -f - <<'NFT'
table inet xudao_egress {
    chain input {
        type filter hook input priority filter; policy accept;
    }
}
NFT
    ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" "$egress_v4" >"$TMP/egress-v4.log" 2>&1 &
    ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" "$egress_v6" >"$TMP/egress-v6.log" 2>&1 &
    ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" "$explicit_v4" >"$TMP/egress-explicit.log" 2>&1 &
    sleep 1

    ip netns exec "$NS" ip -4 route add default via 198.51.100.2 dev veth-o metric 100
    ip netns exec "$NS" ip -4 route add default via 10.12.0.2 dev veth-alt metric 200
    ip netns exec "$NS" ip -6 route add default via 2001:db8:2::2 dev veth-o metric 200
    ip netns exec "$NS" ip -6 route add default via 2001:db8:5::2 dev veth-alt metric 100
    # The disabled setting leaves the split defaults under kernel control.
    assert_egress veth-e veth-peer 19011
    stop_hybrid
    assert_hybrid_cleanup

    # Drop unmarked QUIC before the hybrid output chain can capture or relay it.
    ip netns exec "$NS" nft -f - <<NFT
table inet xudao_hy2_egress {
    chain output {
        type filter hook output priority -151; policy accept;
        ip daddr $egress_v4 udp dport { 19111, 19112 } meta mark != 0x4 drop
        ip6 daddr $egress_v6 udp dport { 19111, 19112 } meta mark != 0x4 drop
    }
}
NFT
    cp "$TMP/config.yaml" "$TMP/config-egress-disabled.yaml"
    sed 's/auto-detect-interface: false/auto-detect-interface: true/' \
        "$TMP/config-egress-disabled.yaml" >"$TMP/config.yaml"
    start_hybrid
    # Both links have IPv6 defaults. The enabled setting shares the preferred IPv4 uplink.
    assert_egress veth-e veth-e 19012
    assert_hy2_egress 19111 first

    ip netns exec "$NS" ip -4 route add default via 198.51.100.2 dev veth-o metric 300
    ip netns exec "$NS" ip -4 route add "$explicit_v4/32" via 198.51.100.2 dev veth-o table 2025
    ip netns exec "$NS" ip -4 rule add pref 120 fwmark 0x4/0x4 lookup 2025
    ip netns exec "$NS" ip -4 route del default via 198.51.100.2 dev veth-o metric 100
    attempt=0
    until grep -Eq 'Linux TUN egress updated.*ipv4="?veth-alt"? .*ipv6="?veth-alt"?' "$LOG"; do
        [ "$attempt" -lt 100 ] || fail "the monitor did not detect the default uplink change"
        attempt=$((attempt + 1))
        sleep 0.1
    done
    assert_egress veth-peer veth-peer 19013
    assert_hy2_egress 19112 moved
    # The mark-specific host route still selects the original uplink.
    assert_egress veth-e veth-peer 19014 "$explicit_v4"
    ip netns exec "$NS" python3 "$ROOT/tests/netns/client.py" || fail "local, LAN, or DNS traffic failed after the uplink changed"

    ip netns exec "$NS" ip -4 rule del pref 120 fwmark 0x4/0x4 lookup 2025
    ip netns exec "$NS" ip -4 route del "$explicit_v4/32" table 2025
    stop_hybrid
    assert_hybrid_cleanup
    printf '\ninterface-name: veth-o\n' >>"$TMP/config.yaml"
    start_hybrid
    # An explicit pin takes precedence over the newly monitored uplink.
    assert_egress veth-e veth-e 19015
    assert_hy2_egress 19111 first
    stop_hybrid
    assert_hybrid_cleanup

    ip netns exec "$NS" ip -4 route del default via 198.51.100.2 dev veth-o metric 300
    ip netns exec "$NS" ip -6 route del default via 2001:db8:2::2 dev veth-o metric 200
    ip netns exec "$NS" ip link del veth-alt
    ip netns exec "$NS" nft delete table inet xudao_hy2_egress
    mv "$TMP/config-egress-disabled.yaml" "$TMP/config.yaml"
    echo "PASS: multihomed TCP, UDP, and Hysteria2 QUIC egress"
}

# With the namespace defaults above (default=2, all=0), a TUN left at
# rp_filter=2 silently drops replies injected by the userspace UDP relay, so
# the local and forwarded UDP checks below would time out.
tun_rp_filter=$(ip netns exec "$NS" cat "/proc/sys/net/ipv4/conf/$TUN/rp_filter" 2>/dev/null) ||
    tun_rp_filter=missing
if [ "$tun_rp_filter" != "0" ]; then
    fail "TUN $TUN rp_filter is '$tun_rp_filter', expected 0; injected UDP replies would be dropped"
fi

ip netns exec "$NS" python3 "$ROOT/tests/netns/client.py" || fail "local client failed"
ip netns exec "$NS" python3 "$ROOT/tests/netns/client_forwarded.py" local-tcp-dns ||
    fail "local TCP DNS failed"
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/client_forwarded.py" ||
    fail "forwarded client failed"
if grep -Fq 'query from' "$TMP/dns-v4.log" "$TMP/dns-v6.log"; then
    fail "captured UDP DNS escaped to the original peer"
fi
check_outbound_routes
[ "$(ip netns exec "$NS" ip -6 -j rule show pref 110)" = "$disjoint_rule" ] ||
    fail "hybrid startup or cleanup changed the disjoint IPv6 rule"
ip netns exec "$NS" ip -6 rule del pref 110 fwmark 0x4/0x6 lookup main protocol static

# Each hijack selector applies only to its transport on the forwarded path.
# The real peer offers both transports on port 53 to detect accidental capture.
cp "$TMP/config.yaml" "$TMP/config-both.yaml"
sed '/    - any:53/d' "$TMP/config-both.yaml" >"$TMP/config.yaml"
start_hybrid
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/client_forwarded.py" tcp-only ||
    fail "TCP-only forwarded DNS hijack failed"
stop_hybrid
assert_hybrid_cleanup

sed '\|    - tcp://any:53|d' "$TMP/config-both.yaml" >"$TMP/config.yaml"
start_hybrid
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/client_forwarded.py" udp-only ||
    fail "UDP-only forwarded DNS hijack failed"
stop_hybrid
assert_hybrid_cleanup
sed '/^  dns-hijack:/,/^    - tcp:/d' "$TMP/config-both.yaml" >"$TMP/config.yaml"
start_hybrid
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/client_forwarded.py" no-hijack ||
    fail "forwarded DNS was hijacked without selectors"
ip netns exec "$NS" python3 "$ROOT/tests/netns/client_forwarded.py" local-tcp-dns ||
    fail "disabling forwarded DNS hijack disabled local capture"
stop_hybrid
assert_hybrid_cleanup

# Disable IPv6 on every existing interface, then leave IPv6 enabled for new
# interfaces. The new TUN must not make this IPv4-only namespace look dual-stack.
# Disable DNS to test IPv4-only TUN fallback without requesting dual-stack DNS.
sed '/^dns:$/,/^$/s/^  enable: true/  enable: false/' "$TMP/config-both.yaml" >"$TMP/config.yaml"
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
ip netns exec "$NS" sysctl -qw net.ipv6.conf.default.disable_ipv6=0
start_hybrid
if ip netns exec "$NS" ip -6 rule show pref 110 | grep -q .; then
    fail "IPv4-only startup installed an IPv6 UDP rule"
fi
if [ -n "$(ip netns exec "$NS" ip -6 route show table 2024 2>/dev/null)" ]; then
    fail "IPv4-only startup installed an IPv6 UDP route"
fi
ip netns exec "$NS" nft list table inet xudao | awk '
    /meta mark set 0x0*2( |$)/ { if ($0 !~ /meta nfproto ipv4/) invalid = 1; found = 1 }
    END { exit (!found || invalid) }
' || fail "IPv4-only startup must restrict UDP marking to IPv4"
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/client_forwarded.py" dns-off-v4 ||
    fail "forwarded DNS was hijacked with the DNS service disabled"
ip netns exec "$NS" env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/tests/netns" \
    python3 -c 'from client import TRANSPARENT_TARGET, SOCKS_UDP_PORT, udp_roundtrip; udp_roundtrip(TRANSPARENT_TARGET[0], SOCKS_UDP_PORT, b"ipv4-only-tun")' ||
    fail "IPv4-only TUN UDP round trip failed"
echo "IPv6 UDP conflict rollback, retry, and IPv4-only UDP fallback ok"
stop_hybrid
assert_hybrid_cleanup

# Setup-failure cleanup: run a standalone IPv6 transparent inbound with an
# `ip` wrapper that fails only on IPv6 rule commands. The nft table must still
# be dormant, and the guard must remove it, both policy routes and the listener.
REAL_IP=$(command -v ip)
mkdir -p "$TMP/fakebin"
cat >"$TMP/fakebin/ip" <<'FAKE_IP'
#!/bin/sh
if [ "$1" = "-6" ]; then
    for arg in "$@"; do
        if [ "$arg" = "rule" ]; then
            if ! nft list table inet xudao | grep -Fq "flags dormant"; then
                echo "nft capture activated before the policy rule was installed" >&2
                exit 1
            fi
            echo "simulated IPv6 policy rule failure" >&2
            exit 1
        fi
    done
fi
exec "$REAL_IP" "$@"
FAKE_IP
chmod +x "$TMP/fakebin/ip"
cat >"$TMP/fail.toml" <<'TOML'
version = 1

[general]
mode = "rule"
log_level = "debug"

[inbounds.tproxy]
listen = "[::]:17893"
transparent = true

[[rules]]
type = "match"
target = "DIRECT"
TOML
ip netns add "$FAIL_NS"
ip netns exec "$FAIL_NS" ip link set lo up
ip netns exec "$FAIL_NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
ip netns exec "$FAIL_NS" env REAL_IP="$REAL_IP" PATH="$TMP/fakebin:$PATH" \
    "$BIN" run -f "$TMP/fail.toml" >"$TMP/fail.log" 2>&1 &
FAIL_PID=$!
attempt=0
while [ "$attempt" -lt 100 ] && kill -0 "$FAIL_PID" 2>/dev/null; do
    attempt=$((attempt + 1))
    sleep 0.1
done
if kill -0 "$FAIL_PID" 2>/dev/null; then
    kill -KILL "$FAIL_PID" 2>/dev/null || true
    fail "xudao did not exit after the simulated IPv6 policy failure"
fi
wait "$FAIL_PID" 2>/dev/null || true
FAIL_PID=
if ! grep -q "simulated IPv6 policy rule failure" "$TMP/fail.log"; then
    fail "setup-failure test did not reach the IPv6 policy rule step"
fi
if ip netns exec "$FAIL_NS" nft list table inet xudao >/dev/null 2>&1; then
    fail "nft table inet xudao survived a setup failure"
fi
if ip netns exec "$FAIL_NS" ip rule show | grep -Eq 'fwmark 0x1/(0x)?1.*2023'; then
    fail "IPv4 fwmark 0x1 rule survived a setup failure"
fi
if ip netns exec "$FAIL_NS" ip -6 rule show | grep -Eq 'fwmark 0x1/(0x)?1.*2023'; then
    fail "IPv6 fwmark 0x1 rule survived a setup failure"
fi
if [ -n "$(ip netns exec "$FAIL_NS" ip route show table 2023)" ]; then
    fail "IPv4 TCP policy routing table 2023 survived a setup failure"
fi
if [ -n "$(ip netns exec "$FAIL_NS" ip -6 route show table 2023)" ]; then
    fail "IPv6 TCP policy routing table 2023 survived a setup failure"
fi
if ip netns exec "$FAIL_NS" ss -H -ltn "sport = :$FAIL_PORT" | grep -q .; then
    fail "transparent listener on port $FAIL_PORT survived a setup failure"
fi

echo "PASS: hybrid TCP TPROXY + UDP TUN (IPv4/IPv6 TCP) network-namespace e2e"
