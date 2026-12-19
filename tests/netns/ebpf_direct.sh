#!/bin/sh
# Network-namespace end-to-end test for ABI 3 CIDR DIRECT and IPv4 UDP delivery.
# Exercises IPv4/IPv6 DIRECT, the PROXY_UDP4 consumer, TCP/DNS/QUIC punts,
# generation reloads with delayed marks, dashboard switching, missing TUN
# fallback, and cleanup.
#
# Requires root, Linux 6.18+ with BTF, bpftool, nftables, iproute2 (tc, ss),
# Python 3, and an eBPF object embedded in the binary. Build the object before
# the binary:
#
#   ./crates/xudao-ebpf/build-ebpf.sh
#   cargo build -p xudao --features ebpf
#   sudo tests/netns/ebpf_direct.sh
#
# or through the ignored Rust test:
#
#   sudo env XUDAO_NETNS_E2E=1 cargo test -p xudao-core --test netns_ebpf -- --ignored
#
# Everything runs inside throwaway network namespaces. No host interface, nft
# table, route, or TUN device is touched.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
BIN=${XUDAO_BIN:-"$ROOT/target/debug/xudao"}
NS="xudao-ebpf-$$"
CLIENT_NS="xudao-ebpf-$$-c"
ECHO_NS="xudao-ebpf-$$-e"
TUN=xde2e2
BAD_TUN=xde2e3
TCP_PORT=19000
UDP_PORT=19001
TRANSPARENT_PORT=7893
DIRECT_IP=198.51.100.2
PROXIED_IP=203.0.113.2
DIRECT6_IP=2001:db8:2::2
TMP=$(mktemp -d /tmp/xudao-ebpf.XXXXXX)
LOG="$TMP/xudao.log"
SOCKS_LOG="$TMP/socks.log"

fail() {
    echo "FAIL: $*" >&2
    if [ -f "$LOG" ]; then
        echo "--- xudao log ---" >&2
        tail -80 "$LOG" >&2 || true
    fi
    ip netns exec "$NS" tc -j filter show dev veth-s ingress >&2 || true
    for log in "$TMP"/*.log; do
        [ "$log" = "$LOG" ] && continue
        echo "--- $(basename "$log") ---" >&2
        tail -30 "$log" >&2 || true
    done
    exit 1
}

cleanup() {
    if [ -n "${HOLD_PID:-}" ]; then
        kill -KILL "$HOLD_PID" 2>/dev/null || true
        wait "$HOLD_PID" 2>/dev/null || true
    fi
    if [ -n "${XUDAO_PID:-}" ]; then
        kill -KILL "$XUDAO_PID" 2>/dev/null || true
        wait "$XUDAO_PID" 2>/dev/null || true
    fi
    for ns in "$NS" "$CLIENT_NS" "$ECHO_NS"; do
        for pid in $(ip netns pids "$ns" 2>/dev/null); do
            kill -KILL "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        done
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

[ "$(id -u)" -eq 0 ] || fail "run with sudo: root is required for eBPF, nftables, and network namespaces"
[ -x "$BIN" ] || fail "xudao binary not found at $BIN; run ./crates/xudao-ebpf/build-ebpf.sh && cargo build -p xudao --features ebpf"
command -v nft >/dev/null 2>&1 || fail "nft is required"
command -v tc >/dev/null 2>&1 || fail "tc from iproute2 is required"
command -v bpftool >/dev/null 2>&1 || fail "bpftool is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
command -v ss >/dev/null 2>&1 || fail "ss from iproute2 is required"

# The classifier symbol is only present when the binary was compiled with the
# `ebpf` feature and an object was embedded. Never skip silently.
if ! grep -aq 'xudao_classify' "$BIN"; then
    fail "binary at $BIN does not embed the eBPF classifier; run ./crates/xudao-ebpf/build-ebpf.sh && cargo build -p xudao --features ebpf"
fi
if [ "$BIN" = "$ROOT/target/debug/xudao" ] && [ ! -s "$ROOT/target/ebpf/xudao-ebpf.o" ]; then
    fail "missing $ROOT/target/ebpf/xudao-ebpf.o; run ./crates/xudao-ebpf/build-ebpf.sh first"
fi
if [ ! -r /sys/kernel/btf/vmlinux ]; then
    fail "/sys/kernel/btf/vmlinux is missing; the eBPF fast path requires kernel BTF"
fi
kernel_major=$(uname -r | cut -d. -f1)
kernel_minor=$(uname -r | cut -d. -f2 | sed 's/[^0-9].*//')
[ -n "$kernel_minor" ] || fail "cannot parse kernel release $(uname -r)"
if [ "$kernel_major" -lt 6 ] || { [ "$kernel_major" -eq 6 ] && [ "$kernel_minor" -lt 18 ]; }; then
    fail "kernel $(uname -r) is below the supported eBPF baseline (6.18)"
fi

scan_ids() {
    ip netns exec "$NS" python3 -B "$ROOT/tests/netns/ebpf_map.py" scope-abi3 veth-s "$1"
}

store_ids() {
    read -r PROG_ID STATE_ID STATS_ID <<EOF
$1
EOF
}

assert_ids() {
    current_ids=$(scan_ids "$1") || fail "cannot validate the ABI 3 classifier at generation $1"
    [ "$current_ids" = "$PROG_ID $STATE_ID $STATS_ID" ] ||
        fail "LAN ingress program or its state and stats maps changed on reload"
}

map_json() {
    ip netns exec "$NS" bpftool -j map dump id "$1" 2>/dev/null
}

stats_total() {
    map_json "$STATS_ID" | python3 "$ROOT/tests/netns/ebpf_map.py" stats "$1"
}

generation() {
    map_json "$STATE_ID" | python3 "$ROOT/tests/netns/ebpf_map.py" state
}

install_late_mark() {
    # The CIDR-only fixture can simulate a delayed mark in its own base
    # chain after conntrack and just before the production prerouting hook.
    ip netns exec "$NS" nft -f - <<EOF || fail "cannot install the simulated late $1 mark"
add chain inet xudao test_late_mark { type filter hook prerouting priority -151; policy accept; }
add rule inet xudao test_late_mark iifname "veth-s" ip saddr 10.99.0.2 ip daddr $DIRECT_IP $1 dport $2 ${4-} counter meta mark set $3
EOF
}

remove_late_mark() {
    late_listing=$(ip netns exec "$NS" nft list chain inet xudao test_late_mark) ||
        fail "cannot read the simulated late mark chain"
    late_packets=$(printf '%s\n' "$late_listing" |
        awk '/counter packets/ { for (i=1; i<NF; i++) if ($i == "packets") print $(i+1) }')
    case "$late_packets" in
        ''|*[!0-9]*) fail "expected one packet counter in the simulated late mark chain" ;;
    esac
    ip netns exec "$NS" nft -f - <<'EOF' || fail "cannot remove the simulated late mark chain"
flush chain inet xudao test_late_mark
delete chain inet xudao test_late_mark
EOF
}

proxy_commits() {
    ip netns exec "$NS" nft list chain inet xudao ebpf_udp4 |
        awk '/xudao eBPF commit/ { for (i=1; i<NF; i++) if ($i == "packets") print $(i+1) }'
}

prerouting_first_rule() {
    ip netns exec "$NS" nft list chain inet xudao prerouting 2>/dev/null |
        sed -n '/policy accept;/,$p' |
        sed '1d' |
        sed '/^[[:space:]]*$/d' |
        sed -n '1s/^[[:space:]]*//p'
}

assert_log() {
    grep -Fq "$1" "$LOG" || fail "xudao log is missing: $1"
}

assert_no_flow() {
    marker=$1
    target=$2
    if grep -F "$marker" "$LOG" 2>/dev/null | grep -Fq "$target"; then
        fail "unexpected userspace flow: $marker for $target"
    fi
}

assert_flow() {
    marker=$1
    target=$2
    outbound=$3
    lines=$(grep -F "$marker" "$LOG" 2>/dev/null | grep -F "$target" || true)
    [ -n "$lines" ] || fail "missing $marker for $target"
    printf '%s\n' "$lines" | grep -Fq "outbound=$outbound" ||
        fail "$marker for $target did not select outbound $outbound"
}

dashboard() {
    ip netns exec "$NS" python3 -B "$ROOT/tests/netns/ebpf_dashboard.py" "$@" ||
        fail "dashboard $* failed"
}

dashboard_tcp() {
    # The mock logs CONNECT before echoing. Count only this new flow.
    pattern="socks connect $1 $TCP_PORT"
    expected=$(grep -Fxc "$pattern" "$SOCKS_LOG" || true)
    if [ "$2" = PROXY ]; then
        expected=$((expected + 1))
    fi
    ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
        tcp "$1" "$TCP_PORT" "dashboard-$2" || fail "dashboard TCP probe to $1 failed"
    actual=$(grep -Fxc "$pattern" "$SOCKS_LOG" || true)
    [ "$actual" -eq "$expected" ] || fail "$2 for $1 expected $expected SOCKS connections, saw $actual"
}

write_config() {
    direct_target=$1
    proxied_target=${2:-PROXY}
    : >"$TMP/provider-cache.txt"
    cat >"$TMP/config.yaml" <<YAML
mode: rule
log-level: debug
allow-lan: true
mixed-port: 17890
external-controller: 127.0.0.1:11090
secret: provider-test
rule-providers:
  live: {type: http, path: provider-cache.txt, url: http://127.0.0.1:11091/rules, proxy: DIRECT, behavior: classical, format: text}

tun:
  enable: true
  device: $TUN
  stack: mips
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true
  strict-route: false
  dns-hijack:
    - any:53
  route-exclude-address:
    - 203.0.113.200/32
    - 2001:db8:3::/64

dns:
  enable: true
  listen: 127.0.0.1:11053
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - 127.0.0.1:15353

ebpf:
  # Omitted enable: Linux defaults to eligible, and this explicit LAN list
  # activates the fast path.
  interfaces:
    - veth-s
  require: true

proxies:
  - name: PROXY
    type: socks5
    server: 127.0.0.1
    port: 11080

rules:
  - RULE-SET,live,PROXY
  - IP-CIDR,198.51.100.0/24,$direct_target
  - IP-CIDR,203.0.113.0/24,$proxied_target
  - IP-CIDR6,2001:db8:2::/64,DIRECT
  - MATCH,DIRECT
YAML
}

write_bad_config() {
    cat >"$TMP/bad.yaml" <<YAML
mode: rule
log-level: debug
mixed-port: 17891

tun:
  enable: true
  device: $BAD_TUN

ebpf:
  enable: true
  interfaces:
    - veth-missing
  require: true

rules:
  - IP-CIDR,198.51.100.0/24,DIRECT
  - MATCH,DIRECT
YAML
}

for ns in "$NS" "$CLIENT_NS" "$ECHO_NS"; do
    ip netns del "$ns" 2>/dev/null || true
done

# Proxy namespace: forwarding ingress on veth-s, echo egress on veth-o, and a
# dummy default route so the proxy namespace is not a dead end.
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
# Disable IPv6 duplicate-address detection in the test namespaces. With DAD
# enabled the first IPv6 SYN can race the address becoming usable, which looks
# like a datapath failure.
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=0
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.accept_dad=0
ip netns exec "$NS" sysctl -qw net.ipv6.conf.default.accept_dad=0
ip netns exec "$NS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.forwarding=1
ip netns exec "$NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
ip netns exec "$NS" sysctl -qw net.ipv4.conf.default.rp_filter=0
ip netns exec "$NS" ip link add dummy0 type dummy
ip netns exec "$NS" ip addr add 10.11.0.2/24 dev dummy0
ip netns exec "$NS" ip link set dummy0 up
ip netns exec "$NS" ip route add default dev dummy0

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
# The DIRECT prefix is on-link; the PROXIED prefix is routed toward the same
# echo namespace so a leaked direct mark cannot silently blackhole it.
ip netns exec "$NS" ip route add 203.0.113.0/24 dev veth-o
ip netns exec "$ECHO_NS" ip addr add 198.51.100.2/24 dev veth-e
ip netns exec "$ECHO_NS" ip addr add 203.0.113.2/24 dev veth-e
ip netns exec "$ECHO_NS" ip -6 addr add 2001:db8:2::2/64 dev veth-e
ip netns exec "$ECHO_NS" ip link set veth-e up
ip netns exec "$ECHO_NS" ip route add default via 198.51.100.1 dev veth-e
ip netns exec "$ECHO_NS" ip -6 route add default via 2001:db8:2::1 dev veth-e
ip netns exec "$ECHO_NS" sysctl -qw net.ipv4.conf.veth-e.rp_filter=0

# Real echo servers on all three prefixes: 198.51.100.2 and 2001:db8:2::2
# must be reached by kernel forwarding, 203.0.113.2 only matters to the
# userspace TUN/SOCKS path.
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" \
    "$DIRECT_IP" "$TCP_PORT" "$UDP_PORT" >"$TMP/echo-direct.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" \
    "$PROXIED_IP" "$TCP_PORT" "$UDP_PORT" >"$TMP/echo-proxied.log" 2>&1 &
ip netns exec "$ECHO_NS" python3 "$ROOT/tests/netns/echo_servers.py" \
    "$DIRECT6_IP" "$TCP_PORT" "$UDP_PORT" >"$TMP/echo-direct6.log" 2>&1 &
ip netns exec "$NS" python3 "$ROOT/tests/netns/mock_dns.py" >"$TMP/dns.log" 2>&1 &
ip netns exec "$NS" python3 "$ROOT/tests/netns/mock_socks5.py" >"$SOCKS_LOG" 2>&1 &
sleep 1

ip netns exec "$NS" ip -4 route add 198.51.100.250/32 dev veth-o table 2023
ip netns exec "$NS" nft add table inet foreign_sentinel
write_config DIRECT
ip netns exec "$NS" "$BIN" run -f "$TMP/config.yaml" >"$LOG" 2>&1 &
XUDAO_PID=$!

ready=0
attempt=0
while [ "$attempt" -lt 200 ]; do
    if ! kill -0 "$XUDAO_PID" 2>/dev/null; then
        fail "xudao exited during startup"
    fi
    if grep -q 'eBPF fast path started' "$LOG" 2>/dev/null &&
        ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1 &&
        ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1 &&
        [ "$(prerouting_first_rule)" = 'meta mark 0x00000010 jump ebpf_udp4 comment "xudao eBPF request"' ]; then
        ready=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$ready" -eq 1 ] || fail "xudao did not publish a started eBPF DIRECT fast path"
ids=$(scan_ids 1) || fail "LAN ingress did not publish ABI 3 generation 1"
store_ids "$ids"

echo "state: ABI 3 generation 1 with verified active IPv4 and IPv6 LPM maps"
echo "nft: the request consumer precedes the normal DIRECT jump"
echo "tc: xudao_classify program $PROG_ID attached to veth-s ingress"

direct_before=$(stats_total 0) || fail "cannot read XUDAO_STATS index 0"
punt_before=$(stats_total 17) || fail "cannot read XUDAO_STATS index 17"
requests_before=$(stats_total 16)
commits_before=$(proxy_commits)
direct6_before=$(stats_total 1) || fail "cannot read XUDAO_STATS index 1"

# 1. Forwarded TCP to the DIRECT prefix. Success alone is not enough: a
#    userspace DIRECT relay would also reach the echo, so also require that no
#    userspace connection was opened and that the kernel DIRECT counter grew.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    tcp "$DIRECT_IP" "$TCP_PORT" direct-tcp
sleep 0.2
direct_after_tcp=$(stats_total 0) || fail "cannot read XUDAO_STATS index 0"
[ "$direct_after_tcp" -gt "$direct_before" ] ||
    fail "DIRECT IPv4 counter (index 0) did not increase for forwarded TCP: $direct_before -> $direct_after_tcp"
assert_no_flow connecting "$DIRECT_IP:$TCP_PORT"
if grep -Fq "$DIRECT_IP" "$SOCKS_LOG"; then
    fail "direct TCP traffic reached the mock SOCKS server"
fi

# 2. Forwarded UDP to the DIRECT prefix. UDP proves the TUN capture was
#    bypassed, not just that the userspace rules chose DIRECT.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    udp "$DIRECT_IP" "$UDP_PORT" direct-udp
sleep 0.2
direct_after_udp=$(stats_total 0) || fail "cannot read XUDAO_STATS index 0"
[ "$direct_after_udp" -gt "$direct_after_tcp" ] ||
    fail "DIRECT IPv4 counter (index 0) did not increase for forwarded UDP: $direct_after_tcp -> $direct_after_udp"
assert_no_flow "opening UDP flow" "$DIRECT_IP:$UDP_PORT"
if grep -Fq "$DIRECT_IP" "$SOCKS_LOG"; then
    fail "direct UDP traffic reached the mock SOCKS server"
fi
echo "direct: forwarded TCP/UDP echoed without a userspace flow (DIRECT counter $direct_before -> $direct_after_udp)"

# Required eBPF must retain both DIRECT and PROXY rules after a rejected switch.
dashboard reject global
dashboard reject direct
assert_ids 1

# 2b. Forwarded IPv6 TCP/UDP to the explicit IP-CIDR6 DIRECT prefix. The
#     DIRECT IPv6 counter proves the classifier parsed the IPv6 header and the
#     userspace plan published the v6 prefix; the no-flow checks prove neither
#     TPROXY nor the TUN capture accepted the traffic.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    tcp "$DIRECT6_IP" "$TCP_PORT" direct6-tcp
sleep 0.2
direct6_after_tcp=$(stats_total 1) || fail "cannot read XUDAO_STATS index 1"
[ "$direct6_after_tcp" -gt "$direct6_before" ] ||
    fail "DIRECT IPv6 counter (index 1) did not increase for forwarded TCP: $direct6_before -> $direct6_after_tcp"
assert_no_flow connecting "[$DIRECT6_IP]:$TCP_PORT"
if grep -Fq "$DIRECT6_IP" "$SOCKS_LOG"; then
    fail "direct IPv6 TCP traffic reached the mock SOCKS server"
fi

ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    udp "$DIRECT6_IP" "$UDP_PORT" direct6-udp
sleep 0.2
direct6_after_udp=$(stats_total 1) || fail "cannot read XUDAO_STATS index 1"
[ "$direct6_after_udp" -gt "$direct6_after_tcp" ] ||
    fail "DIRECT IPv6 counter (index 1) did not increase for forwarded UDP: $direct6_after_tcp -> $direct6_after_udp"
assert_no_flow "opening UDP flow" "[$DIRECT6_IP]:$UDP_PORT"
if grep -Fq "$DIRECT6_IP" "$SOCKS_LOG"; then
    fail "direct IPv6 UDP traffic reached the mock SOCKS server"
fi
echo "direct6: forwarded TCP/UDP echoed without a userspace flow (DIRECT IPv6 counter $direct6_before -> $direct6_after_udp)"

# 3. A PROXY_UDP4 prefix must punt TCP into TPROXY.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    tcp "$PROXIED_IP" "$TCP_PORT" proxied-tcp
sleep 0.2
grep -Fq "socks connect $PROXIED_IP $TCP_PORT" "$SOCKS_LOG" ||
    fail "mock SOCKS did not see CONNECT $PROXIED_IP:$TCP_PORT"
assert_flow "TCP route" "$PROXIED_IP:$TCP_PORT" PROXY
direct_after_proxy_tcp=$(stats_total 0) || fail "cannot read XUDAO_STATS index 0"
[ "$direct_after_proxy_tcp" -eq "$direct_after_udp" ] ||
    fail "proxied TCP unexpectedly increased the DIRECT counter: $direct_after_udp -> $direct_after_proxy_tcp"
punt_after_proxy_tcp=$(stats_total 17) || fail "cannot read XUDAO_STATS index 17"
[ "$punt_after_proxy_tcp" -gt "$punt_before" ] ||
    fail "ineligible proxy counter (index 17) did not increase for proxied TCP: $punt_before -> $punt_after_proxy_tcp"

[ "$(stats_total 16)" -eq "$requests_before" ] || fail "TCP emitted a UDP delivery request"

# 4. PROXY_UDP4 must commit the datagram to the existing TUN relay.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    udp "$PROXIED_IP" "$UDP_PORT" proxied-udp
sleep 0.2
grep -Fq "socks udp ('$PROXIED_IP', $UDP_PORT)" "$SOCKS_LOG" ||
    fail "mock SOCKS did not see the UDP datagram for $PROXIED_IP:$UDP_PORT"
assert_flow "opening UDP flow" "$PROXIED_IP:$UDP_PORT" PROXY
direct_after_proxy_udp=$(stats_total 0) || fail "cannot read XUDAO_STATS index 0"
[ "$direct_after_proxy_udp" -eq "$direct_after_proxy_tcp" ] ||
    fail "proxied UDP unexpectedly increased the DIRECT counter: $direct_after_proxy_tcp -> $direct_after_proxy_udp"
[ "$(stats_total 16)" -gt "$requests_before" ] || fail "TC issued no UDP delivery request"
[ "$(proxy_commits)" -gt "$commits_before" ] || fail "nft did not commit UDP delivery"
echo "PROXY: forwarded TCP punted and UDP committed to the TUN with the original reply tuple"

requests_before=$(stats_total 16)
dns_before=$(stats_total 4)
quic_before=$(stats_total 5)
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" send "$PROXIED_IP" 53
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" send "$PROXIED_IP" 443
sleep 0.2
[ "$(stats_total 4)" -gt "$dns_before" ] || fail "DNS did not punt"
[ "$(stats_total 5)" -gt "$quic_before" ] || fail "QUIC did not punt"
[ "$(stats_total 16)" -eq "$requests_before" ] || fail "DNS or QUIC emitted a delivery request"

# An explicitly excluded tuple may issue a request but must not commit.
requests_before=$(stats_total 16)
commits_before=$(proxy_commits)
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" send 203.0.113.200 "$UDP_PORT"
[ "$(stats_total 16)" -gt "$requests_before" ] || fail "excluded tuple did not exercise the guard"
[ "$(proxy_commits)" -eq "$commits_before" ] || fail "guard committed a route-excluded tuple"

# 5. Rule-map reload. An established kernel-direct TCP flow must keep working
#    through its conntrack direct mark; a new flow to the same prefix must use
#    the new PROXY rule and a new generation slot. The `[ebpf]` section is
#    unchanged, so this is an in-process plan replacement.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    hold "$DIRECT_IP" "$TCP_PORT" "$TMP/hold-ready" "$TMP/hold-go" \
    >"$TMP/hold-client.log" 2>&1 &
HOLD_PID=$!
attempt=0
while [ "$attempt" -lt 100 ] && [ ! -f "$TMP/hold-ready" ]; do
    if ! kill -0 "$HOLD_PID" 2>/dev/null; then
        wait "$HOLD_PID" || true
        fail "held direct TCP client failed before the reload"
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ -f "$TMP/hold-ready" ] || fail "held direct TCP client did not become ready"

write_config PROXY
kill -HUP "$XUDAO_PID" || fail "cannot send SIGHUP to xudao"
reloaded=0
attempt=0
while [ "$attempt" -lt 200 ]; do
    if ! kill -0 "$XUDAO_PID" 2>/dev/null; then
        fail "xudao exited during the reload"
    fi
    if grep -q 'configuration reloaded' "$LOG" 2>/dev/null &&
        [ "$(generation 2>/dev/null)" = "2" ]; then
        reloaded=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$reloaded" -eq 1 ] || fail "the reload did not publish fast-path generation 2"
assert_ids 2
echo "reload: same pid, new plan generation 2, fast path re-enabled"

touch "$TMP/hold-go"
if ! wait "$HOLD_PID"; then
    fail "the established direct TCP flow broke across the reload"
fi
HOLD_PID=
grep -q 'held tcp ok' "$TMP/hold-client.log" ||
    fail "held direct TCP client did not complete after the reload"

# Inject an old DIRECT mark at the consumer boundary to simulate an skb
# delayed across publication. A fresh flow must still use the new policy.
install_late_mark tcp "$TCP_PORT" 0x8 'tcp flags & (syn | ack) == syn'
# A new connection to the same prefix must now use the PROXY rule. The held
# flow must not have produced a second CONNECT, so exactly one is expected.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    tcp "$DIRECT_IP" "$TCP_PORT" reloaded-proxy
sleep 0.2
connect_count=$(grep -c "socks connect $DIRECT_IP $TCP_PORT" "$SOCKS_LOG" || true)
[ "$connect_count" -eq 1 ] ||
    fail "expected exactly one proxied CONNECT for $DIRECT_IP:$TCP_PORT after reload, saw $connect_count (the established direct flow must stay direct)"
if ! grep -Eq "configuration reloaded" "$LOG"; then
    fail "reload completion was not logged"
fi
remove_late_mark
[ "$late_packets" -ge 1 ] || fail "no initial TCP SYN received the simulated late DIRECT mark"
echo "reload: a late DIRECT mark could not bypass PROXY and the held DIRECT flow survived"

# Return the first prefix to DIRECT. A new UDP flow still visits userspace
# after the barrier so it cannot split an unanswered live relay session.
write_config DIRECT
kill -HUP "$XUDAO_PID"
attempt=0
while [ "$(generation 2>/dev/null)" != "3" ] && [ "$attempt" -lt 100 ]; do
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$(generation)" = "3" ] || fail "the second reload did not reuse the slot with a fresh generation"
assert_ids 3
# Inject a late UDP capture request. The live snapshot chooses DIRECT.
install_late_mark udp "$UDP_PORT" 0x10
commits_before=$(proxy_commits)
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" udp "$DIRECT_IP" "$UDP_PORT" reloaded-direct
assert_flow "opening UDP flow" "$DIRECT_IP:$UDP_PORT" DIRECT
[ "$(proxy_commits)" -gt "$commits_before" ] || fail "late UDP request missed the live relay"
remove_late_mark
[ "$late_packets" -eq 1 ] || fail "expected one simulated late UDP request, saw $late_packets"

# Publish a DIRECT-only plan first. Its retained request chain clears old
# marks without committing new UDP deliveries.
write_config DIRECT DIRECT
kill -HUP "$XUDAO_PID" || fail "cannot publish the DIRECT-only plan"
attempt=0
while [ "$(generation 2>/dev/null)" != "4" ] && [ "$attempt" -lt 100 ]; do
    kill -0 "$XUDAO_PID" 2>/dev/null || fail "xudao exited during the DIRECT-only reload"
    attempt=$((attempt + 1))
    sleep 0.1
done
assert_ids 4
request_chain=$(ip netns exec "$NS" nft list chain inet xudao ebpf_udp4) ||
    fail "cannot verify the retained IPv4 UDP request chain"
case "$request_chain" in
    *'xudao eBPF commit'*) fail "DIRECT-only generation still has an active UDP redirect" ;;
esac

# Keep the owned TUN default intact for periodic capture checks. Only the
# PROXY_UDP4 candidate requires every IPv4 route in table 2024 to use the TUN.
ip netns exec "$NS" ip -4 route add blackhole 192.0.2.1/32 table 2024 proto 99
write_config PROXY
reject_log_start=$(wc -l <"$LOG")
kill -HUP "$XUDAO_PID" || fail "cannot attempt a PROXY reload with a conflicting route"
attempt=0
rejected=0
while [ "$attempt" -lt 100 ]; do
    kill -0 "$XUDAO_PID" 2>/dev/null || fail "xudao exited during reload with a conflicting route"
    if tail -n "+$((reject_log_start + 1))" "$LOG" |
        grep -F 'eBPF reload rejected' | grep -q 'ebpf.redirect.route'; then
        rejected=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$rejected" -eq 1 ] || fail "route conflict in table 2024 did not reject the candidate reload"
assert_ids 4
direct_before_rejection_probe=$(stats_total 0) || fail "cannot read DIRECT counter after rejected reload"
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    tcp "$DIRECT_IP" "$TCP_PORT" rejected-reload-direct
[ "$(stats_total 0)" -gt "$direct_before_rejection_probe" ] ||
    fail "old DIRECT publication did not classify TCP with the conflicting route in place"
[ "$(grep -c "socks connect $DIRECT_IP $TCP_PORT" "$SOCKS_LOG" || true)" -eq "$connect_count" ] ||
    fail "the rejected PROXY candidate relayed the TCP probe"
assert_ids 4
echo "reload: route conflict in table 2024 rejected the PROXY plan and generation 4 still forwards TCP"
ip netns exec "$NS" python3 "$ROOT/tests/netns/provider_update.py" "$TMP/provider-cache.txt" reject
assert_ids 4
ip netns exec "$NS" ip -4 route del blackhole 192.0.2.1/32 table 2024 proto 99
ip netns exec "$NS" python3 "$ROOT/tests/netns/provider_update.py" "$TMP/provider-cache.txt" accept
assert_ids 5
requests_before=$(stats_total 16)
commits_before=$(proxy_commits)
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" udp "$DIRECT_IP" "$UDP_PORT" provider-proxy
[ "$(stats_total 16)" -gt "$requests_before" ] || fail "the updated prefix did not request UDP delivery"
[ "$(proxy_commits)" -gt "$commits_before" ] || fail "the updated prefix did not reach the TUN relay"
assert_flow "opening UDP flow" "$DIRECT_IP:$UDP_PORT" PROXY
echo "provider PUT rejected the route conflict, then committed its cache and forwarded UDP after the conflict cleared"

# 6. Graceful shutdown must preserve an administrator's egress filter,
# even when the daemon created its clsact qdisc.
ip netns exec "$NS" tc filter add dev veth-s egress pref 123 matchall action pass
kill -TERM "$XUDAO_PID" 2>/dev/null || true
attempt=0
while [ "$attempt" -lt 150 ] && kill -0 "$XUDAO_PID" 2>/dev/null; do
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
if ip netns exec "$NS" tc filter show dev veth-s ingress 2>/dev/null | grep -q xudao_classify; then
    fail "xudao_classify filter still attached after shutdown"
fi
ip netns exec "$NS" tc filter show dev veth-s egress | grep -q 'pref 123' ||
    fail "cleanup removed a foreign egress filter"
ip netns exec "$NS" tc qdisc del dev veth-s clsact
if ip netns exec "$NS" bpftool -j prog show id "$PROG_ID" >/dev/null 2>&1; then
    fail "xudao_classify program $PROG_ID still loaded after shutdown"
fi
for map_id in "$STATE_ID" "$STATS_ID"; do
    if ip netns exec "$NS" bpftool -j map show id "$map_id" >/dev/null 2>&1; then
        fail "xudao_classify map $map_id still present after shutdown"
    fi
done
if ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1; then
    fail "TUN device $TUN still exists after shutdown"
fi
if ip netns exec "$NS" ip rule show | grep -Eq 'fwmark 0x(1|2|4)/(0x)?(1|2|4)'; then
    fail "policy routing rules still exist after shutdown"
fi
if ip netns exec "$NS" ss -H -ltn "sport = :$TRANSPARENT_PORT" | grep -q .; then
    fail "transparent listener on port $TRANSPARENT_PORT still exists after shutdown"
fi
ip netns exec "$NS" ip -4 route show table 2023 | grep -q 198.51.100.250 || fail "cleanup removed a foreign route"
ip netns exec "$NS" nft list table inet foreign_sentinel >/dev/null || fail "cleanup removed a foreign table"
echo "shutdown: owned filters, maps, nft rules, TUN, and routes are gone; foreign state survived"

# 7. require = true must turn a missing interface into a startup failure, and
#    the already-started TUN/nftables state must still be cleaned up.
write_bad_config
if ip netns exec "$NS" "$BIN" run -f "$TMP/bad.yaml" >"$TMP/bad.log" 2>&1; then
    fail "startup with require=true and a missing eBPF interface unexpectedly succeeded"
fi
grep -q 'eBPF attach failure on interface' "$TMP/bad.log" ||
    fail "missing-interface startup failure did not report an eBPF attach failure"
grep -q 'veth-missing' "$TMP/bad.log" ||
    fail "missing-interface startup failure did not name the missing interface"
if ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1; then
    fail "nft table inet xudao survived a required eBPF startup failure"
fi
if ip netns exec "$NS" ip link show "$BAD_TUN" >/dev/null 2>&1; then
    fail "TUN device $BAD_TUN survived a required eBPF startup failure"
fi
if ip netns exec "$NS" tc qdisc show dev veth-s 2>/dev/null | grep -q clsact; then
    fail "clsact qdisc was created despite the missing-interface failure"
fi
echo "required: missing eBPF interface failed startup and cleaned up TUN/nftables"

# A TPROXY listener alone is usable fallback for TCP but cannot activate
# the IPv4 UDP slice. Use a proxy-only plan to exercise this prerequisite.
cat >"$TMP/no-tun.yaml" <<YAML
mode: rule
log-level: debug
tproxy-port: $TRANSPARENT_PORT
mixed-port: 17891
ebpf:
  enable: true
  interfaces: [veth-s]
  require: false
proxies:
  - name: PROXY
    type: socks5
    server: 127.0.0.1
    port: 11080
rules:
  - IP-CIDR,203.0.113.0/24,PROXY
  - MATCH,PROXY
YAML
ip netns exec "$NS" "$BIN" run -f "$TMP/no-tun.yaml" >"$TMP/no-tun.log" 2>&1 &
XUDAO_PID=$!
attempt=0
while ! grep -q 'ebpf.redirect.route' "$TMP/no-tun.log" && [ "$attempt" -lt 100 ]; do
    attempt=$((attempt + 1))
    sleep 0.1
done
grep -q 'ebpf.redirect.route' "$TMP/no-tun.log" || fail "optional startup did not report missing delivery path"
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" tcp "$PROXIED_IP" "$TCP_PORT" missing-tun-fallback
kill -TERM "$XUDAO_PID"
wait "$XUDAO_PID"
XUDAO_PID=

# A foreign policy rule reserves 0x10. Optional activation must leave it
# present and use ordinary hybrid TUN capture for UDP.
write_config DIRECT
sed 's/require: true/require: false/' "$TMP/config.yaml" >"$TMP/conflict.yaml"
ip netns exec "$NS" ip -4 rule add fwmark 0x10/0x10 table 2023 priority 115
ip netns exec "$NS" "$BIN" run -f "$TMP/conflict.yaml" >"$TMP/conflict.log" 2>&1 &
XUDAO_PID=$!
attempt=0
while ! grep -q 'ebpf.redirect.mark_conflict' "$TMP/conflict.log" && [ "$attempt" -lt 100 ]; do
    attempt=$((attempt + 1))
    sleep 0.1
done
grep -q 'ebpf.redirect.mark_conflict' "$TMP/conflict.log" || fail "foreign request mark rule was not detected"
if ip netns exec "$NS" nft list chain inet xudao ebpf_udp4 >/dev/null 2>&1; then
    fail "mark conflict installed a request consumer"
fi
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" udp "$PROXIED_IP" "$UDP_PORT" mark-conflict-fallback
# Recover from the startup conflict via reload, then recreate the conflict
# while the producer is live. The optional reload must close new decisions
# and leave the request consumer in clear-only mode.
ip netns exec "$NS" ip -4 rule del fwmark 0x10/0x10 table 2023 priority 115
kill -HUP "$XUDAO_PID"
attempt=0
while [ "$attempt" -lt 100 ]; do
    if ids=$(scan_ids 1 2>/dev/null); then
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
if [ "$attempt" -eq 100 ]; then
    ids=$(scan_ids 1) || fail "optional reload did not recover after the reservation cleared"
fi
store_ids "$ids"

# Exercise the recovered optional classifier before recreating the conflict.
# Each GLOBAL choice overrides the opposite CIDR rule on a new connection.
dashboard select DIRECT
assert_ids 1
dashboard mode global
[ "$(generation)" = 0 ] || fail "global mode left TC decisions enabled"
dashboard_tcp "$PROXIED_IP" DIRECT
dashboard select PROXY
dashboard_tcp "$DIRECT_IP" PROXY

dashboard mode direct
[ "$(generation)" = 0 ] || fail "direct mode left TC decisions enabled"
dashboard_tcp "$PROXIED_IP" DIRECT

dashboard mode rule
[ "$(generation)" -gt 0 ] || fail "rule mode did not resume TC decisions"
direct_before=$(stats_total 0)
dashboard_tcp "$DIRECT_IP" DIRECT
[ "$(stats_total 0)" -gt "$direct_before" ] || fail "restored DIRECT rule did not classify TCP"
dashboard_tcp "$PROXIED_IP" PROXY
echo "dashboard: GLOBAL selection and rule/global/direct/rule switching applied to new TCP flows"

# Ignore any degradation already logged while leaving rule mode.
log_start=$(wc -l <"$TMP/conflict.log")
ip netns exec "$NS" ip -4 rule add fwmark 0x10/0x10 table 2023 priority 115
kill -HUP "$XUDAO_PID"
attempt=0
until tail -n "+$((log_start + 1))" "$TMP/conflict.log" | grep -Fq 'ebpf.reload.degraded'; do
    [ "$attempt" -lt 100 ] || fail "optional reload did not report degradation"
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$(generation)" = "0" ] || fail "optional reload left its producer active"
[ "$(proxy_commits)" = "" ] || fail "optional reload left the request delivery rule active"
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" udp "$PROXIED_IP" "$UDP_PORT" degraded-reload-fallback
kill -TERM "$XUDAO_PID"
wait "$XUDAO_PID"
XUDAO_PID=
ip netns exec "$NS" ip -4 rule show | grep -q 'fwmark 0x10/0x10' || fail "foreign policy rule was removed"

echo "PASS: ABI 3 CIDR DIRECT and PROXY_UDP4 network-namespace e2e"
