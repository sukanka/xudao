#!/bin/sh
# Network-namespace end-to-end test for the eBPF DIRECT fast path.
#
# Proves, with real forwarded traffic, that:
#
# - the TC classifier attached to the forwarding ingress marks IPv4 and IPv6
#   DIRECT prefixes in the kernel, so neither TPROXY nor the UDP/TUN capture
#   handles them;
# - a proxied prefix is punted to the existing TPROXY/TUN/userspace datapath
#   even though the plan also carries a terminal MATCH,DIRECT default;
# - XUDAO_STATE and XUDAO_STATS publish the expected ABI, generation, and
#   per-packet counters;
# - a rule-map reload swaps DIRECT to PROXY in process, and an established
#   direct TCP flow keeps working through its conntrack mark;
# - SIGTERM removes the filter, qdisc, maps, and nft direct jump;
# - require = true turns a missing eBPF interface into a startup error that
#   still cleans up the TUN and nftables state.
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

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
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

map_json() {
    ip netns exec "$NS" bpftool -j map dump name "$1" 2>/dev/null
}

stats_total() {
    map_json XUDAO_STATS | python3 "$ROOT/tests/netns/ebpf_map.py" stats "$1"
}

state_field() {
    map_json XUDAO_STATE | python3 "$ROOT/tests/netns/ebpf_map.py" state "$1"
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

fast_path_ready() {
    [ "$(state_field abi_version 2>/dev/null)" = "1" ] &&
        [ "$(state_field enabled 2>/dev/null)" = "1" ] &&
        [ "$(state_field active_gen 2>/dev/null)" = "0" ]
}

write_config() {
    direct_target=$1
    cat >"$TMP/config.yaml" <<YAML
mode: rule
log-level: debug
allow-lan: true
mixed-port: 17890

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
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/15
  nameserver:
    - 127.0.0.1:15353

ebpf:
  enable: true
  interfaces:
    - veth-s
  require: true

proxies:
  - name: PROXY
    type: socks5
    server: 127.0.0.1
    port: 11080

rules:
  - IP-CIDR,198.51.100.0/24,$direct_target
  - IP-CIDR,203.0.113.0/24,PROXY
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

write_config DIRECT
ip netns exec "$NS" "$BIN" run -f "$TMP/config.yaml" >"$LOG" 2>&1 &
XUDAO_PID=$!

ready=0
attempt=0
while [ "$attempt" -lt 200 ]; do
    if ! kill -0 "$XUDAO_PID" 2>/dev/null; then
        fail "xudao exited during startup"
    fi
    if grep -q 'eBPF DIRECT fast path started' "$LOG" 2>/dev/null &&
        ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1 &&
        ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1 &&
        [ "$(prerouting_first_rule)" = "jump direct" ] &&
        ip netns exec "$NS" bpftool -j prog show name xudao_classify 2>/dev/null | grep -q xudao_classify &&
        ip netns exec "$NS" tc filter show dev veth-s ingress 2>/dev/null | grep -q xudao_classify &&
        fast_path_ready; then
        ready=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$ready" -eq 1 ] || fail "xudao did not publish a started eBPF DIRECT fast path"

echo "state: abi=1 enabled=1 active_gen=0"
echo "nft: jump direct is the first prerouting rule"
echo "tc: xudao_classify attached to veth-s ingress"
ip netns exec "$NS" bpftool -j prog show name xudao_classify >"$TMP/prog.json"

direct_before=$(stats_total 0) || fail "cannot read XUDAO_STATS index 0"
punt_before=$(stats_total 11) || fail "cannot read XUDAO_STATS index 11"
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

# 3. Forwarded TCP to the PUNT prefix must take TPROXY into the userspace
#    engine and the mock SOCKS outbound. The more specific PUNT entry is what
#    overrides the terminal MATCH,DIRECT default.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    tcp "$PROXIED_IP" "$TCP_PORT" proxied-tcp
sleep 0.2
grep -Fq "socks connect $PROXIED_IP $TCP_PORT" "$SOCKS_LOG" ||
    fail "mock SOCKS did not see CONNECT $PROXIED_IP:$TCP_PORT"
assert_flow connecting "$PROXIED_IP:$TCP_PORT" PROXY
direct_after_proxy_tcp=$(stats_total 0) || fail "cannot read XUDAO_STATS index 0"
[ "$direct_after_proxy_tcp" -eq "$direct_after_udp" ] ||
    fail "proxied TCP unexpectedly increased the DIRECT counter: $direct_after_udp -> $direct_after_proxy_tcp"
punt_after_proxy_tcp=$(stats_total 11) || fail "cannot read XUDAO_STATS index 11"
[ "$punt_after_proxy_tcp" -gt "$punt_before" ] ||
    fail "rule-punt counter (index 11) did not increase for proxied TCP: $punt_before -> $punt_after_proxy_tcp"

# 4. Forwarded UDP to the PUNT prefix must take the TUN capture and the
#    userspace UDP relay; the mock SOCKS UDP association echoes it back.
ip netns exec "$CLIENT_NS" python3 "$ROOT/tests/netns/ebpf_client.py" \
    udp "$PROXIED_IP" "$UDP_PORT" proxied-udp
sleep 0.2
grep -Fq "socks udp ('$PROXIED_IP', $UDP_PORT)" "$SOCKS_LOG" ||
    fail "mock SOCKS did not see the UDP datagram for $PROXIED_IP:$UDP_PORT"
assert_flow "opening UDP flow" "$PROXIED_IP:$UDP_PORT" PROXY
direct_after_proxy_udp=$(stats_total 0) || fail "cannot read XUDAO_STATS index 0"
[ "$direct_after_proxy_udp" -eq "$direct_after_proxy_tcp" ] ||
    fail "proxied UDP unexpectedly increased the DIRECT counter: $direct_after_proxy_tcp -> $direct_after_proxy_udp"
punt_after_proxy_udp=$(stats_total 11) || fail "cannot read XUDAO_STATS index 11"
[ "$punt_after_proxy_udp" -gt "$punt_after_proxy_tcp" ] ||
    fail "rule-punt counter (index 11) did not increase for proxied UDP: $punt_after_proxy_tcp -> $punt_after_proxy_udp"
echo "punt: proxied TCP/UDP used userspace PROXY (rule-punt counter $punt_before -> $punt_after_proxy_udp)"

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
        [ "$(state_field enabled 2>/dev/null)" = "1" ] &&
        [ "$(state_field active_gen 2>/dev/null)" = "1" ]; then
        reloaded=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$reloaded" -eq 1 ] || fail "the reload did not publish fast-path generation 1"
echo "reload: same pid, new plan generation 1, fast path re-enabled"

touch "$TMP/hold-go"
if ! wait "$HOLD_PID"; then
    fail "the established direct TCP flow broke across the reload"
fi
HOLD_PID=
grep -q 'held tcp ok' "$TMP/hold-client.log" ||
    fail "held direct TCP client did not complete after the reload"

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
punt_after_reload=$(stats_total 11) || fail "cannot read XUDAO_STATS index 11"
[ "$punt_after_reload" -gt "$punt_after_proxy_udp" ] ||
    fail "rule-punt counter did not increase for the reloaded PROXY flow: $punt_after_proxy_udp -> $punt_after_reload"
echo "reload: new flow used PROXY on generation 1 (rule-punt counter $punt_after_proxy_udp -> $punt_after_reload); held direct flow stayed direct"

# 6. Graceful shutdown must remove every kernel artifact this process created.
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
if ip netns exec "$NS" tc qdisc show dev veth-s 2>/dev/null | grep -q clsact; then
    fail "clsact qdisc still present on veth-s after shutdown"
fi
if [ -n "$(ip netns exec "$NS" bpftool -j prog show name xudao_classify 2>/dev/null | grep -v '^\[\]$' || true)" ]; then
    fail "xudao_classify program still loaded after shutdown"
fi
if ip netns exec "$NS" bpftool -j map dump name XUDAO_STATE 2>/dev/null | grep -q .; then
    fail "XUDAO_STATE map still present after shutdown"
fi
if ip netns exec "$NS" ip link show "$TUN" >/dev/null 2>&1; then
    fail "TUN device $TUN still exists after shutdown"
fi
if ip netns exec "$NS" ip rule show | grep -Eq 'fwmark 0x(1|2|4)/(0x)?(1|2|4)'; then
    fail "policy routing rules still exist after shutdown"
fi
if ip netns exec "$NS" ss -H -ltn "sport = :$TRANSPARENT_PORT" | grep -q .; then
    fail "transparent listener on port $TRANSPARENT_PORT still exists after shutdown"
fi
echo "shutdown: filter, clsact, maps, nft jump, TUN, policy routes, and listener are gone"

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

echo "PASS: eBPF DIRECT bypass and punt network-namespace e2e"
