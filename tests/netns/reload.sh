#!/bin/sh
# Network-namespace end-to-end test for zero-downtime configuration reload.
#
# Requires root, nftables, iproute2, and Python 3. Run:
#
#   cargo build -p xudao
#   sudo tests/netns/reload.sh
#
# or through the ignored Rust test:
#
#   sudo env XUDAO_NETNS_E2E=1 cargo test -p xudao-core --test netns_reload -- --ignored
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
BIN=${XUDAO_BIN:-"$ROOT/target/debug/xudao"}
NS="xudao-reload-$$"
PORT=17893
TARGET=203.0.113.5
TARGET_PORT=19003
TMP=$(mktemp -d /tmp/xudao-reload.XXXXXX)
LOG="$TMP/xudao.log"
MARKER="$TMP/continue"

fail() {
    echo "FAIL: $*" >&2
    if [ -f "$LOG" ]; then
        echo "--- xudao log ---" >&2
        tail -80 "$LOG" >&2 || true
    fi
    if [ -f "$TMP/live.log" ]; then
        echo "--- live client ---" >&2
        cat "$TMP/live.log" >&2 || true
    fi
    exit 1
}

cleanup() {
    for pid in "${LIVE_PID:-}" "${XUDAO_PID:-}" "${ECHO_PID:-}"; do
        [ -n "$pid" ] || continue
        kill -KILL "$pid" 2>/dev/null || true
    done
    for pid in $(ip netns pids "$NS" 2>/dev/null); do
        kill -KILL "$pid" 2>/dev/null || true
    done
    ip netns del "$NS" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

[ "$(id -u)" -eq 0 ] || fail "run with sudo: root is required for nftables and network namespaces"
[ -x "$BIN" ] || fail "xudao binary not found at $BIN; run cargo build -p xudao first"
command -v nft >/dev/null 2>&1 || fail "nft is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
command -v ss >/dev/null 2>&1 || fail "ss from iproute2 is required"

cat >"$TMP/config.toml" <<'TOML'
version = 1

[general]
mode = "rule"
log_level = "debug"

[inbounds.tproxy]
listen = "127.0.0.1:17893"
transparent = true
block_quic = false

[[rules]]
type = "match"
target = "DIRECT"
TOML

cat >"$TMP/live_client.py" <<'PY'
import os
import socket
import sys
import time

target = ("203.0.113.5", 19003)
marker = sys.argv[1]
connection = socket.create_connection(target, 5)
connection.settimeout(10)
connection.sendall(b"live-before")
assert connection.recv(64) == b"live-before"
print("READY", flush=True)
deadline = time.time() + 15
while not os.path.exists(marker):
    if time.time() > deadline:
        raise SystemExit("timed out waiting for the reload marker")
    time.sleep(0.05)
connection.sendall(b"live-after")
data = connection.recv(64)
assert data == b"live-after", data
print("ALIVE", flush=True)
connection.close()
PY

cat >"$TMP/pre_connection.py" <<'PY'
import socket

connection = socket.create_connection(("203.0.113.5", 19003), 5)
connection.settimeout(5)
connection.sendall(b"pre-reload")
assert connection.recv(64) == b"pre-reload"
connection.close()
print("PRE OK", flush=True)
PY

cat >"$TMP/post_connection.py" <<'PY'
import socket

data = b""
try:
    connection = socket.create_connection(("203.0.113.5", 19003), 5)
    connection.settimeout(5)
    connection.sendall(b"post-reload")
    data = connection.recv(64)
except (ConnectionResetError, BrokenPipeError):
    data = b""
assert data == b"", data
print("REJECTED", flush=True)
PY

cleanup_before_start() {
    ip netns del "$NS" 2>/dev/null || true
}
cleanup_before_start

ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add "$TARGET/32" dev lo
ip netns exec "$NS" ip link show lo >/dev/null 2>&1 || fail "loopback setup failed"

ip netns exec "$NS" python3 "$ROOT/tests/netns/echo_servers.py" "$TARGET" >"$TMP/echo.log" 2>&1 &
ECHO_PID=$!
sleep 1

ip netns exec "$NS" "$BIN" run -f "$TMP/config.toml" >"$LOG" 2>&1 &
XUDAO_PID=$!

ready=0
attempt=0
while [ "$attempt" -lt 100 ]; do
    if ! kill -0 "$XUDAO_PID" 2>/dev/null; then
        break
    fi
    if ip netns exec "$NS" nft list table inet xudao >/dev/null 2>&1 &&
        ip netns exec "$NS" ss -H -ltn "sport = :$PORT" | grep -q . &&
        ip netns exec "$NS" ss -H -ltn "sport = :$TARGET_PORT" | grep -q .; then
        ready=1
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
[ "$ready" -eq 1 ] || fail "xudao did not start the transparent listener"

# A fresh connection before reload must reach the echo server through DIRECT.
ip netns exec "$NS" python3 "$TMP/pre_connection.py" || fail "pre-reload connection failed"

# Hold one proxied connection open across the reload.
ip netns exec "$NS" python3 "$TMP/live_client.py" "$MARKER" >"$TMP/live.log" 2>&1 &
LIVE_PID=$!
attempt=0
while [ "$attempt" -lt 100 ]; do
    grep -q READY "$TMP/live.log" 2>/dev/null && break
    kill -0 "$LIVE_PID" 2>/dev/null || fail "live client exited before READY"
    attempt=$((attempt + 1))
    sleep 0.1
done
grep -q READY "$TMP/live.log" 2>/dev/null || fail "live client never became ready"
pid_before=$XUDAO_PID

# Rewrite only the rule, then reload with SIGHUP.
sed 's/target = "DIRECT"/target = "REJECT"/' "$TMP/config.toml" >"$TMP/config.next"
mv "$TMP/config.next" "$TMP/config.toml"
kill -HUP "$XUDAO_PID"

attempt=0
while [ "$attempt" -lt 100 ]; do
    grep -q "configuration reloaded" "$LOG" 2>/dev/null && break
    kill -0 "$XUDAO_PID" 2>/dev/null || fail "xudao exited during reload"
    attempt=$((attempt + 1))
    sleep 0.1
done
grep -q "configuration reloaded" "$LOG" 2>/dev/null || fail "xudao did not apply the reload"

pid_after=$(ps -o pid= -p "$XUDAO_PID" 2>/dev/null | tr -d ' ')
[ "$pid_before" = "$pid_after" ] || fail "reload changed the process PID: $pid_before -> $pid_after"
kill -0 "$XUDAO_PID" 2>/dev/null || fail "xudao is not running after reload"

# The existing connection must survive the reload and keep echoing.
: >"$MARKER"
attempt=0
while [ "$attempt" -lt 100 ] && kill -0 "$LIVE_PID" 2>/dev/null; do
    attempt=$((attempt + 1))
    sleep 0.1
done
if kill -0 "$LIVE_PID" 2>/dev/null; then
    fail "live connection did not finish after reload"
fi
wait "$LIVE_PID" 2>/dev/null || true
LIVE_PID=
grep -q ALIVE "$TMP/live.log" || fail "existing connection did not survive the reload"
grep -q "configuration reloaded" "$LOG" || fail "reload was not logged"

# A new connection must now hit the new REJECT rule.
ip netns exec "$NS" python3 "$TMP/post_connection.py" || fail "new connection was not rejected after reload"

pid_final=$(ps -o pid= -p "$XUDAO_PID" 2>/dev/null | tr -d ' ')
[ "$pid_before" = "$pid_final" ] || fail "process PID changed during the reload"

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
if ip netns exec "$NS" ss -H -ltn "sport = :$PORT" | grep -q .; then
    fail "transparent listener on port $PORT still exists after shutdown"
fi

echo "PASS: in-process SIGHUP reload kept the process and live TCP connection, and applied the new rule"
