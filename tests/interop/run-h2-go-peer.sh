#!/usr/bin/env bash
# Build and run the independent Go HTTP/2 PUT reference fixture, then execute
# the env-gated wire test against it.
#
# The fixture is hand-written for xudao and is not xray, v2ray, mihomo, or any
# other upstream proxy. It validates only the HTTP/2 PUT envelope and the
# VLESS/VMess request bytes that this client emits. mihomo's gRPC transport is
# covered separately by tests/interop/run-mihomo.sh.
#
# Everything stays on loopback. The fixture listens on port 0, so the kernel
# picks a bounded ephemeral port that is released when the script exits.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"
PID=""

cleanup() {
    if [ -n "$PID" ]; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 50); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

if ! command -v go >/dev/null 2>&1; then
    echo "go toolchain not found; the independent H2 PUT fixture needs Go" >&2
    exit 1
fi

GO_BIN="$TMP/h2-go-peer"
(
    cd "$ROOT/tests/interop/h2-go-peer"
    go build -trimpath -o "$GO_BIN" .
)

"$GO_BIN" -addr 127.0.0.1:0 -report "$TMP/report.txt" >"$TMP/peer.out" 2>"$TMP/peer.err" &
PID=$!

ready=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        echo "independent Go HTTP/2 PUT fixture exited during startup" >&2
        cat "$TMP/peer.err" >&2
        exit 1
    fi
    if grep -q '^LISTEN=' "$TMP/peer.out"; then
        ready=1
        break
    fi
    sleep 0.05
done
if [ "$ready" -ne 1 ]; then
    echo "independent Go HTTP/2 PUT fixture did not report a listen address" >&2
    cat "$TMP/peer.err" >&2
    exit 1
fi
ADDR="$(sed -n 's/^LISTEN=//p' "$TMP/peer.out" | head -n 1)"
echo "independent Go HTTP/2 PUT fixture listening on $ADDR"
echo "note: this fixture is not xray/v2ray/mihomo and does not cover mihomo gRPC"

cd "$ROOT"
status=0
XUDAO_H2_GO_PEER=1 \
    XUDAO_H2_GO_PEER_ADDR="$ADDR" \
    XUDAO_H2_GO_PEER_REPORT="$TMP/report.txt" \
    cargo test -p xudao-proxy --test h2_go_peer -- --nocapture --test-threads=1 || status=$?

if [ "$status" -ne 0 ]; then
    echo "--- independent Go fixture report ---" >&2
    cat "$TMP/report.txt" >&2 || true
    echo "--- independent Go fixture stderr ---" >&2
    cat "$TMP/peer.err" >&2 || true
fi
exit "$status"
