#!/usr/bin/env bash
# Start a reference mihomo with VMess/VLESS/Trojan TCP, WebSocket, and gRPC
# listeners and run the env-gated wire interop test. mihomo's inbound listeners
# do not implement its client-only HTTP/2 PUT transport, so that case is
# reported as skipped. This script is intentionally not wired into normal CI;
# run it manually with network/loopback access.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MIHOMO="${MIHOMO_BIN:-/usr/bin/mihomo}"
TMP="$(mktemp -d)"
PID=""
PORTS="21001 21002 21003 21004 21005 21006 21007 21008 21009 21010 21011 21012 21013 21014 21015"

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

if [ ! -x "$MIHOMO" ]; then
    echo "mihomo reference binary not found at $MIHOMO" >&2
    exit 1
fi

# Reject collisions with an already-bound loopback port before starting the
# reference peer so the fixed fixture ports stay deterministic.
for port in $PORTS; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        echo "loopback port $port is already in use" >&2
        exit 1
    fi
done

openssl req -x509 -newkey rsa:2048 -sha256 -days 1 -nodes \
    -keyout "$TMP/key.pem" -out "$TMP/cert.pem" \
    -subj "/CN=example.invalid" \
    -addext "subjectAltName=DNS:example.invalid,DNS:localhost,IP:127.0.0.1" \
    >/dev/null 2>&1

cat >"$TMP/config.yaml" <<EOF
log-level: warning
mode: rule
rules:
  - MATCH,DIRECT
listeners:
  - name: vmess-tcp
    type: vmess
    listen: 127.0.0.1
    port: 21001
    users:
      - username: fixture
        uuid: 11111111-1111-4111-8111-111111111111
        alterId: 0
  - name: vmess-tls-tcp
    type: vmess
    listen: 127.0.0.1
    port: 21002
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    users:
      - username: fixture
        uuid: 11111111-1111-4111-8111-111111111111
        alterId: 0
  - name: vmess-tls-ws
    type: vmess
    listen: 127.0.0.1
    port: 21003
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    ws-path: /vmess
    users:
      - username: fixture
        uuid: 11111111-1111-4111-8111-111111111111
        alterId: 0
  - name: vless-tls-tcp
    type: vless
    listen: 127.0.0.1
    port: 21004
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    users:
      - username: fixture
        uuid: 22222222-2222-4222-8222-222222222222
  - name: vless-tls-ws
    type: vless
    listen: 127.0.0.1
    port: 21005
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    ws-path: /vless
    users:
      - username: fixture
        uuid: 22222222-2222-4222-8222-222222222222
  - name: trojan-tls-tcp
    type: trojan
    listen: 127.0.0.1
    port: 21006
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    users:
      - username: fixture
        password: fixture-trojan
  - name: trojan-tls-ws
    type: trojan
    listen: 127.0.0.1
    port: 21007
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    ws-path: /trojan
    users:
      - username: fixture
        password: fixture-trojan
  - name: vmess-grpc
    type: vmess
    listen: 127.0.0.1
    port: 21012
    grpc-service-name: fixture.Gun
    users:
      - username: fixture
        uuid: 11111111-1111-4111-8111-111111111111
        alterId: 0
  - name: vmess-tls-grpc
    type: vmess
    listen: 127.0.0.1
    port: 21013
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    grpc-service-name: fixture.Gun
    users:
      - username: fixture
        uuid: 11111111-1111-4111-8111-111111111111
        alterId: 0
  - name: vless-tls-grpc
    type: vless
    listen: 127.0.0.1
    port: 21014
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    grpc-service-name: fixture.Gun
    users:
      - username: fixture
        uuid: 22222222-2222-4222-8222-222222222222
  - name: trojan-tls-grpc
    type: trojan
    listen: 127.0.0.1
    port: 21015
    certificate: $TMP/cert.pem
    private-key: $TMP/key.pem
    grpc-service-name: fixture.Gun
    users:
      - username: fixture
        password: fixture-trojan
  - name: ss2022-aes-128
    type: shadowsocks
    listen: 127.0.0.1
    port: 21008
    cipher: 2022-blake3-aes-128-gcm
    password: "AAECAwQFBgcICQoLDA0ODw=="
    udp: true
  - name: ss2022-aes-256
    type: shadowsocks
    listen: 127.0.0.1
    port: 21009
    cipher: 2022-blake3-aes-256-gcm
    password: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    udp: true
  - name: ss2022-chacha
    type: shadowsocks
    listen: 127.0.0.1
    port: 21010
    cipher: 2022-blake3-chacha20-poly1305
    password: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    udp: true
  - name: ss-legacy-udp
    type: shadowsocks
    listen: 127.0.0.1
    port: 21011
    cipher: aes-128-gcm
    password: "fixture-ss-legacy"
    udp: true
EOF

"$MIHOMO" -d "$TMP" -f "$TMP/config.yaml" >"$TMP/mihomo.log" 2>&1 &
PID=$!

ready=0
for _ in $(seq 1 100); do
    if ! kill -0 "$PID" 2>/dev/null; then
        echo "reference mihomo exited during startup" >&2
        cat "$TMP/mihomo.log" >&2
        exit 1
    fi
    ready=1
    for port in $PORTS; do
        if ! (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
            ready=0
            break
        fi
    done
    if [ "$ready" -eq 1 ]; then
        break
    fi
    sleep 0.1
done
if [ "$ready" -ne 1 ]; then
    echo "reference mihomo did not open its listeners" >&2
    cat "$TMP/mihomo.log" >&2
    exit 1
fi

cd "$ROOT"
status=0
# The default run skips the known-failing clean-close regression. Set
# XUDAO_MIHOMO_REFERENCE_STRICT=1 to include ignored tests and reproduce it.
test_args=(--nocapture --test-threads=1)
if [ "${XUDAO_MIHOMO_REFERENCE_STRICT:-0}" = "1" ]; then
    test_args+=(--include-ignored)
fi
XUDAO_MIHOMO_REFERENCE=1 cargo test -p xudao-proxy --test interop_mihomo -- "${test_args[@]}" || status=$?
if [ "$status" -ne 0 ]; then
    echo "--- reference mihomo log ---" >&2
    cat "$TMP/mihomo.log" >&2
fi
exit "$status"
