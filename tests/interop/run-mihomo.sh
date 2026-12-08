#!/usr/bin/env bash
# Start a reference mihomo with VMess/VLESS/Trojan TCP and WebSocket listeners
# and run the env-gated wire interop test. This script is intentionally not
# wired into normal CI; run it manually with network/loopback access.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MIHOMO="${MIHOMO_BIN:-/usr/bin/mihomo}"
TMP="$(mktemp -d)"
PID=""

cleanup() {
    if [ -n "$PID" ]; then
        kill "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

if [ ! -x "$MIHOMO" ]; then
    echo "mihomo reference binary not found at $MIHOMO" >&2
    exit 1
fi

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
    for port in 21001 21002 21003 21004 21005 21006 21007 21008 21009 21010 21011; do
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
XUDAO_MIHOMO_REFERENCE=1 cargo test -p xudao-proxy --test interop_mihomo -- --nocapture --test-threads=1 || status=$?
if [ "$status" -ne 0 ]; then
    echo "--- reference mihomo log ---" >&2
    cat "$TMP/mihomo.log" >&2
fi
exit "$status"
