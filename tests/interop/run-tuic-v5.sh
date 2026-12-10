#!/usr/bin/env bash
# Run the proxy crate's loopback-only TUIC v5 test against Mihomo 1.19.34.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MIHOMO_BIN="$(realpath -- "${MIHOMO_BIN:-/usr/bin/mihomo}")"
export MIHOMO_BIN

version="$(env -i timeout 5s "$MIHOMO_BIN" -v)"
printf '%s\n' "$version"
if [[ "$version" != 'Mihomo Meta 1.19.34 '* ]]; then
    echo 'The TUIC v5 reference test requires Mihomo 1.19.34.' >&2
    exit 1
fi

cd "$ROOT"
cargo test --locked --offline -p xudao-proxy --lib tuic::peer_tests::mihomo_tuic_v5 \
    -- --ignored --exact --nocapture --color never | awk '
        { print; fflush() }
        /^test result: ok\. 1 passed;/ { passed = 1 }
        /^test result: ok\. 0 passed;/ { print "The TUIC v5 peer test did not run." > "/dev/stderr" }
        END { if (!passed) exit 1 }
    '
