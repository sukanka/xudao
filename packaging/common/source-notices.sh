#!/bin/sh
# Collect licenses for vendored and adapted source from this checkout.
set -eu
cd "$1/third_party"
for notice in rsteria2/LICENSE utls/LICENSE vless-vision/LICENSE-shoes; do
    printf '%s\n\n' "$notice"
    cat "$notice"
    printf '\n'
done
