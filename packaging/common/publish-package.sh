#!/bin/sh
# Publish a completed package on the output filesystem without replacing an existing name.
set -eu
package=$1
mkdir -p -- "$2"
output=$(CDPATH='' cd -- "$2" && pwd)
name=$(basename -- "$package")
staging=$(mktemp -d "$output/.xudao-package.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT
trap 'exit 1' HUP INT TERM
install -m 0644 -- "$package" "$staging/$name"
ln -T -- "$staging/$name" "$output/$name"
printf 'Built %s\n' "$output/$name"
