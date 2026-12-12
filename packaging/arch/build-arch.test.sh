#!/bin/sh
# Exercise argument validation and staging without invoking a compiler or pacman.
set -eu
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/xudao-arch-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

cat >"$tmp/cargo" <<'EOF'
#!/bin/sh
printf 'path+file:///test/xudao#%s\n' "$TEST_VERSION"
EOF
cat >"$tmp/makepkg" <<'EOF'
#!/bin/sh
set -eu
[ "$*" = '--check --nosign' ]
grep -qxF "pkgver=$EXPECTED_VERSION" PKGBUILD
grep -qxF "pkgrel=$EXPECTED_RELEASE" PKGBUILD
[ -s "xudao-$EXPECTED_VERSION.tar.gz" ]
# Stop at the makepkg boundary. The builder must propagate a build failure.
exit 42
EOF
chmod +x "$tmp/cargo" "$tmp/makepkg"
# Only the command lookup should reach bsdtar.
ln -s /usr/bin/false "$tmp/bsdtar"
export PATH="$tmp:$PATH" TMPDIR="$tmp" PACKAGER='Arch test <test@example.org>'
export TEST_VERSION='1.2.3-rc.1+build'

expect_status() {
    expected=$1
    shift
    status=0
    "$script_dir/build-arch.sh" --output "$tmp/out" "$@" >"$tmp/log" 2>&1 || status=$?
    if [ "$status" -ne "$expected" ]; then
        cat "$tmp/log" >&2
        echo "FAIL: expected exit $expected, got $status for $*" >&2
        exit 1
    fi
}

for option in --output --version --pkgrel; do
    expect_status 2 "$option"
    expect_status 2 "$option" ''
done
for release in 0 01 -1 1.2 '+1' '2a' '2&3' '2
3'; do
    expect_status 2 --pkgrel "$release"
done
for version in '../outside' '1/2' '1 2' '1:2' '1|2' '1&2' '1;exit' '1
pkgrel=3'; do
    expect_status 2 --version "$version"
done
TEST_VERSION='../outside' expect_status 2
printf 'PASS: rejected invalid arguments and Cargo versions\n'

if [ "$(id -u)" -eq 0 ]; then
    echo 'SKIP: builder staging requires a non-root user'
    exit 0
fi
export EXPECTED_VERSION='1.2.3_rc.1+build'
EXPECTED_RELEASE=$(sed -n 's/^pkgrel=//p' "$script_dir/PKGBUILD")
export EXPECTED_RELEASE
expect_status 42
EXPECTED_VERSION=2.0 EXPECTED_RELEASE=12 expect_status 42 --version 2.0 --pkgrel 12
printf 'PASS: staged default and overridden package versions and releases\n'
