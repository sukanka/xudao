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
[ "$1" = --check ]
[ "$2" = --nosign ]
[ "$PKGEXT" = '.pkg.tar.zst' ]
if [ -n "${TEST_ARCH:-}" ]; then
    [ "$#" -eq 3 ]
    [ "$3" = --nodeps ]
    [ "$CARCH" = "$TEST_ARCH" ]
else
    [ "$#" -eq 2 ]
fi
grep -qxF "pkgver=$EXPECTED_VERSION" PKGBUILD
grep -qxF "pkgrel=$EXPECTED_RELEASE" PKGBUILD
grep -qxF 'install=xudao.install' PKGBUILD
[ -s "xudao-$EXPECTED_VERSION.tar.gz" ]
tar -xOf "xudao-$EXPECTED_VERSION.tar.gz" \
    "xudao-$EXPECTED_VERSION/packaging/arch/xudao.install" >archived.install
cmp "$TMPDIR/committed.install" archived.install
cmp archived.install xudao.install

# Hide all external commands, including id, sudo and systemctl.
(
    PATH=/dev/null
    . ./xudao.install
    post_install "$EXPECTED_VERSION-$EXPECTED_RELEASE" >install.out
    post_upgrade "$EXPECTED_VERSION-$EXPECTED_RELEASE" 0.1.0-1 >upgrade.out
) >unexpected.out 2>&1
[ ! -s unexpected.out ]
grep -qF '/etc/xudao/config.toml' install.out
for notice in install.out upgrade.out; do
    grep -qF 'systemd user managers' "$notice"
    grep -qF 'xudao-process@.service starts on demand' "$notice"
    grep -qF 'process names in an existing session' "$notice"
    grep -qF 'non-root shell' "$notice"
    grep -qxF '  sudo systemctl start "xudao-process@$(id -u).socket"' "$notice"
done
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
    expect_status 2 "$option" --host-deps
done
expect_status 2 --host-deps=yes
expect_status 2 --host-deps yes
expect_status 2 --nodeps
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
export TEST_ARCH='' PKGEXT='.pkg.tar.xz'
export EXPECTED_VERSION='1.2.3_rc.1+build'
EXPECTED_RELEASE=$(sed -n 's/^pkgrel=//p' "$script_dir/PKGBUILD")
export EXPECTED_RELEASE
git -C "$script_dir" cat-file blob HEAD:packaging/arch/xudao.install >"$tmp/committed.install"
expect_status 42
EXPECTED_VERSION=2.0 EXPECTED_RELEASE=12 expect_status 42 --version 2.0 --pkgrel 12
printf 'PASS: staged default and overridden package versions and releases\n'
printf 'PASS: staged the committed scriptlet and printed literal install and upgrade advice\n'

# Hide system tools so this fails even if fakeroot is installed on the host.
for tool in cat cmp dirname rm sed tr; do
    ln -s "$(command -v "$tool")" "$tmp/$tool"
done
PATH="$tmp" expect_status 1 --host-deps
grep -qxF 'error: fakeroot is required' "$tmp/log"

# Only command lookup should reach the host build tools.
for tool in fakeroot zstd cc ar strip python3 readelf; do
    ln -s /usr/bin/false "$tmp/$tool"
done
cat >"$tmp/uname" <<'EOF'
#!/bin/sh
[ "$1" = -m ] || exit 1
echo "$TEST_ARCH"
EOF
chmod +x "$tmp/uname"
export CARCH=unexpected
for arch in x86_64 aarch64; do
    TEST_ARCH=$arch expect_status 42 --host-deps
done
printf 'PASS: --host-deps requires host tools and keeps native makepkg checks\n'
