#!/bin/sh
# Run inside a disposable, offline Linux guest. See docs/linux-618.md.
# The kernel and lifecycle checks are passed to run as shell functions.
# shellcheck disable=SC2329
set -eu
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1 RUST_TEST_THREADS=1

die() {
    printf '%s\n' "$1" >&2
    exit 2
}

[ "$#" -eq 2 ] || die "usage: $0 /path/to/xudao /path/to/ebpf_netns_test_binary"
release=$(uname -r) || die 'Cannot read the running kernel release.'
printf 'Kernel release: %s\n' "$release"
# The initial stable release can omit the zero patch level before a distro suffix.
if [ "$(uname -s)" != Linux ] || [ "$release" != "$(cat /proc/sys/kernel/osrelease)" ] ||
    [ "${release%%[-.+_]rc[0-9]*}" != "$release" ] ||
    ! printf '%s\n' "$release" | grep -Eq '^6\.18(\.[0-9]+)?([.+-][[:alnum:]_.+-]+|\+)?$'; then
    die 'This qualification requires a running stable Linux 6.18.y kernel.'
fi
[ "$(id -u)" = 0 ] || die 'Run as root inside the guest.'

executable() {
    [ -f "$1" ] && [ -x "$1" ] || return 1
    realpath -- "$1"
}
XUDAO_BIN=$(executable "$1") || die "Expected an executable xudao daemon at $1"
lifecycle=$(executable "$2") || die "Expected an executable ebpf_netns test binary at $2"
export XUDAO_BIN
unset XUDAO_EBPF_NETNS_CHILD # The lifecycle test must create its own network namespace.
fixtures=$(CDPATH='' cd -- "$(dirname -- "$0")/../netns" && pwd) || die 'Stage tests/netns beside tests/linux-618.'

config=$(mktemp) || die 'Cannot create a temporary kernel config file.'
trap 'rm -f "$config"' EXIT
kernel_features() {
    if [ -r /proc/config.gz ]; then
        gzip -dc /proc/config.gz >"$config" || return 1
    elif [ -r "/boot/config-$release" ]; then
        cat "/boot/config-$release" >"$config" || return 1
    else
        echo "Load the configs module or stage /boot/config-$release in the guest." >&2
        return 1
    fi
    printf 'Kernel config SHA-256: '
    sha256sum <"$config" || return 1
    for option in NET_NS VETH IPV6 IPV6_MULTIPLE_TABLES TUN NF_TABLES NFT_TPROXY NFT_REDIR \
        NF_CONNTRACK NET_SCH_INGRESS NET_CLS_BPF BPF_SYSCALL DEBUG_INFO_BTF; do
        grep -Ex "CONFIG_$option=(y|m)" "$config" || {
            echo "Missing CONFIG_$option" >&2
            return 1
        }
    done
    grep -E '^(# )?CONFIG_(NETFILTER_NETLINK_QUEUE|NFT_QUEUE)(=| )' "$config" || true
    if [ ! -s /sys/kernel/btf/vmlinux ]; then
        echo 'Missing vmlinux BTF in sysfs.' >&2
        return 1
    fi
    sha256sum /sys/kernel/btf/vmlinux
}

check_lifecycle() {
    # libtest can exit successfully when the filter selects zero ignored tests.
    test_name=ebpf_direct_lifecycle_in_netns
    listing=$("$lifecycle" --ignored --exact "$test_name" --list) || return 1
    printf '%s\n' "$listing" | grep -Fx "$test_name: test" || {
        echo "Missing ignored test $test_name in $lifecycle." >&2
        return 1
    }
    "$lifecycle" --ignored --exact "$test_name" --nocapture
}

result=0
run() {
    name=$1
    shift
    echo "BEGIN $name"
    if "$@"; then
        echo "PASS $name"
    else
        rc=$?
        if [ "$rc" -eq 77 ]; then
            echo "SKIP $name (exit $rc)"
            [ "$result" -ne 0 ] || result=77
        else
            echo "FAIL $name (exit $rc)"
            result=1
        fi
    fi
}

require() {
    "$@" || die "Guest prerequisite failed: $*"
}

printf 'Online CPUs: '
require cat /sys/devices/system/cpu/online
require grep -E '^(MemTotal|SwapTotal):' /proc/meminfo
require "$XUDAO_BIN" --version
require ip -V
require tc -V
require nft --version
require bpftool version
require python3 --version
require sha256sum "$XUDAO_BIN" "$lifecycle"
run kernel_features kernel_features
run hybrid sh "$fixtures/udp_hybrid.sh"
run tproxy_dns python3 "$fixtures/tproxy_dns.py"
run reload sh "$fixtures/reload.sh"
run process_uid sh "$fixtures/process_uid.sh"
run ebpf_lifecycle check_lifecycle
run ebpf_forwarding sh "$fixtures/ebpf_direct.sh"
run ebpf_port_rules python3 "$fixtures/ebpf_port_rules.py" --run --bin "$XUDAO_BIN"
exit "$result"
