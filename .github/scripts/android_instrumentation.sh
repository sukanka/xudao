#!/bin/sh
# Exercise the opt-in :vpn forwarding fixture on a booted emulator.
#
# Usage: android_instrumentation.sh <app.apk> <androidTest.apk> <client-package>
#
# The app APK supplies the separate, visible client package named in the
# allowlist; the test APK carries the instrumentation fixture.
set -eu

app_apk=$1
test_apk=$2
client=$3

adb install -r -t "$app_apk"
adb install -r -t "$test_apk"

# App-ops differ across the supported API levels, so read the level first.
sdk=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
case "$sdk" in
    '' | *[!0-9]*)
        echo "Could not read the device API level: '$sdk'." >&2
        exit 1
        ;;
esac

listing=$(adb shell pm list instrumentation | tr -d '\r')
component=$(printf '%s\n' "$listing" | sed -n 's/^instrumentation:\([^ ]*ServiceForwardingTest\).*/\1/p')
target=$(printf '%s\n' "$listing" | sed -n 's/.*ServiceForwardingTest.*target=\([^)]*\)).*/\1/p')
test -n "$component"
test -n "$target"
if [ "$client" = "$target" ]; then
    # The allowlist must differ from the instrumented application. A
    # host-targeted test APK would otherwise hit the own-package rejection;
    # Settings is always installed.
    client=com.android.settings
fi
adb shell pm list packages | tr -d '\r' | grep -qx "package:$client"

# Hosted emulators have no human to accept VPN consent or allow a background
# foreground-service start. Grant both only to the instrumentation target
# application.
#
# ACTIVATE_VPN backs VpnService.prepare() from API 24, the minimum supported
# level. START_FOREGROUND only exists from API 28 onward; older levels have no
# such app-op to grant and need none, and naming the unknown op would fail the
# command. Verify every grant so a rejected app-op fails here instead of
# surfacing later as an unexplained consent or start error.
grant_app_op() {
    if ! adb shell appops set "$target" "$1" allow; then
        echo "Failed to grant the $1 app-op to $target." >&2
        exit 1
    fi
    if ! adb shell appops get "$target" "$1" | tr -d '\r' | grep -q 'allow'; then
        echo "The $1 app-op is not allowed for $target after the grant." >&2
        exit 1
    fi
}

grant_app_op ACTIVATE_VPN
if [ "$sdk" -ge 28 ]; then
    grant_app_op START_FOREGROUND
else
    echo "API $sdk: START_FOREGROUND does not exist before API 28; no grant needed."
fi

output=$(mktemp)
trap 'rm -f "$output"' EXIT
adb shell am instrument -w -r -e xudaoTestClient "$client" "$component" | tee "$output"

if ! grep -q '^INSTRUMENTATION_CODE: -1' "$output"; then
    echo "Instrumentation did not return RESULT_OK." >&2
    exit 1
fi
if grep -q 'stream=Skipped' "$output"; then
    echo "Instrumentation skipped; xudaoTestClient was not delivered." >&2
    exit 1
fi
grep -q 'passed\.' "$output"
