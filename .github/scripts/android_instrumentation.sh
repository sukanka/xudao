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
adb shell appops set "$target" ACTIVATE_VPN allow
adb shell appops set "$target" START_FOREGROUND allow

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
