import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
WORKFLOW = SCRIPTS.parents[1] / ".github" / "workflows" / "android.yml"
SCRIPT = SCRIPTS / "android_instrumentation.sh"

FAKE_ADB = """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$XUDAO_FAKE_ADB_LOG"
if [ "$1" = devices ]; then
    printf 'List of devices attached\\n'
    printf '%s\\n' "$XUDAO_FAKE_DEVICES"
    exit 0
fi
if [ "$1" = install ]; then
    exit 0
fi
if [ "$1" = shell ]; then
    shift
    case "$*" in
        'getprop ro.kernel.qemu') printf '%s\\n' "$XUDAO_FAKE_QEMU" ;;
        'getprop ro.build.version.sdk')
            printf '%s\\n' "$XUDAO_FAKE_SDK"
            exit "${XUDAO_FAKE_SDK_RC:-0}" ;;
        'pm list instrumentation') printf '%s\\n' "$XUDAO_FAKE_INSTRUMENTATION" ;;
        'pm list packages') printf '%s\\n' "$XUDAO_FAKE_PACKAGES" ;;
        'appops set '*) ;;
        'appops get '*) printf 'ACTIVATE_VPN: allow\\nSTART_FOREGROUND: allow\\n' ;;
        'am instrument '*) printf 'INSTRUMENTATION_CODE: -1 (ok)\\nstream=passed.\\n' ;;
        *) ;;
    esac
    exit 0
fi
exit 0
"""


def script_blocks(text: str, key: str = "script") -> list[str]:
    """Return the literal shell blocks for a workflow key."""
    lines = text.splitlines()
    blocks = []
    for index, line in enumerate(lines):
        if line.strip() != f"{key}: |":
            continue
        indent = len(line) - len(line.lstrip())
        block = []
        for follow in lines[index + 1 :]:
            if follow.strip() and len(follow) - len(follow.lstrip()) <= indent:
                break
            block.append(follow)
        blocks.append("\n".join(block))
    return blocks


class WorkflowScriptTests(unittest.TestCase):
    def test_packaged_sdk_levels(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        check, = [s for s in script_blocks(workflow, "run") if "dump badging" in s]
        with tempfile.TemporaryDirectory() as directory:
            tools = Path(directory) / "build-tools" / "35.0.0"
            tools.mkdir(parents=True)
            aapt = tools / "aapt"
            aapt.write_text("""#!/bin/sh
case "$*" in
    'dump badging xudao-debug.apk')
        echo "sdkVersion:'$APP_MIN'"
        echo "targetSdkVersion:'$APP_TARGET'" ;;
    'dump badging xudao-vpn-debug-androidTest.apk') echo "sdkVersion:'$TEST_MIN'" ;;
    *) exit 2 ;;
esac
""", encoding="utf-8")
            aapt.chmod(0o755)
            for minimum, target, fixture, valid in (
                ("34", "36", "34", True),
                ("33", "36", "34", False),
                ("35", "36", "34", False),
                ("34", "35", "34", False),
                ("34", "36", "33", False),
            ):
                with self.subTest(minimum=minimum, target=target, fixture=fixture):
                    result = subprocess.run(
                        ["sh", "-ec", check], capture_output=True, timeout=10,
                        env={"ANDROID_HOME": directory, "APP_MIN": minimum,
                             "APP_TARGET": target, "TEST_MIN": fixture},
                    )
                    self.assertEqual(result.returncode == 0, valid, result.stderr)

    def test_emulator_runner_splits_each_script_line(self):
        # reactivecircus/android-emulator-runner v2.38.0 parses `script` line
        # by line and runs each line in its own `sh -c`, so a trailing
        # backslash cannot join arguments onto the next line.
        blocks = script_blocks(WORKFLOW.read_text(encoding="utf-8"))
        self.assertTrue(blocks)
        for block in blocks:
            for line in block.splitlines():
                with self.subTest(line=line):
                    self.assertFalse(line.rstrip().endswith("\\"))

    def test_instrumentation_arguments_share_one_line(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        marker = "sh .github/scripts/android_instrumentation.sh"
        self.assertEqual(text.count(marker), 1)
        line = next(line for line in text.splitlines() if marker in line)
        self.assertIn("target/android/xudao-debug.apk", line)
        self.assertIn("target/android/xudao-vpn-debug-androidTest.apk", line)
        self.assertIn("io.xudao.android", line)


class InstrumentationScriptTests(unittest.TestCase):
    def run_script(self, args=None, env=None):
        base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base)
        bin_dir = base / "bin"
        bin_dir.mkdir()
        adb = bin_dir / "adb"
        adb.write_text(FAKE_ADB, encoding="utf-8")
        adb.chmod(0o755)
        log = base / "adb.log"
        app_apk = base / "app.apk"
        app_apk.write_bytes(b"app")
        test_apk = base / "test.apk"
        test_apk.write_bytes(b"test")
        full_env = os.environ.copy()
        full_env.pop("ANDROID_SERIAL", None)
        full_env["PATH"] = str(bin_dir) + os.pathsep + full_env.get("PATH", os.defpath)
        full_env.update(
            {
                "XUDAO_FAKE_ADB_LOG": str(log),
                "XUDAO_FAKE_DEVICES": "emulator-5554\tdevice",
                "XUDAO_FAKE_QEMU": "1",
                "XUDAO_FAKE_SDK": "34",
                "XUDAO_FAKE_SDK_RC": "0",
                "XUDAO_FAKE_INSTRUMENTATION": "instrumentation:io.xudao.android/io.xudao.vpntest."
                "ServiceForwardingTest (target=io.xudao.android)",
                "XUDAO_FAKE_PACKAGES": "package:io.xudao.android\npackage:com.android.settings",
            }
        )
        if env:
            full_env.update(env)
        argv = (
            args
            if args is not None
            else [str(app_apk), str(test_apk), "io.xudao.android"]
        )
        proc = subprocess.run(
            ["sh", str(SCRIPT), *argv],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env=full_env,
        )
        calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        return proc, calls

    def test_rejects_missing_arguments(self):
        proc, calls = self.run_script(args=[])
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(calls, [])

    def test_rejects_unreadable_apk(self):
        proc, calls = self.run_script(
            args=["/nonexistent/app.apk", "/nonexistent/test.apk", "io.xudao.android"]
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(calls, [])

    def test_rejects_real_device_serial(self):
        proc, calls = self.run_script(env={"ANDROID_SERIAL": "R58M12345"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(any("install" in call or "appops" in call for call in calls))

    def test_rejects_non_qemu_device_before_install(self):
        proc, calls = self.run_script(
            env={"ANDROID_SERIAL": "emulator-5554", "XUDAO_FAKE_QEMU": "0"}
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(any("install" in call or "appops" in call for call in calls))

    def test_rejects_target_not_installed_before_appops(self):
        proc, calls = self.run_script(
            env={"XUDAO_FAKE_PACKAGES": "package:com.android.settings"}
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(any("appops" in call for call in calls))

    def test_rejects_unsupported_or_unreadable_api_before_install(self):
        for sdk, rc in (("33", "0"), ("", "0"), ("34x", "0"), ("34", "1")):
            with self.subTest(sdk=sdk, rc=rc):
                proc, calls = self.run_script(
                    env={"XUDAO_FAKE_SDK": sdk, "XUDAO_FAKE_SDK_RC": rc}
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(calls, [
                    "devices", "shell getprop ro.kernel.qemu",
                    "shell getprop ro.build.version.sdk",
                ])

    def test_runs_fixture_on_supported_emulators(self):
        for sdk in ("34", "35"):
            with self.subTest(sdk=sdk):
                proc, calls = self.run_script(env={"XUDAO_FAKE_SDK": sdk})
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(sum(call.startswith("install ") for call in calls), 2)
                for op in ("ACTIVATE_VPN", "START_FOREGROUND"):
                    self.assertIn(f"shell appops set io.xudao.android {op} allow", calls)
                    self.assertIn(f"shell appops get io.xudao.android {op}", calls)
                self.assertTrue(any("am instrument" in call for call in calls))
