import io
import os
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import call, patch

import android_smoke

DUMPSYS_VPN = """Current Networks:
  NetworkAgentInfo{network{100} ni{100}}
    InterfaceName: tun0
    LinkAddresses: [ 10.111.0.1/32 ]
    Transports: [ VPN ]
Network Requests:
"""

IP_TUN = """2: tun0: <POINTOPOINT,UP,LOWER_UP> mtu 1500 qdisc noqueue
    inet 10.111.0.1/32 scope global tun0
"""


def proc(stdout="", stderr="", returncode=0):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


class SmokePreflightTests(unittest.TestCase):
    def test_api_minimum_applies_to_argument_and_environment(self):
        with patch.dict(os.environ, {}, clear=True), redirect_stderr(io.StringIO()):
            self.assertEqual(android_smoke.parse_args(["app.apk"])[1], "34")
            for value in ("33", "34x"):
                with self.subTest(value=value):
                    with self.assertRaises(SystemExit):
                        android_smoke.parse_args(["--api", value, "app.apk"])
                    with patch.dict(os.environ, XUDAO_EXPECTED_API=value):
                        with self.assertRaises(SystemExit):
                            android_smoke.parse_args(["app.apk"])
            os.environ["XUDAO_EXPECTED_API"] = "35"
            self.assertEqual(android_smoke.parse_args(["app.apk"])[1], "35")

    def run_smoke(self, overrides=None, *, api="34", serial="", fail_ui=False):
        responses = {
            "shell getprop ro.build.version.sdk": proc("34"),
            "shell getprop ro.product.cpu.abi": proc("x86_64"),
            "shell getprop ro.kernel.qemu": proc("1"),
            "shell getenforce": proc("Enforcing"),
            "shell pm path io.xudao.android": proc(returncode=1),
            "install": proc("Performing Streamed Install\nSuccess\n"),
        }
        responses.update(overrides or {})
        calls = []

        def adb(argv, **kwargs):
            if argv[1:] == ["devices"]:
                return proc("List of devices attached\nemulator-5554\tdevice\n")
            self.assertEqual(argv[1:3], ["-s", "emulator-5554"])
            command = "install" if argv[3] == "install" else " ".join(argv[3:])
            calls.append(command)
            return responses.get(command, proc())

        # Use this file for the two local existence checks. All adb and UI
        # operations, the HTTP server and the traffic probes stay in memory.
        env = {"GITHUB_ACTIONS": "true", "ADB": __file__, "ANDROID_SERIAL": serial}
        ok = ("ok", ("toybox", "nc"))
        with (
            patch.dict(os.environ, env, clear=True),
            # Restore the module's runtime state and simulate a prior selection.
            patch.dict(vars(android_smoke), SERIAL="emulator-5554"),
            patch("android_smoke.subprocess.run", side_effect=adb),
            patch("android_smoke.ThreadingHTTPServer"),
            patch("android_smoke.threading.Thread"),
            patch("android_smoke.time.sleep"),
            patch("android_smoke.wait") as wait,
            patch("android_smoke.tap"),
            patch("android_smoke.wait_vpn"),
            patch("android_smoke.http_probe", side_effect=[ok, ok, ok, ("blocked", None), ok]),
            patch("android_smoke.screenshot") as screenshot,
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()),
        ):
            if fail_ui:
                wait.side_effect = android_smoke.SmokeError("UI unavailable")
            result = android_smoke.main(["smoke", "--api", api, __file__])
        return result, calls, screenshot.call_args_list

    def test_rejected_serial_never_uses_a_previous_selection(self):
        for serial in ("physical-device", "emulator-5556"):
            with self.subTest(serial=serial):
                rc, calls, shots = self.run_smoke(serial=serial)
                self.assertEqual(rc, 1)
                self.assertEqual(calls, [])
                self.assertEqual(shots, [])

    def test_rejected_emulators_receive_only_read_only_checks(self):
        for command, result in (
            ("shell getprop ro.build.version.sdk", proc("33")),
            ("shell getprop ro.build.version.sdk", proc("35")),
            ("shell getprop ro.build.version.sdk", proc("34", returncode=1)),
            ("shell getprop ro.product.cpu.abi", proc("arm64-v8a")),
            ("shell getprop ro.kernel.qemu", proc("0")),
            ("shell getenforce", proc("Permissive")),
            ("shell pm path io.xudao.android", proc("package:/data/app/base.apk")),
            ("shell pm path io.xudao.android", proc(stderr="offline", returncode=1)),
        ):
            with self.subTest(command=command, result=result):
                rc, calls, shots = self.run_smoke({command: result})
                self.assertEqual(rc, 1)
                self.assertEqual(calls[-1], command)
                for cmd in calls:
                    self.assertTrue(cmd.startswith(("shell getprop ", "shell getenforce",
                                                    "shell pm path ")), cmd)
                self.assertEqual(shots, [])

    def test_unconfirmed_install_does_not_capture_or_stop(self):
        for result in (proc(returncode=1), proc("no confirmation"), proc("No Success")):
            with self.subTest(result=result):
                rc, calls, shots = self.run_smoke({"install": result})
                self.assertEqual(rc, 1)
                self.assertEqual(calls[-1], "install")
                self.assertEqual(shots, [])

    def test_supported_emulator_keeps_screenshots_and_cleanup_after_install(self):
        for api, fail_ui in (("34", False), ("34", True), ("35", False)):
            with self.subTest(api=api, fail_ui=fail_ui):
                rc, calls, shots = self.run_smoke(
                    {"shell getprop ro.build.version.sdk": proc(api)},
                    api=api, fail_ui=fail_ui,
                )
                self.assertEqual(rc, 1 if fail_ui else 0)
                self.assertEqual(calls.count("install"), 1)
                self.assertEqual(calls[-1], "shell am force-stop io.xudao.android")
                self.assertIn(call("failure.png" if fail_ui else "disconnected.png"), shots)


class VpnStateTests(unittest.TestCase):
    def state(self, dumpsys, ip_addr):
        results = iter((dumpsys, ip_addr))
        original = android_smoke.run
        android_smoke.run = lambda *args, **kwargs: next(results)
        try:
            return android_smoke.vpn_state()
        finally:
            android_smoke.run = original

    def test_dumpsys_section_reports_present(self):
        state, _ = self.state(proc(DUMPSYS_VPN), proc("", "unused", 1))
        self.assertEqual(state, "present")

    def test_omitted_section_and_ip_failure_is_error(self):
        state, diagnostics = self.state(
            proc("Current Networks missing\n"),
            proc("", "/system/bin/sh: ip: not found", 127),
        )
        self.assertEqual(state, "error")
        self.assertIn("omitted Current Networks", diagnostics)

    def test_omitted_section_with_ip_evidence_is_present(self):
        state, _ = self.state(proc("no section\n"), proc(IP_TUN))
        self.assertEqual(state, "present")

    def test_omitted_section_and_ip_without_vpn_is_absent(self):
        state, _ = self.state(
            proc("no section\n"), proc("1: lo: <LOOPBACK,UP> mtu 65536\n")
        )
        self.assertEqual(state, "absent")

    def test_both_sources_failing_is_error(self):
        state, _ = self.state(
            proc("", "dumpsys failed", 1),
            proc("", "/system/bin/sh: ip: not found", 127),
        )
        self.assertEqual(state, "error")

    def test_section_without_vpn_and_ip_failure_is_absent(self):
        state, _ = self.state(
            proc("Current Networks:\n  no agents\n"), proc("", "ip failed", 1)
        )
        self.assertEqual(state, "absent")

    def test_current_networks_stops_before_requests(self):
        section = android_smoke._current_networks(DUMPSYS_VPN)
        self.assertIn("tun0", section)
        self.assertNotIn("Network Requests:", section)


class HttpProbeTests(unittest.TestCase):
    def probe(self, *results, command=None):
        original = android_smoke.run
        calls = []

        def fake(args, **_kwargs):
            calls.append(args)
            result = results[len(calls) - 1]
            if isinstance(result, Exception):
                raise result
            return result

        android_smoke.run = fake
        try:
            return android_smoke.http_probe(command), calls
        finally:
            android_smoke.run = original

    @staticmethod
    def done(stdout=b"", stderr=b"", code=0):
        return proc(stdout + b"\nXUDAO_NC_EXIT=" +
                    str(code).encode() + b"\n", stderr)

    def test_classifies_remote_results(self):
        cases = (
            ("ok", self.done(b"xudao-local-ok\n")),
            ("ok", proc(b"", b"xudao-local-ok\nXUDAO_NC_EXIT=0\n")),
            ("blocked", self.done()),
            ("blocked", self.done(b"HTTP/1.0 404 Not Found\r\n\r\n")),
            ("blocked", self.done(stderr=(
                b"nc: failed to connect to 10.0.2.2:1234: "
                b"Connection refused\n"), code=1)),
            ("blocked", self.done(
                stderr=b"nc: connect timed out\n", code=1)),
            ("unavailable", self.done(stderr=b"nc: not found\n", code=1)),
            ("unavailable", self.done(stderr=b"nc: not found\n", code=127)),
            ("unavailable", self.done(
                stderr=b"nc: unknown option -- w\n", code=1)),
            ("unavailable", self.done(stderr=b"nc: internal error\n", code=1)),
            ("unavailable", self.done(code=2)),
            ("unavailable", self.done(code=126)),
            ("unavailable", proc(b"", b"")),
            ("unavailable", proc(b"", b"error: device offline", 1)),
            ("unavailable", subprocess.TimeoutExpired("adb", 14)),
        )
        for expected, result in cases:
            with self.subTest(expected=expected, result=result):
                (status, _), _ = self.probe(
                    result, command=("toybox", "nc"))
                self.assertEqual(status, expected)

    def test_uses_marker_and_reused_command(self):
        (status, command), calls = self.probe(self.done(b"xudao-local-ok\n"))
        self.assertEqual((status, command), ("ok", ("toybox", "nc")))
        self.assertEqual(calls[0][:3], ["shell", "sh", "-c"])
        remote = calls[0][3]
        self.assertTrue(remote.startswith("'") and remote.endswith("'"))
        self.assertIn("toybox nc -w 6 10.0.2.2", remote)
        self.assertIn("XUDAO_NC_EXIT=$rc", remote)

        (status, _), calls = self.probe(
            self.done(stderr=b"nc: not found\n", code=127),
            command=("nc",))
        self.assertEqual(status, "unavailable")
        self.assertEqual(len(calls), 1)

    def test_falls_back_only_for_unavailable_command(self):
        (status, command), calls = self.probe(
            self.done(stderr=b"toybox: unknown command nc\n", code=127),
            self.done(b"xudao-local-ok\n"))
        self.assertEqual((status, command), ("ok", ("nc",)))
        self.assertEqual(len(calls), 2)

        (status, _), calls = self.probe(self.done(
            stderr=b"nc: Connection refused\n", code=1))
        self.assertEqual(status, "blocked")
        self.assertEqual(len(calls), 1)
