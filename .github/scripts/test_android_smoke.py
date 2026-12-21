import subprocess
import unittest
from types import SimpleNamespace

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
