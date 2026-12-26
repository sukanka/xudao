#!/usr/bin/env python3
"""GitHub CI-only smoke test for the integrated Xudao Android APK.

Expects an isolated Android 14 or newer x86_64 emulator reachable through
adb. The expected API level defaults to 34 and can be overridden with the
XUDAO_EXPECTED_API environment variable or --api. The caller selects the
emulator with ANDROID_SERIAL or leaves exactly one emulator device. The script
never starts an emulator, never requests root, never changes SELinux, and
refuses non-emulator serials.

Usage: python3 .github/scripts/android_smoke.py [--api LEVEL] <apk path>
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PACKAGE = "io.xudao.android"
ACTIVITY = "io.xudao.android.app.MainActivity"
TIMEOUT = 360
FIXTURE_BODY = b"xudao-local-ok\n" + b"L" * (128 * 1024)
SHOTS: set[str] = set()
ADB = ""
SERIAL = ""
DEADLINE = 0.0
MIN_API = 34
SDIR = Path()
SCREEN_W, SCREEN_H = 1080, 1920
FIXTURE_PORT = 0


class SmokeError(RuntimeError):
    pass


def run(args: list[str], timeout: int = 60, data: bytes | None = None,
        binary: bool = False):
    if not SERIAL:
        raise SmokeError("no emulator selected")
    left = DEADLINE - time.monotonic()
    if left <= 0:
        raise SmokeError("smoke test timed out")
    proc = subprocess.run(
        [ADB, "-s", SERIAL, *args], input=data, capture_output=True,
        timeout=min(timeout, max(1, left)), text=not binary, check=False,
    )
    return proc


def text(proc) -> str:
    out = proc.stdout or b"" if isinstance(proc.stdout, bytes) else proc.stdout or ""
    err = proc.stderr or b"" if isinstance(proc.stderr, bytes) else proc.stderr or ""
    if isinstance(out, bytes):
        return (out + err).decode("utf-8", "replace")
    return out + err


def must(proc, what: str):
    if proc.returncode:
        raise SmokeError(f"{what} failed: {text(proc).strip()[:240]}")
    return proc


def shell(*args: str, timeout: int = 45) -> str:
    return must(run(["shell", *args], timeout=timeout), " ".join(args)).stdout.strip()


def getprop(name: str) -> str:
    return shell("getprop", name).strip()


def screen_size() -> tuple[int, int]:
    match = re.search(r"(\d+)x(\d+)", shell("wm", "size"))
    return (int(match.group(1)), int(match.group(2))) if match else (1080, 1920)


VPN_ADDR = "10.111.0.1"


# dumpsys connectivity reports a "Current Networks:" section whose
# NetworkAgentInfo blocks carry the interface name, link addresses and
# transports. If a dump omits that section, fall back to ip addr. When neither
# source is usable, vpn_state reports an error instead of absence.
def _current_networks(output: str) -> str:
    start = output.find("Current Networks:")
    if start < 0:
        return ""
    section = output[start + len("Current Networks:"):]
    for marker in ("Network Requests:", "Historical", "Messages:"):
        end = section.find(marker)
        if end >= 0:
            section = section[:end]
            break
    return section


def _dumpsys_vpn(section: str) -> bool:
    for block in section.split("NetworkAgentInfo{")[1:]:
        if (re.search(r"InterfaceName:\s*tun\d+", block) and
                re.search(r"LinkAddresses:\s*\[[^\]]*" + re.escape(VPN_ADDR) + r"/", block) and
                re.search(r"Transports:[\s\S]*?\bVPN\b", block)):
            return True
    return False


def _ip_vpn(output: str) -> bool:
    iface = ""
    for line in output.splitlines():
        match = re.match(r"\d+:\s*([^:\s]+):", line)
        if match:
            iface = match.group(1)
        if iface.startswith("tun") and re.match(
                r"\s*inet\s+" + re.escape(VPN_ADDR) + r"/\d+", line):
            return True
    return False


def vpn_state() -> tuple[str, str]:
    dumpsys = run(["shell", "dumpsys", "connectivity"], timeout=45)
    ip_addr = run(["shell", "ip", "addr", "show"], timeout=30)
    dumpsys_ok = dumpsys.returncode == 0
    dumpsys_usable = dumpsys_ok and "Current Networks:" in (dumpsys.stdout or "")
    section = _current_networks(dumpsys.stdout or "") if dumpsys_usable else ""
    ip_ok = ip_addr.returncode == 0
    if _dumpsys_vpn(section) or (ip_ok and _ip_vpn(ip_addr.stdout or "")):
        return "present", "dumpsys/ip addr evidence"
    diagnostics = []
    if dumpsys_ok:
        if dumpsys_usable:
            lines = [line for line in section.splitlines()
                     if re.search(r"InterfaceName|VPN|tun|" + re.escape(VPN_ADDR), line)]
            diagnostics.append("dumpsys current VPN lines: " + " | ".join(lines[:4]))
        else:
            diagnostics.append("dumpsys connectivity omitted Current Networks")
    else:
        diagnostics.append(f"dumpsys connectivity rc={dumpsys.returncode}: "
                           f"{text(dumpsys).strip()[:200]}")
    if ip_ok:
        lines = [line for line in ip_addr.stdout.splitlines()
                 if re.search(r"tun|" + re.escape(VPN_ADDR), line)]
        diagnostics.append("ip addr tun lines: " + " | ".join(lines[:4]))
    else:
        diagnostics.append(f"ip addr show rc={ip_addr.returncode}: "
                           f"{text(ip_addr).strip()[:200]}")
    if not dumpsys_usable and not ip_ok:
        return "error", "\n".join(diagnostics)
    return "absent", "\n".join(diagnostics)


def wait_vpn(state: str, timeout: int) -> None:
    end = time.monotonic() + timeout
    delay = 0.5
    last = ("unknown", "")
    while time.monotonic() < end:
        current, diagnostics = vpn_state()
        last = (current, diagnostics)
        if current == state:
            return
        time.sleep(delay)
        delay = min(delay * 1.6, 3.0)
    raise SmokeError(f"VPN evidence {state!r} not found (last={last[0]})\n{last[1]}")


def screenshot(name: str) -> None:
    proc = must(run(["exec-out", "screencap", "-p"], timeout=60, binary=True),
                "screencap")
    if not proc.stdout.startswith(b"\x89PNG\r\n\x1a\n"):
        raise SmokeError("screencap did not return a PNG")
    SDIR.mkdir(parents=True, exist_ok=True)
    (SDIR / name).write_bytes(proc.stdout)


def dump() -> ET.Element:
    must(run(["shell", "uiautomator", "dump", "/data/local/tmp/xudao-ui.xml"],
             timeout=60), "uiautomator dump")
    data = must(run(["exec-out", "cat", "/data/local/tmp/xudao-ui.xml"],
                    timeout=30, binary=True), "read ui dump")
    return ET.fromstring(data.stdout)


def clickable(node, parent):
    current = node
    for _ in range(10):
        if current is None:
            return None
        if current.get("clickable") == "true" and current.get("enabled") != "false":
            return current
        current = parent.get(current)
    return None


def find(root, text_value: str | None = None, contains: str | None = None):
    parent = {child: node for node in root.iter() for child in list(node)}
    candidates = []
    for node in root.iter("node"):
        value = ((node.get("text") or "") + "\n" +
                 (node.get("content-desc") or "")).strip()
        if node.get("enabled") == "false" or not node.get("bounds"):
            continue
        if contains is not None:
            if contains.lower() not in value.lower():
                continue
        elif text_value is not None and not any(
                line == text_value or line.startswith(text_value + " ")
                for line in value.splitlines()):
            continue
        candidates.append(node)
    for node in candidates:
        target = clickable(node, parent)
        if target is not None:
            return target
    return candidates[0] if candidates else None


def tap_node(node) -> None:
    match = re.match(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]",
                     node.get("bounds") or "")
    if not match:
        raise SmokeError("tappable node has no bounds")
    x1, y1, x2, y2 = map(int, match.groups())
    must(run(["shell", "input", "tap", str((x1 + x2) // 2),
              str((y1 + y2) // 2)], timeout=20), "input tap")
    time.sleep(1.1)


def swipe(direction: str) -> None:
    y1, y2 = (int(SCREEN_H * 0.68), int(SCREEN_H * 0.30)) if direction == "up" else (
        int(SCREEN_H * 0.30), int(SCREEN_H * 0.68))
    must(run(["shell", "input", "swipe", str(SCREEN_W // 2), str(y1),
              str(SCREEN_W // 2), str(y2), "300"], timeout=20), "input swipe")
    time.sleep(0.7)


def dialog(root) -> bool:
    parent = {child: node for node in root.iter() for child in list(node)}
    for node in root.iter("node"):
        package = (node.get("package") or "").lower()
        if "vpndialogs" not in package and "permissioncontroller" not in package:
            continue
        label = ((node.get("text") or "") + " " +
                 (node.get("content-desc") or "")).strip().upper()
        if "vpndialogs" in package:
            allowed, shot = {"OK", "ALLOW", "CONTINUE"}, "vpn-consent.png"
        else:
            allowed, shot = {"ALLOW", "CONTINUE", "GOT IT"}, "notification-permission.png"
        if label not in allowed:
            continue
        if shot not in SHOTS:
            SHOTS.add(shot)
            try:
                screenshot(shot)
            except Exception:
                pass
        target = clickable(node, parent)
        if target is None:
            target = node
        tap_node(target)
        return True
    return False


def tap(label: str, timeout: int = 35, contains: bool = False) -> None:
    end = time.monotonic() + timeout
    for attempt in range(8):
        root = dump()
        if dialog(root):
            continue
        node = find(root, None if contains else label, label if contains else None)
        if node is not None:
            tap_node(node)
            return
        if time.monotonic() >= end:
            break
        swipe("up" if attempt < 4 else "down")
    raise SmokeError(f"could not tap {label!r}")


def wait(label: str, timeout: int = 45, contains: bool = False):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        root = dump()
        if dialog(root):
            continue
        found = find(root, None if contains else label, label if contains else None)
        if found is not None:
            return root
        if label == "Connected" and find(root, "VPN error") is not None:
            raise SmokeError("app reported VPN error")
        time.sleep(0.9)
    raise SmokeError(f"timed out waiting for {label!r}")


PROBE_COMMANDS = (("toybox", "nc"), ("nc",))
PROBE_UNAVAILABLE = (
    "not found",
    "inaccessible",
    "no such file",
    "unknown command",
    "unknown option",
    "unrecognized option",
    "invalid option",
    "permission denied",
    "usage:",
)
PROBE_BLOCKED = (
    "connection refused",
    "connection reset",
    "connection timed out",
    "network is unreachable",
    "no route to host",
    "timed out",
)


def http_probe(command: tuple[str, ...] | None = None
               ) -> tuple[str, tuple[str, ...] | None]:
    """Probe the fixture and classify the remote command's result.

    The wrapper always appends ``XUDAO_NC_EXIT=<code>`` after nc returns, so a
    missing marker means adb or the remote shell failed and is never a block.
    With a marker, nc ran: payload is "ok", exit 0 or a recognized connection
    failure is "blocked", and 126/127 or an unknown result is "unavailable".
    """
    payload = (f"GET /payload HTTP/1.0\r\nHost: 10.0.2.2\r\n"
               f"Connection: close\r\n\r\n").encode()
    candidates = (command,) if command is not None else PROBE_COMMANDS
    for candidate in candidates:
        # adb joins argv into one device-shell command, so quote the wrapper.
        remote = (f"{' '.join(candidate)} -w 6 10.0.2.2 {FIXTURE_PORT}; "
                  "rc=$?; echo; echo XUDAO_NC_EXIT=$rc")
        try:
            proc = run(["shell", "sh", "-c", f"'{remote}'"], timeout=14,
                       data=payload, binary=True)
        except subprocess.TimeoutExpired:
            return "unavailable", candidate
        output = ((proc.stdout or b"") + b"\n" +
                  (proc.stderr or b"")).replace(b"\r", b"")
        if b"xudao-local-ok" in output:
            return "ok", candidate
        marker = re.search(rb"XUDAO_NC_EXIT=([0-9]+)", output)
        if marker is None:
            return "unavailable", candidate
        code = int(marker.group(1))
        text = output.decode("utf-8", "replace").lower()
        if code in (126, 127):
            status = "unavailable"
        elif code == 0:
            status = "blocked"
        elif any(word in text for word in PROBE_UNAVAILABLE):
            status = "unavailable"
        elif any(word in text for word in PROBE_BLOCKED):
            status = "blocked"
        else:
            status = "unavailable"
        if status == "unavailable" and command is None:
            continue
        return status, candidate
    return "unavailable", None


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(FIXTURE_BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(FIXTURE_BODY)

    def log_message(self, *_args):
        pass


def select_serial() -> str:
    proc = subprocess.run([ADB, "devices"], capture_output=True, text=True,
                          timeout=30, check=False)
    if proc.returncode:
        raise SmokeError("adb devices failed")
    states = {}
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            states[parts[0]] = parts[1]
    requested = os.environ.get("ANDROID_SERIAL", "").strip()
    if requested:
        if not requested.startswith("emulator-"):
            raise SmokeError("ANDROID_SERIAL must name an emulator")
        if states.get(requested) != "device":
            raise SmokeError("requested emulator is not ready")
        return requested
    emulators = [name for name, state in states.items()
                 if name.startswith("emulator-") and state == "device"]
    if len(emulators) == 1:
        return emulators[0]
    raise SmokeError("set ANDROID_SERIAL to the one ready emulator")


def supported_api(level: str) -> bool:
    try:
        return level.isascii() and level.isdecimal() and int(level) >= MIN_API
    except ValueError:
        return False


def validate(expected_api: str) -> None:
    actual_api = getprop("ro.build.version.sdk")
    if not supported_api(actual_api) or actual_api != expected_api:
        raise SmokeError(
            f"emulator is API {actual_api or 'unknown'}; expected API {expected_api}")
    if getprop("ro.product.cpu.abi") != "x86_64":
        raise SmokeError("emulator is not x86_64")
    if getprop("ro.kernel.qemu") != "1":
        raise SmokeError("device is not an emulator")
    if shell("getenforce").strip() != "Enforcing":
        raise SmokeError("SELinux must be Enforcing")


def parse_args(args: list[str]) -> tuple[Path, str]:
    parser = argparse.ArgumentParser(
        description="Run the CI-only Xudao Android traffic smoke test.")
    parser.add_argument(
        "--api", metavar="LEVEL",
        default=os.environ.get("XUDAO_EXPECTED_API") or str(MIN_API),
        help=f"expected Android API level (minimum {MIN_API}, "
             f"default: XUDAO_EXPECTED_API or {MIN_API})")
    parser.add_argument("apk", type=Path, help="debug APK to install")
    parsed = parser.parse_args(args)
    expected = parsed.api.strip()
    if not supported_api(expected):
        parser.error(f"--api must be an integer of at least {MIN_API}")
    return parsed.apk, expected


def main(argv: list[str] | None = None) -> int:
    global ADB, SERIAL, DEADLINE, SDIR, SCREEN_W, SCREEN_H, FIXTURE_PORT
    argv = sys.argv if argv is None else argv
    apk_arg, expected_api = parse_args(argv[1:])
    if os.environ.get("GITHUB_ACTIONS") != "true":
        print("GITHUB_ACTIONS=true is required for this CI-only smoke test",
              file=sys.stderr)
        return 2
    apk = apk_arg.resolve()
    if not apk.is_file():
        print("APK not found", file=sys.stderr)
        return 2
    ADB = os.environ.get("ADB") or shutil.which("adb") or ""
    if not ADB and (os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")):
        sdk = os.environ.get("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"]
        ADB = str(Path(sdk) / "platform-tools" / "adb")
    if not ADB or not Path(ADB).is_file():
        print("adb not found", file=sys.stderr)
        return 2
    SDIR = Path(__file__).resolve().parents[2] / "target" / "android-smoke"
    DEADLINE = time.monotonic() + TIMEOUT
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.daemon_threads = True
    FIXTURE_PORT = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    installed = False
    try:
        SERIAL = select_serial()
        validate(expected_api)
        existing = run(["shell", "pm", "path", PACKAGE], timeout=20)
        if "package:" in (existing.stdout or ""):
            raise SmokeError("APK already installed; use a fresh emulator")
        # pm path returns 1 with no output for a missing package.
        if existing.returncode not in (0, 1) or text(existing).strip():
            raise SmokeError("could not verify a fresh emulator")
        result = must(run(["install", "-r", "-t", str(apk)], timeout=180), "adb install")
        if "Success" not in text(result).splitlines():
            raise SmokeError("APK install did not report Success")
        installed = True
        SCREEN_W, SCREEN_H = screen_size()
        shell("wm", "density", "300", timeout=20)
        run(["shell", "am", "force-stop", PACKAGE], timeout=20)
        run(["shell", "am", "start", "-W", "-n", f"{PACKAGE}/{ACTIVITY}"],
            timeout=60)
        wait("Add a profile", 45)
        screenshot("first-launch.png")
        tap("Add a profile")
        tap("Create local profile")
        tap("Use direct template")
        wait("MATCH,Route", 15, contains=True)
        tap("Save profile", 40)
        wait("Saved (1)", 35)
        screenshot("profile-list.png")
        tap("Dashboard")
        wait("Tap to connect")
        tap("Tap to connect")
        wait("Connected", 75)
        wait_vpn("present", 45)
        tap("Global")
        time.sleep(1)
        tap("Rule")
        time.sleep(1)
        tap("Proxies")
        wait("Route", 30)
        screenshot("proxies.png")
        tap("DIRECT")
        wait("Current · DIRECT", 18, contains=True)
        state, probe = http_probe()
        if state == "unavailable":
            raise SmokeError("HTTP probe unavailable on the DIRECT route")
        if state != "ok":
            raise SmokeError("DIRECT route blocked local traffic")
        for _ in range(2):
            state, _ = http_probe(probe)
            if state != "ok":
                raise SmokeError("DIRECT route did not stay reachable")
        tap("REJECT")
        wait("Current · REJECT", 18, contains=True)
        screenshot("proxies-reject.png")
        state, _ = http_probe(probe)
        if state == "unavailable":
            raise SmokeError("HTTP probe unavailable on the REJECT route")
        if state == "ok":
            raise SmokeError("REJECT route allowed local traffic")
        tap("DIRECT")
        wait("Current · DIRECT", 18, contains=True)
        screenshot("proxies-direct.png")
        state, _ = http_probe(probe)
        if state == "unavailable":
            raise SmokeError("HTTP probe unavailable after restoring DIRECT")
        if state != "ok":
            raise SmokeError("DIRECT route blocked local traffic")
        tap("Dashboard")
        wait("Connected", 20)
        time.sleep(2)
        screenshot("connected-dashboard.png")
        tap("More")
        wait("Activity logs", 20)
        screenshot("settings.png")
        tap("Activity logs")
        wait("Only the latest 200 events", 25, contains=True)
        screenshot("logs.png")
        tap("Back")
        wait("Activity logs", 20)
        tap("Dashboard")
        wait("Connected for", 20, contains=True)
        tap("Connected for", 20, contains=True)
        wait("Disconnected", 30)
        screenshot("disconnected.png")
        wait_vpn("absent", 30)
        print(f"PASS: Android API {expected_api} x86_64 smoke test")
        return 0
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        if installed:
            try:
                screenshot("failure.png")
            except Exception:
                pass
        return 1
    finally:
        if installed:
            try:
                run(["shell", "am", "force-stop", PACKAGE], timeout=20)
            except Exception:
                pass
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    sys.exit(main())
