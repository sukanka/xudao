#!/usr/bin/env python3
"""GitHub CI-only smoke test for the integrated Xudao Android APK.

Expects an already-running isolated Android 34 AOSP x86_64 emulator reachable
through adb. The caller selects it with ANDROID_SERIAL or leaves exactly one
emulator device. The script never starts an emulator, never requests root,
never changes SELinux, and refuses non-emulator serials.

Usage: python3 .github/scripts/android_smoke.py <apk path>
"""
from __future__ import annotations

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


def has_tun0() -> bool:
    proc = run(["shell", "ip", "-o", "link", "show", "tun0"], timeout=20)
    return proc.returncode == 0 and "tun0" in (proc.stdout or "")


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
        elif text_value is not None and text_value not in value.splitlines():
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
        target = clickable(node, parent) or node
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


def http_ok() -> bool:
    payload = (f"GET /payload HTTP/1.0\r\nHost: 10.0.2.2\r\n"
               f"Connection: close\r\n\r\n").encode()
    for command in (("toybox", "nc"), ("nc",)):
        proc = run(["shell", *command, "-w", "6", "10.0.2.2",
                    str(FIXTURE_PORT)], timeout=14, data=payload, binary=True)
        if b"xudao-local-ok" in (proc.stdout or b""):
            return True
    return False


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


def validate() -> None:
    if getprop("ro.build.version.sdk") != "34":
        raise SmokeError("emulator is not Android 34")
    if getprop("ro.product.cpu.abi") != "x86_64":
        raise SmokeError("emulator is not x86_64")
    if getprop("ro.kernel.qemu") != "1":
        raise SmokeError("device is not an emulator")
    if shell("getenforce").strip() != "Enforcing":
        raise SmokeError("SELinux must be Enforcing")


def main() -> int:
    global ADB, SERIAL, DEADLINE, SDIR, SCREEN_W, SCREEN_H, FIXTURE_PORT
    if len(sys.argv) != 2:
        print("usage: android_smoke.py <apk path>", file=sys.stderr)
        return 2
    if os.environ.get("GITHUB_ACTIONS") != "true":
        print("GITHUB_ACTIONS=true is required for this CI-only smoke test",
              file=sys.stderr)
        return 2
    apk = Path(sys.argv[1]).resolve()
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
    try:
        SERIAL = select_serial()
        validate()
        SCREEN_W, SCREEN_H = screen_size()
        shell("wm", "density", "300", timeout=20)
        existing = run(["shell", "pm", "path", PACKAGE], timeout=20)
        if existing.returncode == 0 and "package:" in (existing.stdout or ""):
            raise SmokeError("APK already installed; use a fresh emulator")
        installed = run(["install", "-r", "-t", str(apk)], timeout=180)
        must(installed, "adb install")
        if "Success" not in text(installed):
            raise SmokeError("APK install did not report Success")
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
        if not has_tun0():
            raise SmokeError("VPN tun0 missing after connect")
        tap("Global")
        time.sleep(1)
        tap("Rule")
        time.sleep(1)
        tap("Proxies")
        wait("Route", 30)
        screenshot("proxies.png")
        tap("REJECT")
        wait("Current · REJECT", 18, contains=True)
        screenshot("proxies-reject.png")
        if http_ok():
            raise SmokeError("REJECT route allowed local traffic")
        tap("DIRECT")
        wait("Current · DIRECT", 18, contains=True)
        screenshot("proxies-direct.png")
        if not http_ok():
            raise SmokeError("DIRECT route blocked local traffic")
        for _ in range(2):
            http_ok()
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
        if has_tun0():
            raise SmokeError("tun0 still present after disconnect")
        print("PASS: Android 34 x86_64 smoke test")
        return 0
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        try:
            screenshot("failure.png")
        except Exception:
            pass
        return 1
    finally:
        try:
            if SERIAL:
                run(["shell", "am", "force-stop", PACKAGE], timeout=20)
        except Exception:
            pass
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    sys.exit(main())
