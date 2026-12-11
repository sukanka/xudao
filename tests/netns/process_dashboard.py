"""Run held-open mixed-inbound API checks in private PID, mount and network namespaces.

sudo python3 tests/netns/process_dashboard.py /path/to/xudao
sudo python3 tests/netns/process_dashboard.py /path/to/mihomo --reference
"""

import argparse
import configparser
import contextlib
import errno
import http.client
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


class CheckFailed(Exception):
    pass


def check(condition, code):
    if not condition:
        raise CheckFailed(code)


@contextlib.contextmanager
def child(command, **kwargs):
    with subprocess.Popen(command, stderr=subprocess.DEVNULL, **kwargs) as process:
        try:
            yield process
        finally:
            process.kill()
            process.wait(timeout=3)


def credentials(account):
    return dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])


def service_command(
    account, command, caps="-all,+net_admin,+net_raw,+net_bind_service,+bpf"
):
    return [
        "setpriv",
        f"--reuid={account.pw_uid}",
        f"--regid={account.pw_gid}",
        "--clear-groups",
        "--no-new-privs",
        f"--bounding-set={caps}",
        f"--inh-caps={caps}",
        f"--ambient-caps={caps}",
        *command,
    ]


def records():
    connection = http.client.HTTPConnection("127.0.0.1", 17091, timeout=1)
    try:
        connection.request("GET", "/connections")
        reply = connection.getresponse()
        check(reply.status == 200, "API_RESPONSE")
        return json.load(reply)["connections"] or []
    finally:
        connection.close()


CLIENT = """import os,socket,sys
s=socket.create_connection(('127.0.0.1',17090),2)
s.sendall(b'CONNECT 127.0.0.1:17092 HTTP/1.1\\r\\nHost: 127.0.0.1:17092\\r\\n\\r\\n')
reply=b''
while b'\\r\\n\\r\\n' not in reply and len(reply)<8192:
 chunk=s.recv(128)
 if not chunk: sys.exit(1)
 reply+=chunk
if b' 200 ' not in reply: sys.exit(1)
s.sendall(b'x'); sys.stdin.buffer.read(1)
"""


def browser_flow(program, user, target, *, reference=False):
    # Sandboxed children can still be exiting during cleanup. Namespace teardown
    # reclaims any remaining profile files on the private /run tmpfs.
    with tempfile.TemporaryDirectory(dir="/run", ignore_cleanup_errors=True) as profile:
        os.chown(profile, user.pw_uid, user.pw_gid)
        command = [
            str(program),
            "--headless=new",
            "--no-first-run",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            f"--user-data-dir={profile}",
            "--proxy-bypass-list=<-loopback>",
            "--proxy-server=http://127.0.0.1:17090",
            "http://127.0.0.1:17092/held",
        ]
        with child(
            command,
            stdout=subprocess.DEVNULL,
            env=dict(os.environ, HOME=profile, XDG_RUNTIME_DIR=profile),
            **credentials(user),
        ) as browser:
            target.settimeout(12)
            try:
                accepted, _ = target.accept()
            except TimeoutError:
                raise CheckFailed(
                    f"BROWSER_DIAL exited={int(browser.poll() is not None)}"
                ) from None
            finally:
                target.settimeout(4)
            with accepted as held:
                held.settimeout(3)
                check(held.recv(4) == b"GET ", "BROWSER_REQUEST")
                rows = [
                    r["metadata"]
                    for r in records()
                    if str(r["metadata"].get("destinationPort")) == "17092"
                ]
                check(bool(rows), "BROWSER_RECORD")
                meta = rows[0]
                check(meta.get("type") == "HTTP", "BROWSER_INGRESS_TYPE")
                local_port = int(meta["sourcePort"])
                inodes = set()
                for table in ("tcp", "tcp6"):
                    for line in Path("/proc/net", table).read_text().splitlines()[1:]:
                        cols = line.split()
                        if (
                            int(cols[1].split(":")[1], 16),
                            int(cols[2].split(":")[1], 16),
                            int(cols[7]),
                        ) == (local_port, 17090, user.pw_uid):
                            inodes.add(f"socket:[{cols[9]}]")
                paths = []
                scope = [0, 0, 0]
                for task in Path("/proc").glob("[0-9]*"):
                    try:
                        if task.stat().st_uid != user.pw_uid or not any(
                            os.readlink(fd) in inodes for fd in (task / "fd").iterdir()
                        ):
                            continue
                        status = (task / "status").read_text().splitlines()
                        check(
                            int(
                                next(
                                    l for l in status if l.startswith("CapEff:")
                                ).split()[1],
                                16,
                            )
                            == 0,
                            "BROWSER_CAPABILITIES",
                        )
                        paths.append(os.readlink(task / "exe"))
                        for i, kind in enumerate(("user", "net", "pid")):
                            scope[i] += (task / "ns" / kind).stat().st_ino == Path(
                                "/proc/thread-self/ns", kind
                            ).stat().st_ino
                    except (FileNotFoundError, PermissionError):
                        continue
                check(
                    len(inodes) == 1
                    and len(paths) == 1
                    and (reference or meta.get("uid") == user.pw_uid)
                    and meta.get("processPath") == paths[0]
                    and meta.get("process") == Path(paths[0]).name,
                    f"BROWSER_FD_IDENTITY sockets={len(inodes)} holders={len(paths)} scope_matches={scope} name={int(bool(meta.get('process')))} uid_match={int(meta.get('uid') == user.pw_uid)}",
                )
                print(
                    f"BROWSER_HELD verified_unprivileged_holder=1 name=1 path=1 uid={user.pw_uid}",
                    flush=True,
                )


def scenario(
    binary,
    reference,
    directory,
    client_user,
    service_user,
    target,
    mode,
    rules,
    expected_name,
    selected_rule,
    label,
    routing_mode="rule",
    browser=None,
    isolation=None,
):
    config = directory / "flow.yaml"
    config.write_text(
        "mixed-port: 17090\nexternal-controller: 127.0.0.1:17091\n"
        f"mode: {routing_mode}\nlog-level: error\n"
        + (f"find-process-mode: {mode}\n" if mode else "")
        + "rules:\n"
        + "".join(f"  - {rule}\n" for rule in rules)
    )
    command = [str(binary), "-d", str(directory), "-f", str(config)]
    if reference:
        kwargs = credentials(service_user)
    else:
        command.insert(1, "run")
        command = service_command(service_user, command)
        kwargs = {}
    if browser and not reference:
        kwargs["env"] = dict(os.environ, RUST_LOG="xudao_datapath::process=debug")
    with tempfile.TemporaryFile() as log, child(command, stdout=log, **kwargs) as proxy:
        for _ in range(150):
            check(proxy.poll() is None, "PROXY_START")
            try:
                records()
                with socket.create_connection(("127.0.0.1", 17090), timeout=1):
                    break
            except OSError:
                time.sleep(0.02)
        else:
            raise CheckFailed("PROXY_READY")
        if not reference and label == "DEFAULT_REACHED":
            status = dict(
                line.split(":", 1)
                for line in Path(f"/proc/{proxy.pid}/status").read_text().splitlines()
            )
            check(
                int(status["Uid"].split()[1]) == service_user.pw_uid != 0, "SERVICE_UID"
            )
            expected_caps = sum(1 << cap for cap in (10, 12, 13, 39))
            check(
                all(
                    int(status[key], 16) == expected_caps
                    for key in ("CapEff", "CapAmb", "CapBnd")
                ),
                "SERVICE_CAPABILITIES",
            )
        if browser:
            try:
                browser_flow(browser, client_user, target, reference=reference)
            except CheckFailed:
                log.seek(0)
                data = log.read(65536)
                for code in (b"process-scan-busy", b"process-holder-unavailable"):
                    print(code.decode(), "events_logged", data.count(code), flush=True)
                raise
            return
        command = [sys.executable, "-c", CLIENT]
        if isolation == "userns":
            command = ["unshare", "--user", "--map-root-user", *command]
        elif isolation == "nondumpable":
            command[-1] = (
                "import ctypes; assert ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) == 0\n"
                + CLIENT
            )
        with child(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            **credentials(client_user),
        ) as client:
            try:
                accepted, _ = target.accept()
            except TimeoutError:
                log.seek(0)
                text = log.read(65536).lower()
                codes = [
                    word
                    for word in (
                        "denied",
                        "bind",
                        "loopback",
                        "refused",
                        "in use",
                        "reject",
                        "fatal",
                        "authentication",
                    )
                    if word.encode() in text
                ]
                raise CheckFailed(
                    f"{label}_DIAL client_exited={int(client.poll() is not None)} errors={codes}"
                ) from None
            with accepted as held:
                held.settimeout(2)
                check(held.recv(1) == b"x", "HELD_FLOW")
                rows = records()
                check(len(rows) == 1, "RECORD_COUNT")
                row = rows[0]
                meta = row["metadata"]
                check(meta.get("type") == "HTTPS", "CONNECT_INGRESS_TYPE")
                exe = os.readlink(f"/proc/{client.pid}/exe")
                name_ok = meta.get("process", "") == (
                    Path(exe).name if expected_name else ""
                )
                path_ok = meta.get("processPath", "") == (exe if expected_name else "")
                kind = row["rule"].split(",")[0].replace("-", "").lower()
                check(name_ok and path_ok, f"{label}_IDENTITY")
                check(selected_rule is None or kind == selected_rule, f"{label}_RULE")
                if not reference and (expected_name or label == "OBSERVER_ABSENT"):
                    check(meta.get("uid") == client_user.pw_uid, "CLIENT_UID")
                print(
                    f"{label} records=1 name={int(bool(meta.get('process')))} "
                    f"path={int(bool(meta.get('processPath')))} route_ok=1",
                    flush=True,
                )


def transparent_udp(binary, directory, client_user, service_user):
    def ip(*args):
        subprocess.run(
            ["ip", *args],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    ip("netns", "add", "xd-peer")
    ip("link", "add", "xd-host", "type", "veth", "peer", "name", "xd-echo")
    ip("link", "set", "xd-echo", "netns", "xd-peer")
    ip("addr", "add", "192.0.2.1/24", "dev", "xd-host")
    ip("link", "set", "xd-host", "up")
    ip("-n", "xd-peer", "addr", "add", "192.0.2.2/24", "dev", "xd-echo")
    ip("-n", "xd-peer", "link", "set", "xd-echo", "up")
    ip("-n", "xd-peer", "link", "set", "lo", "up")
    ip("route", "add", "default", "via", "192.0.2.2")
    name = Path(sys.executable).resolve().name
    config = directory / "flow.yaml"
    config.write_text(
        "mixed-port: 17090\nexternal-controller: 127.0.0.1:17091\n"
        "mode: rule\nlog-level: error\n"
        "tun: {enable: true, device: xdt1, stack: mips, auto-route: true, "
        "auto-redirect: true, auto-detect-interface: true}\n"
        f"rules: ['PROCESS-NAME,{name},DIRECT', 'MATCH,DIRECT']\n"
    )
    receiver = "import socket,sys; s=socket.socket(type=socket.SOCK_DGRAM); s.bind(('192.0.2.2',17092)); print('ready',flush=True); d,p=s.recvfrom(8); s.sendto(d,p); sys.stdin.buffer.read(1)"
    sender = "import socket,sys; s=socket.socket(type=socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b'x',('192.0.2.2',17092)); print(int(s.recv(1)==b'x'),flush=True); sys.stdin.buffer.read(1)"
    with child(
        ["ip", "netns", "exec", "xd-peer", sys.executable, "-c", receiver],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    ) as echo:
        check(echo.stdout.readline() == b"ready\n", "TUN_ECHO_READY")
        with child(
            service_command(
                service_user,
                [str(binary), "run", "-d", str(directory), "-f", str(config)],
            ),
            stdout=subprocess.DEVNULL,
        ) as proxy:
            for _ in range(150):
                check(proxy.poll() is None, "TUN_PROXY_START")
                try:
                    records()
                    break
                except OSError:
                    time.sleep(0.02)
            with child(
                [sys.executable, "-c", sender],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                **credentials(client_user),
            ) as client:
                check(client.stdout.readline() == b"1\n", "TUN_UDP_DELIVERY")
                rows = [r for r in records() if r["metadata"].get("network") == "udp"]
                check(len(rows) == 1, "TUN_UDP_RECORD")
                meta = rows[0]["metadata"]
                check(meta.get("type") == "Tun", "TUN_UDP_INGRESS_TYPE")
                exe = os.readlink(f"/proc/{client.pid}/exe")
                check(
                    meta.get("uid") == client_user.pw_uid
                    and meta.get("processPath") == exe
                    and meta.get("process") == Path(exe).name,
                    "TUN_UDP_IDENTITY",
                )
                check(
                    rows[0]["rule"].split(",")[0].replace("-", "").lower()
                    == "processname",
                    "TUN_UDP_RULE",
                )
                print("TUN_UDP records=1 name=1 path=1 route_ok=1", flush=True)


def observer_service_account():
    try:
        return pwd.getpwnam("xudao")
    except KeyError:
        # Uninstalled checkouts still exercise trusted NSS lookup in this private mount namespace.
        service = pwd.getpwnam("daemon")
        fixture = Path("/run/observer-test-passwd")
        accounts = [
            ("xudao", service),
            ("nobody", pwd.getpwnam("nobody")),
            ("root", pwd.getpwnam("root")),
        ]
        fixture.write_text(
            "".join(
                f"{name}:x:{account.pw_uid}:{account.pw_gid}::/:/bin/false\n"
                for name, account in accounts
            )
        )
        subprocess.run(["mount", "--bind", str(fixture), "/etc/passwd"], check=True)
        return pwd.getpwnam("xudao")


def observer_access(address, account, service_group, expected):
    probe = """import socket,sys
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
    s.settimeout(2)
    try: s.connect(sys.argv[1])
    except PermissionError: sys.exit(0 if sys.argv[2] == 'mode_denied' else 1)
    if sys.argv[2] == 'peer_denied': sys.exit(0 if s.recv(16) == b'' else 1)
    if sys.argv[2] != 'allowed': sys.exit(1)
    s.sendall(b'{}')
    sys.exit(0 if s.recv(16) == b'null' else 1)
"""
    result = subprocess.run(
        [sys.executable, "-c", probe, str(address), expected],
        user=account.pw_uid,
        group=account.pw_gid,
        extra_groups=[service_group],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=3,
    )
    check(result.returncode == 0, f"OBSERVER_{expected.upper()}")


def suite(args):
    check(os.getpid() == 1, "PRIVATE_PID_NAMESPACE_REQUIRED")
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    client_user = pwd.getpwnam("nobody")
    service_user = client_user if args.reference else observer_service_account()
    with tempfile.TemporaryDirectory() as temp, socket.socket() as target:
        directory = Path(temp)
        binary = directory / "proxy"
        shutil.copyfile(args.binary, binary)
        binary.chmod(0o755)
        directory.chmod(0o755)
        os.chown(directory, service_user.pw_uid, service_user.pw_gid)
        target.bind(("127.0.0.1", 17092))
        target.listen()
        target.settimeout(4)
        name = Path(sys.executable).resolve().name
        process = f"PROCESS-NAME,{name},DIRECT"
        fallback = "MATCH,DIRECT"

        def run(*case):
            scenario(
                binary,
                args.reference,
                directory,
                client_user,
                service_user,
                target,
                *case,
            )

        with contextlib.ExitStack() as stack:
            if not args.reference:
                run("strict", [process, fallback], False, "match", "OBSERVER_ABSENT")
                sockets = Path("/run/xudao-process")
                sockets.mkdir(mode=0o755)
                address = sockets / f"{client_user.pw_uid}.sock"
                listener = stack.enter_context(
                    socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                )
                listener.bind(str(address))
                unit = configparser.ConfigParser(interpolation=None)
                unit.read(
                    Path(__file__).resolve().parents[2]
                    / "packaging/common/xudao-process@.socket"
                )
                settings = unit["Socket"]
                check(
                    settings["SocketUser"] == settings["SocketGroup"] == "xudao",
                    "OBSERVER_UNIT_OWNER",
                )
                mode = int(settings["SocketMode"], 8)
                check(mode == 0o600, "OBSERVER_UNIT_MODE")
                os.chown(address, service_user.pw_uid, service_user.pw_gid)
                address.chmod(mode)
                listener.listen(int(settings["Backlog"]))
                # Match TemporaryFileSystem=/run:ro while passing the root-created listener on stdin.
                helper_command = service_command(
                    client_user, [str(binary), "process-helper"], caps="-all"
                )
                helper = stack.enter_context(
                    child(
                        [
                            "unshare",
                            "--mount",
                            "--propagation",
                            "private",
                            sys.executable,
                            "-c",
                            "import os,subprocess,sys\n"
                            "subprocess.run(['mount','-t','tmpfs','-o','ro','tmpfs','/run'],check=True)\n"
                            "os.execvp(sys.argv[1],sys.argv[1:])",
                            *helper_command,
                        ],
                        stdin=listener,
                        stdout=subprocess.DEVNULL,
                    )
                )
                check(service_user.pw_uid != client_user.pw_uid, "DISTINCT_SERVICE_UID")
                observer_access(address, service_user, service_user.pw_gid, "allowed")
                observer_access(
                    address, client_user, service_user.pw_gid, "mode_denied"
                )
                # Admit a group member to this fixture to exercise peer authentication independently of DAC.
                address.chmod(0o660)
                try:
                    observer_access(
                        address, client_user, service_user.pw_gid, "peer_denied"
                    )
                finally:
                    address.chmod(mode)
                print(
                    "OBSERVER_ACCESS authorized=1 group_denied=1 peer_denied_before_request=1",
                    flush=True,
                )
                status = Path(f"/proc/{helper.pid}/status").read_text().splitlines()
                check(
                    all(
                        int(line.split()[1], 16) == 0
                        for line in status
                        if line.startswith(("CapEff:", "CapAmb:", "CapBnd:", "CapPrm:"))
                    ),
                    "OBSERVER_CAPABILITIES",
                )
            run(None, [process, fallback], True, "processname", "DEFAULT_REACHED")
            run("strict", [fallback, process], False, "match", "STRICT_EARLY_MATCH")
            run("strict", [fallback], False, "match", "STRICT_NO_RULE")
            run(
                "strict",
                ["PROCESS-NAME,unused-fixture-name,DIRECT", fallback],
                True,
                "match",
                "STRICT_RULE_MISS",
            )
            run(
                "strict",
                [f"AND,((NETWORK,UDP),(PROCESS-NAME,{name})),DIRECT", fallback],
                False,
                "match",
                "STRICT_SHORT_CIRCUIT",
            )
            run(
                "strict",
                [f"OR,((NETWORK,UDP),(PROCESS-NAME,{name})),DIRECT", fallback],
                True,
                "or",
                "STRICT_NESTED_REACHED",
            )
            run(
                "strict",
                [f"UID,{client_user.pw_uid},DIRECT", fallback],
                True,
                "uid",
                "STRICT_UID",
            )
            run("always", [fallback], True, "match", "ALWAYS_NO_RULE")
            run("off", [process, fallback], False, "match", "OFF")
            run("strict", [process, fallback], False, None, "STRICT_DIRECT", "direct")
            run("always", [fallback], True, None, "ALWAYS_DIRECT", "direct")
            if not args.reference:
                run(
                    "always",
                    [process, fallback],
                    False,
                    "match",
                    "USER_NAMESPACE",
                    "rule",
                    None,
                    "userns",
                )
                run(
                    "always",
                    [process, fallback],
                    False,
                    "match",
                    "NON_DUMPABLE",
                    "rule",
                    None,
                    "nondumpable",
                )
            if args.browser:
                run(
                    None,
                    [process, fallback],
                    True,
                    None,
                    "BROWSER",
                    "rule",
                    args.browser,
                )
            if not args.reference:
                transparent_udp(binary, directory, client_user, service_user)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--reference", action="store_true")
    parser.add_argument(
        "--browser",
        type=Path,
        help="optional Chromium-family executable for a headless held-flow check",
    )
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.inside:
        suite(args)
    else:
        check(os.geteuid() == 0, "NAMESPACE_SETUP_REQUIRES_ROOT")
        result = subprocess.run(
            [
                "unshare",
                "--mount",
                "--net",
                "--pid",
                "--fork",
                "--kill-child",
                "--propagation",
                "private",
                "--mount-proc",
                sys.executable,
                __file__,
                *sys.argv[1:],
                "--inside",
            ],
            timeout=90,
        )
        sys.exit(result.returncode)


if __name__ == "__main__":
    try:
        main()
    except CheckFailed as error:
        sys.exit(f"CHECK_FAILED {error}")
    except OSError as error:
        sys.exit(f"CHECK_FAILED OS_{errno.errorcode.get(error.errno, 'UNKNOWN')}")
    except (ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"CHECK_FAILED {type(error).__name__}")
