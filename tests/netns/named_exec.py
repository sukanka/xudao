#!/usr/bin/env python3
"""Rootless Linux named namespace test (ADR 0063). From a trusted checkout run

    XUDAO_BIN=target/debug/xudao python3 -B tests/netns/named_exec.py

Requires the same Linux namespace, TUN and userspace support as isolated_exec.py.
"""

import errno
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

# The disposable host and joined commands run with Python's isolated mode.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import isolated_exec as iso

SCRIPT = Path(__file__).resolve()
NAME = "blue"
PROFILE = ("-f", "file.yaml", "--proxy", "Japan", "--dns", iso.DNS[0])
JOIN = ("exec", "--netns", NAME, "--")


def command(*args):
    drop = ["--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all"]
    return ["setpriv", *drop, "--", os.environ["XUDAO_BIN"], *args]


def run(*args, status=0, stdin=None):
    # A surviving supervisor must never keep a capture pipe open after create.
    with tempfile.TemporaryFile(dir=".") as log:
        rc = subprocess.call(
            command(*args), stdin=stdin, stdout=log, stderr=subprocess.STDOUT, timeout=8
        )
        ok = rc > 0 if status is None else rc == status
        assert ok, (args, rc, os.pread(log.fileno(), 4096, 0))


def check_list(*names):
    output = subprocess.check_output(command("netns", "list"), text=True, timeout=5)
    assert sorted(output.splitlines()) == sorted(names), output


def supervisor(runtime):
    # Authenticate the listener without relying on a socket name or pid file.
    (path,) = [p for p in runtime.rglob("*") if p.is_socket()]
    parent = path.parent.stat()
    assert path.parent != runtime and parent.st_mode & 0o777 == 0o700, path
    assert parent.st_uid == path.stat().st_uid == os.getuid()
    for kind in (socket.SOCK_SEQPACKET, socket.SOCK_STREAM):
        with socket.socket(socket.AF_UNIX, kind) as peer:
            peer.settimeout(2)
            try:
                peer.connect(str(path))
            except OSError as exc:
                if exc.errno == errno.EPROTOTYPE:
                    continue
                raise
            creds = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            pid, uid, gid = struct.unpack("iII", creds)
            assert pid > 1 and uid == os.getuid() and gid == os.getgid()
            assert Path(f"/proc/{pid}/exe").samefile(os.environ["XUDAO_BIN"])
            return pid
    raise AssertionError(path)


def joined(role, uid, gid, *outer):
    assert os.getresuid() == (int(uid),) * 3 and os.getresgid() == (int(gid),) * 3
    iso.check_resolver()
    saved = Path("namespaces")
    if role == "first":
        saved.write_text(" ".join(iso.namespaces()))
        return 23
    assert iso.namespaces() == saved.read_text().split()
    if role == "client":
        iso.wait_for(Path("listening").exists, "joined listener", 5)
        with socket.create_connection(iso.PROXY, timeout=3) as conn:
            assert conn.recv(1) == b"!"
        return 0
    assert role == "server"
    with ExitStack() as stack:
        listener = iso.listen(stack, iso.TCP, iso.PROXY)
        listener.settimeout(6)
        Path("listening").touch()
        with listener.accept()[0] as conn:
            conn.sendall(b"!")
    # Both loss cases must remove the TUN while this same command stays alive.
    return iso.probe("supervisor", uid, *outer)


def exercise(loss, runtime, before, trap):
    iso.publish_resolver("127.0.0.1", iso.NSS)
    Path("file.yaml").write_text("mode: direct\n" + iso.CONFIG)
    marker = (sys.executable, "-IBc", "open('launched', 'x').close()")
    if loss == "kill":
        run(*JOIN, *marker, status=None)
        run("netns", "create", "bad/name", *PROFILE, status=None)
        check_list()
    run("netns", "create", NAME, *PROFILE)
    pid = supervisor(runtime)
    check_list(NAME)
    if loss == "kill":
        run("netns", "create", NAME, *PROFILE, status=None)
        run("exec", "--netns", f"./{NAME}", "--", *marker, status=None)
        run(*JOIN, *marker, stdin=trap, status=None)
        assert not Path("launched").exists()
    else:
        run("netns", "create", "green", *PROFILE)
        check_list(NAME, "green")
        run("netns", "delete", "green")

    # Later invocations must use the original selection and resolver snapshot.
    Path("file.yaml").unlink()
    iso.publish_resolver("127.0.0.2", "hosts: files\n")
    Path("run/nscd").mkdir()
    child = (*JOIN, sys.executable, "-IB", SCRIPT)
    ids = (str(os.getuid()), str(os.getgid()), *iso.namespaces())
    run(*child, "first", *ids, status=23)
    check_list(NAME)
    with ExitStack() as stack:
        tcp = iso.listen(stack, iso.TCP, iso.PROXY)
        proc = subprocess.Popen(
            command(*child, "server", *ids), pass_fds=(trap.fileno(),)
        )
        run(*child, "client", *ids)
        iso.serve(stack, tcp, proc, Path("supervisor.ready"))
        assert iso.host_state() == before, "host network changed during join"
        if loss == "kill":
            os.kill(pid, signal.SIGKILL)
        else:
            run("netns", "delete", NAME)
        Path("supervisor.go").touch()
        assert proc.wait(timeout=15) == 37, proc.returncode
    iso.wait_for(lambda: os.waitpid(pid, os.WNOHANG)[0], "supervisor exit")
    check_list()
    run(*JOIN, *marker, status=None)
    assert not Path("launched").exists()
    for flag in ("listening", "supervisor.ready", "supervisor.go", "supervisor.done"):
        Path(flag).unlink()
    Path("run/nscd").rmdir()


def host(*outer):
    assert os.getpid() == 1 and socket.if_nameindex() == [(1, "lo")]
    assert all(a != b for a, b in zip(iso.namespaces(), outer, strict=True))
    assert " shared:" not in Path("/proc/self/mountinfo").read_text()
    runtime = Path.cwd() / "xdg"
    runtime.mkdir(mode=0o700)
    os.environ["XDG_RUNTIME_DIR"] = str(runtime)
    Path("run/user").mkdir(parents=True)
    Path("etc").mkdir()
    Path("etc/hosts").touch()
    iso.bind_fixture("run")
    iso.bind_fixture("etc")
    iso.ip("link", "set", "lo", "up")
    for addr, _ in (iso.V4, iso.V6, iso.DNS):
        iso.ip("address", "add", addr + ("/128" if ":" in addr else "/32"), "dev", "lo")
    before = iso.host_state()
    with ExitStack() as stack:
        traps = [iso.listen(stack, kind, dst) for kind, dst in iso.CASES]
        for server in ("127.0.0.1", "127.0.0.2"):
            for kind in (iso.TCP, iso.UDP):
                traps.append(iso.listen(stack, kind, (server, 53)))
        # Recreate the same name after SIGKILL leaves a stale control socket.
        for loss in ("kill", "delete"):
            try:
                exercise(loss, runtime, before, traps[-1])
            finally:
                leaks = select.select(traps, [], [], 0)[0]
                assert not leaks, [(s.type, s.getsockname()) for s in leaks]
                assert iso.host_state() == before, "host network changed after join"
            print(f"ok: named exec, supervisor {loss}", flush=True)


if __name__ == "__main__":
    if not __debug__ or not os.geteuid():
        raise SystemExit("Run as an ordinary user with Python assertions enabled")
    if len(sys.argv) == 1:
        # Reuse the temporary home, clean environment and PID-1 teardown. Only
        # the script re-entered by unshare differs from the ephemeral test.
        iso.SCRIPT = SCRIPT
        sys.exit(iso.main())
    if sys.argv[1] == "host":
        host(*sys.argv[2:])
    else:
        sys.exit(joined(*sys.argv[1:]))
