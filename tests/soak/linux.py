"""Offline mixed-listener soak. See docs/linux-soak.md for namespace setup."""

import argparse
from contextlib import ExitStack, closing
import fcntl
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
from socketserver import TCPServer
import subprocess
import tempfile
from time import monotonic, sleep


HOST = "127.0.0.1"
MIXED = (HOST, 18480)
API = (HOST, 18490)
PROVIDER = "/providers/rules/live"
TIMEOUT = 5
RELOADED = b"configuration reloaded"
REJECTED = b"configuration reload failed; keeping current config"
PREFIXES = b"".join(f"127.10.{i // 128}.{2 * (i % 128)}/32\n".encode() for i in range(4096))
BODIES = (PREFIXES, PREFIXES + b"127.0.0.2/32\n")


def require(ok, message):
    if not ok:
        raise SystemExit(f"FAIL {message}")


def check_namespace():
    mapping = Path("/proc/self/uid_map").read_text().split()
    require(
        os.getuid() == os.geteuid() == 0 and len(mapping) == 3
        and mapping[0] == "0" and mapping[1] != "0" and mapping[2] == "1",
        "run unshare -Urn as a non-root user",
    )
    # NS_GET_USERNS fails for a host network namespace outside our user namespace.
    try:
        with open("/proc/self/ns/net", "rb") as net:
            owner = fcntl.ioctl(net, 0xB701)
    except OSError:
        raise SystemExit("FAIL cannot verify private network namespace ownership") from None
    try:
        require(os.path.samestat(os.fstat(owner), os.stat("/proc/self/ns/user")),
                "network namespace belongs to another user namespace")
    finally:
        os.close(owner)
    require([name for _, name in socket.if_nameindex()] == ["lo"], "expected only loopback")


def configure(path, port, deny, invalid=False):
    candidate = path.with_suffix(".new")
    candidate.write_text(f"""mixed-port: {MIXED[1]}
allow-lan: false
bind-address: {HOST}
external-controller: {HOST}:{API[1]}
secret: synthetic-only
mode: rule
log-level: info
find-process-mode: "off"
ebpf: {{enable: false}}
profile: {{store-selected: false, store-fake-ip: false}}
dns: {{enable: false}}
rule-providers:
  live:
    type: http
    proxy: DIRECT
    url: http://{HOST}:{port}/rules
    path: rules.txt
    behavior: ipcidr
    format: text
    interval: 0
rules:
  - IP-CIDR,{HOST}/32,{'REJECT' if deny else 'DIRECT'},no-resolve
  - RULE-SET,live,REJECT
  - MATCH,{'missing-outbound' if invalid else 'DIRECT'}
""")
    candidate.replace(path)


class Rules(BaseHTTPRequestHandler):
    timeout = TIMEOUT

    def do_GET(self):
        require(self.path == "/rules", "unexpected HTTP provider path")
        status, body = self.server.reply
        self.send_response_only(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.server.reply = None


def api(path, expected=200, origin=None):
    headers = {"Authorization": "Bearer synthetic-only", "Connection": "close"}
    with closing(HTTPConnection(*API, timeout=TIMEOUT)) as conn:
        conn.request("PUT" if origin else "GET", path, headers=headers)
        if origin:
            # The daemon fetches synchronously before acknowledging this PUT.
            origin.handle_request()
            require(origin.reply is None, "PUT did not fetch the provider body")
        with conn.getresponse() as response:
            require(response.status == expected,
                    f"{path} expected {expected}, got {response.status}")
            return json.loads(response.read(65536)) if expected != 204 else None


def wait_log(daemon, marker):
    deadline = monotonic() + TIMEOUT
    buf = b""
    while monotonic() < deadline:
        if not select.select([daemon.stdout], [], [], max(0, deadline - monotonic()))[0]:
            break
        chunk = os.read(daemon.stdout.fileno(), 4096)
        require(chunk, "daemon exited before " + marker.decode())
        buf = buf[-len(marker):] + chunk
        if marker in buf:
            return
    raise SystemExit("FAIL timed out waiting for " + marker.decode())


def receive(sock, expected):
    while expected:
        part = sock.recv(len(expected))
        require(part and expected.startswith(part), "incorrect tunnel response or EOF")
        expected = expected[len(part):]


def tunnel(stack, listener, deny=False):
    host, port = listener.getsockname()
    client = stack.enter_context(socket.create_connection(MIXED, timeout=TIMEOUT))
    if host == HOST:
        client.sendall(b"\x05\x01\x00")
        receive(client, b"\x05\x00")
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
        receive(client, b"\x05\x00\x00\x01" + bytes(6))
    else:
        client.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        receive(client, b"HTTP/1.1 200 Connection Established\r\n\r\n")
    # Both handshakes complete before the daemon evaluates routing policy.
    if deny:
        try:
            client.sendall(b"denied")
            require(not client.recv(1), "REJECT returned data")
        except (BrokenPipeError, ConnectionResetError):
            pass
        return
    peer = stack.enter_context(listener.accept()[0])
    peer.settimeout(TIMEOUT)
    return client, peer


def echo(pair, tag):
    client, peer = pair
    data = (tag + "\n").encode()
    client.sendall(data)
    receive(peer, data)
    peer.sendall(data)
    receive(client, data)


def tracked(count):
    deadline = monotonic() + TIMEOUT
    delay = 0.001
    while True:
        connections = api("/connections")["connections"]
        if len(connections) == count:
            return [item["id"] for item in connections]
        require(monotonic() < deadline, f"expected {count} tracked connections")
        sleep(delay)
        delay = min(0.1, delay * 2)


def exercise(daemon, config, origin, args):
    proc = Path("/proc") / str(daemon.pid)
    cache = config.with_name("rules.txt")
    start = monotonic()
    cycles = 0

    def sample(phase):
        lines = (proc / "smaps_rollup").read_text().splitlines()
        rss = next(int(line.split()[1]) for line in lines if line.startswith("Rss:"))
        print(json.dumps(dict(phase=phase, cycles=cycles, elapsed_s=round(monotonic() - start, 3),
                              rss_kib=rss, fds=len(os.listdir(proc / "fd")))), flush=True)

    def reload(deny, invalid=False):
        configure(config, origin.server_address[1], deny, invalid)
        daemon.send_signal(signal.SIGHUP)
        wait_log(daemon, REJECTED if invalid else RELOADED)

    def verify(phase, config_deny, provider_deny):
        tag = f"{cycles} {phase}"
        require(cache.read_bytes() == BODIES[provider_deny], tag + " cache mismatch")
        require(api(PROVIDER)["ruleCount"] == 4096 + provider_deny, tag + " rule count mismatch")
        for listener, deny in zip(listeners, (config_deny, provider_deny)):
            with ExitStack() as probe:
                pair = tunnel(probe, listener, deny)
                if not deny:
                    echo(pair, tag)
        echo(held, tag + " held")
        require(tracked(1) == identity, tag + " held connection changed")
        require(not select.select(listeners, [], [], 0)[0], tag + " unexpected upstream connection")

    wait_log(daemon, b"API listening")
    tracked(0)
    sample("idle")
    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.create_server((ip, 0)))
                     for ip in (HOST, "127.0.0.2")]
        for listener in listeners:
            listener.settimeout(TIMEOUT)
        held = tunnel(stack, listeners[1])
        identity = tracked(1)
        verify("baseline", False, False)
        sample("held")
        deadline = monotonic() + args.duration
        next_sample = 0
        while True:
            tick = monotonic()
            deny = cycles % 2 == 0
            reload(deny)
            verify("reload", deny, not deny)
            reload(not deny, invalid=True)
            verify("invalid config", deny, not deny)
            configure(config, origin.server_address[1], deny)

            origin.reply = (503, b"")
            require(api(PROVIDER, 502, origin)["code"] == "fetch-http-status", "expected outage")
            verify("outage", deny, not deny)
            origin.reply = (200, b"invalid-cidr\n")
            require(api(PROVIDER, 422, origin)["code"] == "provider-candidate-invalid",
                    "expected invalid body rejection")
            verify("invalid body", deny, not deny)
            origin.reply = (200, BODIES[deny])
            api(PROVIDER, 204, origin)
            verify("recovery", deny, deny)
            cycles += 1
            if tick >= next_sample:
                sample("cycle")
                next_sample = tick + args.duration / 4096
            try:
                daemon.wait(timeout=max(0, min(deadline, tick + args.interval) - monotonic()))
            except subprocess.TimeoutExpired:
                if monotonic() >= deadline:
                    break
            else:
                raise SystemExit("FAIL daemon exited during soak")
        verify("end", deny, deny)
        sample("end")
    tracked(0)
    sample("released")
    return cycles


def run(directory, args):
    env = dict(HOME=str(directory), TMPDIR=str(directory), MALLOC_MMAP_THRESHOLD_="1048576",
               PATH="/usr/sbin:/usr/bin:/sbin:/bin")
    config = directory / "config.yaml"
    (directory / "rules.txt").write_bytes(BODIES[0])
    with TCPServer((HOST, 0), Rules) as origin:
        origin.timeout = TIMEOUT
        configure(config, origin.server_address[1], False)
        command = [args.daemon.resolve(strict=True), "run", "-d", directory, "-f", config]
        with subprocess.Popen(command, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as daemon:
            try:
                cycles = exercise(daemon, config, origin, args)
                require(daemon.poll() is None, "daemon exited before shutdown")
            finally:
                daemon.terminate()
                try:
                    code = daemon.wait(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()
                    raise SystemExit("FAIL daemon shutdown timed out") from None
            require(code == 0, f"daemon exited with status {code}")
            wait_log(daemon, b"shutting down")
    for address in (MIXED, API):
        try:
            with socket.create_connection(address, timeout=TIMEOUT):
                raise SystemExit("FAIL listener survived shutdown")
        except ConnectionRefusedError:
            pass
    return cycles


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True, help="trusted prebuilt xudao binary")
    parser.add_argument("--duration", type=int, default=5, help="soak seconds (default 5)")
    parser.add_argument("--interval", type=int, default=1,
                        help="seconds between cycle starts (default 1)")
    args = parser.parse_args()
    if not 1 <= args.interval <= args.duration:
        parser.error("require 1 <= interval <= duration")
    check_namespace()
    if not args.daemon.is_file() or not os.access(args.daemon, os.X_OK):
        parser.error("--daemon must name an executable file")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    target = Path(__file__).resolve().parents[2] / "target"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="soak-", dir=target) as tmp:
        cycles = run(Path(tmp), args)
    print(json.dumps(dict(result="PASS", cycles=cycles, daemon_exit=0, listeners_closed=True)))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit("FAIL interrupted") from None
    except OSError as error:
        raise SystemExit(f"FAIL {error.strerror or type(error).__name__}") from None
