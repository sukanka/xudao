"""Run via the ignored capture_health_netns test inside unshare -Urn."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


TARGET = ("203.0.113.5", 19003)
TUN = "xuhealth"


def run(*args):
    return subprocess.check_output(args, text=True, timeout=5)


def table(name):
    return json.loads(run("nft", "-j", "list", "table", "inet", name))["nftables"]


def tun_present():
    return any(link["ifname"] == TUN for link in json.loads(run("ip", "-j", "link", "show")))


def routing():
    result = []
    for family in ("-4", "-6"):
        for args in (("rule", "show"), ("route", "show", "table", "all")):
            rows = json.loads(run("ip", family, "-N", "-j", *args))
            result.extend(
                (family, args[0], row) for row in rows
                if str(row.get("table")) in ("2023", "2024")
            )
    return result


def check_uncaptured(listener):
    with socket.create_connection(TARGET, timeout=3):
        peer, _ = listener.accept()
        peer.close()


def check_closed(target):
    with socket.create_connection(target, timeout=3) as client:
        host, port = client.getsockname()
        try:
            client.sendall(b"test")
            assert not client.recv(1), "unexpected TCP response"
        except (ConnectionResetError, BrokenPipeError):
            pass
        return f"{host}:{port}"


def tcp_event(text, message, peer, target, outbound):
    lines = [line for line in text.splitlines() if message in line]
    assert len(lines) == 1, text
    line = lines[0]
    assert {
        f"peer={peer}",
        f"target={target[0]}:{target[1]}",
        f"outbound={outbound}",
    } <= set(line.split()), line
    assert "cannot determine original destination" not in text, text
    return line


def check_reject_log(text, peer):
    route = tcp_event(text, "TCP route", peer, TARGET, "REJECT")
    assert {"DEBUG", f"rule=DstPort,{TARGET[1]}"} <= set(route.split()), route
    assert 'groups=["Outer", "Inner"]' in route, route
    assert "TCP connect failed" not in text, text
    assert "TCP relay failed" not in text, text
    assert "tproxy connection closed with error" not in text, text


@contextmanager
def daemon(directory, hybrid, conflict=False, *, dual_tcp=False, loss=None):
    config = directory / "config.toml"
    listen = "0.0.0.0" if dual_tcp else "127.0.0.1"
    config.write_text(f'''version = 1
[inbounds.tproxy]
listen = "{listen}:17893"
transparent = true
[ebpf]
enable = false
[proxy-groups.Outer]
type = "select"
proxies = ["Inner"]
[proxy-groups.Inner]
type = "select"
proxies = ["REJECT"]
[[rules]]
type = "dst-port"
value = {TARGET[1]}
target = "Outer"
[[rules]]
type = "match"
target = "DIRECT"
''' + (f'[tun]\nenable = true\ndevice = "{TUN}"\n' if hybrid else ""))
    log = directory / "daemon.log"
    with log.open("w") as output, subprocess.Popen(
        [os.environ["XUDAO_BIN"], "run", "-f", config], stdout=output, stderr=output,
        env=dict(os.environ, RUST_LOG="debug"),
    ) as child:
        try:
            if not conflict:
                deadline = time.monotonic() + 10
                while "xudao is running" not in log.read_text():
                    if child.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("capture daemon failed to start")
                    time.sleep(0.05)
                assert tun_present() == hybrid
                installed = {
                    (family, kind, str(row["table"])) for family, kind, row in routing()
                    if str(row.get("protocol")) == "242"
                }
                tables = {("-4", "2023")}
                if dual_tcp:
                    tables.add(("-6", "2023"))
                if hybrid:
                    tables.update({("-4", "2024"), ("-6", "2024")})
                assert installed == {
                    (family, kind, table) for family, table in tables for kind in ("rule", "route")
                }, installed
            yield child
            assert child.wait(timeout=16) > 0, "expected a nonzero daemon exit"
            text = log.read_text()
            if loss:
                assert "E_ROUTE_CAPTURE" in text and loss in text, f"missing {loss} diagnosis"
                assert "E_NFT_CAPTURE" not in text
            else:
                expected = "nftables ownership conflict" if conflict else "E_NFT_CAPTURE"
                assert expected in text, f"missing {expected}"
        except BaseException:
            print(log.read_text(), flush=True)
            raise
        finally:
            if child.poll() is None:
                child.kill()


def exercise(directory, listener):
    run("ip", "link", "set", "lo", "up")
    run("ip", "addr", "add", TARGET[0] + "/32", "dev", "lo")
    listener.bind(TARGET)
    listener.listen()
    listener.settimeout(3)
    run("nft", "add table inet keep")
    run("nft", "add chain inet keep sentinel")
    run("nft", "add rule inet keep sentinel return")
    run("ip", "rule", "add", "priority", "100", "fwmark", "0x80", "table", "2023", "protocol", "99")
    run("ip", "route", "add", "blackhole", "192.0.2.0/24", "table", "2023", "proto", "99")
    run("ip", "-6", "rule", "add", "pref", "110", "fwmark", "0x80", "table", "2024", "protocol", "99")
    foreign = table("keep"), routing()

    def cleaned(replacement=None):
        assert (table("keep"), routing()) == foreign, "policy state or foreign table changed"
        assert not tun_present()
        if replacement is None:
            assert "table inet xudao" not in run("nft", "list", "tables")
        else:
            assert table("xudao") == replacement, "foreign replacement changed"

    check_uncaptured(listener)
    with daemon(directory, hybrid=True, dual_tcp=True):
        check_closed(TARGET)
        run("nft", "delete table inet xudao")
    cleaned()
    check_uncaptured(listener)

    # Simulate Restart=on-failure with the same config and namespace. Wait for
    # one healthy sample before removing just the UDP output rules.
    lower = ("local", "::/0", "dev", "lo", "table", "2023", "proto", "242", "metric", "8")
    with daemon(directory, hybrid=True, dual_tcp=True) as child:
        run("ip", "-6", "route", "add", *lower)
        time.sleep(11)
        assert child.poll() is None
        check_closed(TARGET)
        run("nft", "flush chain inet xudao output_udp")
    run("ip", "-6", "route", "del", *lower)
    cleaned()

    # Each standalone daemon gets a fresh log. Check it after exit so even
    # listener errors emitted after the socket closes are visible.
    log = directory / "daemon.log"
    with daemon(directory, hybrid=False):
        peer = check_closed(TARGET)
        run("nft", "add table inet xudao { flags dormant; }")
    check_reject_log(log.read_text(), peer)
    cleaned()

    # A narrower rule can match a deletion that omits iif, even with protocol 242.
    tcp = ("pref", "100", "fwmark", "1/1", "table", "2023", "protocol", "242")
    with daemon(directory, hybrid=False, loss="IPv4 TCP capture policy rule") as child:
        # Keep the port bound but not listening so the outbound dial gets ECONNREFUSED.
        with socket.socket() as refused:
            refused.bind((TARGET[0], 0))
            target = refused.getsockname()
            peer = check_closed(target)
        time.sleep(11)
        assert child.poll() is None
        run("ip", "-4", "rule", "del", *tcp)
        run("ip", "-4", "rule", "add", *tcp, "iif", "lo")
    run("ip", "-4", "rule", "del", *tcp, "iif", "lo")
    text = log.read_text()
    failure = tcp_event(text, "TCP connect failed", peer, target, "DIRECT")
    assert failure.partition(" error=")[2].strip(), failure
    assert "E_TCP_HANDLER" in text, text
    cleaned()

    # A foreign replacement must survive cleanup even with the same device,
    # destination, table and route type. The other family stays healthy.
    local = ("local", "::/0", "dev", "lo", "table", "2023", "proto")
    with daemon(directory, hybrid=False, dual_tcp=True, loss="IPv6 TCP capture default route"):
        run("ip", "-6", "route", "del", *local, "242")
        run("ip", "-6", "route", "add", *local, "99")
    run("ip", "-6", "route", "del", *local, "99")
    cleaned()

    with daemon(directory, hybrid=True, loss="IPv4 UDP capture default route"):
        run("ip", "-4", "route", "del", "default", "dev", TUN, "table", "2024", "proto", "242")
    cleaned()

    # This listener has IPv6 UDP capture without an IPv6 TCP sibling.
    udp = ("pref", "110", "fwmark", "2/2", "table", "2024", "protocol")
    with daemon(directory, hybrid=True, loss="IPv6 UDP capture policy rule"):
        run("ip", "-6", "rule", "del", *udp, "242")
        run("ip", "-6", "rule", "add", *udp, "99")
    run("ip", "-6", "rule", "del", *udp, "99")
    cleaned()

    # Even the exact owner string on a chain cannot authorize deletion or
    # stale-PID reconciliation of another administrator's table.
    with daemon(directory, hybrid=False) as child:
        run("nft", "delete table inet xudao; create table inet xudao; "
            f'add chain inet xudao keep {{ comment "xudao-datapath pid={child.pid} tun="; }}')
        replacement = table("xudao")
    cleaned(replacement)
    with daemon(directory, hybrid=False, conflict=True):
        pass
    cleaned(replacement)


if __name__ == "__main__":
    parent = os.environ.get("XUDAO_PARENT_NETNS")
    if not parent or os.readlink("/proc/self/ns/net") == parent:
        raise SystemExit("run via capture_health_netns in a private network namespace")
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp, socket.socket() as listener:
        exercise(Path(tmp), listener)
