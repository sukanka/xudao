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


def check_traffic(listener, captured):
    # A direct connection reaches our socket. A captured connection instead
    # reaches xudao's REJECT rule and closes without a peer accept.
    with socket.create_connection(TARGET, timeout=3) as client:
        if captured:
            try:
                client.sendall(b"test")
                assert not client.recv(1)
            except ConnectionResetError:
                pass
        else:
            peer, _ = listener.accept()
            peer.close()


@contextmanager
def daemon(directory, hybrid, conflict=False):
    config = directory / "config.toml"
    config.write_text('''version = 1
[general]
log_level = "info"
[inbounds.tproxy]
listen = "127.0.0.1:17893"
transparent = true
[ebpf]
enable = false
[[rules]]
type = "match"
target = "REJECT"
''' + (f'[tun]\nenable = true\ndevice = "{TUN}"\n' if hybrid else ""))
    log = directory / "daemon.log"
    with log.open("w") as output, subprocess.Popen(
        [os.environ["XUDAO_BIN"], "run", "-f", config], stdout=output, stderr=output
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
                    (kind, str(row["table"])) for family, kind, row in routing()
                    if family == "-4" and str(row.get("protocol")) == "242"
                }
                tables = ["2023", "2024"] if hybrid else ["2023"]
                assert installed == {(kind, table) for kind in ("rule", "route") for table in tables}
            yield child
            assert child.wait(timeout=16) > 0, "expected a nonzero daemon exit"
            expected = "nftables ownership conflict" if conflict else "E_NFT_CAPTURE"
            assert expected in log.read_text(), f"missing {expected}"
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
    foreign = table("keep"), routing()

    def cleaned(replacement=None):
        assert (table("keep"), routing()) == foreign, "policy state or foreign table changed"
        assert not tun_present()
        if replacement is None:
            assert "table inet xudao" not in run("nft", "list", "tables")
        else:
            assert table("xudao") == replacement, "foreign replacement changed"

    check_traffic(listener, False)
    with daemon(directory, hybrid=True):
        check_traffic(listener, True)
        run("nft", "delete table inet xudao")
    cleaned()
    check_traffic(listener, False)

    # Simulate Restart=on-failure with the same config and namespace. Wait for
    # one healthy sample before removing just the UDP output rules.
    with daemon(directory, hybrid=True) as child:
        time.sleep(11)
        assert child.poll() is None
        check_traffic(listener, True)
        run("nft", "flush chain inet xudao output_udp")
    cleaned()

    with daemon(directory, hybrid=False):
        check_traffic(listener, True)
        run("nft", "add table inet xudao { flags dormant; }")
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
