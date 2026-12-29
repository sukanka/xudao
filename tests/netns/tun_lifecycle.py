"""Run with XUDAO_BIN and CAP_SYS_ADMIN to test nonpersistent TUN ownership."""

import json
import os
from pathlib import Path
import tempfile

from tproxy_dns import process, run, wait_ready


DEVICE = "xu-lifecycle"


def links():
    rows = json.loads(run("ip", "-j", "link", "show").stdout)
    return {link["ifname"]: link["ifindex"] for link in rows}


def main():
    binary = Path(os.environ["XUDAO_BIN"]).resolve(strict=True)
    os.unshare(os.CLONE_NEWNET)
    run("ip", "link", "set", "lo", "up")
    initial = links()
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "daemon.log"
        config = Path(tmp) / "config.toml"
        config.write_text(f'''version = 1
[inbounds.tproxy]
listen = "0.0.0.0:17893"
transparent = true
[tun]
enable = true
device = "{DEVICE}"
[ebpf]
enable = false
[[rules]]
type = "match"
target = "REJECT"
''')
        for replace in (False, True):
            with process([binary, "run", "-f", config], log) as daemon:
                wait_ready(daemon, log, "xudao is running")
                assert DEVICE in links()
                if replace:
                    run("ip", "link", "del", "dev", DEVICE)
                    run("ip", "link", "add", DEVICE, "type", "dummy")
                    replacement = links()[DEVICE]
                daemon.terminate()
                assert daemon.wait(timeout=5) == 0, log.read_text()
            expected = initial | {DEVICE: replacement} if replace else initial
            assert links() == expected, (links(), expected)
    print("PASS: TUN release, immediate restart and replacement link preservation")


if __name__ == "__main__":
    main()
