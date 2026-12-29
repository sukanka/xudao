"""Run the service JNI ABI on Linux with JDK 17 and a built host cdylib."""

import argparse
import os
import socket
import subprocess
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("library", type=Path)
parser.add_argument("--java", default="java")
args = parser.parse_args()
source = Path(__file__).with_name("NativeBridge.java")
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    nodes = "proxies: [{name: local, type: http, server: 127.0.0.1, port: 8080}]\n"
    toml_nodes = "version = 1\n[outbounds.web]\ntype = 'http'\nserver = '127.0.0.1'\nport = 8080\n"
    for name, text in {
        "vpn.yaml": "dns: {enable: false}\nrules: ['MATCH,DIRECT']\n",
        "dns.yaml": "dns: {enable: true}\nrules: ['MATCH,DIRECT']\n",
        "bad.yaml": "dns: [",
        "bad-dns.yaml": "dns: {enable: true, nameserver: ['127.0.0.1:0']}\nrules: ['MATCH,DIRECT']\n",
        "dns-only.yaml": "dns: {enable: true}\n",
        "fake-disabled.yaml": "dns: {enable: false, enhanced-mode: fake-ip}\n",
        "fake.yaml": "dns: {enable: true, enhanced-mode: fake-ip}\n",
        "custom.yaml": "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 192.168.50.1/24}\n",
        "proxy-only.yaml": nodes,
        "profile-global-0123456789abcdef0123456789abcdef.yaml": nodes,
        "direct.yaml": nodes + "mode: direct\n",
        "global.yaml": nodes + "mode: global\n",
        "reject.yaml": nodes + "rules: ['MATCH,REJECT']\n",
        "invalid-node.yaml": nodes
        + "dns: {enable: true, nameserver: ['127.0.0.1:0']}\n",
        "nodes.toml": toml_nodes,
        "global-direct.toml": toml_nodes + "[outbounds.GLOBAL]\ntype = 'direct'\n",
        "direct-alias.toml": toml_nodes + "[outbounds.bypass]\ntype = 'direct'\n",
        "reject-alias.toml": toml_nodes + "[outbounds.deny]\ntype = 'reject'\n",
        "global-node.yaml": nodes.replace("local", "gLoBaL"),
        "fixed.yaml": nodes
        + "proxy-groups: [{name: GLOBAL, type: select, proxies: [DIRECT]}]\n",
        "group.yaml": nodes
        + "proxy-groups: [{name: pick, type: select, proxies: [local]}]\n",
        "aliases.toml": "version = 1\n[outbounds.local]\ntype = 'direct'\n[outbounds.deny]\ntype = 'reject'\n",
        "group-only.yaml": "proxy-groups: [{name: pick, type: select, proxies: [DIRECT]}]\n",
        "defaults.yaml": "{}\n",
        "expired.yaml": "message: expired\n",
        "unsupported.yaml": "routing-mark: 42\n",
        "flow.yaml": nodes + """dns: {enable: false}
proxy-groups:
  - {name: Outer, type: select, proxies: [Inner]}
  - {name: Inner, type: select, proxies: [DIRECT]}
rules: ['MATCH,Outer']
""",
    }.items():
        with os.fdopen(
            os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
        ) as out:
            out.write(text)
    (root / "alias.yaml").symlink_to(root / "vpn.yaml")
    idle, peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
    hangup, gone = socket.socketpair(type=socket.SOCK_SEQPACKET)
    blocking, unused = socket.socketpair(type=socket.SOCK_SEQPACKET)
    traffic, client = socket.socketpair(type=socket.SOCK_SEQPACKET)
    with idle, peer, hangup, gone, blocking, unused, traffic, client:
        idle.setblocking(False)
        hangup.setblocking(False)
        gone.close()
        traffic.setblocking(False)
        # One valid IPv4 UDP datagram from 10.111.0.1:34567 to 127.0.0.1:39001.
        client.send(
            bytes.fromhex("4500001d000000004011f15f0a6f00017f000001870798590009000078")
        )
        fds = (idle.fileno(), hangup.fileno(), blocking.fileno(), traffic.fileno())
        subprocess.run(
            [
                args.java,
                "-Xcheck:jni",
                "-Xmx128m",
                str(source),
                str(args.library.resolve(strict=True)),
                str(root),
                *map(str, fds),
            ],
            pass_fds=fds,
            check=True,
            timeout=45,
        )
        idle.close()
        peer.settimeout(2)
        assert peer.recv(1) == b"", (
            "process exit must release the original and its worker duplicate"
        )
        print("Host JNI controls, service lifecycle and process-exit checks passed")
