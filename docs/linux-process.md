# Linux process attribution

Yacd reads `metadata.process` and `metadata.processPath` from each tracked connection. On Linux these are the basename and full target of the verified holder's `/proc/<pid>/exe`. Scripts report the interpreter. Linux appends ` (deleted)` to an unlinked executable. `UID` uses the owner of the client socket and can remain available when both executable fields are empty.

| `find-process-mode` | When a local connection gets a process lookup                                                                                                                                                                                         |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `strict` (default)  | When rule evaluation reaches a `UID`, `PROCESS-NAME` or `PROCESS-PATH` condition, including inside a logical rule. An earlier match or a short-circuited condition can leave both fields empty. Direct and global routing skip rules. |
| `always`            | At setup of each attributable TCP connection or UDP flow, including direct and global routing.                                                                                                                                        |
| `off`               | Linux socket lookup is disabled.                                                                                                                                                                                                      |

A rule that requests a lookup can fail to match and a later rule can select the outbound. The dashboard still shows a successfully resolved executable on that connection. These mode behaviors can be checked against the mihomo v1.19.34 connections endpoint. [mihomo routing](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/tunnel/tunnel.go)

## Socket and executable lookup

For explicit mixed TCP the client connects to the proxy listener. For local transparent TCP and TUN UDP the client connects or sends to the original destination. During setup an exact `NETLINK_SOCK_DIAG` query in the proxy's network namespace identifies the client socket's UID, inode and cookie. For UDP the source must belong to the namespace and only one socket may match across its IPv4 and IPv6 UDP tables. The table check stops at 4,096 rows or 15 ms. Forwarded traffic and SOCKS UDP without a client tuple have unavailable process metadata.

A service account can learn another UID from socket diagnostics. Reading that user's descriptor and executable links is a separate procfs permission. Systemd starts a local observer on demand as the login UID with an empty capability set. The system manager owns the sequential-packet socket under `/run/xudao-process`, with mode `0660` and group `xudao`. Requests carry a tuple and the kernel socket identity. The observer independently checks its namespaces, looks up the same socket, and checks that its own UID owns it before reading any task descriptors. It accepts no caller-supplied file path or PID.

Only a visible descriptor holder in the same user, network and PID namespaces can supply an executable. The scan checks at most 4,096 tasks and 16,384 descriptor entries in 50 ms. A second visible holder, a changed descriptor or socket, denied access, a missing observer or an exhausted budget leaves the name and path empty. The proxy admits up to eight outstanding blocking lookups. At most two descriptor scans run inside the proxy, and each login-user observer scans one request at a time. A packet arriving on an established flow uses the result recorded during setup. The debug codes `process-scan-busy` and `process-holder-unavailable` report cumulative counts at powers of two.

## Installation and verification

Install the matching proxy binary, `xudao-process@.socket`, `xudao-process@.service` and the packaged `user@.service.d/xudao-process.conf` drop-in. Reload the system manager. New systemd user sessions acquire their observer socket automatically. For an already active desktop, run the following from that user's shell during rollout.

```sh
sudo systemctl daemon-reload
sudo systemctl start "xudao-process@$(id -u).socket"
sudo systemctl restart xudao.service
```

Open a new local flow that reaches a process condition under `strict`, or use `always` to collect metadata independently of routing rules. Existing records retain their setup-time metadata. A headless service account without a user manager can receive an observer if its administrator explicitly starts its socket instance. An LSM, a private namespace or a non-dumpable process can still make executable metadata unavailable.

The private namespace test uses distinct service and client UIDs, the packaged network capabilities and a capability-free observer. It prints diagnostic codes and counts. The optional `--browser` argument accepts a Chromium-family executable and uses a disposable profile with the ordinary browser sandbox. [Test harness](../tests/netns/process_dashboard.py) · [Chinese translation](i18n/zh-CN/linux-process.md)
