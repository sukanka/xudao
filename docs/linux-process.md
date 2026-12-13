# Linux process attribution

Yacd reads `metadata.process` and `metadata.processPath` from each tracked connection. On Linux these are the basename and full target of the verified holder's `/proc/<pid>/exe`. Scripts report the interpreter. Linux appends ` (deleted)` to an unlinked executable. `UID` uses the owner of the client socket and can remain available when both executable fields are empty.

| `find-process-mode` | When a local connection gets a process lookup                                                                                                                                                                                         |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `strict` (default)  | When rule evaluation reaches a `UID`, `PROCESS-NAME` or `PROCESS-PATH` condition, including inside a logical rule. An earlier match or a short-circuited condition can leave both fields empty. Direct and global routing skip rules. |
| `always`            | At setup of each attributable TCP connection or UDP flow, including direct and global routing.                                                                                                                                        |
| `off`               | Linux socket lookup is disabled.                                                                                                                                                                                                      |

A rule that requests a lookup can fail to match and a later rule can select the outbound. The dashboard still shows a successfully resolved executable on that connection. These mode behaviors can be checked against the mihomo v1.19.34 connections endpoint. [mihomo routing](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/tunnel/tunnel.go)

## Socket and executable lookup

For explicit mixed TCP the client connects to the proxy listener. For local transparent TCP and TUN UDP the client connects or sends to the original destination. During setup an exact `NETLINK_SOCK_DIAG` query in the proxy's network namespace identifies the client socket's UID, inode and cookie. UDP verification has one 15 ms budget for the exact query, any IPv4-mapped retry, a kernel address dump and both UDP socket tables. A complete `RTM_GETADDR` dump must confirm the source is assigned locally. The reader accepts up to 16 datagrams of 16 KiB each and at most 4,096 socket rows. A wildcard or shared port must still identify exactly one possible sender. An incomplete check leaves all process metadata empty. Forwarded traffic and SOCKS UDP without a client tuple have unavailable process metadata.

A service account can learn another UID from socket diagnostics. Reading that user's descriptor and executable links is a separate procfs permission. Systemd starts a local observer on demand as the login UID with an empty capability set. The system manager creates the sequential-packet listener under `/run/xudao-process`. The socket node is owned by `xudao` with mode `0600`. The proxy verifies the root credentials of the listener. The observer resolves the `xudao` service UID at startup and checks each caller with `SO_PEERCRED` before reading a request. Requests carry a tuple and the kernel socket identity. The observer verifies that its namespaces match the request and that its login UID owns the socket. It rechecks the tuple, UID, inode and cookie immediately before returning the holder's executable. The proxy repeats that check before using the reply.

Only a visible descriptor holder in the same user, network and PID namespaces can supply an executable. The scan checks at most 4,096 tasks and 16,384 descriptor entries in 50 ms. A second visible holder, a changed descriptor or socket, denied access, a missing observer or an exhausted budget leaves the name and path empty.

The proxy records the verified socket UID before requesting the executable. Up to eight socket verifications and eight name lookups can run independently, with a shared 250 ms setup budget per flow. If verification is unavailable, times out, or finds no attributable socket, all process metadata is empty. If executable lookup is unavailable or times out after verification, the verified UID remains available and the executable fields stay empty. Attribution failure itself never aborts a flow. Rules evaluate the available metadata as usual, including when a matching rule selects `REJECT`.

At most two descriptor scans run inside the proxy, and each login-user observer scans one request at a time. A packet arriving on an established flow uses the result recorded during setup. The debug codes `process-scan-busy` and `process-holder-unavailable` report cumulative counts at powers of two.

## Installation and verification

### First install and existing sessions

The [packages](../INSTALL.md) include `/usr/bin/xudao`, `xudao-process@.socket`, `xudao-process@.service` and `user@.service.d/xudao-process.conf`. The drop-in pulls in `xudao-process@%i.socket` when the systemd user manager starts. Starting `xudao.service` does not start a particular user's socket. For a [manual installation](../packaging/README.md#optional-process-observer), install the observer files separately if needed.

If your user manager was already running at installation, check the socket from your ordinary login shell. This is a system unit, so omit `--user`. `id -u` supplies your UID (`1000` is just an example).

```sh
systemctl is-active "xudao-process@$(id -u).socket"
```

If the socket is inactive and you want process names in this session, start it once.

```sh
sudo systemctl start "xudao-process@$(id -u).socket"
```

No enable step is needed. The first request starts the corresponding `xudao-process@.service` instance on demand.

### Upgrade from the group-writable observer

Deploy the rebuilt binary and updated socket template. Run `sudo systemctl daemon-reload` once. For each already active login or explicitly provisioned observer, stop the helper and socket together, then start the socket. Run the following from the login user's shell.

```sh
observer="xudao-process@$(id -u)"
sudo systemctl stop "$observer.service" "$observer.socket"
sudo systemctl start "$observer.socket"
```

This recreates the socket node with the new owner and mode. The next request starts the updated helper. Restart `xudao.service` once after recreating the sockets. Future systemd user sessions acquire their socket automatically.

### Verify a new flow

Open a new local flow that reaches a process condition under `strict`, or use `always` to collect metadata independently of routing rules. Existing records retain their setup-time metadata. A headless service account without a user manager can receive an observer if its administrator explicitly starts its socket instance. An LSM, a private namespace or a non-dumpable process can still make executable metadata unavailable.

The private namespace test uses distinct service and client UIDs, the packaged network capabilities and a capability-free observer. It prints diagnostic codes and counts. The optional `--browser` argument accepts a Chromium-family executable and uses a disposable profile with the ordinary browser sandbox. [Test harness](../tests/netns/process_dashboard.py) · [Chinese translation](i18n/zh-CN/linux-process.md)
