# Linux 连接进程归属

Yacd 读取连接记录中的 `metadata.process` 与 `metadata.processPath`。这两个字段来自经核实的套接字持有进程，分别对应 `/proc/<pid>/exe` 的文件名和完整路径。脚本显示解释器，已删除的可执行文件带有内核添加的 ` (deleted)` 后缀。`UID` 来自客户端套接字，即使进程字段为空也可能有值。

| `find-process-mode` | 查询时机                                                                                                                                                |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `strict`（默认）    | 规则求值实际执行到 `UID`、`PROCESS-NAME` 或 `PROCESS-PATH` 条件时查询，包括逻辑规则。较早的规则命中、逻辑短路、直连模式或全局模式都可能使进程字段为空。 |
| `always`            | 在可归属的 TCP 连接或 UDP 流建立时查询，也适用于直连和全局模式。                                                                                        |
| `off`               | 关闭 Linux 套接字归属查询。                                                                                                                             |

触发查询的条件可能未命中，最终出站由后面的规则决定。查询成功的连接仍会显示真实可执行文件。可用 mihomo v1.19.34 的连接接口对照验证。[mihomo 路由实现](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/tunnel/tunnel.go)

## 查询范围与权限

显式 mixed TCP 使用客户端与本地代理监听端之间的元组。本地透明 TCP 与 TUN UDP 使用原始源、目的地址和端口。代理在自己的网络命名空间内通过 `NETLINK_SOCK_DIAG` 精确读取套接字 UID、inode 和 cookie。UDP 还要求源地址属于本命名空间，并在 IPv4、IPv6 两张 UDP 表中确认候选套接字唯一。表检查上限为 4,096 行或 15 毫秒。转发流量和缺少客户端元组的 SOCKS UDP 不提供进程信息。

服务账号可以读取其他 UID 的套接字归属，但读取对应进程的描述符及可执行文件链接受 procfs 权限控制。systemd 在需要时以登录用户身份启动无 capability 的本地辅助进程。系统管理器创建 `/run/xudao-process` 下的顺序包套接字，属组为 `xudao`，权限为 `0660`。请求携带元组与内核套接字标识。辅助进程独立检查命名空间、套接字标识以及拥有者 UID，随后查找自己用户的描述符。协议不接受调用方指定的 PID 或文件路径。

辅助进程仅采用同一用户、网络和 PID 命名空间内可核实的持有者。每次最多检查 4,096 个进程和 16,384 个描述符，限时 50 毫秒。如果发现第二个可见持有者、描述符或套接字发生变化、访问受限、辅助进程缺失或预算耗尽，进程字段留空。代理允许最多八个阻塞查询任务。代理进程内最多同时执行两次描述符扫描，每个登录用户的辅助进程逐个处理扫描请求。查询在新连接或新流建立时执行，后续报文复用记录。调试码 `process-scan-busy` 与 `process-holder-unavailable` 在累计次数达到二的整数次幂时输出计数。

## 安装与验证

安装配套的代理程序、`xudao-process@.socket`、`xudao-process@.service` 和 `user@.service.d/xudao-process.conf`。重新加载 systemd 后，新登录的用户会自动获得按需启动的套接字。对于已经登录的桌面用户，在其终端执行以下命令完成切换。

```sh
sudo systemctl daemon-reload
sudo systemctl start "xudao-process@$(id -u).socket"
sudo systemctl restart xudao.service
```

在 `strict` 下新建一条会执行到进程条件的本地连接，或使用 `always` 观察所有可归属流量。切换前已经建立的连接保留原有记录。没有用户管理器的服务账号可由管理员显式启动对应套接字。LSM 策略、独立命名空间或禁止转储的进程可能使可执行文件信息不可用。

私有命名空间测试采用不同的服务与客户端 UID、软件包的网络 capability 及无 capability 的辅助进程，只输出诊断码和计数。可选参数 `--browser` 指定 Chromium 系浏览器，使用临时用户目录并保留浏览器沙箱。[测试程序](../../../tests/netns/process_dashboard.py) · [English](../../linux-process.md)
