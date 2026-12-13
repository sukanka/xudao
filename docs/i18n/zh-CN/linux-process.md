# Linux 连接进程归属

Yacd 读取连接记录中的 `metadata.process` 与 `metadata.processPath`。这两个字段来自经核实的套接字持有进程，分别对应 `/proc/<pid>/exe` 的文件名和完整路径。脚本显示解释器，已删除的可执行文件带有内核添加的 ` (deleted)` 后缀。`UID` 来自客户端套接字，即使进程字段为空也可能有值。

| `find-process-mode` | 查询时机                                                                                                                                                |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `strict`（默认）    | 规则求值实际执行到 `UID`、`PROCESS-NAME` 或 `PROCESS-PATH` 条件时查询，包括逻辑规则。较早的规则命中、逻辑短路、直连模式或全局模式都可能使进程字段为空。 |
| `always`            | 在可归属的 TCP 连接或 UDP 流建立时查询，也适用于直连和全局模式。                                                                                        |
| `off`               | 关闭 Linux 套接字归属查询。                                                                                                                             |

触发查询的条件可能未命中，最终出站由后面的规则决定。查询成功的连接仍会显示真实可执行文件。可用 mihomo v1.19.34 的连接接口对照验证。[mihomo 路由实现](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/tunnel/tunnel.go)

## 查询范围与权限

显式 mixed TCP 使用客户端与本地代理监听端之间的元组。本地透明 TCP 与 TUN UDP 使用原始源、目的地址和端口。代理在自己的网络命名空间内通过 `NETLINK_SOCK_DIAG` 精确读取套接字 UID、inode 和 cookie。UDP 的精确查询、IPv4 映射地址重试、本地地址核实和两张 UDP 表的扫描共用 15 毫秒预算。代理必须从完整的 `RTM_GETADDR` 响应中确认源地址已分配给本命名空间。最多接收 16 个地址数据报，每个上限 16 KiB，两张套接字表合计最多读取 4,096 行。通配绑定或共享端口也必须只有一个可能的发送者。如果核实未完成，UID 与进程字段均留空。转发流量和缺少客户端元组的 SOCKS UDP 不提供进程信息。

服务账号可以读取其他 UID 的套接字归属，但读取对应进程的描述符及可执行文件链接受 procfs 权限控制。systemd 在需要时以登录用户身份启动无 capability 的本地辅助进程。系统管理器在 `/run/xudao-process` 下创建顺序包监听套接字，节点属主为 `xudao`，权限为 `0600`。代理核实监听端的 root 凭据。辅助进程在启动时查询 `xudao` 服务账号的 UID，在读取每个请求前通过 `SO_PEERCRED` 校验调用方。请求携带元组与内核套接字标识。辅助进程核实命名空间和套接字归属，在返回可执行文件前再次核对元组、UID、inode 和 cookie。代理在使用回复前独立复核。

辅助进程仅采用同一用户、网络和 PID 命名空间内可核实的持有者。每次最多检查 4,096 个进程和 16,384 个描述符，限时 50 毫秒。如果发现第二个可见持有者、描述符或套接字发生变化、访问受限、辅助进程缺失或预算耗尽，进程字段留空。

代理先记录已核实的套接字 UID，再查询可执行文件。套接字核实和进程名查询各有八个独立的工作名额，并共享每个流 250 毫秒的建立预算。套接字核实无法执行、超时或没有找到可归属的套接字时，所有进程元数据均留空。如果套接字已核实，但可执行文件查询无法执行或超时，规则仍能使用已核实的 UID，可执行文件相关字段留空。归属查询失败本身不会中断流。路由规则照常使用现有元数据求值，命中选择 `REJECT` 的规则时仍会拒绝流量。

代理进程内最多同时执行两次描述符扫描，每个登录用户的辅助进程逐个处理扫描请求。查询在新连接或新流建立时执行，后续报文复用记录。调试码 `process-scan-busy` 与 `process-holder-unavailable` 在累计次数达到二的整数次幂时输出计数。

## 安装与验证

### 首次安装与当前会话

[发行版软件包](install.md)包含 `/usr/bin/xudao`、`xudao-process@.socket`、`xudao-process@.service` 和 `user@.service.d/xudao-process.conf`。最后一个文件让 systemd 在用户管理器启动时一并启动 `xudao-process@%i.socket`。单独启动 `xudao.service` 不会为某个用户启动套接字。[手动安装](../../../packaging/README.md#optional-process-observer)时可按需另装这些辅助文件。

如果安装时用户管理器已在运行，请在**普通登录用户的终端**中检查套接字。这是系统级单元，命令里不要加 `--user`。`id -u` 会取当前用户的 UID，`1000` 只是示例。

```sh
systemctl is-active "xudao-process@$(id -u).socket"
```

如果套接字尚未启动，又希望在当前会话中看到进程名，手动启动一次即可。

```sh
sudo systemctl start "xudao-process@$(id -u).socket"
```

无需执行 `enable`，首次查询时 systemd 会按需启动对应的 `xudao-process@.service` 实例。

### 从允许同组用户写入套接字的版本升级

部署新编译的程序和新的套接字模板，执行一次 `sudo systemctl daemon-reload`。对每个当前已登录的用户或手动配置的辅助实例，同时停止辅助进程和套接字，再启动套接字。在对应登录用户的终端执行以下命令。

```sh
observer="xudao-process@$(id -u)"
sudo systemctl stop "$observer.service" "$observer.socket"
sudo systemctl start "$observer.socket"
```

这样会按新的属主和权限重新创建套接字节点。下一次查询会启动新版辅助进程。处理完所有实例后重启一次 `xudao.service`。此后新登录的 systemd 用户会话会自动获得套接字。

### 用新连接验证

在 `strict` 下新建一条会执行到进程条件的本地连接，或使用 `always` 观察所有可归属流量。切换前已经建立的连接保留原有记录。没有用户管理器的服务账号可由管理员显式启动对应套接字。LSM 策略、独立命名空间或禁止转储的进程可能使可执行文件信息不可用。

私有命名空间测试采用不同的服务与客户端 UID、软件包的网络 capability 及无 capability 的辅助进程，只输出诊断码和计数。可选参数 `--browser` 指定 Chromium 系浏览器，使用临时用户目录并保留浏览器沙箱。[测试程序](../../../tests/netns/process_dashboard.py) · [English](../../linux-process.md)
