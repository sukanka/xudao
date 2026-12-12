# Linux 离线稳定性测试

[English](../../linux-soak.md)

部署前可以用 [Python 脚本](../../../tests/soak/linux.py) 测试已构建的可信 `xudao`。短测用于确认测试环境可用。72 小时示例覆盖 [Arch 日常可靠性验收](arch-linux.md#按优先级排列的待验收项)中的配置重载与规则提供者更新。

## 在新的命名空间中运行

使用 Linux 6.18+ 的普通账号。系统需允许非特权用户创建用户和网络命名空间，提供 `unshare`、`ip` 和 Python 3.9+（仅用标准库），并允许读取子进程的 `/proc` 条目，包括 `smaps_rollup`。在仓库根目录执行命令。将 `--daemon` 设为待测程序的路径，例如 `target/debug/xudao`，也可以指向从已校验的 Arch 软件包中提取到私有目录的 `usr/bin/xudao`。无需安装软件包或启动系统服务。

默认测试 5 秒，每秒开始一轮。只在 `unshare` 创建的空间内启用 `lo`，不要使用 `sudo`。

```sh
unshare -Urn -- sh -ec '
  ip link set dev lo up
  exec python3 -I -B -S tests/soak/linux.py --daemon target/release/xudao
'
```

若要连续运行 72 小时、每 30 秒开始一轮，请选用新的输出文件并保持机器唤醒。两个时间参数都以正整数秒为单位，`--interval` 不能超过 `--duration`。脚本用单调时钟计时，到期时会完成已经开始的一轮。

```sh
unshare -Urn -- sh -ec '
  ip link set dev lo up
  exec python3 -I -B -S tests/soak/linux.py --daemon target/release/xudao \
    --duration 259200 --interval 30
' >target/soak-72h.jsonl
```

打开监听器前，脚本要求只有一条 UID 映射，将命名空间内的 root 映射到父空间的非零 UID。网络命名空间必须归当前用户命名空间所有，且仅有 `lo` 接口。脚本在 `target/` 下创建私有临时目录，存放生成的配置、主目录和缓存。守护进程使用独立环境，沿用软件包的 `MALLOC_MMAP_THRESHOLD_=1048576`。所有流量都使用 IPv4 回环地址，无需用户配置、真实订阅、代理环境变量或外部 DNS 服务。

## 每轮检查

- 发往 `127.0.0.1` 的 SOCKS5 请求由一条规则控制。通过 SIGHUP 在 `DIRECT` 与 `REJECT` 之间切换，再尝试加载包含相反策略和未知出站的错误配置。脚本等待日志确认每次重载的结果，并检查错误配置是否保留原策略。
- 发往 `127.0.0.2` 的 HTTP CONNECT 请求由[规则提供者](provider-live-updates.md)控制。脚本预置合成缓存，通过带认证的控制器 PUT 请求触发回环 HTTP 下载。源站中断（503）和无效 CIDR 应分别使控制器返回 502 和 422，缓存和路由策略均保持不变。源站恢复后控制器应返回 204，前缀数在 4,096 和 4,097 之间切换。
- 每次操作后，脚本都用新连接验证两种路由，确认被拒请求没有到达上游，并通过最初建立的 HTTP 隧道收发带标记的数据。`/connections` 中应只剩这条连接，且 ID 不变。

## 解读结果

标准输出为 JSON Lines。对比空闲、建立隧道后、运行期间和释放隧道后的 `rss_kib` 与 `fds`。`cycles` 只统计全部验证通过的轮次。脚本最多输出 4,096 条周期样本，分块读取守护进程日志后即丢弃。隧道释放后，连接跟踪表必须清空，守护进程需收到 SIGTERM 后正常退出，两个 TCP 监听端口均应拒绝连接。以末条记录为 `PASS` 且脚本退出码为 0 判断通过。中断或检查失败的运行无效。

需另行检查内存是否持续增长、文件描述符是否释放。采样可能错过峰值，脚本没有自动设置 RSS 或 fd 阈值。短测通过不能证明长期稳定。此合成负载不覆盖定时刷新、远程 DNS 和 TLS、持续流量、透明接管、eBPF、systemd、升级、网络切换或挂起与恢复。
