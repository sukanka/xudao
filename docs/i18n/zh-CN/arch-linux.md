# Arch Linux 日常使用与验收指南

[English](../../arch-linux.md)

## 选择接管范围

- **按应用设置代理。** 使用[混合代理示例](../../../examples/minimal.toml)时，
  将应用的 HTTP 或 SOCKS5 代理设为 `127.0.0.1:7890`。控制 API 监听 `127.0.0.1:9090`。
  两个示例默认都走 `DIRECT`。要通过代理出站，需添加代理节点和指向它的规则。
- **桌面系统。** 从[混合模式示例](../../../examples/tun.toml)开始。开启 `tun.enable` 后，
  本机 TCP 走 REDIRECT，转发的 TCP 走 TPROXY，UDP 走 TUN。
  将 `ebpf.interfaces` 留空。默认由 Linux 选择出口。设置 `tun.auto_detect_interface = true` 后，
  监测器刷新时，新建且走默认路由的代理和 DNS 套接字会跟随出口变化，已有套接字保留原接口。
- **网关。** 先验证混合模式和局域网转发。Linux 默认 `ebpf.enable = true`，
  TC 只挂载到 `ebpf.interfaces` 明确列出的局域网入站接口。不要填入 WAN、回环或 TUN 接口。
  符合条件的 DIRECT 流量可留在内核中，命中快速路径的 IPv4 UDP 代理流量仍由 TUN 中继。
  开启嗅探或使用 Fake-IP DNS 会停用快速路径规则编译。

## 准备软件包和服务

安装和升级步骤见 [Arch 软件包指南](packaging-linux.md#4-arch-软件包)。以普通用户运行
`packaging/arch/build-arch.sh`，从已提交的源码构建并验证内嵌的 eBPF 对象。
pacman 钩子会创建 `xudao` 账号和私有目录。首次安装不会自动启用服务。

仅在 `/etc/xudao/config.toml` 不存在时，才将 `/usr/share/xudao/config.toml.example`
复制到该路径，属主和权限设为 `xudao:xudao`、`0600`。可选配置见[随包安装的 TOML 参考示例](install.md#准备服务配置)，请只编辑私有副本。
[服务单元](../../../packaging/common/xudao.service)以只读方式访问 `/etc/xudao`，
相对路径的 HTTP 提供者缓存和配置状态保存在 `/var/lib/xudao` 下。

仅在本机访问时，可让控制器只监听回环地址。监听其他地址时，若密钥缺失、为空字符串或仅含空白字符，
xudao 会发出 `[api-secret-blank]` 警告。密钥缺失或为空字符串时，任何能访问 API 的人都可以更改路由。
强密钥仅保护 API。

建议代理端口只监听回环地址。YAML 中的 `allow-lan` 默认为 false。配置代理监听器时，启用 `authentication`、
`lan-allowed-ips` 或 `lan-disallowed-ips` 会导致校验失败。移除这些设置前，先在外部实施等效的
[访问控制](config.md#控制接口与代理端口的访问控制)。

## 启用透明模式前在本机检查

使用 Linux 6.18 或更高版本。内核升级后再次执行以下只读检查。
请勿公开日志、网络详情、订阅地址和备份。

```sh
uname -r
ls -d "/usr/lib/modules/$(uname -r)"
pacman -Q nftables iproute2
ls -l /dev/net/tun
ss -lntu
ip -4 rule show && ip -6 rule show
ip -4 route show table all && ip -6 route show table all
sudo nft list tables
```

如果当前运行的内核缺少对应的模块目录，请启动已安装且与模块匹配的内核后复查。
eBPF 需要 `/sys/kernel/btf/vmlinux` 提供 BTF。只有手动开启 `ebpf.local_tcp` 时，
才需要 `xt_bpf` 和 `nft_compat`。用 `modinfo -F filename xt_bpf nft_compat` 检查模块是否可用，
用 `ls -d /sys/module/xt_bpf /sys/module/nft_compat` 检查加载情况。内建模块无需另行加载。
打包的 systemd 单元在每次启动和重启时通过特权辅助进程尝试加载这两个模块。
只有使用 `ebpf.local_tcp` 时，直接运行才需要预先加载它们。保留
`ebpf.require = false`，以便回退到混合模式。不要给守护进程授予
`CAP_SYS_MODULE`。

检查其他 VPN、防火墙管理工具和同名设备（默认 `xudao0`）。为 xudao 保留 `inet xudao` 表。
IPv4 和 IPv6 下，TCP 使用优先级 100、标记 `0x1` 和路由表 2023，UDP 使用优先级 110、
标记 `0x2` 和路由表 2024。`0x4` 用于绕过接管，TC 使用 `0x8` 和 `0x10`。
如有冲突，与对应的管理方协调，保留其他服务的状态。防火墙重载应限于自身管理的表。

## 启动、验证与恢复

普通 `check` 可能会下载提供者内容和地理数据并更新缓存。以下命令执行只读校验，
缺少必需数据或配置加载阶段出现警告都会使检查失败。

```sh
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml &&
    sudo systemctl start xudao.service
systemctl status xudao.service --no-pager
sudo journalctl -b -u xudao.service -n 40 --no-pager
```

- [Arch KVM 测试](#arch-验收结果)中，systemd 记录 `Started` 比守护进程实际就绪早约 3 秒。
  每次启动或重启后，请检查监听端口，并在可控的对端核实直连和代理流量的实际路径。
  混合模式下运行 `sudo nft -t list table inet xudao`，
  并复查策略路由。启用 TC 后，核对日志中 `eBPF fast path started` 对应的局域网接口。
  启用本机 TCP 快速路径后，运行 `sudo nft list chain inet xudao local_tcp_direct`，
  确认发往明确匹配 DIRECT 的 IPv4 或 IPv6 目标的合格 SYN 会使计数器增加。
- 从本机和局域网分别测试 IPv4、IPv6 的 TCP/53 和 UDP/53。启用 DNS 后，
  本机重定向要求监听器能接收对应地址族的回环流量。对于[转发的 DNS](config.md#linux-混合-tun-与-dns-劫持)，
  `tun.dns_hijack` 中的 `any:53` 选择 UDP，`tcp://any:53` 选择 TCP。UDP 需要匹配的地址族。
  核实排除网段和实际使用的上游。使用 systemd-resolved 时查看 `resolvectl status`。
  应用自带的 DoH 不经过 53 端口拦截。
- 通过 `GET /providers/proxies` 和 `GET /providers/rules` 查看[提供者状态](provider-live-updates.md)。
  `RULE-SET` 内容缺失时会继续匹配下一条规则。
- 调整规则后运行 `sudo systemctl reload xudao.service` 并核对日志。重载被拒时旧策略继续生效。
  更改监听器、API 密钥、TUN、eBPF 配置或更换程序后，需执行 `sudo systemctl restart xudao.service`，
  这会中断现有连接。
- 独立 TPROXY 和混合模式每 10 秒检查 [nftables](../../adr/0041-linux-capture-health.md)
  （`E_NFT_CAPTURE`）与[接管所需的策略路由](../../adr/0044-linux-capture-policy-routing.md)
  （`E_ROUTE_CAPTURE`），即使关闭 eBPF 也会检查。出现路由错误时，核对相应地址族中协议号为 242
  的规则与默认路由。TCP 需要表 2023 中的 `local default dev lo`，混合模式下的 UDP 需要表 2024
  中的 `default dev <tun>`。更早的规则或更具体的路由仍可能优先生效。状态丢失或无法验证时，
  守护进程清理自身状态并以非零状态码退出，systemd 通过 `Restart=on-failure` 尝试重启。
  恢复前流量可能绕过代理。
- 升级前保留旧包，备份 `/etc/xudao` 和 `/var/lib/xudao`。以 `xudao` 账号运行候选包内程序的
  `check --offline` 命令。该检查只读取本地文件和已有缓存，缺少必需的数据时会失败。
- 回滚时先停止服务，按需恢复兼容的配置和状态，用旧程序校验后装回旧包，重启并复测。

## Arch 验收结果

2026-12-12，在离线 Arch KVM 虚拟机中测试了基于 `754220e` 本地构建的未签名软件包 `0.1.0-3`。
随包提供的 systemd 服务以混合 TPROXY/TUN 模式运行，关闭 eBPF。42 次故障注入后服务均自动恢复，
从注入到流量复验通过用时 **16.923–18.331 秒**。**恢复期间有流量绕过接管。** 短测无法证明长期稳定性。

| Arch 内核   | `uname -r`         | 恢复次数 | 至流量复验通过的耗时 |
| ----------- | ------------------ | -------- | -------------------- |
| `linux`     | `6.18.0-arch1-1`   | 14/14    | 17.000–18.144 秒     |
| `linux-lts` | `6.18.67-1-lts`    | 14/14    | 16.923–18.331 秒     |
| `linux-zen` | `7.3.8-zen1-1-zen` | 14/14    | 17.178–18.188 秒     |

- **软件包与启动。** 每个内核上都用 pacman 安装 `0.1.0-1`，在服务运行时升级到 `0.1.0-3`，
  回滚到 `0.1.0-1` 后卸载。sysusers 和 tmpfiles 钩子均已执行，配置和状态得以保留。
  切换程序版本需要显式重启服务。另行全新安装 `0.1.0-3` 并手动启用服务后，关机再从同一磁盘冷启动，
  服务自动启动，无需手动加载模块。
- **故障恢复。** 删除 `inet xudao` 表、清空 `output_udp` 链，或逐一删除 IPv4、IPv6 下 TCP、UDP 的
  策略规则或默认路由，每次都触发一次非零退出和一次自动重启。xudao 重建了自己的表、TUN 和
  8 项路由配置，其他服务的表、规则和路由均保留。
- **流量验证。** 每个内核的 10 项测试和 1 次冷启动后复测均覆盖双栈，通过本机监听器验证 TCP，
  通过隔离的回显对端和 TUN 计数器验证 UDP。另有 3 次复测只验证 TCP。有效配置重载后，
  `DIRECT` 和 `REJECT` 可在不重启进程的情况下切换。无效配置被拒，原策略继续生效。
- **独立的 6.18 测试。** 两个 6.18 内核在不运行 systemd 的环境下均通过了[全部 7 项测试](../../linux-618.md)
  和[接管健康检查](../../../tests/netns/capture_health.py)。7 项测试包括 eBPF 生命周期、转发和端口规则。
  `df5b44b` 仅修改了 [eBPF 转发测试](../../../tests/netns/ebpf_direct.sh)。沿用原程序，仅复测这一项，两个内核均通过。
- **HTTP 订阅。** 单独用包内程序运行[离线回环测试](linux-soak.md)，180 秒内完成 180 轮，全部通过。
  提供者中断或返回无效内容时，缓存和路由策略保持不变。提供者恢复后更新成功。

## 按优先级排列的待验收项

1. **恢复与就绪。** 缩短流量可能绕过接管的时间窗口，等到服务能接管流量时再向 systemd 报告就绪。
2. **笔记本实测。** 在真实笔记本上切换 Wi-Fi 和有线网络。每次切换后以及挂起再恢复后，
   检查 DNS 和出站流量有无泄漏。
3. **72 小时稳定性测试。** 反复更新提供者并模拟中断，跟踪 RSS、已打开的文件描述符数量和残留连接。
4. **从 mihomo v1.19.34 迁移。** 用实际配置和仪表盘操作做回归测试。上游的
   [TUN 实现](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/sing_tun/server.go)支持
   [协议栈选择和严格路由](https://wiki.metacubex.one/config/inbound/tun/)。
   xudao 忽略 `stack`，也不强制执行 `strict-route`。上游
   [解析器](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/parser.go)接受 WireGuard 和 MASQUE，
   [xudao 出站类型](../../../crates/xudao-config/src/model.rs)尚未涵盖这两项。
5. **dae v2.1.3 的网关能力。** 上游[示例](https://github.com/daeuniverse/dae/blob/v2.1.3/example.dae)支持为本机流量自动选择 WAN 接口，
   [路由指南](https://github.com/daeuniverse/dae/blob/v2.1.3/docs/en/configuration/routing.md)介绍了内核中的域名查找。
   xudao 的 [TC 规则编译器](../../../crates/xudao-rules/src/fast_path.rs)处理开头的 CIDR 规则及有限的
   IPv4 TCP 条件，域名和进程规则仍在用户态求值。还需在真实网卡上重复[测量](../../ebpf-port-rules.md#benchmark)，
   记录各路径计数、转发 CPU 开销、吞吐量、丢包和 p99 延迟。
