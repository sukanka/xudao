# Linux 捕获

[English](../../linux-capture.md) | 简体中文 · [返回 README](../../../README.zh-CN.md)

## Linux 透明模式

透明捕获需要 root、`nft` 和 `iproute2`；混合 UDP 捕获还需要 `/dev/net/tun`。
TCP 对本机流量默认使用 OUTPUT REDIRECT，对转发流量使用 nftables TPROXY，覆盖
IPv4 与 IPv6。启用 `tun.enable` 后，UDP 默认使用 TUN。nftables 用 `0x2` 标记数据报，
策略路由表 `2024` 将其送到 TUN，用户态中继再从 IP 头恢复
原始目标并构造应答。本机与转发 UDP 都会被捕获。`0x1` 标记由 TPROXY 投递或
TCX 分配的报文（表 `2023`）。代理出站套接字和已接受的透明 TCP 套接字用 `0x4`
绕过捕获。私有 TCP 监听套接字也预设 `0x4`，使内核在 `accept()` 前发出的
SYN-ACK 能绕过捕获。

启用 [UDP 套接字路径](#udp-套接字数据面)或 [TCP 套接字路径](#tcp-套接字数据面)后，
`tun.enable` 仍是捕获开关。各套接字路径将符合条件的本机流量经表 `2023` 送到
`lo`。只有 UDP 套接字路径启动成功后，才无需 TUN 和表 `2024`。

混合数据面先安装策略路由和规则，再启用 UDP 标记。已有接口支持 IPv6 时，IPv6 UDP
要求 IPv6 路由表 `2024` 为空。优先级 `110` 上可能匹配标记 `0x2` 的 IPv6 规则会
导致启动失败，与该标记不重叠的规则可以共存。更早的规则仍按原有优先级生效。
仅支持 IPv4 的系统只标记发往 TUN 的 IPv4 UDP 数据报。

```sh
sudo target/debug/xudao run --config examples/tproxy.toml
# 或从启用 tun.enable 的 mihomo 配置启动混合数据面：
sudo target/debug/xudao run --config /path/to/config.yaml
```

`examples/tproxy.toml` 使用占位的 Shadowsocks 配置和显式透明入站。启用
`tun.enable` 时，如果没有透明入站，会启动 `0.0.0.0:7893` 上的隐式透明 TCP
监听（端口被占用时尝试后续端口），并在同一端口绑定 v6-only `[::]:7893`，
让 TPROXY 和 REDIRECT 选择正确协议族。显式配置的 `0.0.0.0` 监听同样会获得
v6-only 兄弟套接字；具体 IPv4 地址的显式监听只捕获 IPv4，显式 IPv6 监听
捕获 IPv6。默认混合数据面会创建 `table inet xudao`、策略路由表 `2023`（TPROXY
投递，包含两个协议族的本地默认路由）和 `2024`（UDP TUN），并在收到
SIGINT/SIGTERM 时删除表、规则、路由、监听器和 TUN 设备。回环、私有、广播、
IPv6 链路本地/唯一本地/组播，以及 `tun.route-exclude-address` 目标会绕过
普通捕获，但不会绕过本机 DNS 重定向。守护进程自己的出站 socket 会设置 `0x4` mark，仅跳过捕获，不会被策略
路由到回环。

使用独立 TPROXY 或混合捕获时，守护进程每 10 秒检查 `inet xudao` 和实际为 TCP
安装的 IPv4/IPv6 策略规则与默认路由。混合捕获还会检查 UDP。套接字路径在启动时
和运行期间定期检查防火墙与路由冲突。定期检查还覆盖 TCX 链接、监听器和中继任务。
即使未启用 eBPF，基础捕获检查也会运行。仅启用 mixed 代理时跳过检查。[nftables 捕获状态（英文）](../../adr/0041-linux-capture-health.md)
丢失或无法验证时报告 `E_NFT_CAPTURE`，[捕获所需的策略路由（英文）](../../adr/0044-linux-capture-policy-routing.md)
丢失或无法验证时报告 `E_ROUTE_CAPTURE`。更早的规则或更具体的路由仍可能优先生效。

出现上述任一错误时，xudao 会清理自身状态并以非零状态码退出。随包提供的 systemd
单元通过 `Restart=on-failure` 尝试重启服务。恢复前流量可能绕过代理，重启会中断
现有连接。重载防火墙时，请只更新其自身管理的表，并在重启 xudao 前解决归属冲突。

绑定 IPv6 监听器时，IPv6 的 `fwmark 0x1/0x1` 策略规则和 `local ::/0`
路由必须在启动时安装成功；失败会终止启动，而不是让转发的 IPv6 TCP 静默绕过
代理。主机禁用 IPv6 时，隐式监听会给出警告并回退到仅 IPv4，不声称捕获
IPv6。经 REDIRECT 重定向的 IPv6 连接通过 `SOL_IPV6` 上的 `IP6T_SO_ORIGINAL_DST`
恢复原始目标；恢复失败会关闭连接，而不是猜测目标。

混合模式下，反向路径过滤需允许 TUN 应答入站。数据面会在自己的 TUN 接口上关闭
`rp_filter`；如果 `net.ipv4.conf.all.rp_filter` 为严格模式（`1`），发往局域网
客户端的应答可能被丢弃，应使用松散模式（`2`）或关闭。UDP 分片和 IPv6 扩展头会
被丢弃，超大应答依赖内核分片。

启用 `dns.enable` 后，即使未开启[严格 DNS](config.md#严格-dns)，Linux 透明捕获也会重定向
本机 IPv4 和 IPv6 的 TCP/53 与 UDP/53。xudao 保留 `dns.listen`，并在同一端口上为
`127.0.0.1` 和 `::1` 补齐缺少的套接字（端口 `0` 表示共用内核分配的临时端口）。只会新增回环监听。
任一回环地址发生端口冲突都会导致启动失败。若某个地址族不可用，该族的本机 DNS 会被丢弃，
不会发往原解析器。

[转发的 DNS](config.md#linux-混合-tun-与-dns-劫持) 需要启用 `tun.enable`，并在 `tun.dns_hijack`
中显式指定 `any:53`（UDP）和 `tcp://any:53`（TCP）。两种 UDP 路径都要求同族覆盖，TCP 可通过
带标记的套接字跨地址族中继到 DNS 服务。UDP 覆盖不足或 TCP TPROXY 查找失败时会丢弃选中的查询。
绕过标记最先生效。本机 53 端口重定向优先于显式排除网段。转发的 DNS 仍遵循局域网和用户
配置的排除网段，并放行应答；不会仅凭 UDP 源端口为 53 就放行目的端口为 53 的查询。

真实应答会写入受 TTL 限制的“真实 IP → 域名”映射，因此透明 TCP 也能命中域名规则；
fake-IP 模式会在路由
和拨号前把分配的地址映射回域名。上游支持裸 IP、`udp://`、`tcp://`、DoT
（`tls://`）、DoH（`https://`）和 DoQ（`quic://`）。最后一个 `#` 选择代理。
DoQ 可以直连，也可以通过支持 UDP 的出站传输 QUIC 数据报。TLS 仍校验 DoQ 服务端的主机名。
UDP 应答带截断（TC）位时，
会通过同一出站改用 TCP 重试。

透明入站设置 `block_quic = true` 时，会在嗅探前丢弃 UDP/443 流量。
隐式监听器默认允许 QUIC。在 mihomo YAML 中配置 `sniffer.sniff.QUIC.ports`
后，Initial 包的 SNI 可用于域名规则和连接跟踪。Hysteria2 服务端使用 UDP/443 时
（包括跳跃端口集合包含 `443` 的情况），配置校验要求透明入站设置
`block_quic = false`。

Linux 守护进程构建默认启用 eBPF 快速路径；配置显式 LAN 接口列表后，它可为匹配
小型 DIRECT 规则子集的转发流量绕过捕获；见 [eBPF 快速路径](#ebpf-快速路径linux)。

### 查看 Linux 捕获状态

在支持 `status` 的 Linux 版本中，以下两条命令以不同格式输出调用者所在网络命名空间的
同一份只读快照。命令不读取配置文件，也不联系守护进程。

```sh
sudo xudao status
sudo xudao status --json
```

顶层 `capture` 字段描述 `inet xudao` 表的状态，取值为 `absent`、`foreign`、`dormant`、
`incomplete`、`active-looking` 或 `unknown`。快照还列出各路径的计数器、各地址族的
策略路由和 eBPF 挂载情况。`bpftool` 为可选工具，缺少时挂载状态显示为 `unknown`。

成功获取快照时退出码为 `0`，包括确认表不存在（`absent`）的情况。仅当 `nft` 对
`inet xudao` 表的主查询无法得出结论时，退出码才为 `1`。即使结果为 `active-looking`，
也无法据此确认守护进程是否健康、实际生效的配置或规则、路由优先顺序或流量是否成功投递。

## eBPF 快速路径（Linux）

Linux 守护进程构建默认启用 eBPF。仅转发 TC 需要显式 LAN 接口列表，
不会自动探测接口。快速路径需要 Linux 6.18+ 与 BTF、root 或 `CAP_BPF` +
`CAP_NET_ADMIN`，以及现有的捕获路径（`tun.enable` 或透明入站）。见[构建](cli.md#构建)和
[TOML 和 mihomo YAML 配置](config.md#ebpf-快速路径)。

```toml
[ebpf]
enable = true                  # Linux 上默认 true；false 表示退出
interfaces = ["lan0", "eth1"]  # 转发 TC；本机单独请求时可留空
require = false                # true：无法启用时启动失败，而不是回退
max_rules = 16384              # 每个地址族的计划上限，1..=65536
```

mihomo YAML 前端把同样的设置作为已记录的 xudao 扩展接受：

```yaml
ebpf:
  enable: true # Linux 上默认 true；false 表示退出
  interfaces: [lan0, eth1] # 转发 TC；本机单独请求时可留空
  require: false
  max_rules: 16384
```

默认 `enable = true` 时，转发 TC 挂载需要非空的 `interfaces` 列表，条目必须是
1-15 个字符的 Linux 接口名。列表必须指定 LAN 侧入口接口，且不能包含 `lo`、配置的 TUN
设备或重复项。TC 不会挂载 WAN 入口、本机输出或 TUN 设备，也不会自动探测接口；
本机 TCP 使用独立的输出准入（见下）。

省略或留空列表只会跳过转发 TC。`interfaces = []` 时仍可启用
[本机 TCP DIRECT](config.md#本机输出-tcp-direct)、
[UDP 套接字路径](#udp-套接字数据面)和
[TCP 套接字路径](#tcp-套接字数据面)。启用 eBPF 后，`require = true` 要求至少
请求一条路径。显式设置 `enable = false` 会停用 eBPF，已配置的列表也不会生效。
省略 `enable` 但提供列表时，Linux 上会自动尝试挂载。

`max_rules` 限制每个地址族编译出的计划大小；硬上限是 65,536。

### 转发 TC 与本机 TCP 准入

转发 TC 在显式列出的 LAN 入口上使用 `tc` `cls_bpf` 处理转发流量，
不会挂载到 `lo` 或本机输出，由 `ebpf.interfaces` 激活。

本机输出 TCP 是已实现的独立准入，见 [ADR 0039](../../adr/0039-local-output-tcp-direct.md)，
不属于转发 TC 挂载。安装期间，其 hook 在 xudao 的 `inet xudao` output NAT 链中创建
私有 `local_tcp_direct` 链和两条 jump，位于现有 mark/DNS/bypass/地址族门禁之后、
TCP 套接字选择和 REDIRECT 之前。受信任的内嵌对象提供无标记的 `SOCKET_FILTER`
程序，由 `nft_compat` `xt_bpf` revision 1 以
`FD_ELF` 执行；不使用 pin 或任意程序路径。

| 路径       | 钩子                                         | 流量           | 激活项            | 标记         |
| ---------- | -------------------------------------------- | -------------- | ----------------- | ------------ |
| 转发 TC    | LAN `clsact` ingress                         | 转发           | `ebpf.interfaces` | `0x8` DIRECT |
| 本机 TCP   | `inet xudao` output NAT，TCP 套接字选择前    | 本机生成的 TCP | `ebpf.local_tcp`  | 无           |
| TCP 套接字 | `lo` 上的 TCX ingress 与 nftables prerouting | 本机生成的 TCP | `ebpf.tcp_socket` | `0x1` 已分配 |

启用 `tcp_socket` 时，未命中 DIRECT 的 SYN 继续参与 TCP 套接字选择。其余需要
捕获的 SYN 走 REDIRECT。

`ebpf.local_tcp` 仅限 Linux，默认 `false`；Linux 的 `enable = true` 默认值不会
自动启用它。它需要 `ebpf.enable = true`；`enable = false` 时不生效。它与
`ebpf.interfaces` 独立：`local_tcp = true` 且
`interfaces = []` 是合法的本机单独请求。非空接口列表不会启用本机输出。

`ebpf.require = true` 要求所有请求的路径都启动成功。仅请求 `local_tcp = true`
时只要求本机 TCP 准入。`require = false` 时各路径可独立回退。DIRECT 准入失败时，
已配置的 TCP 捕获路径仍然生效。

TC 与本机输出从同一受信任对象加载各自独立的 map/state 实例。map 名称和 ABI 相同，
但内核对象和 ID 不同；不要把某一个 `bpftool` map id 当作唯一权威。重载时，本机
输出先在自己外层 map 的非活动槽中准备两族内层 map，旧代仍可使用；随后把本机
publication word 写零并 drain，之后才切换用户态快照；快照可见后才写入新代并恢复。
TC 独立完成自己的暂存与恢复。若在暂存前就已干净地校验拒绝，原先的活动作用域
应保持不变；若暂存或屏障状态不确定，则写零/drain 并回退到常规捕获。

```toml
[ebpf]
enable = true
local_tcp = true
interfaces = []  # 合法：只请求本机准入
require = true   # 严格约束本机准入
```

只允许字面 IPv4 或 IPv6 目标规则，且编译后的动作必须是无条件 DIRECT。报文必须是
普通初始 TCP SYN：IPv4 使用 IHL 5、无选项和分片；IPv6 使用固定头、下一头部为 TCP、
无扩展头，且不是 IPv4-mapped 或畸形报文。端口 53 永不接纳；UDP 不受影响。Punt、
Proxy、条件 TCP、域名、进程/UID、逻辑、translated、unknown、fake-IP、嗅探和首条
规则屏障计划都留在用户态路径。`local_tcp` 不改变全局 `mode`、fake-IP 或嗅探。
IPv6 准入沿用现有 IPv6 TCP 捕获范围；该地址族被禁用时，现有 family gate 会先
return，本准入不会重新启用它。

该准入不设置 `SO_MARK` 或 skb mark，不添加策略路由，也不改变默认路由；只为该报文
返回 nft verdict。

随包提供的 `xudao.service` 在每次启动或重启时都会尝试加载 `nft_compat` 和
`xt_bpf`，即使 `ebpf.local_tcp` 关闭也如此。只有 `modprobe` 这一步以特权执行。
加载失败时 xudao 仍会运行，并继续应用 `ebpf.require`。直接运行 xudao 时，可能需要
先执行 `sudo modprobe -a nft_compat xt_bpf`。

`require = false` 时，缺少模块或准入失败仍保留常规捕获。`require = true` 时，
对请求范围按启动或重载失败处理。

服务能力检查：专用 service profile 以 UID/GID 65534 启动守护进程，仅持有
`CAP_BPF`、`CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_NET_BIND_SERVICE`
（`0x8000003400`），启用 `NoNewPrivileges`、无文件 capability，memlock 为 8 MiB。
仅 root 运行不覆盖该边界。

```sh
sudo python3 tests/netns/local_tcp_direct.py --run --profile service --bin target/release/xudao
```

具备这些 capability 时，加载或 verifier 拒绝应记录有界（4 KiB）的
`ebpf.load.verifier`，而不是无 capability 的 `ebpf.unavailable.cap` 回退。只有没有
verifier 日志的权限失败才映射到 `ebpf.unavailable.cap`。不要通过增加 capability、
提高 memlock 或放宽 systemd 单元来消除；保留正常的可选回退
（redirect/TPROXY/用户态），`require = true` 仍会让请求作用域失败。

仅配置、已加载的 socket filter，或计数为零的规则都不是流量证据。产生流量后检查
私有链：

```sh
sudo nft list chain inet xudao local_tcp_direct
```

链不存在表示 hook 未安装；存在时其中恰好有一条规则。正向计数（以及 peer 观察）
才表示本机 SYN 已被接纳；计数为零表示尚未看到匹配 SYN。守护进程会记录
`local-output TCP DIRECT admission started`（含 generation 与 IPv4/IPv6 规则数）
或带稳定 `ebpf.local_tcp.*` 错误码的 `local-output TCP DIRECT admission
unavailable`；重载被拒时记录 `local-output TCP admission rejected`，前置条件
丢失时记录 `... prerequisites changed`。日志和计数才是观察依据；不要从配置或
已加载程序推断流量。该准入不作吞吐或延迟声明。

本机特权 fixture 已在本内核通过，使用 `0f514800` 二进制与 fixture `2fb59c9`。
它覆盖了 IPv4/IPv6 字面 DIRECT 到达 peer、不匹配 v4/v6 miss 走 redirect、TCP/53、
UDP 与 UDP/53 不进入本准入、跨策略交换重载的既有 TCP 流、后续外部 output filter，
以及清理。它运行在一次性网络命名空间，不是主机部署，也不作性能声明。fixture 不
加载或卸载可选模块；要求 `xt_bpf`/`nft_compat` 已预加载，optional 模式在缺失时
跳过。

在 rule 模式下，内核计划编译开头一段互不重叠的 `IP-CIDR` 或 `IP-CIDR6` 规则。
紧随其后的第一条规则若为指向内置 `DIRECT` 的精确 `DST-PORT` 或 `NETWORK,tcp`，
可用于普通转发 IPv4 TCP 连接。前面的前缀优先，UDP 端口规则由用户态处理。[IPv4 TCP 规则](../../ebpf-port-rules.md)

末尾的 `MATCH,DIRECT` 可以提供默认路由，同时保留显式例外。IPv4 前缀指向支持 UDP
的固定出站，且能够排除所有代理端点时，才有资格使用 `PROXY_UDP4`。代理组、REJECT、
默认代理路由、IPv6 代理前缀和不支持的目标均交回普通捕获路径。启用嗅探或 fake-IP
DNS 会禁用快速路径规则编译。请求 `udp_socket` 后会禁用 `PROXY_UDP4`，即使回退到
混合数据面也一样。

DIRECT 使用 `0x8` 标记。符合条件的转发 IPv4 UDP 包通过 `0x10` 请求交给 TUN。
nftables 清除请求标记，保留已有的 DIRECT conntrack 决策，检查入口、连接跟踪状态、
目标地址和端口后才设置 TUN 标记 `0x2`。发往代理前缀的 TCP、DNS、QUIC、VLAN、
分片等流量走普通捕获路径。代理快速路径要求已启用 IPv4 转发、TUN 中继和策略路由，
且网络命名空间内的 `0x10` 请求位由 xudao 独占。

在 `rule` 模式下，若计划符合加速条件，SIGHUP 会准备两个地址族的规则映射，暂停接纳新流，
并在新的用户态快照就绪后发布同一代规则。已有的 DIRECT conntrack 决策和中继会话继续生效。
重载后，新的 UDP DIRECT 流在进程重启前走用户态中继。延迟到达的捕获请求按当前用户态规则建立新会话。

修改 `[ebpf]` 配置需要重启。重启后，转发 TC 作用域记录带接口列表的
`eBPF fast path started`；请求本机输出时记录带 generation 和 IPv4/IPv6 规则数的
`local-output TCP DIRECT admission started`。仅启用配置只代表具备挂载资格。
`require = false` 时，计划或运行条件不满足会记录 `eBPF fast path unavailable` 或
`local-output TCP DIRECT admission unavailable` 和稳定 `ebpf.*` 错误码，并回退到
常规捕获路径。`require = true` 时，请求的作用域无法激活会导致启动或重载失败。若在最终
发布阶段失败，新的用户态快照继续生效，并记录 `ebpf.reload.degraded`。

迁移：此前在 eBPF 关闭时写入的接口列表不会生效；新默认值下重启后会自动尝试挂载。
若要继续让它不生效，请显式设置 `enable = false`。Linux 基准已记录路径计数及守护
进程 CPU 时间，完整转发路径的 CPU 开销仍待验证。
[配置](../../config.md#41-ebpf-fast-path) · [ADR 0012](../../adr/0012-ebpf-proxied-redirect.md) · [基准结果与限制](../../ebpf-benchmarks.md)

### UDP 套接字数据面

`ebpf.udp_socket` 默认关闭。要在 Linux 桌面上启用它，请保留原有入站、出站和规则，
将以下设置合并到对应的 TOML 表后重启。`tun.enable` 仍是透明捕获开关。

```toml
[tun]
enable = true

[ebpf]
enable = true
udp_socket = true
interfaces = []
local_tcp = false
require = false
```

UDP 套接字无需 LAN 接口或编译后的规则。另行启用 `local_tcp = true` 仍需安全的
DIRECT 规则计划。若 UDP 套接字启动失败，守护进程会记录原因并尝试让 UDP 改用
`/dev/net/tun`。如需禁止回退，请设置 `require = true`。此时所有请求的 eBPF 路径都必须
启动成功。

套接字模式发送应答需要 `CAP_NET_RAW`。请检查 `INPUT` 过滤规则和
[防火墙及路由要求](config.md#udp-套接字数据面)。
日志中的 `eBPF UDP socket datapath started` 表示套接字模式已启动。

### TCP 套接字数据面

`ebpf.tcp_socket` 默认关闭，仅限 Linux。要在 Linux 桌面上无需编译 CIDR 计划即可
投递本机 TCP，请保留原有入站、出站和规则，将以下设置合并到对应的 TOML 表后重启。

```toml
[tun]
enable = true

[ebpf]
enable = true
tcp_socket = true
udp_socket = true   # 可选，同时让 UDP 也无需 TUN
interfaces = []
local_tcp = false
require = false
```

`tun.enable` 是透明捕获开关。TOML 和 mihomo YAML 均接受别名 `tcp-socket`，显式
写入的 TOML 值（包括 `false`）优先于引入的 YAML。TCP 套接字无需 LAN 接口、编译后的
规则计划或 `local_tcp` 准入。仅启用 TCP 套接字时仍会创建混合 UDP TUN。同时设置
`udp_socket = true` 可让 UDP 也无需 TUN。

可选的 `local_tcp` DIRECT 准入先执行。nftables 写入并核验完整的
[保留 conntrack 标签签名](config.md#tcp-套接字数据面)后才跳过
REDIRECT。`ct mark 0x40` 仅用于诊断。符合条件的本机 TCP 报文携带精确的 skb 标记
`0x41` 到达 `lo`。TCX 程序 `xudao_tcp_sock` 仅对未匹配到套接字的普通 SYN 调用
`bpf_sk_assign`。遇到通配地址监听器端口冲突、其他未命中或已建立连接的报文时，
由 PREROUTING TPROXY 处理。带 IPv4 选项或 IPv6 扩展头的 SYN 在 OUTPUT 走
REDIRECT。两条套接字投递路径均保留原始四元组，`IN-TYPE` 均为 `Redir`。
SYN 要求套接字 UID 与守护进程的有效 UID 一致。`accept()` 前可能缺少套接字凭据，
此时只有 TPROXY 查找成功且属于已建立连接的非 SYN 报文才能通过。

日志中的 `eBPF TCP socket datapath started` 表示已启动。`require = false` 时，
TCP 启动失败会记录 `ebpf.tcp_socket.fallback`，并独立于 UDP 回退到 REDIRECT。
TCX 链接丢失时会记录 `E_TCP_SOCKET_LINK` 并以非零状态码退出。重启后若未启用
TCP 套接字，`stale_tcp` 会读取标签，阻止可能跳过 REDIRECT 的重传报文。服务停止
期间没有捕获保护。

```sh
sudo bpftool net show dev lo
sudo nft list table inet xudao
```

nftables 注释 `xudao tcp socket assigned`、`xudao tcp socket fallback`、
`xudao tcp socket established` 和 `xudao tcp socket drop` 分别统计 TCX 分配的 SYN、
TPROXY 投递的 SYN、TPROXY 投递的已建立连接的非 SYN 报文和被拒绝的请求。
后续过滤规则仍可丢弃报文。
