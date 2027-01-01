# 配置指南

[英文完整参考](../../config.md) · [随包示例的位置](install.md#准备服务配置) · [检查服务配置](install.md#检查配置并按需启动)

## 选择示例

- **新建配置：**[最简 TOML](../../../examples/minimal.toml) 只监听回环地址，流量全部走 `DIRECT`。
- **查找配置项：**[中文完整注释版 TOML](full.toml)（[英文版](../../../examples/full.toml)）默认也只监听回环地址并直连。可选配置（包括需要外部数据的示例）均已注释。
- **沿用 mihomo 配置：**[最简 YAML](../../../examples/minimal.yaml) · [兼容范围](../../config.md#5-mihomo-yaml-frontend) · [引用本地 YAML](#引用单个-mihomo-yaml-文件)。
- **Linux 透明代理：**[混合 TUN](../../../examples/tun.toml) · [显式 TPROXY](../../../examples/tproxy.toml) · [运行要求](linux-capture.md)。

按需复制到私有配置文件，替换占位值，将具体规则放在兜底的 `match` 之前。使用 `include` 时，
如需保留 YAML 规则，请省略 TOML 中的 `rules`，即使只有一条 `[[rules]]` 也会替换整个规则列表。

## 按功能查找

- **监听与访问：**[原生 TOML 表](../../config.md#4-native-toml) · [控制接口与代理端口](#控制接口与代理端口的访问控制) · [TCP 准入](#linux-tcp-准入)
- **分流：**[出站协议](../../config.md#proxy-types-and-transports) · [规则](../../config.md#routing-rules) · [规则提供者](../../config.md#rule-providers) · [节点订阅与代理组](../../config.md#proxy-providers-and-groups) · [Linux 域名路由](#linux-域名路由) · [隔离路径策略](#隔离路径策略) · [Linux 进程与 UID](#linux-进程归属) · [Android 应用 UID](#android-vpn-应用-uid)
- **DNS 与数据：**[严格 DNS](#严格-dns) · [上游路由](#dns-上游路由) · [应答缓存](#dns-应答缓存) · [地理数据](geosite.md) · [提供者缓存](#提供者缓存路径)
- **Linux 网络：**[出站接口](#linux-出站接口) · [UDP 队列](#linux-透明-udp-队列) · [TUN 与 DNS 劫持](#linux-混合-tun-与-dns-劫持) · [eBPF](#ebpf-快速路径)
- **应用配置：**[离线检查](#离线检查) · [重载或重启](#linux-配置重载) · [控制 API](control-api.md)

## 离线检查

`check` 和 `run` 根据扩展名选择格式：`.toml` 使用原生 TOML，`.yaml` 或 `.yml` 使用 mihomo 兼容前端。
工作副本也要保留相应扩展名。在仓库根目录执行：

```sh
xudao check --offline --strict -f docs/i18n/zh-CN/full.toml
xudao check --offline --strict -f examples/minimal.yaml
```

运行前将 `-f` 改为自己编辑的文件路径。`--offline` 仅读取本地文件和已有缓存，不下载、不写盘，缺少必需数据时检查失败。
`--strict` 将配置加载警告视为错误。[软件包安装的服务](install.md#检查配置并按需启动)应使用服务账号、工作目录和实际的 `-d` 路径检查。

# 引用单个 mihomo YAML 文件

原生 TOML 版本 1 支持一个可选的顶层 `include` 键，须放在任何表头之前。

```toml
version = 1
include = "mihomo.yaml"

[general]
log_level = "debug"

[inbounds.mixed]
listen = "127.0.0.1:7891"
```

同目录的 `mihomo.yaml` 提供基础配置。TOML 覆盖它的 `log-level` 和 mixed 监听地址，基础配置中的规则继续生效。

```yaml
mixed-port: 7890
log-level: warn
rules:
  - DOMAIN-SUFFIX,example.com,REJECT
  - MATCH,DIRECT
```

`include` 只接受一个本地 `.yaml` 或 `.yml` 文件，不支持列表、glob、URL 或嵌套引用。相对路径按外层 TOML 文件所在目录解析。`-d/--directory` 仍用于 provider 和 GEO 数据，不影响引用路径。每个文件分别受大小限制。文件缺失、扩展名错误或打开失败都会在校验前报错。引用的 YAML 必须先通过解析和类型检查，随后对合并后的配置执行校验，因此 YAML 可以省略由 TOML 提供的值，例如入站端口。HTTP provider 缓存不能与任一配置文件的路径相同。

mihomo 配置和 YAML 提供者文件在类型检查前展开 `<<: *base`，继承映射中的键值。显式键优先，
`<<: [*a, *b]` 中的同名键以 `*a` 为准。普通带引号的 `"<<"`、`!!str <<` 和用作键的别名
不会触发合并。重复键、不支持的标签或无效的合并来源会导致加载失败。每个合并列表最多含
64 个映射，合并最多嵌套 32 层。文件大小、嵌套深度、别名展开和字符串长度仍有上限。

TOML 按以下规则覆盖基础配置。

- `general`、`profile`、`api`、`dns`、`tun`、`ebpf` 和 `sniffer` 按字段覆盖，`dns.hosts` 按主机名覆盖。TOML 中显式写出的 `false`、`0`、空字符串和空列表也会覆盖基础配置。`[api]` 中可以只设置 `secret`，其余 API 字段继续继承。YAML 顶层的 `hosts` 映射到 `[dns.hosts]`。
- `inbounds`、`outbounds`、`proxy-groups` 和 `rule-providers` 中的同名条目整体替换基础配置中的条目，其他条目保留。
- 声明 `[[rules]]` 会整体替换基础配置的规则，`rules = []` 会清空规则，省略 `rules` 时保留基础规则。

重载前离线校验这对文件。

```sh
xudao check --offline --strict -f xudao.toml
```

重载会把两个文件作为一个快照读取，无效重载保留当前配置。只更新订阅时，仍使用上次加载的配置。其他修改需等待下一次重载。 [ADR 0047](../../adr/0047-mihomo-dropin.md)

# Linux TCP 准入

在 TOML 的 `[general]` 下设置 `max_tcp_connections = 4096`，或在 mihomo YAML 顶层设置
`max-tcp-connections: 4096`。TOML 也接受 `max-tcp-connections`。显式配置的 TOML 值会覆盖
[引用的 YAML](#引用单个-mihomo-yaml-文件)。取值为 1 到 65536 的整数，默认值为 8192。
启动时，Linux 守护进程将默认值或配置值限制在 `max(1, floor(soft RLIMIT_NOFILE / 4))` 以内。
例如，软限制为 1024 时最多允许 256 个会话。添加、修改或删除该设置都需要重启。
Android VPN 会将 1 到 1024 的显式值映射到用户态 TCP adapter 的活动流上限。
超过 1024 的值会在私有配置验证时返回 `E_CONFIG`。

混合、HTTP、SOCKS5 和透明 TCP 监听器共用这一上限，覆盖转发 TPROXY、本机 REDIRECT
和专用 TCP 套接字。接收连接后先申请名额，再启动处理任务。名额用尽时立即关闭超额连接，
已有连接不受影响。名额一直保留到中继结束或 SOCKS5 `UDP ASSOCIATE` 控制连接关闭。
HTTP 或 SOCKS5 初始握手从接收连接到发出应答共限时 10 秒，包含等待首字节的时间。
SOCKS5 `UDP ASSOCIATE` 的中继注册、等待确认和发送应答都须在剩余时间内完成。分段发送无法延长时限。

选定路由后，TCP 和 UDP 出站的域名解析、拨号和协议协商合计限时 30 秒。各阶段更短的时限仍然生效。
向上游 HTTP 代理写入 `CONNECT` 请求和读取响应头共限时 10 秒。通过 API 关闭受跟踪的连接时，
正在建立的出站连接或正在进行的中继都会取消。这些时限不会给已建立的 TCP 流增加空闲超时。
[ADR 0051](../../adr/0051-linux-admission.md) · [English](../../config.md#linux-tcp-admission)

# Linux 出站接口

在 TOML 的 `[general]` 下设置 `interface_name = "wan0"`，或在 mihomo YAML 顶层设置
`interface-name: wan0`。TOML 也接受 `interface-name`。空白值（如 `interface_name = ""`）
可清除从 YAML 继承的接口。接口名长度为 1–15 字节，不能是 `.` 或 `..`，也不能包含 NUL、
ASCII 空白字符、`/` 或 `:`。`check` 只校验名称，不探测设备。

运行时，代理拨号器和 DNS 解析器通过 `SO_BINDTODEVICE` 为新建的 TCP 和 UDP 套接字绑定接口，
适用于本地范围以外的单播目标，包括直连局域网。显式指定的接口优先于 [TUN 自动检测](#linux-混合-tun-与-dns-劫持)，
在关闭自动检测、仅使用混合监听器或单独启用透明入站时也生效。回环、链路本地、未指定、组播和
有限广播地址不绑定接口。设备不存在、绑定失败或指定了正在捕获流量的 TUN 时，本次拨号失败，
不会改用未绑定接口的套接字重试。单独指定接口不会添加标记，透明捕获仍保留 `0x4` 绕过标记。

重载时可添加、更改或清除指定的接口。新流使用新策略，已有套接字沿用原接口，重载失败时旧策略
继续生效。准备 SIGHUP 重载时，允许通过 `DIRECT` 从 IP 字面地址首次下载的提供者和
托管 geo 数据下载所用的 TCP 连接都沿用**当前生效**的接口策略、绕过标记和 TCP 选项。新接口仅在重载成功后生效。
定时更新 geo 数据，以及运行时刷新指定了 `proxy` 或启用了严格 DNS 的提供者，也使用当前引擎的套接字策略。

冷启动和在线 `check` 引导下载提供者及 geo 数据时不使用全局接口设置。启动后的 geo
重试使用运行中配置选出的出站。未指定 `proxy` 的提供者只在未开启严格 DNS 时
使用独立的直连下载器。内核直接放行的 DIRECT 流量和引擎外的系统解析沿用各自的路由。
不支持节点级接口设置。Android VPN 使用 `VpnService.protect()`。
[ADR 0053](../../adr/0053-linux-interface-pin.md) · [English](../../config.md#linux-outbound-interface)

# Linux 域名路由

以下策略仅在 Rule 模式下生效，Global 和 Direct 模式保持不变。Linux 流量通常只带目标 IP。xudao 最多使用一个路由名，优先级依次为显式域名或 Fake-IP 映射、无歧义的实 IP DNS 关联（需在 `[sniffer]` 中启用 `force-dns-mapping`）、已接受的 HTTP `Host`、TLS SNI、QUIC SNI 或 DNS 问题嗅探，最后是真实 DNS 历史。只有 Fake-IP 映射和 `override-destination` 会改变拨号目标。DNS 问题与历史只参与规则和元数据，不会改写目标地址。

`[routing]` 是 Linux 上的原生 TOML 配置，可在不改变 YAML schema 的前提下覆盖引用的 mihomo YAML（[引用单个 mihomo YAML 文件](#引用单个-mihomo-yaml-文件)）。Android VPN 配置会以 `[routing-unsupported]` 拒绝它。三个字符串设置 `unknown_domain`、`ambiguous_domain` 和 `conflicting_metadata` 用于指定出站或代理组，`block_udp_443_domains` 则列出精确 DNS 域名。`strict` 是布尔值，默认为 `false`，启用时要求同时设置 `unknown_domain`。无效重载会保留之前的快照。需要失败即拒绝时，可使用内置目标。

```toml
version = 1
include = "mihomo.yaml"

[routing]
strict = true
unknown_domain = "REJECT"
ambiguous_domain = "REJECT"
conflicting_metadata = "REJECT"
```

**精确 UDP/443 域名。** `block_udp_443_domains` 默认为空列表。在 Linux 守护进程的普通 Rule 模式下，若新建应用 UDP/443 流的路由名来自显式域名目标或 Fake-IP 映射并与条目精确匹配，xudao 会拒绝该流，包括非 QUIC 流量。例如 `block_udp_443_domains = ["example.org"]` 仅作用于 `example.org`，不覆盖其子域。匹配忽略 ASCII 大小写和一个末尾根点。TCP、其他域名和端口、纯 IP 流、嗅探域名、DNS 历史、Direct 模式、Global 模式以及引用的 YAML 规则均不受影响。是否回退 TCP 由客户端决定。列表最多接受 64 个条目，每个不超过 254 字节，非法名称会在校验期报 `[routing-block-udp]`。

**共享 IP（默认行为）。** 无论是否配置 `[routing]`，当一个目标 IP 对应多个有效的 DNS 域名时，只有所有候选都选中同一首匹配策略才会应用该策略一次，且不声称具体域名。否则依次应用 `ambiguous_domain`、`unknown_domain`，再回落到无需域名的普通规则。更早出现的、与域名无关的确定规则仍然优先。这取代了此前最后写入者胜出的做法，后者会在共享 IP 上悄悄选中一个域名。

**缺失与冲突的域名。** 仅当保守的三值匹配无法在未知域名下证明唯一目标时，缺失的域名才使用 `unknown_domain`。参与判断的有 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-WILDCARD`、域名类 `RULE-SET`、`GEOSITE` 以及 `AND`、`OR`、`NOT`。更早的确定匹配仍然优先，否则流量落到 `unknown_domain`，未设置时则使用普通规则。冲突指已接受的 HTTP `Host`、TLS SNI 或 QUIC SNI 域名不在当前、未截断且非空的 DNS 集合中，DNS 问题不参与冲突判断。默认以嗅探结果为准。配置 `conflicting_metadata` 后，冲突会抑制任何目标改写，按原始连接进行路由，只有该判断仍未确定时才应用所配置的兜底。

**严格模式。** `strict = true` 会把记录历史之外的未知域名也视为风险。单个不确定域名使用 `unknown_domain`，多个域名（包括全体一致）先使用 `ambiguous_domain`，再使用 `unknown_domain`。只有策略对所有域名都成立，包括未见过的域名，流量才正常路由。规则顺序仍具有语义，这些回退只在没有确定的首次匹配后生效。

**限制。** 每个真实地址最多保留 8 个域名，每个域名最多 253 字节，按应答 TTL 保留且最长 1 小时，地址总数最多 8192 个。集合已满或溢出时可能保守地多报歧义，证据随 TTL 过期。路由决策按流进行，新流取一次快照，之后 DNS 变化不会改变已建立的流。

此处的 `strict` 与 [`dns.strict`](#严格-dns) 无关，后者强制 DNS 经代理转发。[ADR 0061](../../adr/0061-linux-domain-routing.md) · [English](../../config.md#linux-domain-routing)

# mihomo 路由规则

`DOMAIN-WILDCARD,*.example.com,proxy` 匹配整个主机名，忽略 ASCII 大小写。`*` 匹配零个或
多个字节，`?` 匹配一个字节，两者都能匹配点号。因此 `a.b.example.com` 匹配此模式，
`example.com` 则不匹配。模式长度须为 1 至 253 字节，超过 253 字节的主机名不会匹配。
在逻辑规则中用作条件时省略目标。

逻辑规则最多嵌套 32 层。含多个条件的嵌套表达式可写成 `(OR,(DOMAIN,a.test),(DOMAIN,b.test))`
或 `(OR,((DOMAIN,a.test),(DOMAIN,b.test)))`。顶层规则和单个条件的列表须保留外层括号。
`NOT` 只能有一个条件。[English](../../config.md#routing-rules)

**自治系统。** `IP-ASN,64500,proxy` 匹配目标 ASN，`SRC-IP-ASN,64500,proxy` 或
`IP-ASN,64500,proxy,src` 匹配客户端 IP 所属的 ASN。原生 TOML 使用 `type = "ip-asn"` 或
`type = "src-ip-asn"`，`value` 为整数。两者都可用作逻辑条件。ASN 只写数字，省略 `AS` 前缀。

使用这些规则时，须在数据目录（`-d` 指定，默认配置文件所在目录）放置可信的本地 MMDB v2
数据库，如 GeoLite2-ASN，文件名为 `ASN.mmdb` 或 `asn.mmdb`，大小不超过 64 MiB。xudao 在
加载时编译引用的地址前缀，不会自动下载数据库。VPN 私有配置拒绝 ASN 规则。若提供者刷新
因引入未编译的 ASN 规则而失败，请备好数据库后重载完整配置。

应用选路时，只有执行到目标 `IP-ASN` 条件且缺少目标 IP，才可能在选定代理前将域名交给配置的
目标解析器。HTTP/TLS 目标改写不会触发该查询。匹配优先使用首个 IPv4 地址，否则使用首个返回
地址。后续条件可复用该地址，先前的判断保持不变。解析失败时选路终止并报 `[ip-asn-resolve]`。
追加 `no-resolve`（TOML 为 `no_resolve = true`）可限定只用已有目标 IP。`SRC-IP-ASN` 不发起
DNS 查询，也不接受 `no-resolve`。

# 隔离路径策略

`xudao exec --policy` 和 `xudao netns create --policy` 从原生 TOML 读取可选的
`[policy.NAME]` 表。守护进程不使用这些表，mihomo YAML 也没有对应定义。策略可以与未修改的
`include` 文件放在一起。Android VPN 配置会以 `[policy-unsupported]` 拒绝 `[policy]`。

下面的示例中 `Japan` 是节点，`Auto` 是包含 `Tokyo` 的代理组。`regions` 和 `costs`
的键名是代理叶子节点，不是代理组。

```yaml
mixed-port: 7890
proxies:
  - { name: Japan, type: socks5, server: 203.0.113.10, port: 1080, udp: true }
  - { name: Tokyo, type: socks5, server: 203.0.113.11, port: 1080, udp: true }
proxy-groups:
  - { name: Auto, type: url-test, proxies: [Tokyo] }
rules: ["MATCH,DIRECT"]
dns: { enable: true, listen: 127.0.0.1:1053, nameserver: [192.0.2.53] }
```

示例中的代理和 DNS 地址均为保留地址，使用前请替换。

原生 TOML 添加策略表。

```toml
version = 1
include = "mihomo.yaml"

[policy.work]
allowed_paths = ["Japan", "Auto"]
objective = "lowest-latency"
required_region = "JP"
max_cost = 5
regions = { Japan = "JP", Tokyo = "JP" }
costs = { Japan = 3, Tokyo = 1 }
allow_direct = false
```

`allowed_paths` 必填，列出 1–64 个已配置的代理或代理组名称。名称按路由名匹配，忽略
ASCII 大小写。自动分组按配置顺序展开为候选列表。`select` 分组沿用已保存的选择，未设置
时使用默认或第一个成员。`DIRECT`、`REJECT` 及其别名都会被拒绝。快照无效、成员缺失、
选择过期、出现环或超出限制时不会启动。展开后的每个叶子节点都必须支持隔离环境中的 TCP
和 UDP，并具有可拨号的字面量 IP 和非零端口。启动期间不会解析代理主机名，也不会刷新快照。

`--proxy` 和 `--policy` 选中的路径上若有 `select` 组设置了 `disable-udp: true`，启动失败并报
`[exec-proxy-udp]`。策略展开还会在区域和费用过滤前检查自动组的所有分支。只要其中有组禁用
UDP，即使其他分支可用，也会中止启动。

遍历最多 16 层嵌套分组和 4096 次访问。启动时在应用约束后冻结一个候选池，最多包含 64
个符合条件的代理。每条新的 TCP 或 UDP 流从该池中选择一个叶子节点，选择过程不会重新展开
分组或重新应用约束。

`objective` 可取 `lowest-latency`（默认）、`availability` 或 `lowest-cost`。约束先于
排序生效。`required_region` 使用两个 ASCII 字母。`max_cost` 使用非负 `u32`。
`regions` 和 `costs` 各最多包含 1024 个叶子节点标签。区域值使用两个 ASCII 字母。
费用和上限使用非负 `u32`，单位由用户自行约定。`allow_direct` 默认为 `false`，设为
`true` 会被拒绝。缺少约束或 `lowest-cost` 所需的元数据时，叶子节点不符合条件。没有
符合条件的叶子节点时启动失败。

策略不会发送测试请求。`lowest-latency` 先让真实新流建立观测，再优先选择指数加权移动
平均值最低的叶子节点。`availability` 选择配置顺序中第一个可用的叶子节点。
`lowest-cost` 优先选择声明费用最低的叶子节点。

观测数据只保存在单个环境的内存中，按叶子节点、原始目标前缀（IPv4 `/24` 或 IPv6
`/48`）和传输协议区分。历史记录最多保存 512 个前缀与传输协议组合。每次计时在 5 分钟后
过期，指数加权移动平均给最新样本 25% 的权重。只有已确认的建立连接或传输失败才会触发
冷却。空闲过期和取消不会触发冷却。失败会终止受影响的流，并把该叶子节点从相同前缀和
传输协议的后续选择中排除 10 秒。存在已测量的叶子节点时，未测量的候选节点每 10 秒最多
获得一次优先机会。延迟协商的协议可能不提供样本，普通应用错误不计入。所有符合条件的
叶子节点都处于冷却期时，新流会被拒绝。每个环境只根据自身流量学习。TCP 计时测量代理建立
所需时间。UDP 计时测量从首次成功发送到首次收到应答的时间，可能包含远端处理。两者都
不是网络 RTT。区域和费用标签既不验证位置，也不衡量实际费用。每个符合条件的出口都
可能看到真实目标地址和 DNS 流量，请只允许可信代理。

最多接受 64 个策略。策略、路径和元数据名称不能为空，忽略 ASCII 大小写后必须唯一，
且最多 4096 字节。[ADR 0064](../../adr/0064-isolated-policy.md) · [English](../../config.md#isolated-path-policies)

# Linux 进程归属

`find-process-mode` 控制新连接和 UDP 流的进程查询时机。默认的 `strict` 在规则执行到进程或 UID 条件时查询，`always` 也为面板查询可执行文件，`off` 关闭查询。[Linux 连接进程归属](linux-process.md)

# Android VPN 应用 UID

在 Android 14（API 34）及更高版本上，VPN 服务为分配给 VPN 接口的地址注册 UID 查询。
对于符合条件的本地 TCP 连接和 UDP 流，转发器使用原始套接字地址和端口调用一次
`getConnectionOwnerUid`。该查询仅提供应用 UID，无法获取进程名或路径。查询失败时，
`UID` 条件不匹配，继续按常规规则选路。[Android UID 查询](../../android-owner-uid.md) · [VPN 服务库](../../android-service.md)

# Hysteria2 证书固定

在原生 TOML 出站、mihomo YAML 代理节点或代理提供者的节点中，将 `fingerprint` 设置为**整个 DER 编码证书**的 SHA-256 摘要。对于本地 PEM 证书，可用 `openssl x509 -in peer.pem -noout -fingerprint -sha256` 查看摘要，仅复制十六进制字节。两种配置均接受 64 位十六进制数字，大小写均可，可包含冒号和首尾空白。省略字段或使用空字符串时采用常规 TLS 策略。其他格式错误会导致配置校验失败，错误码为 `[hy2-fingerprint]`。mihomo 使用单独的 `client-fingerprint` 字段选择 ClientHello 特征。 [English](../../config.md#hysteria2-certificate-pinning) · [mihomo 实现](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/fingerprint.go)

| 配置                                        | QUIC 握手要求                                                                                                                                                              |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 未固定证书，`skip-cert-verify` 关闭（默认） | 按常规方式校验证书链和服务端名称。                                                                                                                                         |
| 未固定证书，`skip-cert-verify` 开启         | 对端须证明确实持有叶证书对应的私钥，跳过证书链和名称校验。                                                                                                                 |
| 已配置指纹，`skip-cert-verify` 任意取值     | 指纹决定信任对象。若叶证书完全匹配，直接信任该证书，自签名证书也可使用。若匹配签发者证书，对端须发送该证书，叶证书须通过以该签发者为信任锚的证书链、服务端用途和名称校验。 |

原生 TOML 中的开关名为 `skip_cert_verify`。所有模式都会验证 TLS 握手签名。指纹不匹配或固定的证书链无效时，握手在发送 Hysteria2 认证请求之前终止。TCP、UDP 和健康检查均遵循这一规则。固定签发者时会校验配置的 TLS 名称，IP 地址必须匹配证书中的 IP SAN。指纹与单独的 `name-cert-verify` 名称覆盖同时设置时，配置校验以 `[hy2-fingerprint-name]` 拒绝。更换固定的证书时须同步更新指纹。 [mihomo TLS 配置](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/config.go)

# Hysteria2 Fake-IP UDP/443 地址

[English](../../config.md#hysteria2-fake-ip-udp443-addresses)

应用 UDP/443 流通过 Fake-IP 反查得到域名后，xudao 先选定出站。若选中 Hysteria2，
xudao 可以解析一次域名，并在整个出站会话中使用同一个 IP。规则仍按域名匹配，
客户端看到的应答仍来自原始 Fake-IP。显式域名、真实 IP、
其他端口、TCP、隔离的 `xudao exec` 流和非 Hysteria2 出站都不受影响。未选中 Hysteria2
出站的重试也保留原目标。

该查询在严格 DNS 下最多等待 10 秒，非严格模式的可选查询最多等待 1.5 秒，且不会为目标
域名新增直连 DNS 查询，现有基础设施引导策略仍然适用。严格 DNS 沿用常规严格目标策略，
拿不到地址时以 DNS 错误使该流失败。非严格模式先检查匹配的 `nameserver-policy` 列表，
无匹配时才检查配置的 `nameservers`。列表中每一项都必须显式指定代理。若列表不符合条件、
选择器指向 `DIRECT` 或查询失败，则保留域名并继续使用同一 Hysteria2 服务端。
套接字保护或标记错误在两种模式下都会中止该流。DNS 出站由配置的 DNS 路由
独立选择，可能与应用使用的 Hysteria2 服务端不同。DNS 选择器若是共享的
`load-balance` 组，该查询可能消耗该组的正常轮换次数。查询会跳过 Fake-IP 池、
`0.0.0.0/8`、`100.64.0.0/10`、回环、未指定、链路本地、广播、组播、私有和 IPv6 唯一本地地址。
若 `IP-ASN` 规则已解析过该域名，会话会保留域名，不再重复查询。

# 提供者订阅恢复

开启 `dns.strict` 后，未指定 `proxy` 的 HTTP 提供者仍直连下载，但首次下载和运行时刷新都使用
引擎的 `DIRECT` 传输，源站域名遵循严格的目标 DNS 策略，不使用系统 DNS。显式选择器仍优先。
DNS 或路由失败时不会改用独立的直连下载器。若没有可用的安全引导路径，请预先准备缓存
（未指定选择器时错误码为 `[dns-strict-provider]`）。

冷启动时，HTTP 提供者可通过嵌套的 `select` 组下载缺失的缓存，成员可以来自文件、缓存或本次加载中暂存的订阅。如果下载路由依赖运行时选择或暂不可用的订阅成员，守护进程启动时会通过原选择器尝试一次。间隔为零或省略时，后续重试需手动 PUT。`interval` 为正值时，临时下载故障会触发重试，恢复后按配置的间隔定时刷新，最短间隔为 60 秒。[提供者下载路由](provider-fetch-routing.md)

订阅尚不可用时，受影响的空组默认使用 `REJECT`。如果选择组的默认成员或已保存成员暂时缺失，该组会使用 `REJECT` 等待成员恢复。定时重试和手动 PUT 均会重新校验提供者节点的 TLS 配置，包括 Hysteria2 指纹和 VLESS REALITY 配置。校验成功后才提交缓存并发布新的代理组。[提供者热更新](provider-live-updates.md)

# 内联提供者

mihomo YAML 的 `type: inline` 必须提供 `payload` 列表。`proxy-providers` 使用代理节点映射，
`rule-providers` 使用规则字符串，数字会转成文本，布尔值、空值和嵌套集合会导致校验失败。
允许 `payload: []`，但引用的规则目标仍须存在。即使设置 `format: mrs`，内联规则也按声明的
`behavior` 直接解析。内联提供者忽略 `path`、`url` 和 `interval`，修改数据后须重载配置。代理过滤、
覆盖选项和健康检查仍生效。Android VPN 配置支持本地内联数据，仍拒绝远程提供者。

提供者 API 的 GET 和 PUT 优先精确匹配名称，否则按名称排序，取首个忽略 ASCII 大小写的匹配项。
对 `vehicleType: Inline` 执行 PUT 会返回 204，数据保持不变。

# 代理组自动包含与类型过滤

以下选项以前会作为不支持的键告警并被忽略，现在会生效。升级前请检查已有配置。

`include-all` 会加入所有可用的顶层代理节点（不包含代理组）和全部代理提供者，并用
全部提供者替换 `use`。`include-all-proxies` 只加入顶层节点并保留 `use`。
`include-all-providers` 用全部提供者替换 `use`。显式 `proxies` 会保留，但仍受
`exclude-type` 过滤。最终顺序为：显式 `proxies` 按声明顺序，自动加入的顶层节点按名称
排序，随后是提供者节点（显式 `use` 按声明顺序，自动加入的提供者按名称排序，提供者内
保持节点顺序）。同名成员保留首次出现。`filter`/`exclude-filter` 只作用于自动加入的
顶层和提供者节点，不作用于显式 `proxies`。提供者先按原始节点名过滤，再添加
`override.additional-prefix` 和 `override.additional-suffix`（合计最多 1024 字节）。组级过滤
匹配最终名称。最终名称不能与 `DIRECT`、`REJECT` 或已有出站名重复，比较时忽略 ASCII
大小写。每个提供者最多 100,000 个节点，最终名称总计最多 8 MiB。
提供者均可用时，若展开和过滤后没有成员且未设置 `empty-fallback`，配置校验失败。
一次加载或提供者更新中，所有自动加入的成员共享 1,000,000 个成员或 64 MiB 名称的
预算（计入自动加入的提供者名），超过任一限制会以 `[mihomo-auto-group-limit]` 失败。
未知 `use` 提供者仅在 `use` 仍然生效时报错，例如普通组和 `include-all-proxies` 组。
`include-all` 和 `include-all-providers` 会替换 `use`，原列表中的未知名称不再检查。

组的 `exclude-type` 匹配转换后的规范出站类型名（如 `Shadowsocks`、`Selector`、
`Direct`、`Reject`），并过滤显式成员和自动成员。提供者的 `exclude-type` 匹配节点
声明的原始 `type`（如 `ss`、`http`）。同一个声明为 `type: ss` 的节点，会在转换后
被组的 `exclude-type: Shadowsocks` 过滤；提供者要过滤它则须写 `exclude-type: ss`。
两者都用 `|` 分隔，ASCII 不区分大小写，空白有意义，且不是正则表达式。

提供者的 `exclude-type` 在提供者文档完成 YAML 解析和字段反序列化之后执行。被排除的
节点仍须满足文档结构和字段类型，例如 `port: 70000` 会在 `u16` 反序列化阶段失败。
排除只发生在协议转换和名称冲突校验之前。

加载和刷新时，提供者的 `override.udp` 会覆盖所含节点的 `udp` 字段。显式设为 `false` 会让
应用 UDP 选路跳过该节点。`true` 无法增加协议本身不具备的能力。HTTP 和 SSH 仍只支持 TCP，
HTTP 在 `udp: true` 时告警。VLESS 按该值启用或禁用
XUDP。TUIC 不接受 `udp: false`，会以 `[tuic-unsupported-option]` 失败，请设为 `true`
或省略。该覆盖只作用于该提供者的节点。

**提供者的 TLS 和选路。** 加载和刷新时，只有布尔值 `override.skip-cert-verify` 能覆盖节点的
证书校验设置。显式设为 `false` 会恢复校验。`true` 可能削弱常规 TLS 校验，但不会关闭
Hysteria2 证书固定或 REALITY 对端认证。在 `override` 中，`skip_cert_verify`、`allow-insecure`
和 `allow_insecure` 会告警并被忽略。标准键取值无效时报 `[provider-override-invalid]`。

HTTP 提供者的 `proxy` 指定下载所用的出站，`dialer-proxy` 则要求成员连接经过另一层代理。
若提供者要求使用代理链，加载器会在读取提供者数据前报 `[provider-dialer-proxy]`。只有
`override: {dialer-proxy: ''}` 能清除有效的提供者代理链，仅在允许成员省略这一跳时使用。
`override` 中不支持的证书固定、接口绑定或路由标记要求会触发 `[provider-override-unsupported]`。
单个节点若要求不支持的证书固定、绑定或代理链，会被跳过，引用该节点可能导致校验失败。

# 出站 TCP 多路复用

[English](../../config.md#outbound-tcp-multiplexing)

VMess AEAD、普通 VLESS 和 Trojan 可在 TCP 或 WebSocket 传输上通过 sing-mux 复用 TCP 流。
对端须支持所选协议。每条物理连接的代理目标为 `sp.mux.sing-box.arpa:444`，每条逻辑流携带自己的目标地址。
UDP 继续使用各代理协议的专用传输。

在原生 TOML 的出站或 Mihomo YAML 的代理节点中设置 `smux.enabled` 即可启用复用。
省略 `protocol` 或将其设为空字符串时，默认使用 `h2mux`。可显式设置为 `smux`（smux v1）或 `yamux`。

```toml
smux = { enabled = true, protocol = "yamux", max_connections = 2, padding = true }
```

```yaml
smux:
  enabled: true
  protocol: yamux
  max-connections: 2
  padding: true
  only-tcp: true
```

三种协议均支持 `padding`，默认关闭。每个出站最多可配置 16 条物理连接，每条连接最多可配置 64 条并发流。
`max-connections` 和 `max-streams` 省略或为 0 时分别采用 16 和 64。
连接池只复用拨号上下文相同的会话。有余量且负载最低的会话达到 `min-streams` 时会开启新连接。
每个出站最多同时处理 128 个流打开请求。三种协议均每 5 秒检查一次，回收空闲满 60 秒的会话。
`h2mux` 遵循对端通告的 HTTP/2 并发流上限。`h2mux` 和 `yamux` 按应用实际读取的字节数归还各流的流控额度。
`yamux` 为每条流使用 256 KiB 的接收窗口，并支持 TCP 半关闭。流打开失败时仅重试所配置的协议。
HTTP/1.1 伪装、HTTP/2、gRPC 和 VLESS REALITY Vision 均要求每条流使用独立连接。
对这些出站启用复用时，原生 TOML 验证失败，Mihomo YAML 则跳过节点并发出警告。

# VLESS TLS 配置与 REALITY Vision

在原生 TOML 中设置 `client_fingerprint`，或在 Mihomo YAML 中设置 `client-fingerprint`，
可选择 Mihomo v1.19.34 的 `chrome`（Chrome 133）、`safari`（Safari 26.3）或 `ios`（iOS 14）
ClientHello 配置。普通 VLESS 可在原始 TCP 或 WebSocket 上启用 TLS 并使用这些配置。
此时 WebSocket 通过 HTTP/1.1 升级，ALPN 仅通告 `http/1.1`。普通 Chrome 和 Safari 配置
分别独立生成 `X25519MLKEM768` 和 `X25519` 的密钥交换份额。

在 YAML 中，VLESS TLS 节点省略 `client-fingerprint` 或将其设为空时，会继承
`global-client-fingerprint`，通过代理提供者加载的节点也适用。节点上的非空值优先。
普通 VLESS 可将其设为 `none` 以使用默认 TLS。实际选用的配置未知或不兼容时，
YAML 前端会跳过该节点并发出警告。

普通 VLESS TLS 默认使用内置的 WebPKI 根证书校验服务端证书链和名称，使用浏览器配置时也一样。
设置 TOML 的 `skip_cert_verify = true` 或 YAML 的 `skip-cert-verify: true` 会跳过证书链和名称校验，
并发出警告。TLS 握手签名仍须通过校验。

REALITY Vision 要求在原始 TCP 上启用 `tls`，将 `flow` 设为 `xtls-rprx-vision`，
选择 `safari` 或 `ios`，并提供有效的 DNS 掩护域名。可在 TOML 中用 `sni` 或在 YAML 中用
`servername` 指定该域名。省略时使用 `server` 的主机名，代理提供者的节点也适用。
`server` 为 IP 地址时，必须显式指定 DNS 掩护域名。
REALITY 提供 `X25519` 密钥交换份额，即使选用 Safari 也会省略 `X25519MLKEM768`。
公钥为 32 字节的非全零 X25519 公钥，使用 URL 安全的 Base64 编码，填充可省略。
可选的短 ID 为偶数位的十六进制字符串，最多 16 位，末尾用零字节补足至八字节。

每条 REALITY 连接都须在发送 VLESS 流量前完成对端认证及 TLS 1.3 握手。
认证失败时关闭连接，不回退到普通 TLS。若启用了跳过证书校验的选项，两种前端都会忽略该选项，
保留其余设置有效的 REALITY 节点，并发出 `[vless-reality-skip-cert-verify]` 警告。
[ADR 0036](../../adr/0036-vless-reality-client.md)

Mihomo YAML 的 `udp: true` 为普通 VLESS 和 REALITY Vision 启用 XUDP。省略
`packet-encoding` 或指定 `xudp` 均使用同一种线协议。省略 `udp` 或设为 `false` 时禁用 UDP。
没有选择 packetaddr 时，`xudp: false` 也会按 Mihomo 1.19.34 的默认值选择 XUDP。
`packet-encoding: packet`、`packetaddr` 或单独启用 `packet-addr` 会保留 TCP 节点并发出
`[vless-packetaddr-tcp-only]` 警告。原生 TOML 拒绝 packetaddr，可用 `udp = true` 或 `packet_encoding = "xudp"`
启用 XUDP，`udp = false` 禁用 UDP。两项均省略时，原生普通 VLESS 沿用命令 2，原生 REALITY 仅启用 TCP。

REALITY Vision 要求禁用 `smux`。XUDP 使用带 Vision 附加字段及填充的 VLESS 命令 3。
支持的流名称为 `xtls-rprx-vision`，该流支持 UDP/443，仍受路由及入站 `block_quic` 策略约束。
回环互通测试覆盖了 Safari 和 iOS 在临时端口及 443 端口的多次回显，以及流名称不匹配、公钥错误和短 ID 错误时的拒绝行为。
每条流独占一条连接，每帧携带固定目标。域名按普通目标 DNS 策略解析一次，返回给入站的地址保持原样。
回复队列有界，带地址的回复必须匹配该目标。参考服务端会丢弃空数据报，发送时返回
`[vless-xudp-empty]`。目前未实现跨流复用、全局 ID 迁移和 packetaddr。

VLESS 拒绝证书绑定（`fingerprint`）和自定义 ALPN。VLESS 加密设置接受空值或 `none`。
XTLS `flow` 要求启用 REALITY。REALITY 不支持启用混合密钥交换（TOML 用 `support_x25519mlkem768`，
YAML 用 `support-x25519mlkem768`）。遇到不支持的设置时，TOML 验证失败，YAML 前端则跳过节点并发出警告。
格式错误的 REALITY 公钥或短 ID 在两种格式中都会导致验证失败。

示例片段使用保留的 `.invalid` 域名和 RFC 7748 的 X25519 测试公钥。原生 TOML 省略传输表即选择
原始 TCP，YAML 接受 `network: tcp` 或 `network: raw`。[TOML 与 YAML 示例](../../config.md#vless-tls-profiles-and-reality-vision)

# UDP 自动组选路

[English](../../config.md#udp-routing-in-automatic-groups)

在 mihomo YAML 的代理组中设置 `disable-udp: true`，或在原生 TOML 中设置 `disable_udp = true`。
两种格式均接受这两种键名，默认值为 `false`。该开关和出站节点显式设置的 `udp: false` 作用于
应用数据报，包括 UDP/53。TCP、内部 DNS 和健康探测沿用各自的选路策略。

在 Rule 模式下，若命中目标显式禁用了 UDP，xudao 会继续按顺序检查后续规则。`select` 组沿用
当前选择。若所选路径禁用了 UDP，则跳过整条路径，保留原选择。自动组会排除禁用的分支，重试时
也一样。若所有分支都被禁用，则继续检查后续规则。跳过后若无可用规则，或 `GLOBAL`、域名兜底
目标禁用了 UDP，该流会被拒绝，不会隐式改用 `DIRECT`。

协议能力另行判断。对 UDP 流量（含经代理的 UDP DNS），`url-test`、`fallback` 和 `load-balance`
会跳过不支持 UDP 的成员。若显式路由指向仅支持 TCP 且未显式禁用 UDP 的出站，仍会在该路由
上失败。HTTP 和 SSH 不支持 UDP，VLESS 的 UDP 支持取决于
模式和传输，Hysteria2 和 TUIC 原生支持。[ADR 0055](../../adr/0055-udp-group-routing.md)

对 UDP/443，第一轮选择决定何时使用 `DIRECT` 以及 DNS 等基础设施流量的路由。
每个出站以最后记录的结果为准。会话的首次应答在 60 秒内有效，可立即覆盖建连失败或
QUIC Initial 重传无应答触发的 30 秒冷却期。这一轮不考虑首次应答后的 QUIC 停滞和中继错误。

自动组先将就绪节点（支持 UDP 且不在冷却期）排在冷却中的节点之前，再优先选择
HTTP 健康检查判为存活的节点。对经过 `url-test` 或 `fallback` 组的新建应用 UDP/443 流，
只要固定成员仍被 HTTP 健康检查判为存活，且其路径支持 UDP、不在冷却期，就优先使用
该固定成员。固定成员仍被 HTTP 健康检查判为存活，但路径不支持 UDP 或处于冷却期时，
沿用现有的 UDP 回退选路。没有可用的固定成员时（未固定，或固定成员已被 HTTP 健康检查
判为失效），符合条件的已确认 [TCP 备用节点](#自动组稳定性)优先于已保存且仍存活的 HTTP 选择。
对 `url-test` 组，可用的已保存且仍存活的 HTTP 选择优先于当前原始延迟。只有已保存的选择缺失
或失效时，才按 HTTP 延迟和配置顺序重新选择。[ADR 0069](../../adr/0069-automatic-recovery.md)

若该节点不支持 UDP、处于冷却期或不可用，`url-test` 优先选择近期收到过 UDP/443
会话首次应答的节点，其次看 HTTP 延迟，冷启动时再优先考虑 Hysteria2 或 TUIC，最后按
配置顺序选择。`fallback` 在没有可用的首选备用节点时仍按配置顺序选择。`load-balance`
继续轮换。其他 UDP 端口的排序不变。
[ADR 0057](../../adr/0057-url-test-udp-443.md)

对于应用 UDP/443，自动组还将首次应答后的 QUIC 停滞和瞬时中继错误计为失败。无论在首次
应答前还是应答后，收到 VLESS XUDP 对端发来的带 `ERROR` 标志的有效 `END` 帧都计为中继失败。
普通 `END` 和格式错误的帧不计入。每个出站的应用流量有独立的 30 秒冷却期，只有每个会话的
首次失败会触发或重置它，任何应答都无法提前解除。

对应用 UDP/443，只有第一轮选出的就绪代理仍处于应用冷却期时，才进行第二轮选择。
这一轮仅对代理节点排序，按应用冷却期判断是否就绪，只采信晚于最近一次失败的首次应答。
没有就绪的替代节点时，仍使用原代理。只有第一轮消耗轮换次数，嵌套组也一样。

UDP 建连时，超时、协商被拒和瞬时 I/O 或 TLS 传输错误均计为失败。`NetworkUnreachable`
和 `NetworkDown` 属于瞬时错误。建连时的意外 EOF、DNS 错误、套接字策略错误、空闲到期、
取消和队列压力均不计入。自动组不主动探测 UDP，也不改变 HTTP 健康状态。

[UDP 中继](../../config.md#54-udp-relay)对经过自动组的 UDP/443 会话分两个阶段观察 QUIC。

- **首次应答前**，若中继以至少 200 毫秒的间隔成功发送两个连接 ID 匹配的 QUIC v1/v2
  Initial，则从首次发送起计 2 秒。较晚的重传可立即触发超时。即使没有备选节点，到期
  仍无应答也会记一次失败。有其他可用成员时，中继可仅关闭出站会话并记录 `[udp-quic-no-reply]`。
  下一个客户端数据报到达时才在原组内重选，保留目标、规则、嗅探到的域名和通道。
  替换会话建连失败时，保留原路由，在空闲时限内等待新的数据报。
- **首次应答后**，仅当中继在首次应答前成功转发过可识别的 Initial，才检测后续停滞。
  从一次成功的出站发送起计 4 秒，窗口内须有至少 3 次成功发送，间隔至少 200 毫秒，
  首尾相隔至少 1 秒。任何有效应答都会在进入队列前重置窗口。再次转发可识别的 Initial
  会清空窗口，直到收到下一次应答才恢复采样，期间不会重新启用提前关闭会话的机制。
  窗口到期仍无应答时，中继记录 `[udp-quic-stall]`，每个会话最多一次。中继照常转发，
  不迁移已有会话，也不重放数据。

单纯静默、短时突发和普通单向 UDP 不会触发停滞报告。收到应答也不能保证后续可达。

以上事件只在 debug 级别输出，记录已知域名、传输类型、入站类型和出站、可用字节计数以及
重试判断，不包含载荷或凭据。自动组仍会更新 `udpQuality` 和路径健康状态。启用
[`adaptive_quic`](../../config.md#adaptive-quic-fallback) 后，匹配的显式 Hysteria2 和
VLESS XUDP 路由还会把事件写入按主机划分的回退缓存。在显式代理路由上，这些事件不会
触发重试、关闭、迁移或重放会话，也不会改变 `udpQuality`。显式 `DIRECT` 和隔离路径不在观测范围内。

# 自适应 QUIC 回退

[English](../../config.md#adaptive-quic-fallback) · [ADR 0074](../../adr/0074-adaptive-quic-fallback.md)

在原生 TOML 的 `[general]` 下设置 `adaptive_quic = true`（别名 `adaptive-quic`），
或在 mihomo YAML 顶层设置 `adaptive-quic: true`。两者默认均为 `false`。该设置需手动开启，
只作用于新建的应用流。

路由首先仍由常规选路、健康检查和备选选择决定。只有选中的叶子节点使用 Hysteria2 或
VLESS XUDP 时，UDP/443 上的新建 QUIC v1/v2 客户端 Initial 才进入回退。普通 VLESS UDP
（命令 2）不在范围内。路由名称必须来自显式域名、fake-IP 映射、已接受的 QUIC SNI，
或 `[routing] strict` 为 false 时唯一的 Linux DNS 关联。
仅由 Android DNS 关联或 Linux 严格 DNS 历史得出的名称不符合条件，未知或冲突的名称也不符合条件。
DNS、控制面流量和隔离的 `xudao exec` 流不在范围内。需要关闭透明 `block_quic`，让这些
Initial 到达中继。

引擎按快照维护一个有界且会过期的缓存，以规范化路由名称和选中叶子为键，每个快照最多
1024 个键。替换快照从空开始。每个符合条件的失败会话只按其最先检测到的原因计一次，
即使处于冷却期也计数。两种传输都计入 Initial 重传到期仍无应答和首次应答后疑似停滞这两种情况。
对于 VLESS XUDP，若中继成功发送 Initial 后，在首次应答前收到对端发来的带 `ERROR` 标志的
有效 `END` 帧，也会立即计为失败，无需等待重传。

对于同一主机和同一选中叶子节点，两个不同会话的失败间隔小于 60 秒就会启动 60 秒冷却，
即使失败原因不同也能触发。每次冷却到期后，若再出现一对这样的失败会话，冷却期依次
延长到 300 秒、最高 900 秒。冷却到期或最后一次新失败之后保持安静 15 分钟，引擎才在
逻辑上遗忘该键，一次单独失败也会推迟遗忘时间。
缓存满时，淘汰会保护仍在生效的冷却。`suppressedInitials` 按连接尝试计数，不统计同一次
连接尝试中的重传 Initial。挂起的连接尝试会在缓存到期前丢弃重传且不再计数；新流的立即拒绝
不会建立 ID 过滤，因此后续独立尝试可以再次计数。抑制不会延长冷却。

规划器仍选中该叶子且处于冷却期时，引擎不再为匹配的 Initial 建立新会话。新的显式域名或
Fake-IP 流会被立即拒绝，而被抑制的替代尝试只丢弃当前数据报并保留剩余时限。实 IP 流则在
原有 UDP 空闲时限内保留已准入的路由、跟踪条目和客户端通道：被抑制的 Initial 直接丢弃且
不重放，非 Initial 数据报和冷却到期后的新 Initial 仍走该路由，因此同一连接不含可用 SNI
的重传不会丢失原有规则。只有连接不同且 SNI 不同并通过校验时，才作为新流重新选路。
无论哪种情况，客户端都可能看到超时并自行决定改用 TCP；引擎不会发送显式 ICMP 拒绝，也不
保证客户端重试。它从不覆盖规则、改用 `DIRECT`、更改手动选择、迁移或结束已建立的流，
也不重放其载荷。它无法看到 QUIC 内部的 HTTP 进展，因此拒绝并不证明路径确实失败。
不支持 TCP 的客户端只能等待或失败。

引擎在同一条 UDP 流上跨主机切换、自动交接和建连失败保留这些被抑制的 ID。较早主机的 ID
不会跟随后续路由，即使该路由为 `DIRECT`，冷却到期后仍会被拦截。过滤器最多保存 8 个精确
连接 ID；再多一个不同 ID 就会溢出，此后不再淘汰，并在冷却到期前丢弃所有 Initial。只有
发生这种溢出后，后续主机切换才只放行最近一次获准的 ID，直至本流结束。非 Initial 数据报
仍可发送，且不保留任何载荷。

受 ID 过滤保护的 UDP 四元组在终止性失败后无法继续时，引擎立即释放出站，并在连接关闭或
剩余的原准入时限用完前丢弃该四元组上的所有数据报；更早的重试时限优先。整个过程不会重放
数据报。

`block_quic` 在透明入站丢弃全部 UDP/443。`adaptive_quic` 只影响与已知主机和选中叶子节点
匹配的 Initial，并且同样覆盖显式路由与自动组选出的节点。
[自动恢复偏好](#自动组稳定性)保持独立。聚合计数见
[仪表盘连接和内存快照](#仪表盘连接和内存快照)中 `/connections` 的 `quicFallback`。

# 自动组稳定性

[English](../../config.md#automatic-group-stability) · [ADR 0065](../../adr/0065-automatic-proxy-stability.md)

`url-test` 无需改动配置或增加探测，就能减少延迟波动引起的出口切换。
排序延迟取最近连续三次成功探测的中位数。只连续成功一两次时，取最近一次延迟。
最新一次探测失败或没有结果时，该节点没有排序延迟。仪表盘仍显示原始延迟和探测历史。

探测结果可在下一次探测等待名额时发布。探测次数、失败阈值和轮末清理行为均不变。

当前自动选中的成员健康且有排序延迟时，定时刷新分两步判断是否切换。

1. 同一候选节点最近两次探测都要成功，且两次实测延迟都要低于当前成员的排序延迟。
   重复刷新同一次结果只算一次探测。
2. 在通过第一步的候选中，选择排序延迟最低的节点，平局按配置顺序决定。
   只有排序延迟的改善幅度**严格超过** `tolerance` 才会切换。

尚无自动选择、当前成员被移除或连续失败达到 `max-failed-times` 时，立即按排名选择可用成员，
无需等待两次成功。连续失败未达阈值时，仍保留当前成员。

在普通 Linux 守护进程中，若订阅更新替换了自动选中的同名节点，符合条件的 `url-test`
组可放弃旧选择。组需沿用原有成员顺序和主动探测来源，`max-failed-times` 大于 1，
且同一订阅中仍有未经替换且探测正常的备选。多订阅组同样适用，手动固定的选择保留。

需要稳定浏览时，使用你信任且出口位于同一地区的代理组成 `url-test` 组，并固定该地区。同名的 TOML 代理组会整体替换 YAML 组，不会逐字段合并。原生 TOML 组支持 `url`、`interval`、`tolerance` 和 `max-failed-times`，也接受 `max_failed_times` 别名。下面的示例使用 mihomo YAML 前端。

```yaml
proxy-groups:
  - name: stable
    type: url-test
    proxies: [hk-a, hk-b, hk-c]
    url: http://www.gstatic.com/generate_204
    interval: 30
    tolerance: 100
    max-failed-times: 2
```

按上例，假设当前成员的排序延迟为 180 毫秒。某节点先后测得 50、320、50 毫秒，
中位数虽为 50 毫秒，但最近两次只有一次更快。另一个节点测得 70、60、150 毫秒，
最近两次都更快，中位数为 70 毫秒，改善了 110 毫秒，符合切换条件。
若排序延迟为 80 毫秒，改善幅度恰好等于 `tolerance`，不会切换。

缩短 `interval` 可以更早发现故障，也会增加探测次数。
`max-failed-times: 2` 表示连续两次失败才判定节点不可用。依赖公网 IP 的会话应避免
`load-balance`，因为不同连接可能使用不同出口。若需要固定出口，可用只包含一个稳定代理的
`select` 组。

在 `url-test` 和 `fallback` 组中，只要 HTTP 健康检查仍判定手动固定的成员可用，就优先使用该成员。
成员失效后，新连接可以使用下述恢复机制。`url-test` 保留固定偏好，成员恢复后立即优先用于
新连接。`fallback` 的固定偏好则会在健康检查达到 `max-failed-times` 后清除。

**TCP 建连重试。** `url-test` 或 `fallback` 组没有生效的固定偏好时，新建应用 TCP 连接
若遇到瞬时传输错误，或首次建连耗时达到 5 秒（含域名解析），可向同组另一健康代理顺序重试一次。
没有合格备用节点时，首次建连可继续。两次尝试共用最初的 30 秒建连期限。重试前和确认备用节点前
都会重新检查固定成员，避免覆盖已恢复的手动选择。

自动组必须直接列出代理节点。外层可以有手动 `select` 组，路径中不能有其他自动组。
重试不适用于 TCP/53、内部 DNS、控制流量、隔离执行、`DIRECT` 或 `REJECT`。
明确的 DNS 错误、套接字策略错误、协议拒绝、认证失败和证书错误均不重试。已有连接保持原路径，
不重放应用数据。

重试时优先复用符合条件的已确认备用节点。否则，`fallback` 按配置顺序选择，`url-test`
按上述排序延迟选择，平局按配置顺序决定，没有排序延迟的节点排在最后。重试无需等待连续两次更快的探测结果。

若 A 建连失败，改用 B 重试，只有在最初的建连期限内收到上游数据的第一个字节，才会确认 B。
只要 B 保持健康，接下来 60 秒内，新建应用 TCP 连接（端口 53 除外）、组预览及符合条件的
应用 UDP/443 流会优先使用 B。UDP/443 仍要求 B 支持 UDP 且不在冷却期。复用不会延长有效期。
内部 DNS、健康探测和订阅下载不使用该偏好。

在 `url-test` 组确认 B 后的前 30 秒内，若**另一条新连接**在 B 上建连时触发重试，
会优先选择有成功探测结果且排名最高的合格第三个节点。若没有这样的节点（例如组内只有两个节点），
仍可选择 A。满 30 秒后恢复常规重试排序。[ADR 0075](../../adr/0075-url-test-stability.md)

**确认后的变更。** 若 `url-test` 组的成员全部是直接列出的代理节点，发生下列变更后仍可保留对 B 的偏好。
含有其他组、`DIRECT`、`REJECT` 或其别名的组不适用。

- 修改其他组的选择会保留该偏好。在本组设置、更换或清除固定成员会使原有的备用节点偏好失效。
  即使重新固定原成员，也不会恢复原偏好。
- [单独更新代理或规则提供者](provider-live-updates.md)时，xudao 只有在确认组名、组定义、成员顺序和
  固定选择均未改变后，才会保留该偏好。每个节点的标识、完整出站配置、探测来源和实际生效的探测设置
  也都必须保持不变。哪些流量使用该组仍由更新后的规则决定。

优先选择第三个节点的 30 秒和优先使用 B 的 60 秒都从最初确认 B 时起算，多次更新也不会重新计时。
完整重载配置（`SIGHUP`）、更新地理数据或切换配置会使该偏好失效。若在确认备用节点前修改任一组的选择
或替换路由快照，该次重试就无法再确认备用节点。[ADR 0076](../../adr/0076-confirmed-backup-lifetime.md)

若路径上的第一个自动组是 `url-test`，且没有生效的固定成员（未固定，或固定成员已被
HTTP 健康检查判为失效），则检查常规 TCP 节点（含首选备用节点）。若该节点仍在冷却期，
且最近 60 秒的滚动窗口内**至少有两个不同的 UDP/443 会话失败**，新建的应用 TCP 连接和
该组的 `now` 预览就沿用该组为应用 UDP/443 选出的节点。仍存活的固定成员会让 TCP 保持
固定选择。两个代理节点都必须由该组直接列出。备选节点须允许应用 UDP 流量、通过 HTTP 健康检查
且不在冷却期，其传输方式还须符合套接字策略。若 `url-test` 组或路径上的任一外层 `select` 组
禁用了 UDP，TCP 沿用常规选择。
[ADR 0066](../../adr/0066-quic-transfer-health.md)

每个自动组（包括嵌套的自动组）都按自己的健康观测和 `max-failed-times` 阈值判断。

该判断不适用于 TCP/53、内部 DNS、健康探测、订阅和地理数据下载或隔离执行。它不会改用
`DIRECT` 或 `REJECT`，不会猜测域名、改变命中的规则、改写固定成员，也不会新建或延长 TCP 偏好。
不同规则、后续探测或嵌套组仍可能产生不同出口。各流实际路径见 `/connections` 的 `chains`。
UDP/443 观察不新增配置项（可选的 [`adaptive_quic`](../../config.md#adaptive-quic-fallback) 回退单独配置）。自动选择不保证网站验证、风控或验证码的结果。[ADR 0069](../../adr/0069-automatic-recovery.md)

# 规则提供者

**原生 TOML 和 mihomo YAML 的域名匹配行为均有变化。** 在 `domain` 规则提供者中，
`example.com` 现在只精确匹配该域名。若要继续匹配该域名及其所有子域，请改用
`+.example.com`。`.example.com` 只匹配子域。`*` 恰好匹配一个完整标签，也可放在中间，
如 `api.*.example.com`。`api*` 这类不完整的通配标签和空标签会导致校验失败。每个模式
最多 253 字节，最多含 8 个通配标签。每个提供者最多接受 131,072 个不同的通配模式，
超出内存或匹配开销上限的规则集会在加载时被拒绝。

在 mihomo YAML 中，`SUB-RULE,(DST-PORT,443),web` 仅对目标端口为 443 的流量按顺序检查
`sub-rules.web` 的条目。提供者更新后，其中的 `RULE-SET` 仍保留原条件、目标、位置和
`no-resolve` 设置。若没有条目匹配，则继续检查 `SUB-RULE` 后面的规则。将 `RULE-SET` 用作
入口条件或放在 `AND`、`OR`、`NOT` 条件中会报 `[rule-set-condition]`。子规则不能嵌套。

`RULE-SET,provider,target` 的可选第四个字段只接受 `no-resolve`。在原生 TOML 的
`type = "rule-set"` 规则中设置 `no_resolve = true`（别名 `no-resolve`）。用 TOML 规则覆盖
通过 `include` 引入的 YAML 规则时也可使用该设置，提供者刷新后仍然有效。

顶层 `domain` 和 `ipcidr` 引用各编译成一条 `RuleSet`，均不会主动查询 DNS。
对映射为 IPv6 的 IPv4 目标，`ipcidr` 先匹配
原地址，再匹配其 IPv4 形式。独立的 `IP-CIDR` 规则仍只匹配原地址。

`classical` 逐条原地展开，条目不含目标，也不能使用 `MATCH`。在引用处添加 `no-resolve` 后，
目标 CIDR、`GEOIP` 和 `IP-ASN` 条目只使用已有 IP。若该提供者包含 `AND`、`OR` 或 `NOT`，
使用此选项会导致校验失败并报 `[rule-set-no-resolve]`。

三种行为均支持 `yaml`（默认）和 `text`。文件和 HTTP 提供者还可为 `domain` 或 `ipcidr`
指定 `mrs`。MRS v1 文件必须是单个 Zstandard 帧，解压后最多 32 MiB，声明的条目数为
1 至 500,000，行为须与配置一致。
文件上限为 8 MiB。刷新失败时保留原规则。[English](../../config.md#rule-providers)

# 提供者缓存路径

[English](../../config.md#5-mihomo-yaml-frontend)

mihomo YAML 的 HTTP 提供者须配置有效 URL。省略 `path` 或设为 `""` 时，规则和代理提供者
分别默认使用 `rules/<digest>` 和 `proxies/<digest>`。文件名为配置中原始 URL 字节（含查询串，
不做规范化）的 MD5 小写十六进制值，无扩展名。仅含空白字符的路径会导致校验失败。文件提供者
和原生 TOML 仍须显式指定路径。发布缓存前会检查自动生成和显式指定的 HTTP 缓存路径，防止
覆盖主配置或引用的配置文件，包括通过符号链接指向同一文件的情况。

文件提供者与 Geo 数据库属于输入：相对路径以 `-d` 指定的数据目录（未指定时为配置文件所在目录）为基准解析。`type = "http"` 的 `path` 是缓存路径。Linux 上打包服务使用 `--directory /etc/xudao`，该目录在 `ProtectSystem=strict` 下为只读，因此相对的 HTTP 缓存路径会解析到 `/var/lib/xudao` 下并保留子目录（例如 `./rules/ads.yaml` 变为 `/var/lib/xudao/rules/ads.yaml`）。显式绝对缓存路径按原样使用，自定义数据目录保持 mihomo 的解析行为。会越出 `/var/lib/xudao` 的相对缓存路径（如 `../etc/...`）会以 `provider-cache-path` 拒绝。

代理提供者遵循同一规则：`type = "file"` 是相对数据目录解析的输入，`type = "http"` 在使用 `-d /etc/xudao` 时缓存到 `/var/lib/xudao` 下。

Linux 上的 mihomo YAML 可配置 GeoIP 和 GeoSite 的托管来源。打包服务将托管缓存保存在
`/var/lib/xudao/.xudao-geo/`。**开启 `dns.strict` 后**，`run`、`check` 和 SIGHUP 都要求事先备好
所需托管数据库的本地文件或来源 URL 匹配的缓存，包括仅 DNS 使用的 GeoSite。缺失时加载失败
（`[dns-strict-geo]`），不会尝试下载或推迟到启动后再试。严格模式下，运行时 `DIRECT` 下载
通过当前引擎解析源站及重定向目标域名，不回退到系统 DNS。

Linux 定时更新默认直连。若要按当前模式选路，可在 YAML 顶层设置 xudao 扩展
`geo-update-follow-mode: true`，或在引用该 YAML 的 TOML 文件中为 `[general]` 设置
`geo_update_follow_mode = true`。TOML 显式设置的 `false` 可覆盖 YAML 的 `true`。
重定向沿用已选出站。遇到 `REJECT`、无匹配路由或代理失败时不会改用直连。此开关不影响
冷启动下载、`check`、SIGHUP 或待获取数据库的重试。

**未开启严格 DNS 时**，冷启动、在线 `check` 和 SIGHUP 可直连下载缺失的数据库，直连下载使用系统 DNS。
冷启动时，每个缺失数据库的直连尝试最多 5 秒，超时、连接失败或服务器返回错误状态时，xudao 会先启动，
记录 `[geo-download-deferred]` 告警，再立即按当前模式选择出站重试，重定向时沿用该出站。
经代理出站时由代理解析源站域名。SIGHUP 和定时更新的 TCP 套接字沿用[当前出站接口策略](#linux-出站接口)，
按需绑定接口并设置绕过标记。冷启动和在线 `check` 引导时不使用全局接口设置。
[自动获取和定时更新](geosite.md#linux-自动获取) · [ADR 0056](../../adr/0056-deferred-managed-geo.md)

Linux CLI 可通过 `profile.store-selected` 保存显式选择的组成员（不保存自动选择结果），通过 `profile.store-fake-ip` 保存 Fake-IP 映射。这两个开关默认关闭。[CLI 配置状态持久化](cli-profile.md)

## Linux 透明 UDP 队列

TUN 和透明套接字使用相同的上限，启动时回退到 TUN 也一样。中继最多容纳 8,192 条流，
每条流的两个方向各有 256 个队列槽位，共用的写入队列有 1,024 个槽位。
本机和转发的 IPv4/IPv6 流量以及被劫持的 DNS 流量共用两份固定预算。预算跨重载保留，单条流没有保底配额。

- **入站（32 MiB）** 在复制前按 `max(64, payload.len())` 字节预留空间。
  嗅探器或中继首次取出数据报时释放预留空间。
- **应答（16 MiB）** 按 `max(64, payload.capacity())` 字节计量，包含缓冲区的空余容量。
  等待单流队列槽位和转交写入队列期间沿用同一份预留，写入任务取出应答时释放。

新流复用相同的客户端和目标地址及端口时，只有成功接纳新流后，写入任务才会丢弃仍在队列中的旧流应答。
若新流被拒绝，旧流的待发送应答会保留。

流表满时拒绝新流。字节预算不足、单流入站队列或写入队列满时，只丢弃当前数据报。
丢弃排队的数据报会释放对应的预留空间。合计 48 MiB 的上限仅适用于队列预留空间，进程 RSS 可能更高。
预算不包括通道和分配器开销、流状态、任务、套接字、内核缓冲区、协议状态、临时缓冲区、
尚未申请配额的应答，以及已出队的数据报（如用于嗅探的首包）。SOCKS5 入站和 Android 队列单独管理。
[计数器](#仪表盘连接和内存快照) · [ADR 0054](../../adr/0054-linux-udp-memory.md) · [English](../../config.md#linux-transparent-udp-queues)

## Linux 混合 TUN 与 DNS 劫持

[English](../../config.md#55-tun-datapath-mapping-linux)

```yaml
tun:
  enable: true
  stack: mips
  auto-route: true
  auto-redirect: true
  auto-detect-interface: true
  dns-hijack: [any:53, tcp://any:53]
```

`tun.enable: true` 启动 Linux 透明捕获。TCP 使用内核协议栈和 nftables。UDP 默认
通过表 `2024` 将标记为 `0x2` 的报文送入 TUN，也可选用 [UDP 套接字](#udp-套接字数据面)。
两种方式共用用户态中继、fake-IP 映射和路由规则，应答都保留原始目标地址和端口。
`device`（默认 `xudao0`）和 `mtu`（默认 1500）只在创建 TUN 时生效，包括启动回退。
同名接口会导致 TUN 创建失败。`stack: mips` 可以载入，xudao 会提示忽略协议栈选择。
两种路径都会安装所需的 nftables 规则和策略路由。`strict-route` 不会强制执行。

`auto-detect-interface: true`（TOML 在 `[tun]` 下设置 `auto_detect_interface = true`）
监测 xudao 所在 Linux 网络命名空间的路由和链路。
未[指定出站接口](#linux-出站接口)时，自动检测会为使用默认路由的新代理和 DNS 套接字绑定接口。
IPv4 优先选择主路由表中度量值最低的默认路由。
如果该接口也有 IPv6 默认路由，IPv6 复用该接口，否则选择 IPv6 主路由表中度量值最低的默认出口。
自动检测将直连局域网、回环、链路本地地址及更具体的路由交给内核。未指定接口且未开启自动检测时，
由 Linux 选择出站接口。仅实际用于捕获的 TUN 会被排除，套接字模式仍可使用与 `device` 同名的接口作为出口。

绑定保留用于绕过捕获的 `0x4` 标记。监测器刷新后，新建套接字使用更新后的接口，已有连接保持原接口。
如果目标需要默认路由，而其地址族没有可用的默认出口，则连接失败。例如，主路由表只有无法确定单一接口的
等价多路径默认路由时，可以设置全局出站接口或更具体的内核路由。此选项适用于代理拨号器和 DNS 解析器创建的套接字。
Hysteria2 的 QUIC 套接字也由拨号器创建，采用同一出站标记和接口选择，或在 Android 上由 VPN 服务保护。
同一 QUIC 连接跳端口时复用套接字，重连时按当前出站策略创建新套接字。
Hysteria2 的 UDP 发送按完整数据报或分片等待 QUIC 发送队列容量，上传等待期间仍会继续转发应答，10 秒 UDP 发送时限覆盖整个发送过程。
[Linux 混合数据路径](../../adr/0002-hybrid-linux-datapath.md#outbound-interface-selection)

启用 `dns.enable` 后，Linux 透明入站或 `tun.enable` 会重定向本机 IPv4 和 IPv6 的 TCP/53
及 UDP/53 查询。两种地址族都遵循[严格 DNS](#严格-dns) 设置，但 `dns.strict` 本身不会开启捕获。
本机重定向与转发选择器无关。没有透明捕获时，DNS 只绑定配置的地址。

本机使用建议保留 `dns.listen = "127.0.0.1:1053"`。透明捕获会保留原绑定，并在同一端口上为
`127.0.0.1` 和 `::1` 补齐缺少的 TCP 和 UDP 套接字，不会新建通配监听。显式配置的通配地址或
局域网地址仍对外监听。透明捕获时，端口 `0` 表示由内核分配一个共用的临时端口。

请在**两个回环地址上同时预留 TCP 和 UDP 端口**。即使 `dns.listen` 只写了 IPv4，其他服务占用
`[::1]:1053` 也可能导致启动失败。端口冲突或权限不足会中止启动并释放已绑定的套接字，`check`
无法发现这些问题。请释放端口或改用其他端口后重启。若某个地址族不可用（如禁用了 `::1`），
可仅使用另一地址族启动；未覆盖的本机 DNS 会被丢弃，不会发往原解析器。请查看启动日志确认双栈覆盖情况。
使用上述监听地址且双栈可用时，分别运行 `dig @127.0.0.1 -p 1053 example.org A` 和
`dig @::1 -p 1053 example.org A`，再分别加上 `+tcp` 重试。

要劫持**转发的 DNS**，还需启用 `tun.enable` 并在 `[tun]` 下设置
`dns_hijack = ["any:53", "tcp://any:53"]`（YAML 为 `dns-hijack`）。`any:53` 与 `udp://any:53`
都只选择 UDP，`tcp://any:53` 选择 TCP。其他选择器会告警。列表为空（默认）时，转发的 DNS
不交给内置 DNS 服务。修改 `tun` 设置、启停 DNS 或修改 `dns.listen` 后需要重启。

两种 UDP 路径都要求查询所用地址族支持 UDP 捕获，且有可达的同族 DNS 目标。透明 TCP 监听器
可通过带标记的套接字跨地址族中继。启用相应劫持后，UDP 覆盖不足或 TCP TPROXY 查找失败时
会丢弃查询，不会转发给原解析器。丢包不同于解析器返回 `SERVFAIL`。TCP DNS 使用两字节长度前缀，
支持同一连接上的多次查询，等待下一条请求时的空闲超时为 10 秒。

未配置透明入站时，混合模式的 TCP 监听器从 `0.0.0.0:7893` 开始，最多尝试十个连续端口。
IPv6 可用时，监听 `0.0.0.0` 还会在选定端口上绑定仅接收 IPv6 的套接字。
透明 TCP 捕获范围取决于实际绑定的套接字。具体的 IPv4 地址或 IPv4 映射地址仅捕获 IPv4，
具体的原生 IPv6 地址仅捕获 IPv6。通配地址 `[::]` 在 `IPV6_V6ONLY=0` 时覆盖双栈，
设为 `1` 时仅覆盖 IPv6。本机 DNS 重定向和 UDP 捕获各自独立。停止时，xudao 关闭自己持有的
非持久 TUN 描述符，保留后来复用该名称的其他接口。

绕过捕获的标记最先生效。本机 TCP/53 和 UDP/53 重定向仍优先于内置局域网绕过网段和
`route_exclude_address`（YAML 为 `route-exclude-address`）。即使显式排除了某个解析器的地址，
本机发往它的查询仍会被捕获。对于**转发的查询**，两类排除网段均优先于 DNS 捕获。
转发的应答不会被劫持。即使连接跟踪状态为已建立，源端口和目的端口均为 53 的 UDP 查询仍会被捕获，
不能仅凭源端口判断是应答。Android VPN 在启用 DNS 时使用自己的 53 端口捕获路径。
[Mihomo TUN 文档](https://wiki.metacubex.one/config/inbound/tun/) · [Android VPN DNS](../../android-udp.md)

`dns.enable` 启动 TCP 和 UDP 监听器。原生 TOML 默认关闭；mihomo YAML 写出 `dns:` 映射时默认开启。
即使关闭监听，xudao 仍使用配置的上游进行内部解析，默认尝试系统 DNS，失败时回退到公共 DNS。
Linux 下省略 `listen` 会使用 `127.0.0.1:1053` 并告警。除非需要为其他主机提供服务，否则请只监听回环地址。
绑定局域网或通配地址可能暴露递归解析器，请将 TCP 和 UDP 访问都限制在可信客户端内。`dns.strict` 不验证客户端身份。

DNS 监听器分别限制并发 UDP 请求和 TCP 会话。所有监听地址共享解析器和每种传输的额度。
Linux 在监听器启动时将两者的上限分别设为
`min(256, max(1, floor(soft RLIMIT_NOFILE / 16)))`，为拨号和探测预留文件描述符。
例如软限制为 1024 时各有 64 个名额。其他平台各有 256 个名额。UDP 名额用尽时暂停读取，
TCP 名额用尽时关闭超额连接。转发的 TCP DNS 仍须先通过
[透明 TCP 监听器](#linux-tcp-准入)。DNS 和代理监听器连续遇到 `EMFILE` 或 `ENFILE`
时，重试间隔从 100 毫秒逐步增加到 1 秒。

# 严格 DNS

[English](../../config.md#strict-dns)

在 `[dns]` 中设置 `enable = true` 和 `strict = true`（mihomo YAML 为 `dns.enable` 和
`dns.strict`）。`strict` 和 `respect_rules` 是两个独立的布尔开关，默认均为 `false`。
叠加 TOML 配置后，若严格模式开启而 DNS 未启用，校验将报错 `[dns-strict-disabled]`。
`xudao check --strict` 只把加载警告视为错误，不会开启 DNS 防泄漏，也不测试连通性。

以下完整 TOML 假设另有一个 SOCKS5 代理在 `127.0.0.1:1080` 监听，能通过 TCP/53
访问 `1.1.1.1`。两端都写 IP，无需引导解析。`#edge` 指定 DNS 走代理，最后一条规则
仍让应用流量直连。

```toml
version = 1

[inbounds.mixed]
listen = "127.0.0.1:7890"

[outbounds.edge]
type = "socks5"
server = "127.0.0.1"
port = 1080

[dns]
enable = true
listen = "127.0.0.1:1053"
strict = true
nameservers = ["tcp://1.1.1.1:53#edge"]

[[rules]]
type = "match"
target = "DIRECT"
```

将客户端 DNS 指向 `127.0.0.1:1053`，或运行 `dig @127.0.0.1 -p 1053 example.org A`，
再加 `+tcp` 重试。测试代理故障时请换用未查询过的域名，因为 hosts、Fake-IP 和缓存
可能无需访问上游就能应答。此示例未启用 [Linux 透明捕获](#linux-混合-tun-与-dns-劫持)。

- 严格模式下，客户端查询和目标域名解析只要需要访问上游，就必须走代理。`DIRECT` 和
  VLESS XUDP 目标也不例外。此时不使用 `direct_nameservers`，但不改变业务流量的出站。
- 命中 YAML `nameserver-policy` 后只尝试该组，即使列表为空或全部失败也不转用其他组。
  未命中时依次尝试 `nameservers`（YAML 为 `nameserver`）和 `fallback`。无论哪组，
  都会跳过 `#DIRECT` 和最终选中 `DIRECT` 的规则、别名或代理组。`REJECT` 和未知选择器
  会使本次尝试失败，不会改为直连。未指定选择器的上游（包括 `system`）只有在
  [按端点选路](#dns-上游路由)选中代理时才能使用。
- 即使没有可用代理，配置也可能通过校验。只要开启 `strict` 或 `respect_rules` **任一项**，
  当符合条件的上游全部用尽或解析超时时，UDP 和 TCP 监听器就会对常规单问题查询返回
  `SERVFAIL`。内部解析失败时不会拨号连接目标。
  调试日志可查看 DNS 选路、引导解析路径和错误码（如 `E_DNS_POLICY`）。

未开启这两项时，所有可用上游均因临时故障查询失败或自身请求超时时，
普通监听器会对有效的单问题查询返回 `SERVFAIL`。`NXDOMAIN`、永久错误和畸形查询仍保持原有行为。

**启用严格 DNS 前**，请检查 [HTTP 提供者的引导路径](#提供者订阅恢复)，并为[托管地理数据](geosite.md#linux-自动获取)
备好本地文件或来源匹配的缓存。单独开启 `respect_rules` 不会施加这些下载限制。

**保护范围：** 严格 DNS 不是全局断网开关。它只保护由 xudao 处理的 DNS，不覆盖被排除的转发流量、
应用自带的 DoH/DoT 或未被捕获的其他解析器，也不改变
Android VPN 的捕获方式。明文 DNS 离开代理后仍是明文；如需加密到解析器，请用 DoH、DoT
或 DoQ。直连引导解析可能暴露基础设施域名。

# DNS 上游路由

**升级提示：** 以前会被忽略的 `respect-rules: true` 现在生效。即使关闭 `strict`，已有配置也会
为未指定选择器的上游选路。请检查各解析器（包括系统 DNS 服务器）的路由。单独启用
`respect_rules` 允许 `DIRECT`，只有 `strict` 要求必须走代理。

未指定选择器的上游默认直连。`respect_rules = true`（YAML 为 `respect-rules: true`）按
**DNS 服务器端点** 而非查询的域名为这些上游选路。
`rule` 模式匹配配置中的服务器域名或 IP、端口和
传输协议（UDP/DoQ 用 UDP，TCP/DoT/DoH 用 TCP），不会先解析服务器域名，也不沿用客户端元数据。
`global` 模式使用 `GLOBAL`，`direct` 模式选择 `DIRECT`。例如，要把上例改成按规则选路，
可开启 `respect_rules`，去掉 `#edge` 后缀，并在最后的 `match` 前添加一条将 `1.1.1.1/32`
送往 `edge` 的 `ip-cidr` 规则。缺少该规则时会选中 `DIRECT`，严格 DNS 查询将失败。

最后一个 `#` 后最多指定一个选择器。显式指定出站或嵌套代理组（如 `#edge`）优先于模式和规则。
即使关闭 `respect_rules`，`#RULES` 也会对该服务器按端点选路。规则仍可选中名为 `RULES` 的
代理。`#DIRECT` 仅在非严格模式下允许直连。按规则选路或开启严格模式时，同一次上游请求在
重试其他地址、UDP 应答截断后改用 TCP 重试时，均沿用已选定的最终出站。

用 `&` 分隔 `key=value` 参数。例如 `#edge&h3=true` 选择 `edge`，不会启用 HTTP/3。解析器忽略
这些参数，对 `h3` 和其他不支持的参数分别只告警一次，不回显片段内容。多个选择器或 TLS 选项
`skip-cert-verify`、`insecure`、`allow-insecure`、`no-verify` 会导致校验失败。

`system://` 和 `dhcp://system` 都是 `system` 的别名，其他 `dhcp://` 写法会导致校验失败。
开启 `respect_rules` 或指定 `system#RULES` 后，xudao 会对从 `/etc/resolv.conf` 展开的每个可用服务器，
分别按 IP、端口和 UDP 协议选路。否则，普通 `system` 在允许直连时直连。`system#edge` 为每个展开的
服务器保留 `#edge`。展开时忽略回环地址和监听器自身地址，以免形成解析循环。代理节点解析和
仅限直连的 DNS 引导解析会跳过标有 `#RULES` 的上游。
未指定选择器的 `udp://` 主机名需要开启 `respect_rules`；普通直连 UDP 和所有明文 TCP 上游请使用 IP。
UDP 和 DoQ 需要支持 UDP 的出站。

选中 `rcode://<code>` 时，解析器在本地返回不含应答记录的响应，无需访问上游，严格模式下也一样。
可用名称为 `success`（`noerror`）、`format_error`（`formerr`）、`server_failure`（`servfail`）、
`name_error`（`nxdomain`）、`not_implemented`（`notimp`）和 `refused`。`default-nameserver` 和
`proxy-server-nameserver` 需要解析出真实地址，因此拒绝固定响应。

## DNS 引导解析

使用 IP 或 [hosts 映射](../../config.md#dns-hosts)可避免直连引导解析。否则，请为基础设施
域名显式配置可直连的解析器。以下键均为字符串列表，默认为 `[]`：

| 原生 `[dns]`               | mihomo `dns`              | 用途                                                 |
| -------------------------- | ------------------------- | ---------------------------------------------------- |
| `proxy_server_nameservers` | `proxy-server-nameserver` | 直连解析代理节点域名，优先于 `default_nameservers`。 |
| `default_nameservers`      | `default-nameserver`      | 在本地引导解析 DNS 服务器域名，也可用于代理节点。    |
| `direct_nameservers`       | `direct-nameserver`       | 仅非严格模式用于解析 `DIRECT` 目标，不用于引导解析。 |
| `fake_ip_filter`           | `fake-ip-filter`          | 在 Fake-IP 模式下决定哪些域名使用合成应答。          |

本地引导解析 DNS 服务器域名时，按顺序尝试 `default_nameservers`，严格模式下还会接着尝试
`proxy_server_nameservers`。两种模式均可使用以 IP 地址指定的直连 UDP、TCP 或 DoT 上游，
包括显式标注 `#DIRECT` 的上游。DoT 证书必须与该 IP 地址匹配。显式指定 `system` 时，系统
解析器列表只展开一次。引导解析会跳过经代理的上游和用域名指定的 DoT 上游。

代理 DoQ 和通过 VLESS XUDP 传输的 DNS 需要数字地址，因此会先解析 DNS 服务器域名，
再建立传输通道。接受域名的代理也可在远端解析。TTL 为零的引导解析结果仅供本次查询使用，不写入缓存。

代理节点解析还会在独立缓存中保留已验证的正向 A 和 AAAA 应答。应答按 TTL 过期，
最长 60 秒。缓存最多 256 项。只有不超过 16 个地址的应答才缓存，超出时仍照常返回完整结果。
错误、零 TTL 和未经验证的应答不会缓存，普通 DNS 缓存刷新会清空该缓存。该缓存不用于
普通目标、客户端查询和 DNS 服务器引导解析。

多个连接同时解析同一代理节点时，可共用第一组 DNS 服务器的首个 A 查询结果。
自首次查询登记起最多等待 250 毫秒，超时或没有可缓存的有效应答时各自继续查询。

严格模式不会用常规上游解析代理节点，也不会用基础设施列表解析客户端查询或目标域名，
更不会隐式添加公共 DNS。缺少必要的引导解析路径时，查询失败。非严格模式下，代理节点解析
可回退到常规列表的直连上游；`nameservers` 为空时使用 `default_nameservers`，若也为空则使用
`1.1.1.1` 和 `8.8.8.8`。非严格模式下，仅当 `default_nameservers` 未设置或为空时，本地引导
解析 DNS 服务器域名才会默认使用这两个公共解析器。若非空列表中没有可用上游或所有尝试
都失败，引导解析就会失败。

原生 TOML 还接受表中各键、`respect_rules` 和 `fake_ip_filter_mode` 的连字符写法，前三个
服务器列表也接受单数形式。常规列表必须写 **`nameservers`**，不能写 `nameserver`。
独立 TOML 的 `[dns]` 中出现未知键也会告警。叠加配置中显式的 `false` 和 `[]` 分别覆盖继承的
开关和列表。

## DNS 策略与 Fake-IP

YAML `nameserver-policy` 按查询域名从上到下匹配，首个命中生效。只有非严格模式才会在
命中组失败后依次尝试常规和备用列表。非严格模式下，`DIRECT` 目标优先使用已配置的
`direct-nameserver`，可用 YAML `direct-nameserver-follow-policy` 让匹配的策略排在它之前。
YAML `dns.ipv6` 控制解析代理节点和直连目标时是否查询 AAAA，不控制 IPv6 报文捕获或
客户端显式发起的 AAAA 查询。

YAML `nameserver-policy` 按顺序展开用逗号分隔的键。例如 `geosite:cn,private` 中的两个代码
都沿用 `geosite:` 前缀。`rule-set:` 前缀同样适用于列表中的每个名称。
展开后同一模式对应不同服务器列表时，保留首个列表并告警。空模式会导致校验失败。
每个键最多展开 256 个模式，总计最多 4096 个。复制的服务器配置最多 65,536 项、共 64 MiB。

YAML 的 `nameserver-policy` 和 `fake-ip-filter` 以及原生 TOML 的 `fake_ip_filter` 均可使用
`rule-set:names` 或 `rule-set:first,second`。`nameserver-policy` 仅支持在 YAML 中配置，包括通过 TOML `include`
引用的 YAML。原生 TOML 没有 `nameserver_policy` 表。提供者名称区分大小写。两项合计最多引用
256 个不同的[规则提供者](#规则提供者)，引用次数最多 4096 次，引用的名称合计最多 256 KiB。
过滤列表中重复引用的规则集仍计入限额，但只匹配一次。

DNS 复用已编译的 `domain` 规则集，包括 MRS 和内联数据。`classical` 可提供 `DOMAIN`、
`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD` 和 `DOMAIN-WILDCARD`。在 `DOMAIN-WILDCARD` 中，
`*` 匹配零个或多个字节，可跨越点号，`?` 匹配一个字节。例如 `*.example` 在此处可匹配
`a.b.example`。在 `domain` 规则集或直接写入 `fake-ip-filter` 的模式中，该星号只匹配一个标签。
每个用于 DNS 的 `classical` 规则集最多包含 256 个关键字和 256 个通配模式，每类各限 64 KiB。

DNS 会跳过非域名条目并告警。规则集缺失、暂不可用、类型为 `ipcidr`、为空或没有可用域名时，校验失败。
含 `DOMAIN-REGEX`、`GEOSITE`、嵌套 `RULE-SET` 或逻辑条件的规则集也会被拒绝。

仅供 DNS 使用的文件和 HTTP 提供者也沿用[常规刷新设置](../../config.md#provider-refresh)。
更新时同时发布 DNS 和路由规则，校验失败则保留原快照。启动时若没有缓存，且通过代理或在
严格 DNS 模式下下载所需的域名解析依赖尚未加载的规则集，下载可能在发出 DNS 或 HTTP 请求前
就失败，不会回退到系统 DNS。请预先准备可信缓存或使用本地提供者。直接指定 IP 可避免该查询。

`fake_ip_filter_mode`（YAML 为 `fake-ip-filter-mode`）默认是 `blacklist`：匹配
`fake_ip_filter`（如 `+.lan`）的域名走真实解析；`whitelist` 则只给匹配的域名分配虚拟 IP。
`fake-ip-filter` 中每个独占一个标签的 `*` 恰好匹配一个非空标签。单独的 `*` 匹配 `printer` 或
`PRINTER.`。`*.example` 匹配 `a.example`，不匹配 `example` 或 `a.b.example`。`time.*.com`
中的通配符也遵循相同规则。若要匹配域名本身及其所有子域，请用 `+.example`。
真实解析仍遵循严格 DNS。对于符合合成条件的域名，AAAA、HTTPS 和 SVCB 查询返回空 NOERROR 应答，
客户端无法利用这些记录中的真实地址提示绕过合成映射，也不会从这些应答获得基于记录的
ECH 或 ALPN。其他记录类型照常转发；被过滤的域名仍解析真实地址，redir-host 行为不变。

[English](../../config.md#52-dns-resolver-and-engine-integration)

# DNS 应答缓存

[English](../../config.md#52-dns-resolver-and-engine-integration)

上游应答的事务 ID 必须与请求一致，并逐项返回相同的查询名称、类型和类别。拨号和引导解析只使用
查询名称或其 CNAME 链末端名称对应的 A 或 AAAA 记录，不会把无关记录用作目标地址。

在 mihomo YAML 中用 `dns.cache-max-size`（别名 `cache-size`）设置 DNS 应答缓存容量，
在原生 TOML 中用 `dns.cache_max_size`（别名 `cache_size`、`cache-max-size`、`cache-size`）。
只用一种写法，取值为 0 至 65,536 的整数。省略或设为 `0` 时，mihomo YAML 默认 4096 项，
独立 TOML 默认 8192 项。TOML 叠加配置中，`0` 将容量重置为 8192，省略则沿用已有 YAML
DNS 段的容量。独立的代理节点缓存容量取该值与 256 中的较小值。

应答缓存以规范化后的 qname、qtype、qclass 和上游列表标识为键。条目按应答和授权记录中的最小 TTL 过期。命中缓存时，应答、授权和附加记录中的每个 TTL 都会降到其自身剩余有效期与条目剩余有效期中的较小值且不会提高。零 TTL 保持为零，OPT 及其他伪记录字段保持原值。Fake-IP 合成应答不进入缓存。

`cache-algorithm` 选择淘汰策略：`lru`（默认，最近最少使用）或 `arc`（自适应替换缓存）。两种策略都有固定上限，过期与淘汰互不影响。未知取值会使配置校验失败。原生 TOML 使用 `cache_algorithm`（别名 `cache-algorithm`），Mihomo YAML 使用 `cache-algorithm`。

# 域名嗅探

嗅探纯 IP 目标须开启 `sniffer.enable`（默认 `false`）和 `parse-pure-ip`，并匹配协议端口。
若原始 mihomo YAML 已开启嗅探，声明了 HTTP、TLS 或 QUIC 且未声明 DNS，则 `parse-pure-ip`
和 `override-destination` 默认均为 `true`。显式设置优先。原生 TOML 以及由 TOML 叠加配置新增
或首次启用的嗅探器，这两个选项默认均为 `false`。

只要启用的嗅探器声明了 DNS（包括通过叠加配置添加），整个嗅探配置就不再默认开启这两个选项。
此时 YAML 省略 `parse-pure-ip` 会告警。要嗅探 DNS 问题，须显式将其设为 `true`。

`sniff.<protocol>.ports` 接受单个端口和闭区间，如 `8080-8880`。在 mihomo YAML 中，已声明的
协议省略端口时，HTTP 默认使用 80，TLS 和 QUIC 默认使用 443。`ports: []` 禁用该协议。
原生 TOML 不添加默认端口，叠加配置省略端口时沿用已有列表。

YAML 的 `sniff` 为空或缺失时，可使用已弃用的 `sniffing` 协议列表。非空的 `port-whitelist`
为这些协议指定共用端口，否则使用各协议的默认端口。非空的 `sniff` 优先。原生 TOML 忽略这两个旧键。

`skip-src-address` 和 `skip-dst-address` 接受 IPv4、IPv6 地址或 CIDR。源地址或原始目标地址
命中时，嗅探器在读取载荷前跳过检查，包括 DNS 问题和后续 QUIC 主机切换。IPv4 规则也匹配
映射为 IPv6 的 IPv4 地址。无效条目、`geoip:`、`rule-set:` 及未知的 `skip-` 或 `skip_` 选项
会导致校验失败。`skip-domain` 则在解析后丢弃匹配的嗅探结果。

HTTP 和 TLS 可通过 `override-destination: true` 改用嗅探域名拨号。显式设置的
`sniff.<protocol>.override-destination`（`true` 或 `false`）优先于全局设置。
QUIC 保留原始 IP，单独为 QUIC 开启该选项会告警。可选的 [DNS 问题嗅探](../../sniff-dns.md)
默认端口列表为空，始终保留解析器的 IP 和端口。[English](../../config.md#53-domain-sniffing-and-plain-http-forwarding)

# 出站 TCP 拨号

[English](../../config.md#59-outbound-tcp-dialing)

`tcp-concurrent`、`keep-alive-idle`、`keep-alive-interval` 和 `unified-delay`
作用于出站套接字拨号器，遵循 mihomo 语义，并保留每条连接的路由标记、套接字保护和解析器角色。

- `tcp-concurrent: true` 只解析一次目标，并发尝试所有地址，保留最先成功的连接并取消其余尝试。
  `false`（默认）并发尝试 IPv4 与 IPv6 两组地址，在每组内按顺序拨号并保留最先成功者。
  只有单个地址时直接拨号。
- 整个主机名拨号共用一个连接预算，因此不可达地址不会按解析地址数量放大超时。`tcp-concurrent: false` 时，代理服务器和普通 `DIRECT` 拨号在同一地址族内给每个非末位 IP 一到两秒（不超过剩余时间），最后一个 IP 使用原始 10 秒预算的剩余部分，避免靠前的地址停滞导致后续地址得不到尝试。地址会在拨号前按解析顺序去重。不会建立额外的并发套接字。预算已耗尽的尝试在创建套接字前跳过，并仍按超时归类。Provider 下载的 `DIRECT` 地址族拨号保持现有策略。靠后的健康地址现在能更快连上。普通顺序 `DIRECT` 拨号仅在首个非末位地址耗尽自身时间片、其余地址均被主动拒绝、所有候选同属一个地址族，且原始 10 秒预算的剩余时间仍大于该时间片时，才对它做一次最终尝试。该尝试仍在原始预算内，复用相同套接字策略，且不重放任何应用字节。单个地址、双地址族或并发竞速、`DIRECT` 地址族下载、代理服务器、解析和套接字策略失败、操作系统超时以及其他错误都不会触发该尝试。若后续地址未及时拒绝或剩余时间不足，较慢的首个地址仍可能失败。
- `keep-alive-idle` 和 `keep-alive-interval` 单位为秒。设置任一值即启用 `SO_KEEPALIVE`，
  并写入对应的 `TCP_KEEPIDLE` 或 `TCP_KEEPINTVL`。两者都省略时以操作系统默认值启用 keep-alive，
  值为 `0` 时该参数保持操作系统默认值。Android 上无论配置如何都禁用 keep-alive，与 mihomo 一致。
- `unified-delay: false`（默认）从建立出站连接之前开始计时，到收到第一个响应为止，
  包含连接与协议握手。`unified-delay: true` 先预热连接，再在同一连接上发送第二次 `HEAD`
  请求并只计时该请求，排除连接建立时间。若 HTTP 健康检查地址上的第二次请求失败，
  则返回第一次响应及其完整耗时。

顺序拨号的预算共享遵循 [ADR 0065](../../adr/0065-automatic-proxy-stability.md)，该 ADR 只描述代理服务器的回退。普通 `DIRECT` 目标沿用这一做法。

这些选项从 mihomo 前端读取，原生 TOML 尚未暴露它们。

# Linux 配置重载

收到 SIGHUP 后，守护进程校验并原子发布新配置。新流使用新快照，已有 TCP 连接和 UDP 流保留原快照。
可重载[出站接口](#linux-出站接口)。保持 DNS 监听不变时，`strict`、`respect_rules`、上游、策略、引导解析和
Fake-IP 过滤设置适用于后续查询，包括已有 TCP 连接上的新查询。进行中的查询在切换备用上游或由 UDP
改用 TCP 重试时，仍使用原解析器及其路由。
启停 DNS、修改监听地址或端口、代理入站访问策略或 UDP 开关、`max_tcp_connections`、`tun`（包括 `dns_hijack` 和排除网段）、
eBPF 设置或派生的出站标记都需要重启。重载失败时继续使用原配置和原分配器。[完整重启条件](cli.md#重载)

重载前后都启用 fake-IP 且 IPv4 网络地址和前缀长度相同时，新解析器会接收符合条件的双向映射、
分配游标和仍在保留期内的地址。新解析器会重新检查过滤规则、`hosts` 和容量限制。
重载可以缩短映射的有效期，但不会延长它。即使缩短了 TTL，舍弃的映射也要等已发出的 A 记录
全部过期后才能复用地址。引擎先发布反向映射，再切换 DNS 监听器使用的解析器。
更换地址池或切换 fake-IP 开关时不移交状态。
`profile.store_fake_ip`（YAML 为 `profile.store-fake-ip`）只控制磁盘持久化。
即使未使用 profile 存储，也会在内存中移交状态。单独更新提供者和定时更新 geo 数据时沿用当前分配器。
[ADR 0052](../../adr/0052-fake-ip-reload.md) · [English](../../config.md#57-in-process-reload)

# 控制接口与代理端口的访问控制

**控制接口。** mihomo YAML 中省略 `external-controller` 或将其留空会关闭控制接口。
`localhost:9090` 直接绑定 `127.0.0.1:9090`，无需 DNS 查询。控制器端口设为 `0` 会导致校验失败。

控制器监听 `127.0.0.0/8` 和 `[::1]` 以外的地址时，若 `secret` 缺失、
为空字符串或仅含空白字符，原生 TOML 和 mihomo YAML 都会触发配置警告 `[api-secret-blank]`。
这些地址包括 `0.0.0.0`、`[::]`，也包括 YAML 简写 `external-controller: ':9090'`，
它会展开为 `0.0.0.0:9090`。

警告不会改变监听地址或密钥。密钥缺失或为空字符串时，控制接口不启用认证，任何能访问该接口的人
都可以更改路由。非空密钥按原始字节用于认证，即使只含空白字符也会完整保留。

仅在本机使用仪表盘时，可在 YAML 中设置 `external-controller: 127.0.0.1:9090`，或在 TOML 的
`[api]` 下设置 `listen = "127.0.0.1:9090"`。如需远程访问，可在 YAML 顶层或 TOML 的 `[api]`
下为 `secret` 设置强密钥，并在仪表盘中配置相同的值。该密钥仅保护控制接口。

这条警告不会阻止启动、`check`、`check --offline` 或控制接口配置未变时的重载。
显式使用 `check --strict` 时，包括这条警告在内的任何配置警告都会使检查失败。

**代理端口。** 在 mihomo YAML 中，将 `mixed-port`、`port` 或 `socks-port` 设为 `0` 只会禁用
对应的监听器。守护进程仍要求至少有一个入站。`allow-lan` 为 `false` 或省略时，即使显式指定了
`bind-address`，这三个端口也只会监听 `127.0.0.1`。设置 `allow-lan: true` 后才会使用
`bind-address`，地址省略或为 `'*'` 时监听 `0.0.0.0`。该开关不影响控制接口。原生 TOML 的代理入站
仍使用各自指定的 `listen` 地址。

**自定义监听器。** mihomo YAML 的 `listeners` 最多接受 64 个明文 `http`、`socks` 或 `mixed`
监听器。每项须有 `name`（1 至 128 字节，忽略 ASCII 大小写后唯一）、`type` 和整数 `port`
（1 至 65535）。省略 `listen` 时沿用代理端口的绑定地址。**显式设置时须填写 IP 地址，即使 `allow-lan: false`
也会绑定该地址。** 只有 `socks` 和 `mixed` 接受布尔值 `udp`（默认 `true`）。设为 `false` 后，
即使未启用认证也不会绑定 UDP 套接字或接受 `UDP ASSOCIATE`。重复的监听地址和端口组合、
TLS 选项、单独指定代理或路由的选项及未知字段会导致校验失败并报 `[mihomo-inbound-access]`。

**代理访问控制。** YAML 顶层策略适用于所有非透明代理入站，包括 TOML 叠加配置替换的入站。
控制接口认证和透明捕获保持独立。

- `lan-disallowed-ips` 优先于 `lan-allowed-ips`。省略允许列表时，拒绝列表外的来源均可访问。
  **`lan-allowed-ips: []` 拒绝所有来源。** 映射为 IPv6 的 IPv4 地址按 IPv4 检查。
  `skip-auth-prefixes` 仅对已获准的来源免除认证。每个列表最多接受 1024 个 CIDR。
- `authentication` 为字符串列表，用第一个冒号分隔用户名与密码。自定义监听器默认继承该列表。
  `users` 中的用户名和密码映射会替换整份列表，`users: []` 关闭该监听器的认证。每个列表最多
  256 个用户，用户名不得重复或含冒号。用户名和密码各为 1 至 255 字节，均不得含控制字符。
- HTTP（含 `CONNECT`）使用代理 Basic 认证。SOCKS5 在 `CONNECT` 或 `UDP ASSOCIATE` 前按
  RFC 1929 认证。两者都不加密传输凭据，仅适合可信或受保护的链路。

启用访问策略或设置 `udp: false` 时，非透明监听器总数不得超过 64 个。Android VPN 导入时会
移除桌面监听器和控制接口。若私有配置仍保留受保护的代理监听器，校验失败。

HTTP 和混合入站接受带绝对 URL 的明文 HTTP 请求。内置引擎转发时以路径和查询串为请求目标，
路径为空时使用 `/`。`Host` 根据 URL 生成，采用 ASCII 格式，保留显式端口和 IPv6 方括号。
普通请求使用 `Connection: close`，客户端访问下一个 URL 时会重新连接。自定义 `TrafficHandler`
默认保留绝对 URL。TLS 使用 `CONNECT`。直接请求 `https://` 绝对 URL 会返回 `400 Bad Request`。

若存在访问策略（包括免认证来源）或请求携带代理凭据，xudao 会移除 `Proxy-Authorization`
和逐跳首部，每个连接只转发一个请求。请求体须由单个 `Content-Length` 指定，最多 1 MiB。
此类请求不接受 `Transfer-Encoding` 和 `Expect`。无上述限制时，内置引擎支持超过 1 MiB 的上传、
`Expect: 100-continue`、分块传输和 WebSocket 等协议升级。仅请求升级到 `h2c` 时，
仍按普通 HTTP/1.1 请求转发。

重载校验失败时，原配置继续生效。更改监听地址、控制接口密钥、代理访问策略或监听器 UDP 开关后须重启守护进程。
[English](../../config.md#controller-and-proxy-access) · [ADR 0042](../../adr/0042-controller-and-inbound-access.md)

# 仪表盘代理选择与模式切换

`GET /proxies` 列出 `GLOBAL`，`GET /proxies/GLOBAL` 返回 `global` 模式使用的路由目标。
显式配置的 `GLOBAL` 代理组保留原有成员和选择策略。若 `GLOBAL` 是独立出站，则保留其类型和路由。

若未配置同名目标，xudao 会在运行时创建名为 `GLOBAL` 的 `Selector`。`all` 先按声明顺序列出其他所有代理组，
再按原有顺序列出全部出站，包括 `DIRECT` 和 `REJECT`。`now` 表示当前成员。没有显式选择时，沿用原来的默认路由：
优先使用按名称排序的第一个代理组，没有代理组时使用按名称排序的第一个代理节点，两者都没有时才用 `DIRECT`。
重载会保留仍有效的选择。Linux CLI 启用 [`profile.store-selected`](cli-profile.md#代理组选择)
后也能在重启时恢复这些选择。

仅路由规则可用大写 `GLOBAL` 指向自动生成的选择组。组成员、兜底目标和提供者下载路由仍须引用
显式配置的目标。显式名称仍忽略 ASCII 大小写，默认选择、固定选择和 UDP 限制不变。若节点最终名称
（含提供者前后缀）与 `GLOBAL` 仅大小写不同或完全相同，即使未被引用，过滤或跳过该节点也会报
`[implicit-global-conflict]`。规则直接引用大写 `GLOBAL` 时，提供者热更新不得使其在显式目标和
自动生成的选择组之间切换。

`/group` 和 `/proxies` 中的代理组按 TOML 或 YAML 的声明顺序列出。显式配置的 `GLOBAL` 保持其声明位置，
运行时生成的 `GLOBAL` 排在最后。该顺序只影响展示，不改变默认路由。

在原生 TOML 的代理组中设置 `hidden = true`，或在 mihomo YAML 的代理组中设置 `hidden: true`，
支持该选项的仪表盘即可隐藏该组。这个布尔值默认为 `false`。`GET /group`、`GET /group/{name}`、
`GET /proxies` 和 `GET /proxies/{name}` 返回的代理组对象均包含 `hidden` 字段。运行时生成的
`GLOBAL` 返回 `false`，显式配置的 `GLOBAL` 代理组使用自身的设置。隐藏的代理组仍按原顺序
列在 API 中。该选项不影响代理组之间的嵌套引用、`GLOBAL.all`、成员选择或路由。

代理组和代理的列表与详情也会返回独立于 `hidden` 的 `udp`。出站节点（含代理提供者的成员）
只有在协议支持 UDP 且节点未显式禁用时才返回 `true`。禁用 UDP 的组返回 `false`。其余组沿当前
选择逐层判断，`LoadBalance` 只反映本组的 UDP 开关。该字段不保证特定 UDP 流一定可达。

`GET /group` 列出配置中的代理组和运行时生成的代理组。`GET /group/<name>` 和
`GET /group/<name>/` 按组名精确匹配，只有 `GLOBAL` 别名不区分大小写。
`GET /group/GLOBAL` 返回该组的详情。如果 `GLOBAL` 是独立出站，该接口返回 `404`。
对于嵌套组，`now` 表示选中的成员，`delay` 和 `history` 取自该成员 TCP 路径的最终出站。
没有当前测量值时，`delay` 为 `0`。定时检查失败会记录延迟 `0`，仪表盘发起的探测只记录成功结果。

- `PUT /proxies/{name}` 只更换组成员，不切换路由模式。对 `select`、`url-test` 和 `fallback` 组，
  发送 `all` 中的成员名，例如 `{"name":"auto"}`，成功返回 `200 OK` 和 `{}`。
  对 `url-test` 或 `fallback` 组，`PUT` 还会保存固定的成员偏好，`fixed` 返回该成员，
  自动选择时为空字符串。`now` 预览该组为应用 TCP 选出的成员，健康回退生效时可能与 `fixed` 不同。
  `DELETE /proxies/{name}` 清除偏好、恢复自动选择并返回 `204 No Content`，只有这两种自动组支持该操作，
  `load-balance` 组不能手动固定。`url-test` 组在成员恢复健康后继续使用固定偏好，
  `fallback` 组在固定成员的健康检查达到配置的 `max-failed-times` 阈值后清除偏好。
  固定偏好只影响新流量，已有连接保持原成员；
  对自动组，UDP 仅在固定成员健康、支持 UDP 且不在冷却期时使用该成员，否则按正常的 UDP 回退顺序选择；
  固定成员被 HTTP 健康检查判为失效期间，新流量可按[自动组稳定性](#自动组稳定性)中的重试、已确认备用节点和 UDP 对齐逻辑选路，`url-test` 的固定偏好仍会保留。
  `select` 组按原样使用选定成员。
  当 `GLOBAL` 为代理组时，`PUT /proxies/GLOBAL` 按其配置类型（`Selector`、`url-test` 或 `fallback`）工作。
- `PATCH /configs` 接受 `{"mode":"global"}`、`{"mode":"rule"}` 或 `{"mode":"direct"}`。
  切换成功或重复设置当前模式均返回 `204 No Content`。只有新建的 TCP 连接和 UDP 流使用新路由，
  切换结果不会写回配置文件。

仪表盘写操作（包括 `DELETE`）都会先校验已配置的 Bearer 密钥。`PUT` 和 `PATCH` 的请求体
最大为 8 KiB。每个控制器上，排队和执行中的仪表盘写请求合计最多 8 个。超出限制的请求返回
`429 Too Many Requests`。

`PUT` 和 `PATCH` 的 `Content-Type` 均可为
`application/json` 或 `text/plain`（包括 MetaCubeXD 使用的 `text/plain;charset=UTF-8`），
也可省略。无需移除控制器密钥或放宽 CORS 允许列表。错误响应包含稳定的 `code` 和脱敏的英文 `message`。

模式切换与配置重载、提供者更新的发布串行执行。切出 `rule` 模式前，xudao 先暂停可选的转发 TC
和本机 TCP 快速路径。在 `global` 和 `direct` 模式下，即使发生回滚也不会重新启用这些路径。
切回 `rule` 时，xudao 会在条件允许时按当前规则恢复内核计划。与重载一样，一旦暂停了正在生效的
eBPF 计划，新建的 UDP `DIRECT` 流就会走用户态中继，直到守护进程重启。切回 `rule` 后也一样。

可选的 eBPF 快速路径回退后，即使没有挂载任何程序，也能切换模式。
若目标模式与 `ebpf.require = true` 冲突，或无法安全切换，
PATCH 返回 `409 Conflict`。请求被拒绝时，当前模式和路由保持不变。
[English](../../config.md#dashboard-proxy-selection-and-mode-switching) · [ADR 0045](../../adr/0045-dashboard-switching.md)

# 仪表盘连接和内存快照

`GET /connections` 返回受跟踪连接的快照，包含 `downloadTotal`、`uploadTotal`、`memory`、
`udpQuality` 和 `connections`。连接条目包含字符串 ID、连接元数据、字节计数、开始时间、出站路径和路由规则。
源端口和目标端口以字符串表示。`metadata.type` 按流使用 mihomo 的类型名称。HTTP 转发为 `HTTP`，
HTTP CONNECT 为 `HTTPS`，SOCKS5 的 TCP 和 UDP 均为 `Socks5`。Linux 透明 TCP 恢复的原始目标
与接收套接字的本地端点不同时显示 `Redir`，套接字保留原始目标且端口与监听端口不同时显示 `TProxy`。
Linux 两种透明 UDP 路径以及 Android VPN 的 TCP 和 UDP 均为 `Tun`。未提供入站类型的调用以及无法判定
交付方式的 Linux 透明 TCP 使用 `Unknown`。没有活动连接时，`connections` 为 `[]`。
升级到 WebSocket 后立即发送完整快照，
之后每隔 `interval` 毫秒发送一次，默认 1,000 毫秒，超出 250–60,000 毫秒的请求返回 400。
普通 HTTP DELETE 请求可关闭全部受跟踪连接，或按 ID 关闭单条连接。

所有平台的 `/connections` HTTP 和 WebSocket 快照都包含顶层对象 `udpQuality`。
其五个计数器在引擎整个生命周期内累计[自动组](#udp-自动组选路)的应用 UDP/443 事件，重载后保留。

| 计数器               | 事件                                                 |
| -------------------- | ---------------------------------------------------- |
| `firstReplies`       | 每个会话的首次有效应答，在入队前计数，含非 QUIC 流量 |
| `setupFailures`      | 建连时发生瞬时传输错误或 UDP 协商被拒                |
| `unansweredInitials` | QUIC Initial 重传到期仍无应答，即使会话未关闭也计数  |
| `quicStalls`         | 首次应答后疑似停滞，每个会话最多一次                 |
| `relayFailures`      | 首次应答前后的瞬时收发错误、发送超时或 XUDP 对端报错 |

同一会话可先后记录应答、停滞和中继错误，因此计数之和不代表独立连接数。
这些计数独立于 Linux 的 `udpQueues`，无法证明发生了丢包或 QUIC 内的 HTTP 传输有进展。

所有 `/connections` 快照还包含顶层对象 `quicFallback`。
`enabled` 反映 [`adaptive_quic`](../../config.md#adaptive-quic-fallback)
的取值。`activeCooldowns` 统计当前处于冷却期的键数，`maxRemainingMs` 为最长剩余冷却时间，
无冷却时为 `0`。`quicStalls`、`unansweredInitials` 和 `xudpPeerErrors` 按每个符合条件的失败会话
最先检测到的原因计数，冷却期内也计数。`xudpPeerErrors` 仅统计成功发送 Initial 后、首次应答前
收到的 XUDP 对端显式报错。`suppressedInitials` 按每次被抑制的连接尝试计数，不统计同一次
挂起尝试中的重传 Initial，并且不会延长冷却。这些值属于当前快照，重载后重置。
该对象不包含主机标识。

所有 `/connections` 快照还包含引擎生命周期内的 `hysteria2Udp` 计数器。`fragmentedSends`
在最后一个分片被接受后统计一次多分片发送。`fragmentsReceived` 统计进入重组流程的有效分片，
含重复分片。`reassembled` 统计由多个分片重建的完整消息。`reassemblyDrops` 统计因重组资源
上限、过期、冲突或孤立尾部而被丢弃的不完整消息。它不统计入站会话队列已满的情况。
`queueDrops` 统计因会话队列已满而丢弃的入站数据报。`udpQuality` 保持不变。

Linux 上 `/connections` 的 HTTP 和 WebSocket 快照都包含顶层对象 `tcpAdmission`。`limit` 是
[实际 TCP 上限](#linux-tcp-准入)。`active` 统计已占用的名额，包含尚未出现在 `connections`
中的握手。`accepted`、`rejected` 和 `handshakeTimeouts` 分别累计成功取得名额、因名额
用尽被关闭及入站握手超时的次数。`emfile` 和 `enfile` 分别统计代理监听器因进程和系统文件
上限而无法接收连接的次数。重载会保留这些计数。

Linux 上的 HTTP 和 WebSocket 快照还通过顶层对象 `udpQueues` 报告[透明 UDP 队列](#linux-透明-udp-队列)的统计数据。
即使没有活动流也会返回该对象，访问控制相同。`ingress` 和 `replies` 分别报告字节上限
`limitBytes`、当前预留字节数 `chargedBytes`、预留字节数峰值 `peakBytes` 和因字节预算不足
累计丢弃的数据报数 `byteDrops`。`udpQueues` 下的 `flowDrops`、`ingressSlotDrops` 和
`writerSlotDrops` 分别统计因流表、单流入站队列和共用写入队列已满而丢弃的数据报数，
不计入通道关闭。各字段独立采样，重载会保留峰值和丢包计数。

`chains` 记录连接建立时实际经过的路由路径。第一个元素是最终出站节点，随后按从内到外的顺序列出各代理组。
路由解析会记录代理组的规范名称，`global` 模式经过运行时隐式 `GLOBAL` 选择器时也会包含该名称。
未经过代理组的连接只有一个元素，例如 `["DIRECT"]`。之后的选择或模式变更不会修改已有连接的 `chains`。
例如代理组 `Proxy` 选择 `Auto`，`Auto` 选择出站 `node-a` 时，该字段为
`["node-a","Auto","Proxy"]`。`rule` 和 `rulePayload` 保持原值。
[ADR 0046](../../adr/0046-connection-chains.md)

在 Linux 和 Android 上，`GET /memory` 返回一份 `{"inuse":<常驻字节>,"oslimit":0}` 快照。
升级到 WebSocket 后立即发送第一份样本，之后每秒发送一次。两个端点最多共用同一份进程常驻内存样本
500 毫秒。无法采样时，`/connections` 的 `memory` 为 `0`，HTTP `/memory` 返回错误。

每个控制器的 `/connections` 和 `/memory` 共用 8 个 WebSocket 名额，`/traffic` 和 `/logs`
各有 8 个独立名额。相应名额已满时，升级请求返回 HTTP 429。写入一帧超过 5 秒时断开连接。
普通 HTTP 快照不占用名额。如果设置了控制器密钥，浏览器可在
`/connections`、`/memory`、`/traffic` 和 `/logs` 的 WebSocket 升级请求中发送 URL 编码的
`token`。非空 `token` 优先于 Authorization 请求头。普通 HTTP 请求使用
`Authorization: Bearer <secret>`。控制器未设置密钥时，[浏览器来源检查](control-api.md)覆盖这四个
WebSocket 升级、提供者刷新、断开连接、延迟和健康探测、`/dns/query`、缓存清理及路由变更。
若跨源请求的来源不在 CORS 允许列表中，执行操作前即返回 403。CORS 不能替代认证。
[English](../../config.md#58-control-api-compatibility)

# eBPF 快速路径

[English](../../config.md#41-ebpf-fast-path)

Linux 守护进程默认启用 eBPF。四条路径可独立配置。
使用 `sudo xudao status` 或 `sudo xudao status --json` 可在不读取配置的情况下查看
内核捕获状态。详见[快照的局限和退出码](linux-capture.md#查看-linux-捕获状态)。

| 设置         | 路径                                                      | `require = false` 时的回退方式 |
| ------------ | --------------------------------------------------------- | ------------------------------ |
| `interfaces` | 在列出的 LAN 接口上挂载转发 TC                            | 常规捕获和用户态路由           |
| `local_tcp`  | TCP 套接字选择前的[本机 TCP DIRECT](#本机输出-tcp-direct) | TCP 套接字选择或 REDIRECT      |
| `udp_socket` | 使用 `lo` 上的 TCX 投递到 [UDP 套接字](#udp-套接字数据面) | 尝试让 UDP 改用 TUN            |
| `tcp_socket` | 使用 `lo` 上的 TCX 投递到 [TCP 套接字](#tcp-套接字数据面) | 常规 TCP 重定向                |

[ADR 0010](../../adr/0010-ebpf-fast-path.md) · [ADR 0012](../../adr/0012-ebpf-proxied-redirect.md) · [ADR 0038](../../adr/0038-ebpf-default-linux.md) · [ADR 0039](../../adr/0039-local-output-tcp-direct.md) · [ADR 0048](../../adr/0048-ebpf-udp-socket.md) · [ADR 0049](../../adr/0049-ebpf-tcp-socket.md)

启用 `tcp_socket` 时，未命中 `local_tcp` 的 SYN 继续参与 TCP 套接字选择。
其余需要捕获的 TCP 流量走 REDIRECT。

先构建并校验通用 Linux 对象，再编译守护进程。

```sh
cargo xtask ebpf build
cargo xtask ebpf verify        # 检查外层对象与两个内嵌 ELF
cargo build --locked --release -p xudao
```

构建时嵌入 `XUDAO_EBPF_OBJECT` 指定的对象，默认使用 `target/ebpf/xudao-ebpf.o`。
缺少默认对象时仍可编译，启动时按配置回退。仅含四张映射表的旧 ABI 3 对象仍支持分类。
使用 UDP 或 TCP 套接字前需重新构建对象和守护进程。[构建与校验](../../engineering.md#2-commands)

精简 CLI 构建（`--no-default-features`）不包含 `aya`、加载器和对象。
默认守护进程依赖 `aya`，需要 Rust 1.98+；`ssh` 依赖图需要 Rust 1.89+。对象构建
需要 nightly cargo/rustc、匹配的 `rust-src` 和 `bpf-linker`。

```toml
[ebpf]
enable = true
interfaces = ["lan0", "eth0"]  # LAN 入口示例
local_tcp = false
udp_socket = false
tcp_socket = false
require = false
max_rules = 16384
```

mihomo YAML 前端支持相同的 xudao 扩展设置。

```yaml
ebpf:
  enable: true
  interfaces: [lan0, eth0]
  local_tcp: false
  udp_socket: false
  tcp_socket: false
  require: false
  max_rules: 16384
```

`interfaces` 默认为 `[]`。空列表只跳过 LAN 分类。xudao 不会自动探测 LAN 接口。
接口名由 1–15 个 ASCII 字母、数字、`_`、`-` 或 `.` 组成，不能是 `lo`、`.`、`..`、
配置的 TUN 设备或重复项。`local_tcp`、`udp_socket` 和 `tcp_socket` 默认均为
`false`。设置 `enable = false` 会停用全部四条路径，仍请求启用的设置会产生警告。

默认 `require = false`，各路径可独立回退。启用 eBPF 后，若设置 `require = true`，
必须至少请求一条路径，且**所有请求的路径都必须启动成功**。如果重载会使必需的规则
计划失效，xudao 会拒绝重载。修改任意 `[ebpf]` 设置都需要重启。

#### 转发 TC

DIRECT 使用标记 `0x8`。`PROXY_UDP4` 通过临时标记 `0x10` 请求将符合条件的转发
IPv4 UDP 交给 TUN 中继。`max_rules` 限制每个地址族的计划条目数，默认 16,384，
硬上限 65,536。启用嗅探或 fake-IP DNS 会暂停规则加速。符合条件时可在
[仪表盘切换模式](#仪表盘代理选择与模式切换)。

日志 `eBPF fast path started` 列出已挂载的接口，`eBPF fast path unavailable`
给出失败原因。Linux 上省略 `enable` 时会尝试挂载已配置的接口。若要保持停用，
请显式设置 `enable = false`。

#### 本机输出 TCP DIRECT

转发 TC 与本机输出是两条独立路径。安装期间，本机 hook 在 `inet xudao` output NAT
链中创建私有 `local_tcp_direct` 链和两条 jump，位于现有 mark/DNS/bypass/地址族
门禁之后、TCP 套接字选择和 REDIRECT 之前。
受信任的内嵌对象提供无标记的 `SOCKET_FILTER` 程序，由 `nft_compat` `xt_bpf`
revision 1 以 `XT_BPF_MODE_FD_ELF` 执行；只持有程序 FD，不使用 pin 或任意路径。

`local_tcp` 要求能编译出安全的规则计划，对明确的 IPv4/IPv6 目标无条件执行 DIRECT。
只接纳普通初始 SYN。IPv4 为 IHL 5，无选项和分片。IPv6 为固定
头、下一头部 TCP、无扩展头，且不是 IPv4-mapped 或畸形报文。端口 53、UDP、Punt、
Proxy、条件 TCP、域名、进程/UID、逻辑、translated、unknown、fake-IP、嗅探和首条
规则屏障均回退。它不改变全局 `mode`、fake-IP 或嗅探；IPv6 沿用现有 IPv6 TCP
捕获范围。

该准入不设置 `SO_MARK` 或 skb mark，不添加策略路由，也不改变默认路由。

LAN TC 与本机 TCP 从同一受信任对象加载各自独立的 map/state 实例。名称和 ABI 相同，但内核
对象和 ID 不同；不要把某一个 `bpftool` map id 当作唯一权威。重载时，本机输出先在
自己外层 map 的非活动槽中准备两族新内层 map，旧代仍可使用；随后把本机 publication
word 写零并 drain，之后才切换用户态快照；快照可见后才写入新代并恢复。TC 独立完成
自己的暂存与恢复。若在暂存前就已干净地校验拒绝，原先的活动作用域应保持不变；
若暂存或屏障状态不确定，则写零/drain 并回退到常规捕获。

```toml
[ebpf]
enable = true
local_tcp = true
interfaces = []  # 只请求本机准入
require = true   # 严格约束本机输出
```

随包提供的 `xudao.service` 在每次启动或重启时都会尝试加载 `nft_compat` 和
`xt_bpf`，即使 `ebpf.local_tcp` 关闭也如此。只有 `modprobe` 这一步以特权执行。
加载失败时 xudao 仍会运行，并继续应用 `ebpf.require`。直接运行 xudao 时，可能需要
先执行 `sudo modprobe -a nft_compat xt_bpf`。

`require = false` 时，缺少模块或准入失败仍保留常规捕获。`require = true` 时，
对请求范围按启动或重载失败处理。

服务能力检查：专用 service profile 以 UID/GID 65534 启动守护进程，仅持有
`CAP_BPF`、`CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_NET_BIND_SERVICE`
（`0x8000003400`），启用 `NoNewPrivileges`、无文件 capability，memlock 为 8 MiB。

```sh
sudo python3 tests/netns/local_tcp_direct.py --run --profile service --bin target/release/xudao
```

仅 root 运行不覆盖该边界。具备这些 capability 时，加载或 verifier 拒绝记录有界
`ebpf.load.verifier`（4 KiB 尾部），不是 `ebpf.unavailable.cap`；只有没有 verifier
日志的权限失败才映射到后者。不要增加 capability、提高 memlock 或放宽 systemd 单元。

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
已加载程序推断流量。该准入不作性能声明。

本机特权 fixture 已在本内核通过，使用 `0f514800` 二进制与 fixture `2fb59c9`。
它覆盖了 IPv4/IPv6 字面 DIRECT、不匹配 v4/v6 miss 走 redirect、TCP/53、UDP 与
UDP/53 不进入本准入、跨策略交换重载的既有 TCP 流、后续外部 output filter，以及
清理。它运行在一次性网络命名空间，不是主机部署，也不作性能声明。fixture 不加载
或卸载可选模块；要求 `xt_bpf`/`nft_compat` 已加载，optional 模式在缺失时跳过。

#### UDP 套接字数据面

在已有的 Linux 桌面配置中，保留原有入站、出站和规则，将以下设置合并到对应的 TOML
表后重启。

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

`tun.enable` 是透明捕获开关。启用 eBPF 并请求 `udp_socket` 时，关闭此开关会导致
校验失败（`ebpf-udp-socket-tun`）。TOML 和 mihomo YAML 均接受别名 `udp-socket`。
TOML 中的设置优先于引入的 YAML。

UDP 投递无需 LAN 接口或编译后的规则计划。如需本机 TCP DIRECT，可另设
`local_tcp = true`，仍须有安全的规则计划。
设置 `require = true` 后，所有请求的路径都必须启动成功，包括另行启用的本机 TCP。

**启动前**请确认 Linux 6.18+ 支持 BTF、TCX、`bpf_sk_assign` 和 nftables TPROXY，且
`lo` 已启用。守护进程需要 `CAP_BPF`、`CAP_NET_ADMIN` 和 `CAP_NET_RAW`。用
`nft list ruleset`、`ip rule` 和 `ip -6 rule` 检查所在网络命名空间。以下冲突会阻止
套接字模式启动。

- 捕获的转发 UDP 会经过 `INPUT`。为避免绕过限制性的 `FORWARD` 策略或可能过滤 UDP
  的规则，检测到这些限制时会拒绝启用套接字模式。请确认 `INPUT` 允许预期流量按原始
  目标地址和端口投递。
- nftables 中写入报文标记的规则，或 `OUTPUT`、`PREROUTING` 中可能改写 UDP 目标的
  规则（如 DNAT、REDIRECT）会与套接字投递冲突。
- 用 `ip route show table 2023` 和 `ip -6 route show table 2023` 检查表 `2023`。
  该表必须为空且未被其他规则引用。策略路由规则不能与优先级 `100` 的 `0x1/0x1`
  查表规则、请求标记 `0x21` 或应答标记 `0x4` 冲突，也要检查掩码重叠。

xudao 在启动时、激活前以及运行期间每 10 秒检查这些冲突。两次检查之间的变更仍可能
影响投递。`require = false` 时，套接字设置失败会回滚，记录 `ebpf.udp_socket.fallback`
并尝试让 UDP 改用 TUN。未编译 eBPF 支持的版本会记录 `ebpf.unavailable.unsupported`，
直接尝试启动混合数据面。
两种回退都需要可用的 `/dev/net/tun` 和表 `2024` 路由，否则启动失败。请求 UDP
套接字投递后会禁用 `PROXY_UDP4`，即使回退也一样。

**启动后**查看日志中是否出现 `eBPF UDP socket datapath started`。套接字模式不创建
TUN 或表 `2024` 路由。标记为 `0x21` 的本机 UDP 经表 `2023` 到达 `lo`。TCX 分配
成功后将标记改为 `0x1`。产生 UDP 流量后，检查 `lo` 上的 TCX 程序 `xudao_udp_sock`
和 `xudao udp socket` 计数器。

```sh
sudo bpftool net show dev lo
sudo nft list chain inet xudao prerouting
```

`assigned` 统计 TCX 成功分配的本机报文。`fallback` 统计 TCX 未命中后由
PREROUTING TPROXY 接管的回环报文。`forwarded` 统计由 TPROXY 投递的转发报文。后续
过滤规则仍能丢弃报文。如果 TPROXY 未能选中与守护进程 UID 相同的套接字，报文会被
丢弃。DNS 劫持、排除项、QUIC 策略及 LAN DIRECT 仍生效。入站类型（`IN-TYPE`）
仍为 `Tun`，`IN-NAME` 和 `IN-PORT` 保留透明入站名称和 TCP 监听端口。

原始套接字使用 `SO_MARK = 0x4` 发送应答，保留原始地址和端口，无需绑定低端口。
超过路径 MTU 或发送失败的应答会被丢弃。每个地址族首次发送失败时记录
`ebpf.udp_socket.reply`。重载规则会保留套接字和活动会话。TCX 链接丢失
（`E_UDP_SOCKET_LINK`）或套接字捕获失效（`E_UDP_SOCKET_CAPTURE`）时，守护进程
以非零状态码退出。[实现与生命周期](../../adr/0048-ebpf-udp-socket.md)

#### TCP 套接字数据面

在已有的 Linux 桌面配置中，保留原有入站、出站和规则，将以下设置合并到对应的 TOML
表后重启。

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

`tun.enable` 是透明捕获开关。启用 eBPF 并请求 `tcp_socket` 时，关闭此开关会导致
校验失败（`ebpf-tcp-socket-tun`）。TOML 和 mihomo YAML 均接受别名 `tcp-socket`。
显式写入的 TOML 值（包括 `false`）优先于引入的 YAML。`ebpf.enable` 关闭时该选项
不生效。

TCP 投递无需 LAN 接口或编译后的规则计划，且与 `local_tcp` 和 `udp_socket` 独立。
仅启用 TCP 套接字时仍会创建混合 UDP TUN。同时设置 `udp_socket = true` 可让 UDP
也无需 TUN。设置 `require = true` 后，所有请求的路径都必须启动成功。

处理 DNS、绕过规则、地址族、路由排除项和可选的 `local_tcp` DIRECT 准入后，
`output_nat` 选择符合条件且未标记的本机 SYN。写入并读回全部 12 个保留的 conntrack
标签位后才跳过 REDIRECT。[`TCP_LABELS`](../../../crates/xudao-datapath/src/nft.rs)
的位编号为 `47, 55, 63, 72, 79, 86, 93, 100, 104, 108, 115, 119`。重启前后都要保留
这些位。只有完整签名才能确认连接归属，`ct mark 0x40` 仅用于诊断。标签核验失败、
带 IPv4 选项或 IPv6 扩展头时，仍需捕获的流量走 REDIRECT。

路由型 OUTPUT 链把选中连接原始方向的 skb 标记精确设为 `0x41`。`lo` 上的 TCX
仅对不携带数据且未匹配到套接字的普通 SYN 调用 `bpf_sk_assign`。遇到通配地址
监听器端口冲突、其他未命中或已建立连接的报文时，由 PREROUTING TPROXY 处理。
两条路径均保留原始四元组，`IN-TYPE` 均为 `Redir`。`IN-NAME` 和 `IN-PORT` 保留
透明入站名称和端口。转发 TCP 仍沿用原有的 TPROXY 路径。

**启动前**请确认 Linux 6.18+ 已启用 `lo`，并支持 BTF、TCX、`bpf_skc_lookup_tcp`、
`bpf_sk_assign`、conntrack 标签以及 nftables TPROXY 和 FIB。TCP 套接字投递需要
`CAP_BPF` 和 `CAP_NET_ADMIN`。UDP 套接字应答还需要 `CAP_NET_RAW`。

- 用 `nft list ruleset`、`ip rule` 和 `ip -6 rule` 检查所在网络命名空间。启用旧版
  xtables、其他规则写入 skb 或 conntrack 标记、写入 conntrack 标签、可能改写 TCP
  四元组以及监听器冲突都可能阻止激活。
- 用 `ip route show table 2023` 和 `ip -6 route show table 2023` 检查表 `2023`。
  启动前该表必须为空且未被引用。策略规则不能与优先级 `100` 的 `0x1/0x1`
  查表规则、请求标记 `0x41` 或应答标记 `0x4` 冲突，也要检查掩码重叠。

**启动后**查看日志中是否出现 `eBPF TCP socket datapath started`。产生 TCP 流量后
检查 `lo` 上的 `xudao_tcp_sock` 和 nftables 计数器。

```sh
sudo bpftool net show dev lo
sudo nft list table inet xudao
```

`xudao tcp socket assigned` 统计 TCX 分配的 SYN。`xudao tcp socket fallback`
统计 TPROXY 投递的 SYN。`xudao tcp socket established` 统计 TPROXY 投递的
已建立连接的非 SYN 报文。`xudao tcp socket drop` 统计被拒绝的请求。后续 OUTPUT
和 INPUT 过滤规则仍然生效。

两条 SYN 路径都要求套接字 UID 与守护进程的有效 UID 一致。已知 UID 不符时一律丢弃。
在 `accept()` 前或 `TIME_WAIT` 状态下，`meta skuid` 可能不可用。此时只有 TPROXY
查找成功且连接跟踪状态为 `established` 的非 SYN 报文才能通过。

`require = false` 时，启动尝试失败会先回滚再重试。TCP 可回退到 REDIRECT
（`ebpf.tcp_socket.fallback`）并保留 UDP 套接字，也可保留 TCP 套接字并让 UDP
改用 TUN。`require = true` 时，任一请求的路径失败都会终止启动并回滚自有状态。
重载规则会保留链接、监听器和已有连接。修改 `tcp_socket` 需要重启。

xudao 在启动时、激活前以及运行期间每 10 秒检查防火墙和路由冲突。两次检查之间
仍可能发生变更。无法验证捕获状态时，守护进程以非零状态码退出，情况包括链接丢失
（`E_TCP_SOCKET_LINK`）和监听器失效（`E_TCP_SOCKET_CAPTURE`）。

重启后若未启用 TCP 套接字，已确认的 SYN 可能因保留的 NAT 绑定而跳过 REDIRECT。
OUTPUT 链 `stale_tcp` 以只读方式检查完整标签签名，丢弃原始方向上匹配的 TCP 报文。
仅当内核明确报告不支持该标签检查时，传统捕获路径才会在不安装此保护的情况下重试。
服务停止期间没有捕获保护。
[实现与生命周期](../../adr/0049-ebpf-tcp-socket.md)

[English](../../config.md#tcp-socket-datapath)
