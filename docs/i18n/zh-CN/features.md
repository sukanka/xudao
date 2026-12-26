# 功能与协议支持

[README](../../../README.zh-CN.md) · [English](../../features.md)

## 已实现

- 原生 TOML 配置，以及已记录子集的 mihomo 兼容 YAML 前端，支持
  `-d/--directory` 数据目录解析。
- 混合入站：SOCKS5 `CONNECT` 与 `UDP ASSOCIATE`、HTTP `CONNECT`，以及绝对
  形式 `http://` 请求的普通 HTTP 正向代理。
- Linux 混合和透明代理监听器共用 [TCP 连接上限](config.md#linux-tcp-准入)。
  在 TOML 的 `[general]` 下设置 `max_tcp_connections`，或在 YAML 顶层设置 `max-tcp-connections`。
  DNS 监听器分别限制并发 UDP 请求和 TCP 会话，两者的上限均为
  `min(256, max(1, floor(soft RLIMIT_NOFILE / 16)))`。
- Linux 透明 TCP/UDP 混合数据面（需要 root、nftables 和 iproute2；混合 UDP
  还需要 `/dev/net/tun`）：TCP 对转发流量使用 nftables TPROXY、对本机流量使用
  output REDIRECT，覆盖 IPv4 与 IPv6；UDP 使用 TUN。应答保留原始目标地址。
  见 [Linux 透明模式](linux-capture.md#linux-透明模式)。
- 可选的 [UDP 套接字路径](linux-capture.md#udp-套接字数据面)无需 TUN 即可捕获本机和转发 UDP。
- 可选的 [TCP 套接字投递](linux-capture.md#tcp-套接字数据面)无需编译 CIDR 计划即可投递符合条件的本机 TCP。
- Linux 守护进程构建默认启用实验性的 ABI 3 eBPF 快速路径。转发 TC 只挂载到
  显式列出的 LAN 入口。符合条件的转发 DIRECT 流量由内核直接转发。发往固定代理的
  IPv4 UDP 流量经 nftables 校验后可送入已有的 TUN 中继。本机输出 TCP DIRECT 是
  独立的已实现准入（[ADR 0039](../../adr/0039-local-output-tcp-direct.md)），不由
  `interfaces` 启用。
  见 [eBPF 快速路径](linux-capture.md#ebpf-快速路径linux)。
- DNS 服务支持 UDP/TCP 监听、fake-IP、有序 nameserver-policy、DoH/DoT 和 DoQ 上游、
  直连与 proxy-server 解析列表、`hosts` 映射，并把真实 IP 关联回域名，供透明
  规则使用。UDP、TCP、DoT、DoH 和 DoQ 上游支持代理选择器和按端点选路。
  [严格 DNS](config.md#严格-dns) 要求客户端查询和目标域名解析走代理，基础设施的引导解析除外。
  UDP 应答被截断时，会通过同一出站改用 TCP 重试。`hosts` 支持精确域名、整段标签通配、后缀和最多
  16 跳的域名别名。[DNS hosts 配置](../../config.md#dns-hosts)
- 纯 IP 连接的 TCP 域名嗅探：HTTP/1.x `Host` 和 TLS ClientHello SNI 会参与
  域名规则与连接跟踪。支持 `parse-pure-ip`、`force-dns-mapping`、
  `override-destination`、端口范围和 `skip-domain`；嗅探使用有界 peek，不会
  消耗转发字节。UDP 嗅探可在配置的端口上提取 QUIC v1 和 v2 Initial 包中的 SNI，
  保留首个数据报的内容和原始拨号地址。显式配置 DNS 嗅探端口后，首个明文 UDP 或
  TCP 查询的域名可用于选路，并在活动连接中显示。出站仍连接客户端指定的 DNS
  服务器。[DNS 报文嗅探](../../sniff-dns.md)
- 代理组：select、url-test、fallback、load-balance，支持 HTTP/HTTPS 健康检查、
  `default-selected`、`timeout`、`expected-status`、`max-failed-times`、
  `include-all`、`include-all-proxies`、`include-all-providers`、`exclude-type`、
  延迟启动检查，以及通过 API 切换 select、url-test 和 fallback 组。
- 面向仪表盘和工具的 [Clash 兼容 API](control-api.md)：代理与代理组（包括按名称读取和组延迟
  探测）、provider、规则、`/connections`、`/memory`、`/traffic` 和 `/logs` WebSocket、
  select、url-test 与 fallback 组切换、模式切换、提供者更新、延迟探测、DNS 查询与缓存清理，
  以及浏览器仪表盘的 CORS。
- `GEOIP` 和 `GEOSITE` 路由使用本地 V2Ray 数据库。`GEOIP,LAN` 和
  `GEOIP,PRIVATE` 使用内置地址段。见 [GEO 数据](cli.md#geo-数据)。
- 出站：`DIRECT`、`REJECT`、SOCKS5、HTTP、Shadowsocks（AEAD 与 2022）、
  Trojan、VLESS、VMess AEAD、Hysteria2、TUIC v5（QUIC）和可选的 SSH。使用 Rust 1.89 或更新版本
  并通过 `--features ssh` 构建后，可使用固定主机公钥转发 TCP。
  参见 [SSH 配置](../../config.md#ssh-outbound)。普通 HTTP 出站仅通过 TCP CONNECT
  建立连接，遇到 UDP 流时返回错误。Trojan、普通 VLESS 和 VMess 支持
  TCP、WebSocket 和 gRPC。普通 VLESS 和 VMess 还支持 mihomo 的 HTTP/1.1 伪装（`http`）
  和 HTTP/2（`h2`）传输。Trojan 始终使用 TLS，VLESS 和 VMess 也可使用明文传输。
  VMess 支持 `auto`、`aes-128-gcm` 和 `chacha20-poly1305`。
  两种配置格式都可以通过 `ports` 或 `mport` 启用 Hysteria2 的目标端口跳跃。
  服务端主机名通过配置的 proxy-server 解析器解析。使用同一拨号上下文的并发 TCP
  和 UDP 连接共享一次域名解析与 QUIC 认证。
  Trojan、普通 VLESS TLS、VMess TLS 和未固定证书的 Hysteria2 节点默认校验证书，启用 `skip-cert-verify` 时跳过校验并发出警告。
  配置 SHA-256 证书指纹后，Hysteria2 的 TCP 和 UDP 连接即使启用 `skip-cert-verify` 也必须通过指纹校验。
  [Hysteria2 证书固定](config.md#hysteria2-证书固定)
  TCP 是默认传输。详见[传输配置](../../config.md#stream-transports)和下方 UDP 矩阵。
  VMess AEAD、普通 VLESS 和 Trojan 支持通过 sing-mux 在 TCP 和 WebSocket 传输上复用 TCP 流。
  在原生 TOML 和 Mihomo YAML 中，启用 `smux` 后，省略 `protocol` 或将其设为空字符串时，
  默认使用 `h2mux`。可显式设置为 `smux` 或 `yamux`。三种协议均支持 `padding` 和连接及流数量限制。
  UDP 继续使用各协议的专用传输。[多路复用配置](config.md#出站-tcp-多路复用)
- VLESS TLS 在原始 TCP 或 HTTP/1.1 WebSocket 上支持 Chrome 133、Safari 26.3 和 iOS 14 的
  ClientHello 配置。REALITY Vision 通过已认证的原始 TCP 承载 TCP 流和 XUDP 数据报，支持 Safari 和 iOS 配置。
  [VLESS 配置](config.md#vless-tls-配置与-reality-vision)
- 用户态 UDP 中继核心：`TrafficHandler::handle_udp` 使用有界通道，空闲 60 秒
  回收；引擎支持 UDP 规则与 fake-IP 路由，并提供 UDP 出站会话。SOCKS 入站通过
  `UDP ASSOCIATE` 向本地应用开放该路径，Linux 通过 TUN 或透明 UDP 套接字接入。
  见下方 [UDP 支持矩阵](#udp-支持)。
- 规则：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、
  `SRC-IP-CIDR`、`SRC-IP-CIDR6`、`DST-PORT`、`SRC-PORT`、`IN-PORT`、`IN-NAME`、
  `NETWORK`、`PROCESS-NAME`、`PROCESS-PATH`、`UID`、`MATCH`，以及逻辑
  `AND`/`OR`/`NOT` 组合。`UID`、`PROCESS-NAME` 和 `PROCESS-PATH` 在 Linux 本地流
  获得元数据时可以匹配；转发/容器流没有本地套接字，条件为假，连接继续。
- Linux 本机 TCP 和透明 UDP 流支持进程/UID 归属。通过精确的
  `NETLINK_SOCK_DIAG` 查询获取套接字 UID；仅当已加载规则需要时，才进行有界
  `/proc` 扫描以获取 `PROCESS-NAME`/`PROCESS-PATH`。归属是尽力而为，绝不会因
  归属失败而断开连接；SOCKS UDP 没有可归属的元组。
- 文件型与 HTTP rule provider，带本地缓存、就地编译的 `RULE-SET` 匹配器，两者
  都支持定时和按需更新。
- 代理提供者（`http`/`file`），支持组的 `use`、`filter`、`exclude-filter`、
  `exclude-type`、`override.udp`、`empty-fallback` 和 `default-selected` 展开。
  启用健康检查后，即使没有组
  引用该 provider，也会检查其所有已加载节点。HTTP provider 缓存按配置的
  interval 抓取，文件型 provider 按 interval 轮询文件变化（最小 60 秒）；
  每次定时刷新或控制器 PUT 只更新指定的提供者及其关联的路由和组。HTTP 提供者可指定
  下载所用的出站或代理组。[单个提供者热更新](provider-live-updates.md) · [下载路由](provider-fetch-routing.md)
- 收到 SIGHUP 时进行完整配置重载。新配置先校验，再以不可变
  快照原子发布。新流使用新快照；已建立的 TCP 连接和 UDP 流继续使用启动时的
  快照。需要重启的设置见[重载](cli.md#重载)。
- `GEOIP` 和 `GEOSITE` 按代码编译成紧凑匹配器，支持 `GEOIP` 的 `no-resolve`、
  `GEOSITE` 的 `@attribute` 过滤和逻辑规则嵌套。
- [Compose 应用](android-app.md)和 VPN 库要求 Android 14（API 34）或更高版本。
  `VpnService` 无需 root，也没有额外的内核版本要求。
- Android 的 Rust 转发器通过同一个 TUN 描述符副本处理 IPv4 和 IPv6 的 TCP、UDP 流量，支持取消读写。
  普通流量按原始源地址、目的地址和端口交给嵌入式引擎。启用 DNS 后，TCP/53 和 UDP/53 通过受保护的套接字访问同一个环回监听端口。
  Kotlin 持有原始描述符。[数据包转发器](../../android-forwarder.md) · [套接字保护及限制](../../android-socket-protection.md)
- Rust 嵌入式引擎可使用应用私有目录中的 VPN 配置启动和重载。刷新本地提供器时，引擎始终从原目录读取文件。启用 DNS 后，TCP 和 UDP 共用同一个环回端口。
  [VPN 私有配置](android-private-config.md) · [嵌入式引擎生命周期](../../android-native.md#embedded-core-lifecycle)
- Android 原生 TCP 和 UDP 适配器可以查询来自 VPN 接口地址的本地流量所属的应用 UID。
  每条符合条件的流按原始源地址、源端口、目的地址和目的端口查询一次。无法取得 UID 时继续按常规规则路由。
  [Android 套接字 UID 归属](../../android-owner-uid.md)
- Android 宿主应用可使用 Kotlin `:vpn` 服务库处理 VPN 授权、按应用选路和前台服务生命周期。
  服务通过 JNI 启动 TCP、UDP 和 DNS 转发，支持重载应用私有配置和读取汇总统计。
  发布版 AAR 可随包提供 arm64-v8a、armeabi-v7a 和 x86_64 三种架构的配套 JNI 库及许可声明。[服务与宿主 API](../../android-service.md) · [构建包含原生库的 AAR](../../android-service.md#bundle-the-native-libraries)
- 结构化日志、配置校验，以及 SOCKS5/HTTP 直连路径、HTTP 正向代理、TLS-SNI
  路由、fake-IP DNS 路由、基于解析器的 proxy-server 拨号、本地 SOCKS5 UDP
  入站，以及 DIRECT、fake-IP 和 SOCKS5 UDP 流的端到端测试。

## 尚未实现

- TC 直接重定向、内核流与 UDP NAT 状态，以及完整的 eBPF 规则子集
  （域名、通用端口规则、源地址、进程/
  UID、逻辑规则、GEOIP/GEOSITE 和 rule set）。Android GKI 6.1 设备验证和
  rooted Android 的 root 辅助程序也仍待完成。
- mihomo 独立的 `masque` 出站类型。MASQUE 标准定义了用于传输数据报的 CONNECT-UDP。
  mihomo v1.19.34 通过 CONNECT-IP 隧道承载 UDP。[mihomo 适配器](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/masque.go) · [CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298)
- 其他 VLESS REALITY 模式和 XTLS `flow`、旧版或非 AEAD VMess，以及在一条 VLESS XUDP 连接上复用多个 UDP 流。
- Android 发布版打包、真机测试、arm64 运行和 16 KB 页面系统上的原生库加载仍待验证。
  CI 仅在 API 34 x86_64 模拟器上使用调试版 APK 运行冒烟测试和插桩测试。
  保护模式会阻止远程 provider 下载。代理 DNS 要求选定路由的拨号器支持套接字保护。
- 完整的 Clash 面板兼容。

## UDP 支持

用户态 UDP 核心由 `xudao_proxy::udp` 提供。数据面创建 `UdpFlow` 和两个有界通道
（各 256 个数据报）；`Engine` 会应用 fake-IP 与真实 IP 到域名的映射，使用
`Network::Udp` 评估规则，并打开所选出站的 UDP 会话。60 秒无数据或回复的流会被
回收。Linux 的 TUN 和透明 UDP 套接字都使用[共享队列预算](config.md#linux-透明-udp-队列)，
入站 32 MiB，应答 16 MiB，包含被劫持的 DNS 流量。

启用 SOCKS 的入站（混合或纯 SOCKS）还会在同一监听地址和端口上绑定一个 UDP
中继，并接受 `UDP ASSOCIATE`（命令 0x03）。中继解析 RFC 1928 UDP 数据报，拒绝
`FRAG != 0`、非法保留字节、不支持的地址类型以及超过 65535 字节的数据报，并把
一个关联按目标解复用到最多 64 个带边界通道的 `UdpFlow` 会话。回复的 SOCKS5 UDP
头携带目标地址，因此客户端看到的是远端来源；关联随 TCP 控制连接关闭，或在
60 秒无流量后回收。仅 HTTP 的入站不会绑定 UDP，并继续拒绝 SOCKS 握手。引擎的
规则、fake-IP、真实 IP 到域名映射及 QUIC 嗅探路径与其他 UDP 流一致。

| 出站        | UDP 支持                                                                           |
| ----------- | ---------------------------------------------------------------------------------- |
| `DIRECT`    | 支持：带 mark 的临时套接字，按解析顺序尝试目标                                     |
| SOCKS5      | 支持：UDP ASSOCIATE，无认证与用户名/password认证                                   |
| Shadowsocks | 支持：旧版 AEAD 与 2022（AES-128/256-GCM、ChaCha20-Poly1305）；单个 base64 PSK     |
| Hysteria2   | 支持：通过 `rsteria2` 的 QUIC 数据报                                               |
| TUIC v5     | 原生 QUIC DATAGRAM，支持有界分片。[配置与互通测试](tuic-v5.md)     |
| SSH         | 不支持，仅提供 TCP `direct-tcpip`                                                  |
| VLESS       | Mihomo 配置 `udp: true` 时，普通 VLESS 和 REALITY Vision 使用 XUDP，支持 UDP/443。 |
| VMess       | 支持：UDP 命令 0x02，每个数据报一个 AEAD 分块                                      |
| Trojan      | 支持：在配置的流式传输上使用命令 0x03，载荷上限 8192 字节                          |
| HTTP        | 仅支持 TCP CONNECT，UDP 流返回错误                                                 |

代理提供者的 `override.udp` 只改写每个节点的 `udp` 字段，不会为协议增加其原本
不具备的 UDP 能力，也不是全局 UDP 开关。TUIC 拒绝 `udp: false`。

Trojan UDP 在配置的传输上建立关联，每个数据报发送一个
SOCKS5 地址帧：地址、大端长度、CRLF 和载荷。单帧上限 8192 字节，不做拆分；
超大数据报直接报错。

Shadowsocks 2022 UDP 支持 `2022-blake3-aes-128-gcm`、
`2022-blake3-aes-256-gcm` 和 `2022-blake3-chacha20-poly1305`。密码是单个
base64 PSK；多用户 EIH 身份未实现。旧版 AEAD UDP 保持原有路径。

VMess UDP 使用命令 0x02，每个数据报对应一个 AEAD 分块。零长度数据报无法表示
（空分块会结束会话）；单个数据报上限为 65,519 字节；每个方向使用 16 位分块
计数器，每个会话最多 65,536 个数据报。

SOCKS5 UDP 回复中 `FRAG != 0` 会被拒绝。每次建立 Hysteria2 QUIC 连接时，代理拨号器会在绑定
UDP 套接字前应用配置的出站标记和 Linux 出口接口，或在 Android 上取得 VPN 服务的保护。
端口跳跃会更改该套接字的目标端口。TCP 流和 UDP 会话共用已认证的 QUIC 连接。
配置方法见 [Hysteria2 端口跳跃](../../config.md#hysteria2-port-hopping)。

[TUN 路径](../../adr/0002-hybrid-linux-datapath.md)会丢弃 IP 分片和带 IPv6 扩展头的
报文，超大应答依赖内核分片。[原始套接字应答](../../adr/0048-ebpf-udp-socket.md)的
大小不能超过路径 MTU。

数据面提供仅限 root 的网络命名空间测试：

```sh
cargo build -p xudao
sudo tests/netns/udp_hybrid.sh
sudo tests/netns/tproxy_dns.py
```

混合数据面测试覆盖 DNS 劫持、fake-IP 下的 DIRECT 与 SOCKS5 UDP、混合入站 TCP、本机与转发
的 IPv4/IPv6 透明 TCP、IPv6 UDP、主监听地址为 IPv4 时的双栈 DNS、源端口为 53 的转发 UDP/53
查询、应答及排除网段、IPv6 UDP 路由冲突回滚与重试、仅 IPv4 回退和退出清理。
独立透明入站测试在关闭 TUN 时检查 IPv4/IPv6 TCP 与 UDP DNS 重定向，验证补充回环监听、
IPv6 回环不可用、临时端口、IPv6 链路本地 UDP 应答和退出清理。
设置 `XUDAO_NETNS_E2E=1` 后，也可运行默认忽略的 Cargo 测试 `netns_tproxy_dns`。

手动触发的网络命名空间任务已包含 UDP GSO、TCP 准入和出站接口绑定检查。
[HTTP/3 和 UDP 压力测试](../../engineering.md#http3-and-udp-pressure)需另行运行，均覆盖套接字和 TUN 捕获。
HTTP/3 测试需要支持 `HTTP3` 的 `curl`，并将 `XUDAO_HTTP3_PEER` 设为测试源站可执行文件的绝对路径。
UDP 压力测试使用 1,200 字节的数据报，分别以 64 和 128 个客户端检查重载期间单流槽位和共享入站字节预算耗尽时的行为。
测试默认要求提供 `udpQueues`，仅在测试缺少该字段的旧版本时加上 `--baseline`。

## 协议互通测试

回环测试验证 VLESS 的 HTTP/1.1 GET 和 POST 伪装，包括首个请求体与后续原始字节流。
进程内自签名 TLS HTTP/2 服务端用于验证 ALPN、流量控制、HTTP/2 PUT、gRPC 帧格式
及尾部标头。运行 `bash tests/interop/run-h2-go-peer.sh`，可通过独立的 Go TLS 对端验证
VLESS 和 VMess 的 PUT 握手、双向传输和半关闭。mihomo 仅在客户端实现 H2 PUT，其配置测试集
覆盖这三种传输。[Go 对端](../../../tests/interop/run-h2-go-peer.sh) · [进程内 HTTP/2 测试](../../../crates/xudao-proxy/src/http2/tests.rs)

运行协议互通测试可用真实 mihomo 监听器验证 VMess/VLESS/Trojan 的 TCP、TLS、WebSocket
和 gRPC、sing-mux 的 `smux`、`h2mux` 和 `yamux`，以及 Trojan 和 Shadowsocks UDP（旧版 AEAD 和 2022）。

```sh
./tests/interop/run-mihomo.sh
```

`h2mux` 和 `yamux` 的独立测试通过一条已认证的连接同时打开两条流，分别访问不同的回显目标。
测试覆盖七种 TCP/TLS 和 WebSocket 配置，每种配置分别启用和关闭 padding。
Yamux 测试还验证客户端半关闭后仍能收到对端数据。

```sh
./tests/interop/run-mihomo.sh --exact mihomo_reference_h2mux_interop
./tests/interop/run-mihomo.sh --exact mihomo_reference_yamux_interop
```

脚本使用临时 `-d` 目录和回环端口 21001-21015 启动 `/usr/bin/mihomo`，然后以
`XUDAO_MIHOMO_REFERENCE=1` 运行 Rust 集成测试。gRPC 用例覆盖 mihomo 的 gun 服务端
上的 VMess（明文与 TLS）、VLESS（TLS）和 Trojan（TLS），端口为 21012-21015。
完整测试还会验证 Trojan gRPC 的正常关闭。mihomo 发送完整消息后，即使不附带
状态尾部标头，客户端也能读到 EOF。可通过 `MIHOMO_BIN` 指定其他二进制。

独立的 [Mihomo 协议互操作工作流](../../../.github/workflows/protocol-interop.yml)
在 GitHub-hosted runner 上仅按计划或手动触发。它下载固定的官方
`v1.19.34` `mihomo-linux-amd64-v1.19.34.gz` 资源，并校验 SHA256
`223fab877e5795ce780ba39902e5f0b1113c1256ae244a7160f1165e017e9ccc`，然后调用现有脚本的
`mihomo_reference_interop`、`mihomo_reference_http2_interop` 和
`mihomo_reference_grpc_clean_close_interop`。工作流会上传互操作日志和版本元数据。
其结果独立于 Release，不会成为 nightly 或 stable 发布门禁。

VLESS 线协议测试在回环接口上比较 TCP 和 HTTP/1.1 WebSocket 的 ClientHello，
检查证书校验、TCP 和 XUDP 回显、Vision 的 UDP/443，以及错误公钥和短 ID 的拒绝行为。测试密钥在本地生成。
REALITY 参考测试使用 Mihomo 担任客户端和服务端。
[VLESS 线协议测试](../../../tests/interop/run-vless-wire.py) · [Mihomo REALITY 参考测试](../../../tests/interop/run-mihomo-reality.py)

CI 的 `compat` 作业运行 `cargo xtask compat --suite mihomo`，通过 `xudao-config`
加载各场景的 `config.yaml`，离线校验其行为。工作区测试还使用 GeoSite 测试数据，验证
无效重载被拒绝后可以再次成功重载。
