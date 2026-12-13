# xudao

<img align="right" src="assets/logo.svg" width="96" height="96" alt="xudao 标志">

[English](README.md) | 简体中文

xudao，即隧道，是一个用 Rust 编写的高性能透明代理，目标平台是 Linux 和 Android。

**状态：早期开发阶段。** 用户态代理链路、Linux TCP-TPROXY/UDP-TUN 混合数据面
（含 IPv6 TCP）以及 Linux eBPF 转发入口快速路径已可用。Linux 守护进程构建默认
启用 eBPF，只有转发 TC 需要显式 LAN 接口列表。Android 应用、完整的
eBPF 数据面和更广的协议覆盖仍在开发中。

## 已实现

- 原生 TOML 配置，以及已记录子集的 mihomo 兼容 YAML 前端，支持
  `-d/--directory` 数据目录解析。
- 混合入站：SOCKS5 `CONNECT` 与 `UDP ASSOCIATE`、HTTP `CONNECT`，以及绝对
  形式 `http://` 请求的普通 HTTP 正向代理。
- Linux 混合和透明代理监听器共用 [TCP 连接上限](docs/i18n/zh-CN/config.md#linux-tcp-准入)。
  在 TOML 的 `[general]` 下设置 `max_tcp_connections`，或在 YAML 顶层设置 `max-tcp-connections`。
  DNS 监听器分别限制并发 UDP 请求和 TCP 会话，两者的上限均为
  `min(256, max(1, floor(soft RLIMIT_NOFILE / 16)))`。
- Linux 透明 TCP/UDP 混合数据面（需要 root、nftables 和 iproute2；混合 UDP
  还需要 `/dev/net/tun`）：TCP 对转发流量使用 nftables TPROXY、对本机流量使用
  output REDIRECT，覆盖 IPv4 与 IPv6；UDP 使用 TUN。应答保留原始目标地址。
  见 [Linux 透明模式](#linux-透明模式)。
- 可选的 [UDP 套接字路径](#udp-套接字数据面)无需 TUN 即可捕获本机和转发 UDP。
- 可选的 [TCP 套接字投递](#tcp-套接字数据面)无需编译 CIDR 计划即可投递符合条件的本机 TCP。
- Linux 守护进程构建默认启用实验性的 ABI 3 eBPF 快速路径。转发 TC 只挂载到
  显式列出的 LAN 入口。符合条件的转发 DIRECT 流量由内核直接转发。发往固定代理的
  IPv4 UDP 流量经 nftables 校验后可送入已有的 TUN 中继。本机输出 TCP DIRECT 是
  独立的已实现准入（[ADR 0039](docs/adr/0039-local-output-tcp-direct.md)），不由
  `interfaces` 启用。
  见 [eBPF 快速路径](#ebpf-快速路径linux)。
- DNS 服务支持 UDP/TCP 监听、fake-IP、有序 nameserver-policy、DoH/DoT 和 DoQ 上游、
  直连与 proxy-server 解析列表、`hosts` 映射，并把真实 IP 关联回域名，供透明
  规则使用。UDP、TCP、DoT、DoH 和 DoQ 上游支持代理选择器。UDP 应答被截断时，
  会通过同一出站改用 TCP 重试。`hosts` 支持精确域名、整段标签通配、后缀和最多
  16 跳的域名别名。[DNS hosts 配置](docs/config.md#dns-hosts)
- 纯 IP 连接的 TCP 域名嗅探：HTTP/1.x `Host` 和 TLS ClientHello SNI 会参与
  域名规则与连接跟踪。支持 `parse-pure-ip`、`force-dns-mapping`、
  `override-destination`、端口范围和 `skip-domain`；嗅探使用有界 peek，不会
  消耗转发字节。UDP 嗅探可在配置的端口上提取 QUIC v1 和 v2 Initial 包中的 SNI，
  保留首个数据报的内容和原始拨号地址。显式配置 DNS 嗅探端口后，首个明文 UDP 或
  TCP 查询的域名可用于选路，并在活动连接中显示。出站仍连接客户端指定的 DNS
  服务器。[DNS 报文嗅探](docs/sniff-dns.md)
- 代理组：select、url-test、fallback、load-balance，支持 HTTP/HTTPS 健康检查、
  `default-selected`、`timeout`、`expected-status`、`max-failed-times`、延迟启动
  检查，以及通过 API 切换 select 组。
- 面向仪表盘和工具的 Clash 兼容 API：代理与代理组（包括按名称读取和组延迟
  探测）、provider、规则、`/connections`、`/memory`、`/traffic` 和 `/logs` WebSocket、
  select 组与模式切换、提供者更新、延迟探测、DNS 查询与缓存清理，以及浏览器仪表盘的 CORS。
- `GEOIP` 和 `GEOSITE` 路由使用本地 V2Ray 数据库。`GEOIP,LAN` 和
  `GEOIP,PRIVATE` 使用内置地址段。见 [GEO 数据](#geo-数据)。
- 出站：`DIRECT`、`REJECT`、SOCKS5、HTTP、Shadowsocks（AEAD 与 2022）、
  Trojan、VLESS、VMess AEAD、Hysteria2、TUIC v5（QUIC）和可选的 SSH。使用 Rust 1.89 或更新版本
  并通过 `--features ssh` 构建后，可使用固定主机公钥转发 TCP。
  参见 [SSH 配置](docs/config.md#ssh-outbound)。普通 HTTP 出站仅通过 TCP CONNECT
  建立连接，遇到 UDP 流时返回错误。Trojan、普通 VLESS 和 VMess 支持
  TCP、WebSocket 和 gRPC。普通 VLESS 和 VMess 还支持 mihomo 的 HTTP/1.1 伪装（`http`）
  和 HTTP/2（`h2`）传输。Trojan 始终使用 TLS，VLESS 和 VMess 也可使用明文传输。
  VMess 支持 `auto`、`aes-128-gcm` 和 `chacha20-poly1305`。
  两种配置格式都可以通过 `ports` 或 `mport` 启用 Hysteria2 的目标端口跳跃。
  服务端主机名通过配置的 proxy-server 解析器解析。使用同一拨号上下文的并发 TCP
  和 UDP 连接共享一次域名解析与 QUIC 认证。
  Trojan、普通 VLESS TLS、VMess TLS 和未固定证书的 Hysteria2 节点默认校验证书，启用 `skip-cert-verify` 时跳过校验并发出警告。
  配置 SHA-256 证书指纹后，Hysteria2 的 TCP 和 UDP 连接即使启用 `skip-cert-verify` 也必须通过指纹校验。
  [Hysteria2 证书固定](docs/i18n/zh-CN/config.md#hysteria2-证书固定)
  TCP 是默认传输。详见[传输配置](docs/config.md#stream-transports)和下方 UDP 矩阵。
  VMess AEAD、普通 VLESS 和 Trojan 支持通过 sing-mux 在 TCP 和 WebSocket 传输上复用 TCP 流。
  在原生 TOML 和 Mihomo YAML 中，启用 `smux` 后，省略 `protocol` 或将其设为空字符串时，
  默认使用 `h2mux`。可显式设置为 `smux` 或 `yamux`。三种协议均支持 `padding` 和连接及流数量限制。
  UDP 继续使用各协议的专用传输。[多路复用配置](docs/i18n/zh-CN/config.md)
- VLESS TLS 在原始 TCP 或 HTTP/1.1 WebSocket 上支持 Chrome 133、Safari 26.3 和 iOS 14 的
  ClientHello 配置。REALITY Vision 通过已认证的原始 TCP 承载 TCP 流和 XUDP 数据报，支持 Safari 和 iOS 配置。
  [VLESS 配置](docs/i18n/zh-CN/config.md#vless-tls-配置与-reality-vision)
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
  `empty-fallback` 和 `default-selected` 展开。启用健康检查后，即使没有组
  引用该 provider，也会检查其所有已加载节点。HTTP provider 缓存按配置的
  interval 抓取，文件型 provider 按 interval 轮询文件变化（最小 60 秒）；
  每次定时刷新或控制器 PUT 只更新指定的提供者及其关联的路由和组。HTTP 提供者可指定
  下载所用的出站或代理组。[单个提供者热更新](docs/i18n/zh-CN/provider-live-updates.md) · [下载路由](docs/i18n/zh-CN/provider-fetch-routing.md)
- 收到 SIGHUP 时进行完整配置重载。新配置先校验，再以不可变
  快照原子发布。新流使用新快照；已建立的 TCP 连接和 UDP 流继续使用启动时的
  快照。需要重启的设置见[重载](#重载)。
- `GEOIP` 和 `GEOSITE` 按代码编译成紧凑匹配器，支持 `GEOIP` 的 `no-resolve`、
  `GEOSITE` 的 `@attribute` 过滤和逻辑规则嵌套。
- Android 的 Rust 转发器通过同一个 TUN 描述符副本处理 IPv4 和 IPv6 的 TCP、UDP 流量，支持取消读写。
  普通流量按原始源地址、目的地址和端口交给嵌入式引擎。启用 DNS 后，TCP/53 和 UDP/53 通过受保护的套接字访问同一个环回监听端口。
  Kotlin 持有原始描述符。[数据包转发器](docs/android-forwarder.md) · [套接字保护及限制](docs/android-socket-protection.md)
- Rust 嵌入式引擎可使用应用私有目录中的 VPN 配置启动和重载。刷新本地提供器时，引擎始终从原目录读取文件。启用 DNS 后，TCP 和 UDP 共用同一个环回端口。
  [VPN 私有配置](docs/i18n/zh-CN/android-private-config.md) · [嵌入式引擎生命周期](docs/android-native.md#embedded-core-lifecycle)
- Android API 29 及以上版本支持查询本地 TCP 连接及 UDP 流所属的应用 UID。原生分发器接纳来自 VPN 接口地址的流后，
  在交给处理器前按原始源地址、源端口、目的地址和目的端口查询一次。无法取得 UID 时继续按常规规则路由。
  [Android 套接字 UID 归属](docs/android-owner-uid.md)
- Android 宿主应用可使用 Kotlin `:vpn` 服务库处理 VPN 授权、按应用选路和前台服务生命周期。
  服务通过 JNI 启动 TCP、UDP 和 DNS 转发，支持重载应用私有配置和读取汇总统计。
  发布版 AAR 可随包提供 arm64-v8a、armeabi-v7a 和 x86_64 三种架构的配套 JNI 库及许可声明。[服务与宿主 API](docs/android-service.md) · [构建包含原生库的 AAR](docs/android-service.md#bundle-the-native-libraries)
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
- Android 宿主 APK 打包和真机验证。保护模式会
  阻止 TUIC v5 和远程 provider 下载。代理 DNS 要求选定路由的拨号器支持套接字保护。
- 完整的 Clash 面板兼容。

## 下载 Linux 每夜构建版

每次推送到 `master` 时，[GitHub Releases](https://github.com/sukanka/xudao/releases)
都会为分支顶端的提交发布预发行版。标签 `nightly-YYYY-MM-DDTHHMMSSZ-<sha>` 使用
UTC 提交时间（精确到秒）和提交 SHA 的前 7 位。最新稳定版保持不变。

在 Linux 6.18+ 上，可下载压缩包（`xudao-linux-amd64.tar.gz` 或
`xudao-linux-arm64.tar.gz`）或下列发行版的原生软件包。两个压缩包均包含
内嵌已验证 eBPF 对象的 `xudao`、`LICENSE`、`SOURCE-NOTICES.txt` 和 `minimal.toml`。

- [在 Arch Linux 上安装](docs/i18n/zh-CN/packaging-linux.md#安装升级回滚与卸载) — `.pkg.tar.zst`（`x86_64`、`aarch64`）
- [在 Debian 上安装](docs/packaging-linux.md#install-upgrade-and-remove) — `.deb`（`amd64`、`arm64`）
- [在 Fedora 上安装](docs/packaging-linux.md#install-upgrade-and-remove-1) — `.rpm`（`x86_64`、`aarch64`）

每夜构建的软件包版本号为 `<Cargo 版本号>.r<工作流运行编号>.g<提交 SHA 前 7 位>`，
即使 Cargo 版本号不变，包管理器也能识别可用的升级。

从同一预发行版下载 `SHA256SUMS`，其中列出了所有压缩包和软件包的校验和。
安装前运行以下命令校验下载的文件。

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

## 构建

```sh
cargo build --workspace
cargo test --workspace
```

Linux 守护进程构建默认启用 eBPF 快速路径。发布二进制前请先构建并校验对象：

```sh
cargo xtask ebpf build            # target/ebpf/xudao-ebpf.o
cargo xtask ebpf verify           # 检查全部三个 ELF，包括 BTF
cargo build --locked --release -p xudao
# Android GKI 6.1 对象变体：
cargo xtask ebpf build --gki      # target/ebpf/xudao-ebpf-gki.o
cargo xtask ebpf verify --gki
```

使用仅含四张映射表的旧对象时，启用 UDP 或 TCP 套接字前需重新构建对象和守护进程。
跳过对象的开发者构建仍可编译。加载器报告 `ebpf.unavailable.object`，可选路径回退到
TPROXY/TUN。精简 CLI 构建
（`cargo build --release -p xudao --no-default-features`）不包含 `aya`、loader
和对象，并保持工作区 Rust 1.88 基线。默认守护进程依赖 `aya`，需要 Rust 1.98+；
`ssh` 依赖图需要 Rust 1.89+。eBPF 对象构建需要 nightly cargo/rustc、匹配的
`rust-src` 和 `bpf-linker`；不需要 `rustup`。`crates/xudao-ebpf/build-ebpf.sh`
是构建通用对象的等效脚本，主机构建时可用 `XUDAO_EBPF_OBJECT` 覆盖嵌入对象路径。

## 基准测试

Criterion 微基准覆盖规则匹配、快速路径编译、原生 TOML 与 mihomo YAML 解析，
以及中继原语。测试是确定性的，不需要网络、root 或内核特性：

```sh
cargo xtask bench          # cargo bench --workspace
cargo xtask bench --no-run # 仅编译基准目标
```

`tests/netns/ebpf_bench.py` 在独立的 Linux 网络命名空间中测量混合 TPROXY/TUN
和 eBPF 的转发性能。运行 `python3 tests/netns/ebpf_bench.py --smoke` 可进行
无特权自检。ABI 3 仍处于实验阶段，5% 性能回归门槛尚待专机复测、完整转发路径的 CPU
计数和物理网卡验证。用历史 ABI 2 与 ABI 1 二进制仍可运行原来的 `--bin`、`--abi1-bin` 命令。
[ABI 3 测量及限制](docs/ebpf-port-rules.md#benchmark) · [历史 ABI 2 对比](docs/ebpf-benchmarks.md#measured-three-mode-run)

> 翻译说明：CI 矩阵、依赖检查与基准测试方法目前仅在英文
> `docs/engineering.md` 中维护。

## 打包

Debian 和 RPM 软件包封装预构建的 `target/release/xudao`，并要求提供与二进制精确匹配的可信通用
eBPF 对象：默认 `target/ebpf/xudao-ebpf.o`，也可用 `--ebpf-object PATH` 或
`XUDAO_EBPF_OBJECT` 指定。对象和内嵌字节的校验是离线的，不会执行目标二进制。Arch 软件包
从干净源码构建并在内部校验对象。构建需要 nightly cargo/rustc、匹配的 `rust-src` 和
`bpf-linker`；校验使用 `python3` 以及 `readelf` 或 `llvm-readelf`。Arch 的构建、安装和升级步骤见
[打包指南第 4 节](docs/i18n/zh-CN/packaging-linux.md#4-arch-软件包)，其他发行版见
[英文打包指南](docs/packaging-linux.md)。手动安装 systemd 服务所需的权限、
provider 缓存设置及升级卸载步骤见[安装指南](packaging/README.md)和[服务单元](packaging/common/xudao.service)。
[Arch Linux 日常使用与验收指南](docs/i18n/zh-CN/arch-linux.md)

`xudao.service` 仅为该服务及其子进程设置 `MALLOC_MMAP_THRESHOLD_=1048576`。
其他 C 库可能会忽略这个 glibc 环境变量。

glibc 在释放占用数 MiB 的临时 QUIC 缓冲区时，可能会自动调高 `mmap` 阈值。
后续缓冲区可能改从堆中分配，释放后内存仍可能留在堆中。将阈值固定为 1 MiB，
有利于 glibc 在释放大缓冲区时解除映射，也能避免因阈值过低而对较小的缓冲区
频繁调用 `mmap` 和 `munmap`。

如需恢复 glibc 的默认行为，运行 `sudo systemctl edit xudao.service`，
在 systemd drop-in 中加入以下内容。

```ini
[Service]
UnsetEnvironment=MALLOC_MMAP_THRESHOLD_
```

保存后重新加载 systemd 单元文件并重启服务，使新的环境变量设置生效。

```sh
sudo systemctl daemon-reload
sudo systemctl restart xudao.service
```

使用 GNU libc 时，可在仓库根目录直接启动 `xudao` 并设置相同的阈值。

```sh
MALLOC_MMAP_THRESHOLD_=1048576 xudao run --config examples/minimal.toml
```

GNU libc 在启动时读取此变量。若守护进程已在运行，必须重启才能更改阈值。
发送 `SIGHUP` 无法更改此设置。

## 运行

```sh
cargo run -p xudao -- run --config examples/minimal.toml
```

校验 TOML 或 mihomo YAML 配置时不会启动监听。导入前可组合两个可选参数进行只读检查。

```sh
cargo run -p xudao -- check -f examples/minimal.yaml
cargo run -p xudao -- check --offline --strict -d /var/lib/mihomo -f /var/lib/mihomo/config.yaml
```

`-f/--config` 指定配置文件。`-d/--directory` 默认取配置文件所在目录，用于解析
provider 路径、查找地理数据库和读取命令行程序的 profile。普通 `check` 可能下载并发布缺少的 provider 和地理数据缓存。

- `--offline` 读取本地文件、直连或经代理下载的 HTTP provider 缓存、来源匹配的托管地理数据和已启用的 profile 快照。检查期间不发起远程请求，也不写入缓存或 profile。缺少 provider 内容或必需的地理数据（包括仅供 DNS 使用的 GeoSite）时检查失败。可先提供本地文件，或明确允许可信版本联网加载并建立缓存。
- `--strict` 将配置加载阶段的每条警告写入标准错误，并在发布缓存前以非零状态退出。即使设置了 `log-level: error` 或 `RUST_LOG=off` 也会报告。范围包括未知键、被忽略的设置、跳过的代理节点、延迟初始化的 provider、无法读取的选择快照及校验警告。引擎随后记录的过期选择、fake-IP 恢复失败等警告不计入。单独使用 `--strict` 仍允许下载。

导入 mihomo 配置时，非零的顶层 `routing-mark` 和 `dns.respect-rules: true` 现在都会触发警告。xudao 自行管理流量捕获标记，DNS 上游连接不遵循流量路由规则。移除这些设置前请确认路由符合预期。另见 [Arch 升级步骤](docs/i18n/zh-CN/packaging-linux.md#安装升级回滚与卸载)。

示例监听 `127.0.0.1:7890`，同时支持 SOCKS5 和 HTTP CONNECT：

```sh
curl --socks5-hostname 127.0.0.1:7890 https://example.com
curl --proxy http://127.0.0.1:7890 https://example.com
```

入站没有认证，并且只绑定回环地址。不要把端口暴露到不可信网络。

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
捕获；守护进程自己的出站 socket 会设置 `0x4` mark，仅跳过捕获，不会被策略
路由到回环。

使用独立 TPROXY 或混合捕获时，守护进程每 10 秒检查 `inet xudao` 和实际为 TCP
安装的 IPv4/IPv6 策略规则与默认路由。混合捕获还会检查 UDP。套接字路径在启动时
和运行期间定期检查防火墙与路由冲突。定期检查还覆盖 TCX 链接、监听器和中继任务。
即使未启用 eBPF，基础捕获检查也会运行。仅启用 mixed 代理时跳过检查。[nftables 捕获状态（英文）](docs/adr/0041-linux-capture-health.md)
丢失或无法验证时报告 `E_NFT_CAPTURE`，[捕获所需的策略路由（英文）](docs/adr/0044-linux-capture-policy-routing.md)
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

启用 `[dns]` 后，所有 Linux 透明入站都会将本机的 TCP/53 与 UDP/53
重定向到 xudao DNS 服务，前提是相应套接字能接收发往内核环回地址（`127.0.0.1`
或 `::1`）的流量。`[::]` 监听套接字在双栈模式下也能接收 IPv4。监听器不支持的
协议族仍访问客户端指定的 DNS 服务器。监听端口设为 `0` 时，TCP 和 UDP 共用内核
分配的端口。`tun.dns-hijack` 含 UDP/53 条目时，两种 UDP 路径都会将监听器支持的
地址族的转发 UDP/53 流量中继到 DNS 服务。配置 `tcp://any:53` 时，透明 TCP 监听器
通过带标记的套接字将转发的 TCP/53 流量中继到 DNS 服务。真实应答会写入
TTL 的“真实 IP → 域名”映射，因此透明 TCP 也能命中域名规则；fake-IP 模式会在路由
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
`CAP_NET_ADMIN`，以及现有的捕获路径（`tun.enable` 或透明入站）。见[构建](#构建)和
[TOML 和 mihomo YAML 配置](docs/i18n/zh-CN/config.md#ebpf-快速路径)。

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
[本机 TCP DIRECT](docs/i18n/zh-CN/config.md#本机输出-tcp-direct)、
[UDP 套接字路径](#udp-套接字数据面)和
[TCP 套接字路径](#tcp-套接字数据面)。启用 eBPF 后，`require = true` 要求至少
请求一条路径。显式设置 `enable = false` 会停用 eBPF，已配置的列表也不会生效。
省略 `enable` 但提供列表时，Linux 上会自动尝试挂载。

`max_rules` 限制每个地址族编译出的计划大小；硬上限是 65,536。

### 转发 TC 与本机 TCP 准入

转发 TC 在显式列出的 LAN 入口上使用 `tc` `cls_bpf` 处理转发流量，
不会挂载到 `lo` 或本机输出，由 `ebpf.interfaces` 激活。

本机输出 TCP 是已实现的独立准入，见 [ADR 0039](docs/adr/0039-local-output-tcp-direct.md)，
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
可用于普通转发 IPv4 TCP 连接。前面的前缀优先，UDP 端口规则由用户态处理。[IPv4 TCP 规则](docs/ebpf-port-rules.md)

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
[配置](docs/config.md#41-ebpf-fast-path) · [ADR 0012](docs/adr/0012-ebpf-proxied-redirect.md) · [基准结果与限制](docs/ebpf-benchmarks.md)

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
[防火墙及路由要求](docs/i18n/zh-CN/config.md#udp-套接字数据面)。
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
[保留 conntrack 标签签名](docs/i18n/zh-CN/config.md#tcp-套接字数据面)后才跳过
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

## UDP 支持

用户态 UDP 核心由 `xudao_proxy::udp` 提供。数据面创建 `UdpFlow` 和两个有界通道
（各 256 个数据报）；`Engine` 会应用 fake-IP 与真实 IP 到域名的映射，使用
`Network::Udp` 评估规则，并打开所选出站的 UDP 会话。60 秒无数据或回复的流会被
回收。Linux 的 TUN 和透明 UDP 套接字都使用[共享队列预算](docs/i18n/zh-CN/config.md#linux-透明-udp-队列)，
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
| TUIC v5     | 原生 QUIC DATAGRAM，支持有界分片。[配置与互通测试](docs/i18n/zh-CN/tuic-v5.md)     |
| SSH         | 不支持，仅提供 TCP `direct-tcpip`                                                  |
| VLESS       | Mihomo 配置 `udp: true` 时，普通 VLESS 和 REALITY Vision 使用 XUDP，支持 UDP/443。 |
| VMess       | 支持：UDP 命令 0x02，每个数据报一个 AEAD 分块                                      |
| Trojan      | 支持：在配置的流式传输上使用命令 0x03，载荷上限 8192 字节                          |
| HTTP        | 仅支持 TCP CONNECT，UDP 流返回错误                                                 |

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
配置方法见 [Hysteria2 端口跳跃](docs/config.md#hysteria2-port-hopping)。

[TUN 路径](docs/adr/0002-hybrid-linux-datapath.md)会丢弃 IP 分片和带 IPv6 扩展头的
报文，超大应答依赖内核分片。[原始套接字应答](docs/adr/0048-ebpf-udp-socket.md)的
大小不能超过路径 MTU。

数据面提供仅限 root 的网络命名空间测试：

```sh
cargo build -p xudao
sudo tests/netns/udp_hybrid.sh
sudo tests/netns/tproxy_dns.py
```

混合数据面测试覆盖 DNS 劫持、fake-IP 下的 DIRECT 与 SOCKS5 UDP、混合入站 TCP、本机与转发
的 IPv4/IPv6 透明 TCP、IPv6 UDP、v4-only DNS 监听器下的 IPv6 DNS 绕过、IPv6 UDP
路由冲突回滚与重试、仅 IPv4 回退，以及退出清理。独立透明入站测试在关闭 TUN 时检查 IPv4/IPv6
TCP 与 UDP DNS 的重定向及绕过，同时验证临时端口、IPv6 链路本地 UDP 应答和退出清理。
设置 `XUDAO_NETNS_E2E=1` 后，也可运行默认忽略的 Cargo 测试 `netns_tproxy_dns`。

手动触发的网络命名空间任务已包含 UDP GSO、TCP 准入和出站接口绑定检查。
[HTTP/3 和 UDP 压力测试](docs/engineering.md#http3-and-udp-pressure)需另行运行，均覆盖套接字和 TUN 捕获。
HTTP/3 测试需要支持 `HTTP3` 的 `curl`，并将 `XUDAO_HTTP3_PEER` 设为测试源站可执行文件的绝对路径。
UDP 压力测试使用 1,200 字节的数据报，分别以 64 和 128 个客户端检查重载期间单流槽位和共享入站字节预算耗尽时的行为。
测试默认要求提供 `udpQueues`，仅在测试缺少该字段的旧版本时加上 `--baseline`。

## 配置

- `examples/minimal.toml` 使用原生 TOML。
- `examples/minimal.yaml` 使用 mihomo 兼容 YAML 前端。
- `examples/tun.toml` 使用原生 TOML 启动 Linux 混合数据面。
- 如需用原生 TOML 覆盖本地 mihomo 配置，见[引用单个 mihomo YAML 文件](docs/i18n/zh-CN/config.md#引用单个-mihomo-yaml-文件)。
- Linux 上可在 TOML 的 `[general]` 下设置 `interface_name`，或在 YAML 顶层设置 `interface-name`，
  为代理和 DNS 套接字[指定出站接口](docs/i18n/zh-CN/config.md#linux-出站接口)。无需启用 TUN，重载后对新流生效。
- 配置格式与兼容性说明见 [`docs/config.md`](docs/config.md)。
- mihomo 兼容性语料位于 `tests/compat/mihomo/`，覆盖已记录的前端子集，包括
  `hosts` 映射。使用 `cargo xtask compat --suite mihomo` 运行。语料自包含
  （HTTP provider 缓存已提交），不需要网络、root 或 eBPF 支持。

启用健康检查的代理组可设置 `url`、`interval`（秒，或 `"5m"` 这类时长字符串）、
`timeout`（毫秒）、`expected-status`、`max-failed-times`、`lazy` 和 `tolerance`
（毫秒，仅 url-test）。默认值分别是 mihomo 健康检查 URL、300 秒、5000 毫秒、
任意 2xx 状态、失败阈值 1 和 50 毫秒。

`max-failed-times` 按成员统计连续失败次数，成功后清零；达到阈值的成员会被
`fallback`、`url-test` 和 `load-balance` 跳过。`lazy: true` 是对 mihomo 的近似：
首次被路由解析或 API 查询使用前不执行周期性检查，首次使用会立即检查一次，之后
正常轮询。未设置 `url` 的组会采用 `use:` 列表中首个启用健康检查的 provider 设置，
组级字段优先。

proxy provider 的 `health-check` 定时检查其所有节点。设置 `lazy: true` 后，首次
路由到该 provider 的节点、查询节点健康状态，或使用共享其检查结果的组时，才开始
检查。若 URL、超时及预期状态相同，且 provider 的检查频率和启动时机满足组的要求，
组就会复用 provider 的结果。需要单独检查的组使用自己的结果进行路由选择。

HTTP 和文件型的 proxy provider 与 rule provider 会按配置的正 `interval` 定时刷新；
最短间隔为 60 秒。间隔缺失或为零时仍可手动 PUT。下载沿用 HTTP(S) 请求头校验、
10 秒超时和 8 MiB 上限。守护进程用当前配置和其他已生效的提供者校验新内容，
成功后以 `0600` 权限原子替换该提供者的 HTTP 缓存。抓取或校验失败时保留原缓存和路由。

用 `proxy` 选择下载出站或组。首次启动时可通过静态出站下载缺失的缓存，也可经由初始
选择指向该出站的嵌套 `select` 组下载。选定路由连接失败时，本次下载终止。[HTTP 提供者下载路由](docs/i18n/zh-CN/provider-fetch-routing.md)

文件型 provider 轮询文件的修改时间与长度。文件不可读或内容无效时，保留上一份可用快照。
最多监视 512 个文件型 provider，每轮轮询最多执行 64 次文件元数据检查。每个提供者独立提交。

原生 TOML rule provider 除 `type = "file"` 外，也支持 `type = "http"`，可设置
`url`、`interval`（秒，或 `30s`、`5m`、`1h` 这类时长）、`proxy` 和 `header`
（头名称到字符串或字符串列表的映射）。HTTP provider 的 `path` 是缓存路径。

两种前端均可用 `find-process-mode` 配置 Linux 进程归属（原生 TOML 使用 `[general]` 下的
`find-process-mode` 或 `find_process_mode`）：`off` 关闭归属；`strict`（默认）
只在已加载规则需要 UID 或进程元数据时解析。`always` 会为每个 TCP 连接和透明
UDP 流解析，但只有存在进程规则时才执行 `/proc` 扫描。原生 TOML 和 mihomo YAML
都可表达 `UID`/`PROCESS-*` 规则。UID 对本机 TCP 和透明 UDP 有效。
进程名/路径是尽力而为，需要可读的 `/proc`（同 UID，或 root/`CAP_SYS_PTRACE`）。
转发或容器流量以及 SOCKS UDP 没有可归属的元组，因此这些条件为假，连接继续。
详见 [`docs/config.md`](docs/config.md#56-process-and-uid-attribution-linux)。

## 协议互通测试

回环测试验证 VLESS 的 HTTP/1.1 GET 和 POST 伪装，包括首个请求体与后续原始字节流。
进程内自签名 TLS HTTP/2 服务端用于验证 ALPN、流量控制、HTTP/2 PUT、gRPC 帧格式
及尾部标头。运行 `bash tests/interop/run-h2-go-peer.sh`，可通过独立的 Go TLS 对端验证
VLESS 和 VMess 的 PUT 握手、双向传输和半关闭。mihomo 仅在客户端实现 H2 PUT，其配置测试集
覆盖这三种传输。[Go 对端](tests/interop/run-h2-go-peer.sh) · [进程内 HTTP/2 测试](crates/xudao-proxy/src/http2/tests.rs)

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

VLESS 线协议测试在回环接口上比较 TCP 和 HTTP/1.1 WebSocket 的 ClientHello，
检查证书校验、TCP 和 XUDP 回显、Vision 的 UDP/443，以及错误公钥和短 ID 的拒绝行为。测试密钥在本地生成。
REALITY 参考测试使用 Mihomo 担任客户端和服务端。
[VLESS 线协议测试](tests/interop/run-vless-wire.py) · [Mihomo REALITY 参考测试](tests/interop/run-mihomo-reality.py)

CI 的 `compat` 作业运行 `cargo xtask compat --suite mihomo`，通过 `xudao-config`
加载各场景的 `config.yaml`，离线校验其行为。工作区测试还使用 GeoSite 测试数据，验证
无效重载被拒绝后可以再次成功重载。

## GEO 数据

原生 TOML 可以显式指定 `GEOIP` 和 `GEOSITE` 规则使用的标准 V2Ray 数据库。

```toml
[general]
geoip_path = "/path/to/geoip.dat"
geosite_path = "/path/to/geosite.dat"
```

mihomo YAML 可以把 `GeoIP.dat`、`GeoSite.dat`（或小写 `geoip.dat`、
`geosite.dat`）放在 `-d` 数据目录或工作目录，也可以设置 `XUDAO_GEOIP_PATH` /
`XUDAO_GEOSITE_PATH`。显式的原生 TOML 路径和环境变量优先于数据目录发现。
`GEOIP,LAN` 和 `GEOIP,PRIVATE` 使用内置私有地址段。GEOSITE 支持精确、后缀、
关键字和正则条目；`GEOSITE,code@attr` 会在编译前按条目属性过滤。正则条目使用
Rust regex 语法，并按 code 与 attribute 组合限制为最多 512 条、每条 2 KiB、
合计 64 KiB。无效、不支持或超限的选择会以 `E_GEOSITE_REGEX` 和受影响的 code
使配置校验失败。重载失败时会保留当前快照。每个 code 的紧凑匹配器可在多处引用间共享。
见 [GeoSite 匹配语义和限制](docs/i18n/zh-CN/geosite.md)和 [ADR 0017](docs/adr/0017-bounded-geosite-regex.md)。

自动查找未发现路由规则所需的数据库时，加载器会告警并保留未展开的规则，
`check` 会在引擎校验时拒绝该配置。Linux 冷启动 `run` 在配置了自动下载但直连
超时、网络连接失败或服务器返回错误状态时，可以延迟该下载、暂停依赖它的顶级规则，
并通过运行中的代理重试。如果只有 DNS `nameserver-policy` 或 `fake-ip-filter`
条目依赖缺失的 GeoSite 数据库，解析器会告警并跳过这些条目，其余 DNS 模式继续生效。
显式指定的数据库文件不可读时，引用该文件的配置校验失败。

在 Linux 上，`run`、`check` 和 SIGHUP 可以从 mihomo YAML 配置的来源获取
本地缺失的所需数据库。[Linux 自动获取](docs/i18n/zh-CN/geosite.md#linux-自动获取)

## 控制 API

在配置里启用 `[api]`：

```toml
[api]
listen = "127.0.0.1:9090"
# secret = "change-me"
```

```sh
curl http://127.0.0.1:9090/version
curl http://127.0.0.1:9090/configs
curl http://127.0.0.1:9090/proxies
curl http://127.0.0.1:9090/group
curl http://127.0.0.1:9090/proxies/auto
curl http://127.0.0.1:9090/providers/proxies
curl http://127.0.0.1:9090/providers/proxies/subscription
curl http://127.0.0.1:9090/providers/rules
curl http://127.0.0.1:9090/providers/rules/ads
curl -X PUT http://127.0.0.1:9090/providers/proxies/subscription
curl -X PUT http://127.0.0.1:9090/providers/rules/ads
curl http://127.0.0.1:9090/rules
curl http://127.0.0.1:9090/connections
curl http://127.0.0.1:9090/memory
curl 'http://127.0.0.1:9090/dns/query?name=example.org&type=AAAA'
curl -X POST http://127.0.0.1:9090/cache/dns/flush
curl -X POST http://127.0.0.1:9090/cache/fakeip/flush
curl -X DELETE http://127.0.0.1:9090/connections
curl -X PUT -H 'Content-Type: application/json' \
  -d '{"name":"proxy"}' http://127.0.0.1:9090/proxies/auto
curl http://127.0.0.1:9090/proxies/GLOBAL
curl -X PUT -H 'Content-Type: text/plain;charset=UTF-8' \
  -d '{"name":"auto"}' http://127.0.0.1:9090/proxies/GLOBAL
curl -X PATCH -H 'Content-Type: application/json' \
  -d '{"mode":"global"}' http://127.0.0.1:9090/configs
curl 'http://127.0.0.1:9090/proxies/DIRECT/delay?url=http://www.gstatic.com/generate_204'
curl 'http://127.0.0.1:9090/group/auto/delay?url=http://www.gstatic.com/generate_204'
curl http://127.0.0.1:9090/providers/proxies/subscription/healthcheck
```

`GET /configs` 返回仪表盘相关的通用设置：`mode`、`log-level`、`port`（HTTP
入站）、与 `port` 相同的 xudao 扩展字段 `http-port`、`socks-port`、`mixed-port`、
`allow-lan`、`bind-address`、`ipv6`、`unified-delay`、`tcp-concurrent`、
`find-process-mode`、`interface-name`、`routing-mark` 和 `sniffing`。`secret`
永远不会返回。`tun`、`redir-port` 和 `tproxy-port` 不返回，因为引擎不暴露
运行时 TUN 状态，混合透明入站也无法区分 REDIRECT 和 TPROXY。

`GET /group` 的 `proxies` 数组列出当前生效的代理组。`GET /group/<name>` 按名称精确匹配并返回单个组。
两个接口都接受末尾的斜杠。
`/proxies` 与 `/providers/proxies` 为同一 provider 节点返回相同的 `alive`、
`delay` 和最近的 `history`。`/proxies` 也会返回代理组配置的 `icon`。代理组还包含
`type`、`now`、`all`、`alive`、`delay` 和 `history`。由于健康状态按出站记录，代理组的
延迟和历史反映其当前选中的成员。`GET /proxies/<name>` 返回单个代理或组的同一对象，名称未知时返回
404。`/providers/proxies`、`/providers/proxies/<name>`、`/providers/rules`
和 `/providers/rules/<name>` 提供 Clash 兼容的 provider 元数据，包括每个节点
的类型、存活状态、延迟、历史和规则数量。`/rules` 返回配置的规则而非展开后的
provider 条目：`RULE-SET`、`GEOSITE` 或 `GEOIP` 条目仍是一条规则，其 payload
是 provider 名称或 geo 代码，与 mihomo 一致。`GET /connections` 返回受跟踪连接的快照，
包括字节计数、路由信息和进程常驻内存。升级到 WebSocket 后会立即发送第一份快照，
之后每隔 `interval` 毫秒发送一次（250–60,000，默认 1,000）。
在 Linux 上，`tcpAdmission` 显示实际上限、已占用的名额（含握手中的连接）和
[准入计数](docs/i18n/zh-CN/config.md#仪表盘连接和内存快照)。
Linux 快照还包含 `udpQueues`，显示透明 UDP 队列的字节上限、预留字节数、峰值和丢包计数。
`DELETE /connections` 或 `DELETE /connections/<id>` 可终止受跟踪的 TCP 和 UDP 流，
包括取消正在建立的出站连接。
`/traffic` 是 WebSocket，每秒发送一次 Clash 风格的
`{"up":<增量>,"down":<增量>}`；`/logs` 是 WebSocket，推送
`{"type":"info","payload":"..."}` 格式的 tracing 日志。每个控制器的 `/traffic` 和 `/logs`
各有 8 个 WebSocket 名额，`/connections` 与 `/memory` 共用另外 8 个。超额升级请求返回
HTTP 429。写入超时 5 秒后断开连接。

`GET /proxies/<name>/delay?url=...` 会通过当前选中路由执行一次按需 HTTP(S)
探测，记录成功结果并返回 `{"delay":<毫秒>}`，失败则返回 504。
`GET /group/<name>/delay?url=...` 返回成员名称到延迟的映射，探测失败或在时限内
未能启动探测的成员记为 `0`。仪表盘探测与定时健康检查共享 16 个并发名额。
两个端点均接受以毫秒为单位的 `timeout`（1–60,000，默认 5,000）。组内成员共享同一
时限，包括等待并发名额的时间。`expected` 接受最多 28 个 HTTP 状态码或闭区间，
状态码须在 100–599 之间。各项可用 `/` 或 `,` 分隔，例如 `200/204,400-404`。
`expected=*` 或 `expected=` 接受任意状态码，省略 `expected` 时接受任意 2xx 状态码。
无效的 `timeout` 或 `expected` 值以及超过 8 KiB 的原始查询字符串返回 400。

`GET /providers/proxies/<name>/healthcheck` 使用 provider 的健康检查 URL（未设置
时使用默认健康 URL）按需探测 provider 中的每个节点，探测结束后返回 204。
启用健康检查的 provider 还会按自己的周期检查所有节点。启用 `lazy` 时，首次使用会启动该周期。
向 `/providers/proxies/<name>` 或 `/providers/rules/<name>` 发送 PUT 会等待指定提供者更新，
成功后返回 204。[单个提供者热更新](docs/i18n/zh-CN/provider-live-updates.md)

在 Linux 和 Android 上，`GET /memory` 返回一份 `{"inuse":<常驻字节>,"oslimit":0}`
快照。升级到 WebSocket 后会立即发送第一份样本，之后每秒发送一次。
`/memory` 和 `/connections` 共用进程常驻内存采样。设置了控制器密钥时，
仪表盘可在 WebSocket 升级请求中通过 URL 编码的 `token` 传入密钥。
普通 HTTP 请求使用 `Authorization: Bearer <secret>`。控制器未设置密钥时，
这两个端点仅接受来自允许来源的跨源浏览器 WebSocket 请求。

在 `global` 模式下，新流量使用 `GET /proxies/GLOBAL` 返回的路由目标。显式配置的
`GLOBAL` 代理组或出站保留原有策略。若未配置，xudao 会在运行时创建一个 `Selector`，
成员包括其他所有代理组和全部出站（含 `DIRECT` 和 `REJECT`）。在手动选择成员或恢复有效
选择之前，仍优先使用第一个代理组。没有代理组时使用第一个代理节点，两者都没有时才用 `DIRECT`。

仅当 `type` 为 `Selector` 时，才能用 `PUT /proxies/GLOBAL` 选择 `all` 中的成员。
选择成功后，`now` 显示当前成员，路由模式保持不变，接口返回 `200` 和 `{}`。
`PATCH /configs` 可将新连接和 UDP 流的路由模式切换为 `rule`、`global` 或 `direct`。
切换成功或重复设置当前模式均返回 `204`。已有流量沿用原来的路由，切换结果不会写回配置文件。

可选的 eBPF 快速路径回退后仍可切换模式。若目标模式与 `ebpf.require = true` 冲突，或无法安全切换，
PATCH 返回 `409 Conflict`，当前路由保持不变。两个写接口都接受有大小限制的 JSON 请求体，
可使用 `application/json`、MetaCubeXD 使用的 `text/plain`，也可省略 `Content-Type`。
无需关闭 Bearer 认证或放宽 CORS 允许列表。[仪表盘代理选择与模式切换](docs/i18n/zh-CN/config.md#仪表盘代理选择与模式切换)

浏览器仪表盘可使用 mihomo YAML 的 `external-controller-cors` 配置块：

```yaml
external-controller-cors:
  allow-origins:
    - https://dashboard.example
  allow-private-network: true
```

配置后，允许的来源会收到 `Access-Control-Allow-Origin` 和 `Vary: Origin`；
预检请求无需 secret 即可得到响应，因为浏览器不会在预检中附带
`Authorization`。未配置该块时 CORS 关闭，原生 TOML 暂不暴露此设置。API 永远
不会设置 `Access-Control-Allow-Credentials`。在无 secret 的回环 API 上使用通配
来源会让任意网页读取 API；应优先使用明确的来源列表。

`GET /dns/query?name=example.org&type=A` 通过当前解析器的上游策略和缓存查询真实 DNS
记录。类型助记符区分大小写，默认 `A`。省略名称或传空名称会查询根域 `.`。域名使用 ASCII，
每个标签至多 63 字节，去掉末尾点后总长至多 253 字节，原始查询串上限为 1 KiB。
应答包含数值型 `Status`、`Question` 及 `TC`、`RD`、`RA`、`AD`、`CD` 标志。
有记录时返回 `Answer`、`Authority` 或 `Additional`。`NXDOMAIN` 对应 HTTP 200 和
`Status` 3。参数无效返回 400，DNS 已禁用、上游交换失败或超过 5 秒时限均返回 500。
每个控制器最多同时处理 16 个查询，超出时返回 429。

`POST /cache/dns/flush` 清除普通 DNS 应答缓存，返回无正文的 204，DNS 已禁用时也如此。
已有 Fake-IP 映射和之前清理映射时设置的地址保留期限继续有效。两个清理端点都检查配置的
Bearer 密钥，并对无密钥控制器上的浏览器跨源请求检查来源。

`POST /cache/fakeip/flush` 清除当前解析器中域名与 Fake-IP 的双向映射，返回
`204 No Content`。已建立的 TCP 连接和 UDP 流可以继续传输。客户端若要使用已清除
映射的地址建立新连接，需要重新解析域名。清除的地址至少保留一个当前的应答 TTL，
且须等此前发出的 A 记录全部过期才能复用。池中没有可安全分配的地址时，需合成地址的 A 查询返回
`SERVFAIL`。未设置 secret 时，浏览器跨源发送的刷新请求
须匹配 CORS 允许的来源，否则返回 `403 Forbidden`。[ADR 0023](docs/adr/0023-fake-ip-cache-flush.md)

控制器监听非回环地址时，若 `secret` 缺失、为空字符串或仅含空白字符，原生 TOML 和
mihomo YAML 都会触发配置警告 `[api-secret-blank]`。xudao 仍按原配置的监听地址和密钥启动。
密钥缺失或为空字符串时，任何能访问 API 的人都可以更改路由，无需认证。
密钥非空时，xudao 使用原值校验 `Authorization: Bearer <secret>`，包括所有空白字符。
[控制接口与代理端口的访问控制](docs/i18n/zh-CN/config.md#控制接口与代理端口的访问控制)

## 重载

发送 SIGHUP 校验并重载配置：

```sh
kill -HUP "$(pidof xudao)"
```

守护进程加载并校验新文件，构建并校验完整的新路由快照，然后原子发布；不会
重新 exec，也不会重启进程。新的 TCP 连接和 UDP 流使用新快照；已建立的流继续
使用其启动时的快照。规则、出站、代理组、同一监听地址上的 DNS nameserver 和
策略、嗅探设置、模式、geo 数据、provider 定义以及 eBPF 规则映射计划都在进程
内生效。连接跟踪、健康历史、真实 IP 到域名的映射和仍然有效的 select 组选择
都会保留。

重载前后都启用 fake-IP 且 IPv4 网络地址和前缀长度相同时，Linux 守护进程会保留符合条件的映射、
分配游标和仍在保留期内的地址。`profile.store-fake-ip` 只控制磁盘持久化。
单独更新提供者和定时更新 geo 数据时沿用当前分配器。[重载详情](docs/i18n/zh-CN/config.md#linux-配置重载)

重载会在发布用户态快照前暂停转发 TC 和本机 TCP DIRECT 对新流的准入。只有在 `rule`
模式下才会启用符合条件的内核计划。若新配置不支持必需的快速路径，`ebpf.require = true`
会拒绝重载并保留旧配置。交换前的映射或安装失败会保留旧配置。交换后若恢复失败，
快速路径保持禁用，新配置继续生效。已有直连流的 conntrack 决策保持不变。
[重载规则](docs/config.md#57-in-process-reload)期间，UDP 套接字投递保持运行。

无效重载会保留上一份快照并记录错误。更改 `max_tcp_connections` 或以下设置需要重启守护进程。

- 非透明入站的集合、名称、监听地址或协议；
- 透明入站的集合、名称、监听地址或 `block_quic`；
- 任意 `tun` 变更；
- 任意 `[ebpf]` 变更（`enable`、`interfaces`、`require`、`max_rules`、
  `local_tcp`、`udp_socket` 或 `tcp_socket`）；
- 启用/禁用 DNS 监听器或修改其监听地址；
- 派生出的出站套接字 mark 发生变化。

API 监听地址或 secret 变更会在重载前被拒绝；日志级别过滤器只安装一次，因此
`log-level` 变更会通过 API 反映配置值，但要重启进程才会生效。

单个提供者的更新与 SIGHUP 串行发布。更新依据正在使用的提供者定义，仅校验该提供者及其
关联的路由和组。[单个提供者热更新](docs/i18n/zh-CN/provider-live-updates.md)

## 文档

- [架构](docs/architecture.md)
- [工程规范](docs/engineering.md) · [Linux 可选测试](docs/engineering.md#opt-in-linux-tests)
- [配置](docs/config.md)
- [国际化](docs/i18n.md)
- [许可证](docs/licensing.md)

## 许可证

GPL-3.0-only，见 [`LICENSE`](LICENSE)。
