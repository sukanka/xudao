# xudao

<img align="right" src="assets/logo.svg" width="96" height="96" alt="xudao 标志">

[English](README.md) | 简体中文

xudao（隧道）是一款用 Rust 编写的透明代理，面向 Linux 和 Android。
它支持原生 TOML 配置，也能[直接读取 mihomo YAML](docs/i18n/zh-CN/config.md)，目前兼容其中的部分配置项。

**项目仍处于早期开发阶段。** Linux 版支持 HTTP 和 SOCKS5 入站、TCP 和 UDP 透明代理、
fake-IP DNS、规则分流和可选的 eBPF 加速。出站协议包括 Shadowsocks、Trojan、VLESS、
VMess AEAD、Hysteria2 和 TUIC v5。

[Android 应用](docs/i18n/zh-CN/android-app.md)要求 **Android 14（API 34）或更高版本**。
原生 Compose 客户端使用 `VpnService`，无需 root，也没有额外的内核版本要求。
CI 仅在 API 34 x86_64 模拟器上运行流量冒烟测试和插桩测试。其他模拟器、真机、arm64 运行、
16 KB 页面系统上的原生库加载、电池消耗和吞吐量仍待验证。

[安装指南](docs/i18n/zh-CN/install.md) · [选择配置](#选择配置) · [从 mihomo 迁移](#从-mihomo-快速迁移并启用-ebpf) · [构建与运行](docs/i18n/zh-CN/cli.md) · [功能与限制](docs/i18n/zh-CN/features.md)

## 下载 Linux 版

Linux 6.18 及以上版本可下载[最新稳定版](https://github.com/sukanka/xudao/releases/latest)（`vX.Y.Z`）。
如需测试 `master` 上的新改动，可在[全部版本](https://github.com/sukanka/xudao/releases)中选择标签以 `nightly-` 开头的每夜构建版。
每夜构建版仅在可信的 Linux 网络命名空间验证任务成功后发布。

- [Arch Linux](docs/i18n/zh-CN/packaging-linux.md#安装升级回滚与卸载) · `.pkg.tar.zst` · `x86_64`、`aarch64`
- [Debian](docs/packaging-linux.md#install-upgrade-and-remove) · `.deb` · `amd64`、`arm64`
- [Fedora](docs/packaging-linux.md#install-upgrade-and-remove-1) · `.rpm` · `x86_64`、`aarch64`
- 压缩包 · `xudao-linux-amd64.tar.gz` 和 `xudao-linux-arm64.tar.gz`

从同一版本下载 `SHA256SUMS`。在下载目录中运行 `sha256sum --check --ignore-missing SHA256SUMS`，
确认下载的文件通过校验后再安装。

## 选择配置

| 需求                                    | 从这里开始                                                                                                                        |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| 在 `127.0.0.1:7890` 试用 HTTP 或 SOCKS5 | [最简 TOML](examples/minimal.toml) — 默认 `DIRECT`，不接管系统流量                                                                |
| 查找原生配置项                          | [中文完整注释版 TOML](docs/i18n/zh-CN/full.toml) · [配置指南](docs/i18n/zh-CN/config.md)                                          |
| 沿用已有的 mihomo 配置                  | [最简 YAML](examples/minimal.yaml) · [兼容范围](docs/config.md#5-mihomo-yaml-frontend) · [在 TOML 中引用 YAML](#准备-mihomo-配置) |
| 在 Linux 上接管流量                     | [混合 TUN](examples/tun.toml) · [显式 TPROXY](examples/tproxy.toml) · [运行要求](docs/i18n/zh-CN/linux-capture.md)                |

完整参考示例默认也只监听回环地址，流量全部走 `DIRECT`。可选配置（包括依赖外部数据的示例）均已注释。
请只将需要的设置复制到私有 `.toml` 文件中。在仓库根目录执行以下命令可检查示例，也可将路径换成编辑后的文件：

```sh
xudao check --offline --strict -f docs/i18n/zh-CN/full.toml
```

通过软件包安装？[查找随包示例并检查服务配置](docs/i18n/zh-CN/install.md#准备服务配置)。

## 从 mihomo 快速迁移并启用 eBPF

### 准备 mihomo 配置

- 备份 mihomo 配置以及已有的 xudao 配置和状态数据。使用经过校验、内嵌 eBPF 对象的 Linux 软件包。
- 将原配置复制为 `/etc/xudao/mihomo.yaml`。两份配置文件都应允许 `xudao` 读取并限制其他用户访问，
  例如将所有者设为 `xudao`，权限设为 `0600`。
- 确认 `xudao` 能读取本地节点和规则文件，并且至少有一个可用的代理节点。
  若使用相对路径，服务会从 `/etc/xudao` 读取文件型 provider，把 HTTP provider 的缓存写入
  `/var/lib/xudao`。服务无法访问你的主目录。
- 可将可信的 `GeoIP.dat` 和 `GeoSite.dat` 放在 `/etc/xudao`。如需[自动下载](docs/i18n/zh-CN/geosite.md#linux-自动获取)，
  可在 mihomo YAML 文件中设置 `geodata-mode: true`、`geodata-loader: standard` 和 `geox-url`。
  在规则模式下，若重试下载需要走代理，请将 `DOMAIN,geo.example.org,Proxy` 放在匹配范围更广的规则和 `MATCH` 之前。
  将示例中的域名换成实际下载域名，`Proxy` 换成无需 Geo 数据即可使用的已有代理组。

软件包自带的 [systemd 服务](packaging/common/xudao.service) 运行 `xudao run -d /etc/xudao -f /etc/xudao/config.toml`。
最简的 `/etc/xudao/config.toml` 只需以下两行。它们必须放在所有表头之前。

```toml
version = 1
include = "mihomo.yaml"
```

[TOML 中显式设置的值](docs/i18n/zh-CN/config.md#引用单个-mihomo-yaml-文件)优先。
要保留 YAML 的规则，请在 TOML 中省略 `rules`。保留示例中的 `[[rules]]` 会把 YAML 的**全部规则**替换为 `DIRECT`。
即使跳过下一步，也请检查从 YAML 继承的监听端口、`tun` 和 `ebpf` 设置。

### 可选的桌面 eBPF 配置

<a id="linux-透明模式"></a>请确认 Linux 内核版本为 6.18 或更高，支持 BTF（`/sys/kernel/btf/vmlinux`）和 TCX。
还需支持 TPROXY 的 nftables、iproute2，以及供 UDP 回退使用的 `/dev/net/tun`。
如需在 `lo` 上启用 TCP 和 UDP 套接字路径，可在同一份 TOML 中加入以下两段。

```toml
[tun]
enable = true

[ebpf]
enable = true
tcp_socket = true
udp_socket = true
interfaces = []
local_tcp = false
require = false
```

`tun.enable` 控制[透明代理](docs/i18n/zh-CN/linux-capture.md)。Linux 上 `ebpf.enable` 默认为 `true`，单独设置它不会挂载任何程序。
`local_tcp = false` 可避免沿用 YAML 中的本机 TCP 直连加速设置。`interfaces = []` 只跳过转发流量的 TC 分类。
若要在网关上为转发流量挂载 TC，只填写 LAN 侧的入站接口，排除 WAN、`lo` 和 TUN 设备。
`require = false` 允许两条路径独立回退，TCP 可改用 REDIRECT，UDP 可改用 TUN。

### 检查配置并切换服务

<a id="运行"></a>以服务账户身份在服务工作目录中做一次只读检查。

```sh
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml
```

`--offline` 遇到缺失的 provider 数据或必需的 Geo 数据库时会报错。`--strict` 会将配置加载警告视为错误。
若允许 `check` 联网下载并写入缓存，可去掉 `--offline`。
`check` 通过直连下载托管的 Geo 数据，下载失败就会报错。

冷启动时，若 Geo 下载源暂时不可用，`run` 可以先启动，再按当前路由模式重试。
**数据就绪前，xudao 会跳过依赖它的规则和 DNS 匹配项。** 流量可能因此命中后面的兜底规则，
例如 `MATCH,DIRECT`。

准备切换时，先解决与 mihomo 或其他代理的端口占用和流量接管冲突。
若服务尚未运行，可用 `sudo systemctl start xudao.service` 启动。
若服务已在运行，修改 `tun` 或 `ebpf` 后需执行 `sudo systemctl restart xudao.service` 才能生效。

### 查看 Linux 捕获状态

```sh
sudo xudao status
sudo journalctl -u xudao.service -b -n 100 --no-pager
```

`check` 通过并不代表 eBPF 已挂载。若使用上面的桌面配置，请在最近一次启动日志中查找
`eBPF TCP socket datapath started` 和 `eBPF UDP socket datapath started`，并留意回退警告。
缺少 `bpftool` 时挂载状态显示为 `unknown`。即使捕获状态为 `absent`，`status` 也可能返回成功。
可新建 TCP 和 UDP 连接，对比前后的计数器。仅凭 `active-looking` 无法确认流量已送达。

### 可选的进程归属查询

本机的 `PROCESS-NAME` 和 `PROCESS-PATH` 规则可借助[登录用户的进程观察器](docs/i18n/zh-CN/linux-process.md)识别进程。
软件包为 `user@.service` 安装了配置片段，下次启动用户管理器时会请求启动对应的套接字。
`xudao.service` 不会启动这个套接字，观察器服务按需启动。

默认使用 `find-process-mode: strict`，只有在逐条检查规则时遇到进程或 `UID` 条件才会查询，
因此 `.socket` 已激活时，观察器的 `.service` 仍可能处于空闲状态。
如需为面板查询每条可归属的新 TCP 连接或 UDP 流的进程信息，可选用 `find-process-mode: always`。

在普通登录用户的终端中执行 `systemctl is-active "xudao-process@$(id -u).socket"` 查看状态。
若套接字未启动且当前会话需要它，可执行 `sudo systemctl start "xudao-process@$(id -u).socket"`。

## 文档

- [配置参考](docs/i18n/zh-CN/config.md) · <a id="重载"></a>[配置重载](docs/i18n/zh-CN/cli.md#重载) · [控制 API](docs/i18n/zh-CN/control-api.md)
- <a id="协议互通测试"></a>[协议互通测试](docs/i18n/zh-CN/features.md#协议互通测试) · [UDP 支持](docs/i18n/zh-CN/features.md#udp-支持) · [Android 应用](docs/i18n/zh-CN/android-app.md) · [Android VPN 服务](docs/android-service.md)
- [架构](docs/architecture.md) · [工程规范](docs/engineering.md) · [国际化](docs/i18n.md)

## 许可证

[GPL-3.0-only](LICENSE) · [许可与第三方声明](docs/licensing.md)
