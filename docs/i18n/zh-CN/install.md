# 在 Linux 上安装 xudao

[English](../../../INSTALL.md) | 简体中文

软件包要求 Linux 6.18 或更高版本，并使用 systemd。另见
[从 mihomo 快速迁移并启用 eBPF](../../../README.zh-CN.md#从-mihomo-快速迁移并启用-ebpf)
和[在当前会话中显示进程名](#在当前会话中显示进程名可选)。

## 选择软件包

升级前请保留旧版软件包，妥善备份 `/etc/xudao` 和 `/var/lib/xudao`。
Debian 和 RPM 软件包升级时可能会重启正在运行的服务。Arch 需手动重启服务才能切换到新版本。

选择[最新稳定版](https://github.com/sukanka/xudao/releases/latest)，或用标签以 `nightly-` 开头的[每夜构建版](https://github.com/sukanka/xudao/releases)测试新改动。
从同一版本下载与发行版和 CPU 架构匹配的软件包及 `SHA256SUMS`。
运行 `sha256sum --check --ignore-missing SHA256SUMS`，确认所选文件显示 `OK`。
按发行版选择一条命令，将 `0.2.4` 示例中的文件名换成实际下载的文件名。

| 发行版                                                          | 安装本地软件包                                      | 首次安装                            |
| --------------------------------------------------------------- | --------------------------------------------------- | ----------------------------------- |
| [Debian](../../packaging-linux.md#install-upgrade-and-remove)   | `sudo apt install ./xudao_0.2.4-1_amd64.deb`        | 仅在 `config.toml` 不存在时复制示例 |
| [Fedora](../../packaging-linux.md#install-upgrade-and-remove-1) | `sudo dnf install ./xudao-0.2.4-1.x86_64.rpm`       | 仅在 `config.toml` 不存在时复制示例 |
| [Arch Linux](packaging-linux.md#安装升级回滚与卸载)             | `sudo pacman -U ./xudao-0.2.4-1-x86_64.pkg.tar.zst` | 需要自行准备 `config.toml`          |

首次安装不会启动 `xudao.service`，也不会设置开机自启。`.tar.gz` 压缩包中的 `config.full.toml` 和
`config.full.zh-CN.toml` 与 `minimal.toml`、`xudao` 位于同一目录。解压不会创建服务账号或安装
systemd 单元。详见[手动安装指南](../../../packaging/README.md)。

## 准备服务配置

服务读取的是 **`/etc/xudao/config.toml`**，请先备份再编辑。Debian、RPM 和 Arch 软件包都提供以下示例，
所有用户均可读取，请勿在其中填写密钥。

| 安装路径                                  | 用途                                                      |
| ----------------------------------------- | --------------------------------------------------------- |
| `/usr/share/xudao/config.toml.example`    | 用于新建配置的[最简 TOML](../../../examples/minimal.toml) |
| `/usr/share/xudao/config.full.toml`       | [英文原生 TOML 完整注释版](../../../examples/full.toml)   |
| `/usr/share/xudao/config.full.zh-CN.toml` | [中文原生 TOML 完整注释版](full.toml)                     |

**新建原生配置。** Debian 和 RPM 首次安装时仅在配置文件不存在时复制最简示例。Arch 用户需[在文件不存在时手动复制](packaging-linux.md#安装升级回滚与卸载)。
最简示例和完整示例默认都只监听回环地址，流量全部走 `DIRECT`。完整示例中的可选配置（包括依赖外部数据的部分）均已注释。
请按需复制配置项，已有的表只合并键值，不要重复声明表头。替换占位值，并将具体规则放在兜底的 `match` **之前**。[启动前先检查配置](#检查配置并按需启动)。

**沿用 mihomo YAML。** 保留原配置。首次迁移时，把副本放在 `/etc/xudao/mihomo.yaml`。
整个 `/etc/xudao/config.toml` 可以只写下面两行。

```toml
version = 1
include = "mihomo.yaml"
```

已有 TOML 配置时，请先对照[合并规则](config.md#引用单个-mihomo-yaml-文件)检查。
显式写入的 TOML 设置优先。例如，保留最简或完整示例中的
`[[rules]]` 会把 YAML 的**全部规则**替换成一条 `DIRECT` 规则。

- [服务](../../../packaging/common/xudao.service)以 `xudao:xudao` 身份运行。主配置和引用的 YAML 文件的属主和属组都应设为
  `xudao:xudao`，权限设为 `0600`。`ProtectHome=yes` 会隐藏用户主目录，通过符号链接也无法访问。
- 文件型 provider 的相对路径从只读的 `/etc/xudao` 解析。HTTP provider 的相对缓存路径和 profile
  状态文件位于可写的 `/var/lib/xudao`。也要检查绝对路径。[下载订阅需要走代理](provider-fetch-routing.md)时，
  请备好可信的缓存，或准备一个不依赖该订阅的可用节点。
- 用 `ss -lntu` 检查代理、DNS 和控制接口的端口。切换前先解决端口冲突，确认 mihomo 或其他 VPN
  已不再接管同一批流量。详见 [Linux 流量接管](linux-capture.md)。

## 按需准备路由和 DNS 使用的地理数据

每个数据库都可以单独选择获取方式。你可以把可信的 V2Ray 数据库文件（`GeoIP.dat` 或 `GeoSite.dat`）
放在 `/etc/xudao`，也可以为它配置下载地址。
本地文件优先于 `/var/lib/xudao/.xudao-geo/` 中来源匹配的托管缓存。
`GEOIP,LAN` 和 `GEOIP,PRIVATE` 使用内置网段。

如果选择[自动获取](geosite.md#linux-自动获取)，请把以下设置合并到 YAML 中。将示例 URL 换成可信的下载地址，
将 `Proxy` 换成已有可用节点或策略组的名称。规则模式下，为每个下载域名添加一条 `DOMAIN` 规则，
放在范围更大的规则和兜底规则之前。

```yaml
geodata-mode: true
geodata-loader: standard
geox-url:
  geoip: https://data.example.invalid/geoip.dat
  geosite: https://data.example.invalid/geosite.dat
rules:
  - DOMAIN,data.example.invalid,Proxy
  # Keep the remaining rules in their original order.
```

冷启动时，`run` 会先直连下载缺失且已配置来源的数据库，每个库最多尝试 5 秒。遇到临时故障时，
服务可以先启动，再按当前路由模式重试，即使关闭 `geo-auto-update` 也会重试。上述 `DOMAIN` 规则在重试时生效。
数据无效、证书校验失败，或路由所需的数据库既无本地文件和缓存，也未配置来源，仍会导致启动失败。

> **数据库尚未就绪时，流量可能绕过代理。** xudao 会跳过依赖该库的规则和 DNS 匹配项，
> 原本应走代理的流量可能命中最后的 `MATCH,DIRECT`。如果不能接受直连，请先备齐数据并通过离线检查，再接管流量。

## 检查配置并按需启动

以服务账号在服务的工作目录中运行检查。

```sh
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml
```

`--offline` 不联网、不写盘，缺少 provider 内容或必需的地理数据（包括仅供 DNS 使用的 GeoSite）时检查失败。
`--strict` 会将配置加载时的警告视为错误，例如忽略了某个选项或跳过了某个节点。未加 `--offline` 时，
[`check`](cli.md) 仍可下载并写入缓存。检查期间地理数据下载失败会直接报错。

- 现在启动服务，执行 `sudo systemctl start xudao.service`。
- 需要开机自启，执行 `sudo systemctl enable xudao.service`。
- 正在运行的服务要切换到新程序，或应用监听、TUN、eBPF 设置变更，执行
  `sudo systemctl restart xudao.service`。重启会中断连接。只改规则时可参阅[重载说明](cli.md)。

用 `systemctl status xudao.service` 和 `sudo journalctl -b -u xudao.service -n 50` 查看服务状态和日志。
看到 `[geo-download-deferred]` 后，留意 `geo-retry-failed` 或 `geo-retry-succeeded`。
透明模式下可用 `sudo xudao status` 查看接管状态。分别新建直连和代理连接，验证流量能否按预期送达。

## 在当前会话中显示进程名（可选）

`xudao.service` 不会为特定 UID 启动套接字。软件包提供的 `user@.service.d/xudao-process.conf`
会在 systemd 用户管理器启动时一并启动 `xudao-process@%i.socket`。安装时已经登录的用户可能需要手动启动一次。

请在**普通登录用户的终端**中检查这个**系统级单元**，命令里不要加 `--user`。
`id -u` 会取当前用户的 UID，`1000` 只是示例。

```sh
systemctl is-active "xudao-process@$(id -u).socket"
```

如果套接字尚未启动，又希望马上看到进程名，只需启动套接字。

```sh
sudo systemctl start "xudao-process@$(id -u).socket"
```

无需执行 `enable`，systemd 会按需启动 `xudao-process@.service`。请**新建一条本机连接**，在 Yacd 中查看进程名，
或检查 [GET /connections](control-api.md) 返回的 `metadata.process` 和 `metadata.processPath`。
已有连接保留建立时的记录。

默认的 `find-process-mode: strict` 只在规则执行到 `UID`、`PROCESS-NAME` 或 `PROCESS-PATH` 条件时查询。
`always` 会尝试查询每个可归属的新流，`off` 关闭查询。即使查不到可执行文件，已核实的套接字 UID 仍然可用。
查询限制和升级步骤见 [Linux 连接进程归属](linux-process.md)。
