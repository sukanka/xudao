# Android VPN 配置

启动和重载时，在引擎管理线程调用 `xudao_android::config::load(private_dir, config_path, mtu)`。返回的 `xudao_config::LoadedConfig` 包含归一化的配置快照和警告。传入配置文件的绝对路径以及 `VpnService.Builder.setMtu` 使用的 MTU。可信根目录应独立取自应用内部存储上下文。使用该目录的规范路径构造配置路径，以便在加载前解析系统目录别名。Android 和 Linux 主机均可使用权限为 `0700` 的专用目录。

将 `loaded.config` 传给 `Engine::new`，用 `Arc` 持有引擎，再调用并等待 `start_embedded()`。重载时使用当前 VPN 的 MTU 重新加载文件，将得到的配置传给 `RunningServer::reload`。DNS 和定时健康检查会在验证成功后启动。重载失败时，引擎继续使用当前配置。[嵌入式引擎生命周期](../../android-native.md#embedded-core-lifecycle)

## 私有文件

将 `.toml`、`.yaml` 或 `.yml` 配置和本地数据保存在可信目录下。文件权限建议为 `0600`。更新时在同一目录创建临时文件，写入后调用 fsync，再通过重命名原子替换现有文件。

加载器基于目录描述符调用 `openat`，逐级使用 `O_NOFOLLOW` 打开路径。它检查已打开文件的所有者、权限、类型和大小，并通过同一描述符读取内容。根路径、中间目录或最终文件名含符号链接时验证失败。配置或数据路径包含 `..` 也会失败。可信目录和数据子目录须归应用所有，并防止其他用户写入。

配置文件上限为 4 MiB。两种前端均支持本地规则提供器，mihomo 前端还支持本地代理提供器及其代理组。相对路径以配置文件所在目录为基准。单个提供器上限为 8 MiB，一次加载的提供器数据总计最多 64 MiB。未引用的本地规则提供器也会接受文件检查。定时轮询、手动刷新和发布前的检查都使用原目录描述符，即使目录已被重命名。替换文件未通过验证时，引擎继续使用上次成功加载的提供器。`AndroidForwarder::reload` 也通过启动时打开的目录描述符读取配置。[数据包转发器](../../android-forwarder.md)

HTTP 提供器以及声明了 `url` 的提供器均返回 `E_UNSUPPORTED`，包括未引用的定义、已有缓存和使用 `DIRECT` 下载选择器的定义。检查发生在查找缓存和引导下载之前。加载期间，代理组和提供器的健康检查 URL 仅作为配置数据保存。

本地 GeoIP 和 GeoSite 数据库支持显式路径，也可在配置文件所在目录自动查找，每个文件上限为 256 MiB。快照持有已检查的数据库描述符，后续 DNS 匹配器通过 `/proc/self/fd` 打开同一 inode。使用这些路径时应保持配置快照存活。

## VPN 设置

| 设置                                                      | 实际行为                                                                                                            |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `tun.enable`、设备、协议栈及 Linux 路由开关               | `tun.enable` 设为 false。加载器对忽略的开关给出警告，保留其值用于重载比较。                                         |
| `tun.mtu`                                                 | 有效值取自 VPN MTU。显式值必须与之相同。参数范围为 576–65535。                                                      |
| 排除路由、路由选择列表、显式路由标记、启用或强制要求 eBPF | 返回 `E_UNSUPPORTED`。                                                                                              |
| 入站监听器及控制 API                                      | 加载器将其清除并给出警告。嵌入式配置可省略监听器。                                                                  |
| `dns.listen`、`dns.enable`、`tun.dns-hijack`              | 监听地址设为 `127.0.0.1:0`。启用 DNS 后引擎使用实际分配的端口。显式 DNS 劫持条目会产生警告。                        |
| `general.max_tcp_connections` / `max-tcp-connections`     | 显式值 1 到 1024 会设置 TCP adapter 的活动流上限。默认值仍为 256。更改生效上限需要重启。超过 1024 返回 `E_CONFIG`。 |
| 规则、代理组、出站、DNS 策略、嗅探器及进程匹配模式        | 由共享前端保留。Android 在可用时提供 UID 归属信息。                                                                 |

使用 `AndroidForwarder::start` 和 `AndroidForwarder::reload` 应用配置中的 TCP 流上限。转发器以生效的 `TcpLimits` 创建 TCP adapter，并拒绝在运行中更改上限。单独创建的嵌入式 `Engine` 不包含 Android TCP adapter，无法控制 `general.max_tcp_connections`，也不会改变活动流预算。

`AndroidConfigError::code()` 对无效路径参数或 VPN MTU 返回 `1`（`E_INVALID_ARGUMENT`），对文件、解析、验证错误或 MTU 不匹配返回 `2`（`E_CONFIG`），对不支持的功能返回 `10`（`E_UNSUPPORTED`）。错误消息可以通过 JNI 返回，不包含提供器凭据或解析输入。

[ADR 0011 §5.1](../../adr/0011-android-vpnservice.md#51-config-source-and-validation)
