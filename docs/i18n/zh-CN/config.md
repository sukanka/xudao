# Hysteria2 证书固定

在原生 TOML 出站、mihomo YAML 代理节点或代理提供者的节点中，将 `fingerprint` 设置为**整个 DER 编码证书**的 SHA-256 摘要。对于本地 PEM 证书，可用 `openssl x509 -in peer.pem -noout -fingerprint -sha256` 查看摘要，仅复制十六进制字节。两种配置均接受 64 位十六进制数字，大小写均可，可包含冒号和首尾空白。省略字段或使用空字符串时采用常规 TLS 策略。其他格式错误会导致配置校验失败，错误码为 `[hy2-fingerprint]`。mihomo 使用单独的 `client-fingerprint` 字段选择 ClientHello 特征。 [English](../../config.md#hysteria2-certificate-pinning) · [mihomo 实现](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/fingerprint.go)

| 配置                                        | QUIC 握手要求                                                                                                                                                              |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 未固定证书，`skip-cert-verify` 关闭（默认） | 按常规方式校验证书链和服务端名称。                                                                                                                                         |
| 未固定证书，`skip-cert-verify` 开启         | 对端须证明确实持有叶证书对应的私钥，跳过证书链和名称校验。                                                                                                                 |
| 已配置指纹，`skip-cert-verify` 任意取值     | 指纹决定信任对象。若叶证书完全匹配，直接信任该证书，自签名证书也可使用。若匹配签发者证书，对端须发送该证书，叶证书须通过以该签发者为信任锚的证书链、服务端用途和名称校验。 |

原生 TOML 中的开关名为 `skip_cert_verify`。所有模式都会验证 TLS 握手签名。指纹不匹配或固定的证书链无效时，握手在发送 Hysteria2 认证请求之前终止。TCP、UDP 和健康检查均遵循这一规则。固定签发者时会校验配置的 TLS 名称，IP 地址必须匹配证书中的 IP SAN。指纹与单独的 `name-cert-verify` 名称覆盖同时设置时，配置校验以 `[hy2-fingerprint-name]` 拒绝。更换固定的证书时须同步更新指纹。 [mihomo TLS 配置](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/ca/config.go)

# 出站 TCP 多路复用

[English](../../config.md#outbound-tcp-multiplexing)

VMess AEAD、VLESS 和 Trojan 可在 TCP 或 WebSocket 传输上通过 sing-mux 复用 TCP 流。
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
启用复用的出站仅支持 TCP 或 WebSocket，使用 HTTP/1.1 伪装、HTTP/2 或 gRPC 时，
原生 TOML 验证失败，Mihomo YAML 则跳过该节点并给出警告。

# 提供者缓存路径

[English](../../config.md#5-mihomo-yaml-frontend)

文件提供者与 Geo 数据库属于输入：相对路径以 `-d` 指定的数据目录（未指定时为配置文件所在目录）为基准解析。`type = "http"` 的 `path` 是缓存路径。Linux 上打包服务使用 `--directory /etc/xudao`，该目录在 `ProtectSystem=strict` 下为只读，因此相对的 HTTP 缓存路径会解析到 `/var/lib/xudao` 下并保留子目录（例如 `./rules/ads.yaml` 变为 `/var/lib/xudao/rules/ads.yaml`）。显式绝对缓存路径按原样使用，自定义数据目录保持 mihomo 的解析行为。会越出 `/var/lib/xudao` 的相对缓存路径（如 `../etc/...`）会以 `provider-cache-path` 拒绝。

代理提供者遵循同一规则：`type = "file"` 是相对数据目录解析的输入，`type = "http"` 在使用 `-d /etc/xudao` 时缓存到 `/var/lib/xudao` 下。

Linux 上的 mihomo YAML 还可从配置的来源获取缺失的 GeoIP 和 GeoSite 数据库。打包服务将托管缓存保存在 `/var/lib/xudao/.xudao-geo/`。[自动获取和定时更新](geosite.md#linux-自动获取)

Linux CLI 可通过 `profile.store-selected` 保存手动选择的组成员，通过 `profile.store-fake-ip` 保存 Fake-IP 映射。这两个开关默认关闭。[CLI 配置状态持久化](cli-profile.md)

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

Linux 使用内核 TCP 协议栈和 nftables 处理透明 TCP，并通过三层 TUN 处理 UDP。
`stack: mips` 可以载入，xudao 会提示忽略协议栈选择。混合数据路径会安装所需的
nftables 规则和策略路由。`auto-detect-interface` 由系统路由和出站套接字的
`0x4` 标记替代。`strict-route` 不会强制执行。

启用 `dns.enable` 后，`any:53` 和 `udp://any:53` 匹配转发的 UDP/53，
`tcp://any:53` 匹配转发的 TCP/53。其他选择器会产生警告。转发的 UDP DNS 通过
TUN 中继，并要求 DNS 套接字可通过对应的 IP 地址族访问。转发的 TCP DNS 连接由
透明 TCP 监听器接收，再通过带标记的套接字交给内置 DNS 服务，因此客户端和 DNS
监听地址可以使用不同的地址族。TCP DNS 使用两字节长度前缀，支持同一连接上的
多次查询，等待下一条请求时的空闲超时为 10 秒。两种传输均使用配置中的 DNS 策略，
包括 Fake IP 和上游选择。

本机 TCP/53 和 UDP/53 的重定向由 DNS 监听地址能否接收对应地址族的回环连接决定，
与转发流量的 `dns-hijack` 选择器无关。配置 TCP 劫持后，如果 DNS 绑定条件限制了
本机 TCP/53 重定向，启动时会提示。转发的 DNS 仍遵循内置绕过网段和
`route-exclude-address`。Android VPN 在启用 DNS 时按端口 53 捕获流量，
使用自身的数据路径。 [Mihomo TUN 文档](https://wiki.metacubex.one/config/inbound/tun/) · [Android VPN DNS](../../android-udp.md)

# DNS 上游路由

当上游选择器最终选中 `DIRECT` 时，解析器通过 `default-nameserver` 引导解析上游主机名，
避免再次进入选中该上游的 DNS 策略。选中 `REJECT` 或选择器未知时，本次上游请求失败。

[English](../../config.md#52-dns-resolver-and-engine-integration)

# DNS 应答缓存

[English](../../config.md#52-dns-resolver-and-engine-integration)

DNS 应答缓存默认最多 8192 项，以规范化后的 qname、qtype、qclass 和上游列表标识为键。条目按应答和授权记录中的最小 TTL 过期，命中缓存不会递减 TTL；Fake-IP 合成应答不进入缓存。

`cache-algorithm` 选择淘汰策略：`lru`（默认，最近最少使用）或 `arc`（自适应替换缓存）。两种策略都有固定上限，过期与淘汰互不影响。未知取值会使配置校验失败。原生 TOML 使用 `cache_algorithm`（别名 `cache-algorithm`），Mihomo YAML 使用 `cache-algorithm`。

# 出站 TCP 拨号

[English](../../config.md#59-outbound-tcp-dialing)

`tcp-concurrent`、`keep-alive-idle`、`keep-alive-interval` 和 `unified-delay`
作用于出站套接字拨号器，遵循 mihomo 语义，并保留每条连接的路由标记、套接字保护和解析器角色。

- `tcp-concurrent: true` 只解析一次目标，并发尝试所有地址，保留最先成功的连接并取消其余尝试。
  `false`（默认）并发尝试 IPv4 与 IPv6 两组地址，在每组内按顺序拨号并保留最先成功者。
  只有单个地址时直接拨号。
- 整个主机名拨号共用一个连接预算，每次尝试只使用剩余时间，因此不可达地址不会按解析地址数量放大超时。
- `keep-alive-idle` 和 `keep-alive-interval` 单位为秒。设置任一值即启用 `SO_KEEPALIVE`，
  并写入对应的 `TCP_KEEPIDLE` 或 `TCP_KEEPINTVL`。两者都省略时以操作系统默认值启用 keep-alive，
  值为 `0` 时该参数保持操作系统默认值。Android 上无论配置如何都禁用 keep-alive，与 mihomo 一致。
- `unified-delay: false`（默认）从建立出站连接之前开始计时，到收到第一个响应为止，
  包含连接与协议握手。`unified-delay: true` 先预热连接，再在同一连接上发送第二次 `HEAD`
  请求并只计时该请求，排除连接建立时间。若 HTTP 健康检查地址上的第二次请求失败，
  则返回第一次响应及其完整耗时。

这些选项从 mihomo 前端读取，原生 TOML 尚未暴露它们。
