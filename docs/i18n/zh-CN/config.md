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
