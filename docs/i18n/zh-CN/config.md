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

# DNS 应答缓存

[English](../../config.md#52-dns-resolver-and-engine-integration)

DNS 应答缓存默认最多 8192 项，以规范化后的 qname、qtype、qclass 和上游列表标识为键。条目按应答和授权记录中的最小 TTL 过期，命中缓存不会递减 TTL；Fake-IP 合成应答不进入缓存。

`cache-algorithm` 选择淘汰策略：`lru`（默认，最近最少使用）或 `arc`（自适应替换缓存）。两种策略都有固定上限，过期与淘汰互不影响。未知取值会使配置校验失败。原生 TOML 使用 `cache_algorithm`（别名 `cache-algorithm`），Mihomo YAML 使用 `cache-algorithm`。
