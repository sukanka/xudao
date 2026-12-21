# TUIC v5 出站

[English](../../tuic-v5.md) | 简体中文

TUIC v5 是用户态出站，支持 TCP 和通过原生 QUIC DATAGRAM 转发的 UDP。每条 TCP 流
使用一条双向流，支持 TCP 半关闭。每个固定目标的 UDP 关联使用 QUIC DATAGRAM 帧，
要求对端协商启用 DATAGRAM。每条 TCP 流或每个 UDP 关联各自建立一条 QUIC 连接，
并携带引擎选定的 IPv4、IPv6 或域名目标。域名目标由对端解析。

## 配置

以下示例使用回环对端和虚构凭据。对端证书须满足 [TLS 要求](#tls-与认证)。

### 原生 TOML

```toml
[outbounds.tuic-loopback]
type = "tuic"
server = "127.0.0.1"
port = 10443
uuid = "11111111-1111-4111-8111-111111111111"
password = "example-only-tuic"
sni = "tuic.example"
alpn = ["h3"]
udp_relay_mode = "native"
```

### 内联 Mihomo YAML

```yaml
proxies:
  - name: tuic-loopback
    type: tuic
    server: 127.0.0.1
    port: 10443
    uuid: "11111111-1111-4111-8111-111111111111"
    password: "example-only-tuic"
    sni: tuic.example
    alpn: [h3]
    udp-relay-mode: native
    udp: true
```

### Mihomo 代理提供者

将同一份 `proxies:` 文档保存为 `./tuic-nodes.yaml`。主配置可将其作为文件型
proxy provider 加载。

```yaml
proxy-providers:
  local-tuic:
    type: file
    path: ./tuic-nodes.yaml

proxy-groups:
  - name: local-relay
    type: select
    use: [local-tuic]
```

HTTP proxy provider 的缓存也接受同样的节点文档。内联节点和提供者保留的节点使用
相同的 TUIC 校验。提供者更新被拒绝时，保留当前路由快照和上一份可用的 HTTP 缓存。
[提供者配置](../../config.md#5-mihomo-yaml-frontend)

服务端须为主机名或 IP 字面量，UDP 端口须在 1–65535 之间。两种配置格式的 ALPN 均
默认为 `h3`，UDP 中继模式均默认为 `native`。YAML 中的 `udp: true` 可以省略。

## TLS 与认证

对端须协商使用 TLS 1.3 和 ALPN `h3` 的 QUIC，并提供由内置公共 WebPKI 根证书链
验证的证书。配置的 `sni` 决定 TLS 身份；省略时使用 `server`。DNS 身份作为 SNI
发送，并与证书中的 DNS 名称匹配。IP 身份要求证书包含匹配的 IP 主题备用名称
（SAN），并省略 DNS SNI。DNS 解析结果仅用于拨号地址。

TUIC v5 认证使用非零 UUID 和不超过 1,024 个 UTF-8 字节的非空密码。认证命令携带
UUID 和基于原始密码字节派生的 TLS exporter 值。TUIC v5 没有认证确认消息，因此
对端拒绝认证可能在后续转发读写时才显现。

## 原生 UDP 限制

TUIC 将载荷拆分为符合当前 QUIC DATAGRAM 大小限制的分片。每个固定目标的 UDP
关联受以下限制。

| 限制                       | 值                                           |
| -------------------------- | -------------------------------------------- |
| 转发的 UDP 载荷            | 每个数据报最多 65,507 字节和 64 个 TUIC 分片 |
| 发送的 TUIC 帧             | 最多 1,200 字节，并受当前连接进一步限制      |
| 外层 QUIC UDP 载荷         | 最多 1,400 字节                              |
| 未重组完成的数据报         | 最多四个，累计保留的分片数据不超过 128 KiB   |
| 未重组完成的数据报存续时间 | 两秒                                         |

发送端在发出任何分片前拒绝超限载荷，接收端丢弃重复、格式错误和超限的分片。
UDP 流仍使用常规的 60 秒空闲超时。

进程内所有 TCP 流和 UDP 关联共用 128 个端点名额，建连和关闭中的端点也占用名额。
建连总时限为 10 秒，最多尝试四个对端地址，每次握手限时两秒。拥塞控制固定为 CUBIC。
QUIC 空闲超时为 30 秒，协商 DATAGRAM 后每 10 秒发送一次 TUIC 心跳。TCP 同时启用
QUIC 保活。流和连接窗口均为 256 KiB，收发 DATAGRAM 缓冲区各为 128 KiB。

## Linux 与 VPN 保护模式

引擎使用 proxy-server DNS 策略解析 TUIC 服务端主机名，绕过 fake-IP 和经代理的
上游。代理 DNS 可选择 TUIC，并使用引擎常规的 TCP 和 UDP 路径。TUIC 路由失败时
返回错误，不回退到直连。[DNS 配置](../../config.md#52-dns-resolver-and-engine-integration)

在 Linux 上，TCP 和 UDP 转发采用相同的 UDP 套接字创建流程。拨号器在绑定前应用
引擎的出站套接字 mark。透明捕获规则会放行带该 mark 的流量，因此使用已打出站
mark 的套接字时，即使设置了 `block_quic = true`，也可以连接 UDP/443 上的 TUIC
对端。该入站选项仍会丢弃捕获到的客户端 UDP/443 流量。

在 Android `VpnService` 等要求保护套接字的环境中，每条 TCP 流和每个 UDP 关联都使用
绑定前已获批准的 UDP 套接字。每次尝试新的对端地址都要重新申请保护。Quinn 通过该
套接字逐个收发数据报，不另开探测套接字。保护回调未注册、被撤销、拒绝保护，或显式
设置路由 mark（包括零）时，拨号会返回 `E_PROTECT`，不再尝试其他地址。
[Android 套接字保护](../../android-socket-protection.md)

## 拒绝的选项

下列设置请求不受支持的行为时，TUIC 校验会拒绝它们。选项名采用 Mihomo YAML 拼写。

- TUIC v4 的 `token`、`udp: false`、`udp-relay-mode: quic`、`udp-over-stream`
  及其版本覆盖，以及 `[h3]` 以外的 ALPN 列表。
- `skip-cert-verify: true`、`disable-sni: true`、`sni` 之外的证书名称覆盖选项、
  指纹、客户端证书或密钥，以及 ECH。
- 0-RTT（`reduce-rtt`）、`fast-open`、对端 `ip` 覆盖、端口跳跃、`dialer-proxy`、
  替代传输、`smux` 和伪装。
- 节点级 `routing-mark` 和传输调优选项，包括 `congestion-controller`、
  `heartbeat-interval`、`request-timeout`、`max-open-streams`、
  `max-udp-relay-packet-size` 和 `max-datagram-frame-size`。

## 回环互通测试

准备好 Mihomo **v1.19.34** 和 Rust 工具链，并将锁定的依赖缓存到 Cargo 本地后，在工作树根目录运行。

```sh
MIHOMO_BIN=/usr/bin/mihomo tests/interop/run-tuic-v5.sh
```

脚本使用回环上的 Mihomo 监听器和本地 TCP、UDP 回显对端。临时 CA 只由测试客户端
信任。用例覆盖 TCP 回显与半关闭、由对端解析域名目标、较小和分片的原生 UDP 回显，
经代理的 DNS 查询与应答，以及错误凭据、错误 SNI 或不受信任的 CA 被拒绝的情况。
[ADR 0029](../../adr/0029-tuic-v5-outbound.md)
