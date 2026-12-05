# xudao

[English](README.md) | 简体中文

xudao 是一个用 Rust 编写的高性能透明代理，目标平台是 Linux 和 Android。

**状态：早期开发阶段。** 用户态代理链路已经可用；透明数据面、协议覆盖和
Android 应用仍在开发中。

## 已实现

- 原生 TOML 配置，以及已记录子集的 mihomo 兼容 YAML 前端。
- 混合入站：SOCKS5 `CONNECT` 和 HTTP `CONNECT`。
- Linux TPROXY 透明 TCP 入站（需要 root、nftables 和 iproute2）。
- DNS 服务支持 UDP/TCP 监听和 UDP/TCP 上游，并把真实 IP 关联回域名，供透明规则使用。
- 代理组：select、url-test、fallback、load-balance，支持 HTTP/HTTPS 健康检查，
  select 组可通过 API 切换。
- Clash 兼容的 API、实时连接跟踪、`/traffic` 和 `/logs` WebSocket、select 组切换、
  运行时模式切换，以及按需延迟探测。
- `GEOIP`/`GEOSITE` 规则，使用本地 `geoip.dat`/`geosite.dat`。
- 出站：`DIRECT`、`REJECT`、SOCKS5、HTTP、Shadowsocks（AEAD 与 2022）、
  Trojan（TLS）、VLESS（TCP/TLS）、Hysteria2（QUIC）。
- 规则：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`SRC-IP-CIDR`、
  `DST-PORT`、`SRC-PORT`、`IN-PORT`、`IN-NAME`、`NETWORK`、`MATCH`，以及逻辑
  `AND`/`OR`/`NOT` 组合。
- 文件型 rule providers 和 `RULE-SET`，支持 domain、ipcidr、classical 载荷。
- 结构化日志、配置校验，以及 SOCKS5/HTTP 直连路径的端到端测试。

## 尚未实现

- TUN、eBPF 数据面；TPROXY 的通用 UDP 捕获。
- fake-IP、DNS 嗅探、DoH/DoT 上游。
- 进程/UID 匹配、远程（HTTP）rule providers 和订阅。
- VMess、TUIC、Reality/uTLS、多路复用传输。
- Android `VpnService` 集成。
- 零停机热重载。
- 完整的 Clash 面板兼容。

## 构建

```sh
cargo build --workspace
cargo test --workspace
```

## 运行

```sh
cargo run -p xudao -- run --config examples/minimal.toml
```

只校验配置、不启动监听：

```sh
cargo run -p xudao -- check --config examples/minimal.yaml
```

示例监听 `127.0.0.1:7890`，同时支持 SOCKS5 和 HTTP CONNECT：

```sh
curl --socks5-hostname 127.0.0.1:7890 https://example.com
curl --proxy http://127.0.0.1:7890 https://example.com
```

入站没有认证，并且只绑定回环地址。不要把端口暴露到不可信网络。

## Linux 透明 TCP 模式

透明捕获使用 nftables TPROXY，需要 root、`nft` 和 `iproute2`。目前捕获本机
发起和转发的 TCP，暂不捕获 UDP。

```sh
sudo target/debug/xudao run --config examples/tproxy.toml
```

示例里是占位的 Shadowsocks 配置，请先修改。守护进程会创建 `table inet xudao`
和策略路由表 `2023`，并在收到 SIGINT/SIGTERM 时删除。回环和私有地址会绕过代理，
守护进程自己的出站 socket 会设置 `0x1` mark，避免被再次捕获。

启用 `[dns]` 后，本机 53 端口的 DNS 会被重定向到 xudao DNS 服务。DNS 应答会写入
TTL 的“真实 IP → 域名”映射，因此透明 TCP 也能命中域名规则。支持裸 IP、
`udp://` 和 `tcp://` 上游；UDP 应答带截断（TC）位时会改用 TCP 重试。
DoH/DoT 和 fake-IP 尚未实现。

透明模式默认丢弃 QUIC（UDP/443），避免浏览器绕过 TCP 代理；设置
`block_quic = false` 可让 QUIC 直连。Hysteria2 使用 UDP，如果服务端端口是 443，
透明入站必须设置 `block_quic = false`；配置校验会强制这一点。Hysteria2 支持
`skip-cert-verify`，Trojan/VLESS 则仍会拒绝该选项。

## 配置

- `examples/minimal.toml` 使用原生 TOML。
- `examples/minimal.yaml` 使用 mihomo 兼容 YAML 前端。
- 配置格式与兼容性说明见 [`docs/config.md`](docs/config.md)。

启用健康检查的代理组可设置 `url`、`interval`（秒，或 `"5m"` 这类时长字符串）
和 `tolerance`（毫秒，仅 url-test）字段。默认值分别是 mihomo 健康检查 URL、
300 秒和 50 毫秒。

## GEO 数据

`GEOIP` 和 `GEOSITE` 规则需要标准 V2Ray `.dat` 文件。原生 TOML 可以显式指定：

```toml
[general]
geoip_path = "/path/to/geoip.dat"
geosite_path = "/path/to/geosite.dat"
```

mihomo YAML 可以把 `geoip.dat`、`geosite.dat` 放在工作目录，或设置
`XUDAO_GEOIP_PATH` / `XUDAO_GEOSITE_PATH`。`GEOIP,LAN` 和 `GEOIP,PRIVATE`
使用内置私有地址段；GEOSITE 数据中的正则条目会跳过并给出警告。

## 控制 API

在配置里启用 `[api]`：

```toml
[api]
listen = "127.0.0.1:9090"
# secret = "change-me"
```

```sh
curl http://127.0.0.1:9090/version
curl http://127.0.0.1:9090/proxies
curl http://127.0.0.1:9090/rules
curl http://127.0.0.1:9090/connections
curl -X DELETE http://127.0.0.1:9090/connections
curl -X PUT -H 'Content-Type: application/json' \
  -d '{"name":"proxy"}' http://127.0.0.1:9090/proxies/auto
curl -X PATCH -H 'Content-Type: application/json' \
  -d '{"mode":"global"}' http://127.0.0.1:9090/configs
curl 'http://127.0.0.1:9090/proxies/DIRECT/delay?url=http://www.gstatic.com/generate_204'
```

`/proxies` 会为参与健康检查的出站返回 `alive`、`delay` 和最近的 `history`；
`/connections` 列出活动 TCP 连接的字节计数和路由信息，`DELETE /connections` 或
`DELETE /connections/<id>` 可终止连接；`/traffic` 是 WebSocket，每秒发送一次
Clash 风格的 `{"up":<增量>,"down":<增量>}`；`/logs` 是 WebSocket，推送
`{"type":"info","payload":"..."}` 格式的 tracing 日志。

`GET /proxies/<name>/delay?url=...` 会通过当前选中路由执行一次按需 HTTP(S)
探测，记录结果并返回 `{"delay":<毫秒>}`；失败返回 504。

`PATCH /configs` 可把路由模式切换为 `rule`、`global` 或 `direct`，仅影响新连接；
已有连接保持原来的出站选择，切换结果不会写回配置文件。

设置 `secret` 后需要带 `Authorization: Bearer <secret>`。监听非回环地址时必须设置
secret。

## 重载

发送 SIGHUP 校验并重载配置：

```sh
kill -HUP "$(pidof xudao)"
```

守护进程会先校验新配置；无效时保持当前进程并记录错误。有效时会清理监听器和数据面
状态，然后重新 exec 自身；现有连接会断开。这是重启式重载，不是零停机热重载。

## 文档

- [架构](docs/architecture.md)
- [工程规范](docs/engineering.md)
- [配置](docs/config.md)
- [国际化](docs/i18n.md)
- [许可证](docs/licensing.md)

## 许可证

GPL-3.0-only，见 [`LICENSE`](LICENSE)。
