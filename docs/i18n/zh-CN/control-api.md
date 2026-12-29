# 控制 API

[README](../../../README.zh-CN.md) · [English](../../control-api.md)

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

`GET /group` 的 `proxies` 数组按 TOML 或 YAML 的声明顺序列出当前生效的代理组，
`/proxies` 中的代理组条目使用相同顺序，运行时生成的 `GLOBAL` 排在最后。
`GET /group/<name>` 按名称精确匹配并返回单个组。
两个接口都接受末尾的斜杠。
`/proxies` 与 `/providers/proxies` 为同一 provider 节点返回相同的 `alive`、
`delay` 和最近的 `history`。`/proxies` 也会返回代理组配置的 `icon`。代理组还包含
`type`、`now`、`all`、`alive`、`delay` 和 `history`；`url-test` 和 `fallback` 组还包含
`fixed`，表示手动固定的成员，自动选择时为空字符串。`now` 返回选中的成员名称，
健康回退生效时可能与 `fixed` 不同。对于嵌套组，`delay` 和 `history` 取自当前 TCP 路径的
最终出站。若该出站没有当前测量值，`delay` 为 `0`。读取预览不会消耗 `load-balance` 组的轮换次数。
`GET /proxies/<name>` 返回单个代理或组的同一对象，名称未知时返回
404。`/providers/proxies`、`/providers/proxies/<name>`、`/providers/rules`
和 `/providers/rules/<name>` 提供 Clash 兼容的 provider 元数据，包括每个节点
的类型、存活状态、延迟、历史和规则数量。`/rules` 返回配置的规则而非展开后的
provider 条目：`RULE-SET`、`GEOSITE` 或 `GEOIP` 条目仍是一条规则，其 payload
是 provider 名称或 geo 代码，与 mihomo 一致。`GET /connections` 返回受跟踪连接的快照，
包括字节计数、路由信息和进程常驻内存。升级到 WebSocket 后会立即发送第一份快照，
之后每隔 `interval` 毫秒发送一次（250–60,000，默认 1,000）。
在 Linux 上，`tcpAdmission` 显示实际上限、已占用的名额（含握手中的连接）和
[准入计数](config.md#仪表盘连接和内存快照)。
Linux 快照还包含 `udpQueues`，显示透明 UDP 队列的字节上限、预留字节数、峰值和丢包计数。
`DELETE /connections` 或 `DELETE /connections/<id>` 可终止受跟踪的 TCP 和 UDP 流，
包括取消正在建立的出站连接。

在 Linux 上，每条连接原有的 `metadata` 字段保持不变，并新增 `domainSource` 和
`domainStatus` 两个小写字符串。`domainSource` 的取值为 `unknown`（默认，无路由名）、
`explicit-proxy`、`fake-ip`、`http-host`、`tls-sni`、`quic-sni`、`dns-question`
或 `dns-association`。`domainStatus` 的取值为 `known`、`unknown`（默认）、
`ambiguous`、`consensus` 或 `conflict`。API 只返回一个来源和一个状态，不会返回候选列表。

当 Linux 域名路由选择兜底时，`rule` 取值为 `DomainConsensus`、`UnknownDomain`、
`AmbiguousDomain` 或 `ConflictingMetadata`。参见
[Linux 域名路由](config.md#linux-域名路由)。

`/traffic` 是 WebSocket，每秒发送一次 Clash 风格的
`{"up":<增量>,"down":<增量>}`；`/logs` 是 WebSocket，推送
`{"type":"info","payload":"..."}` 格式的 tracing 日志。每个控制器的 `/traffic` 和 `/logs`
各有 8 个 WebSocket 名额，`/connections` 与 `/memory` 共用另外 8 个。超额升级请求返回
HTTP 429。写入超时 5 秒后断开连接。
四个端点即使在空闲时也会用携带相同载荷的 Pong 响应 Ping。收到有效的 Close 帧后，
控制器会先回复 Close 再断开连接。

`GET /proxies/<name>/delay?url=...` 会通过当前选中路由执行一次按需 HTTP(S)
探测，记录成功结果并返回 `{"delay":<毫秒>}`，失败则返回 504。
`GET /group/<name>/delay?url=...` 返回成员名称到延迟的映射，探测失败或在时限内
未能启动探测的成员记为 `0`。仪表盘探测与定时健康检查共享 16 个并发名额。
两个端点均接受以毫秒为单位的 `timeout`（1–60,000，默认 5,000）。组内成员共享同一
时限，包括等待并发名额的时间。`expected` 接受最多 28 个 HTTP 状态码或闭区间，
状态码须在 100–599 之间。各项可用 `/` 或 `,` 分隔，例如 `200/204,400-404`。
`expected=*` 或 `expected=` 接受任意状态码，省略 `expected` 时接受任意 2xx 状态码。
无效的 `timeout` 或 `expected` 值以及超过 8 KiB 的原始查询字符串返回 400。

`GET /providers/proxies/<name>/healthcheck` 共用上述 16 个探测名额，按 provider 的健康检查
URL 和 `expected-status` 探测各个节点。未配置时使用默认健康检查 URL，接受任意 2xx 状态码。
每个节点的 `timeout` 从获得名额时开始计算。HTTP 204 表示本批探测已结束，部分节点仍可能探测失败。

同一次仪表盘延迟探测或健康检查沿用请求开始时的组成员和手动选择，排队期间也保持不变。
只有成功的探测才更新历史记录。旧配置失效后才返回的结果不会写入新配置的历史记录。

启用健康检查的 provider 还会按自己的周期检查所有节点。启用 `lazy` 时，首次使用会启动该周期。
向 `/providers/proxies/<name>` 或 `/providers/rules/<name>` 发送 PUT 会等待指定提供者更新，
成功后返回 204。[单个提供者热更新](provider-live-updates.md)

在 Linux 和 Android 上，`GET /memory` 返回一份 `{"inuse":<常驻字节>,"oslimit":0}`
快照。升级到 WebSocket 后会立即发送第一份样本，之后每秒发送一次。
`/memory` 和 `/connections` 共用进程常驻内存采样。设置了控制器密钥时，
仪表盘可在 WebSocket 升级请求中通过 URL 编码的 `token` 传入密钥。
普通 HTTP 请求使用 `Authorization: Bearer <secret>`。

在 `global` 模式下，新流量使用 `GET /proxies/GLOBAL` 返回的路由目标。显式配置的
`GLOBAL` 代理组或出站保留原有策略。若未配置，xudao 会在运行时创建一个 `Selector`，
成员先按声明顺序列出其他所有代理组，再按原有顺序列出全部出站（含 `DIRECT` 和 `REJECT`）。
在手动选择成员或恢复有效选择之前，仍优先使用按名称排序的第一个代理组。没有代理组时使用
按名称排序的第一个代理节点，两者都没有时才用 `DIRECT`。

对 `select`、`url-test` 和 `fallback` 组，可用 `PUT /proxies/<name>` 发送
`{"name":"<成员>"}` 更换成员，路由模式保持不变，成功返回 `200` 和 `{}`。对 `url-test` 和
`fallback` 组，这会保存固定偏好；`DELETE /proxies/<name>` 清除偏好、恢复自动选择并返回 `204`。
`load-balance` 组不可选择。`url-test` 在成员恢复健康后继续使用固定偏好，`fallback` 在固定成员的健康检查达到
配置的 `max-failed-times` 阈值后清除偏好。变更只影响新流量，已有连接保持原成员。对自动组，UDP 仅在固定成员
健康、支持 UDP 且不在冷却期时使用该成员，否则按正常的 UDP 回退顺序选择；`select` 组按原样使用选定成员。
当 `GLOBAL` 为代理组时，`PUT /proxies/GLOBAL` 按其配置类型（`Selector`、`url-test` 或 `fallback`）工作，
从 `all` 中选择成员以更改当前成员（`now`）。
`PATCH /configs` 可将新连接和 UDP 流的路由模式切换为 `rule`、`global` 或 `direct`。
切换成功或重复设置当前模式均返回 `204`。已有流量沿用原来的路由，切换结果不会写回配置文件。

可选的 eBPF 快速路径回退后仍可切换模式。若目标模式与 `ebpf.require = true` 冲突，或无法安全切换，
PATCH 返回 `409 Conflict`，当前路由保持不变。`PUT` 和 `PATCH` 都接受有大小限制的 JSON 请求体，
可使用 `application/json`、MetaCubeXD 使用的 `text/plain`，也可省略 `Content-Type`。
无需关闭 Bearer 认证或放宽 CORS 允许列表。[仪表盘代理选择与模式切换](config.md#仪表盘代理选择与模式切换)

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
不会设置 `Access-Control-Allow-Credentials`。

未设置控制器密钥时，xudao 在 `/connections`、`/memory`、`/traffic` 和 `/logs` 升级到 WebSocket
前检查浏览器来源。切换模式或组成员、清理缓存、刷新提供者、断开连接、探测代理或组延迟、
检查提供者健康状态以及访问 `/dns/query` 也会检查来源。跨源请求须匹配 `allow-origins` 中的具体
条目或显式通配符 `"*"`。这也适用于 `app://dashboard` 等有效的应用自定义来源，以及部分本地
文件页面或 WebView 发出的 `Origin: null`。其中 `null` 必须小写，在 YAML 中单独列出时须写成
带引号的字符串 `"null"`。即使使用通配符，格式错误的来源仍会被拒绝。

若通过反向代理提供同源 HTTPS 仪表盘，请保留 `Host` 和
`Sec-Fetch-Site: same-origin`，或显式允许该来源。跨源请求的来源不在允许列表中，或
`cross-site`、`same-site` 请求缺少 `Origin` 时，控制器在执行操作前返回 `403 Forbidden`。
已通过认证的请求、既不携带 `Origin` 也不携带 `Sec-Fetch-Site` 的客户端以及普通 HTTP 快照不受影响。

**CORS 不能替代认证。** 未设置密钥时，`"*"` 允许任意有效来源，即使控制器仅监听回环地址也一样。

`GET /dns/query?name=example.org&type=A` 通过当前解析器的上游策略和缓存查询真实 DNS
记录。重载时，进行中的查询仍使用原解析器及其路由。类型助记符区分大小写，默认 `A`。
省略名称或传空名称会查询根域 `.`。域名使用 ASCII，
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
须匹配 CORS 允许的来源，否则返回 `403 Forbidden`。[ADR 0023](../../adr/0023-fake-ip-cache-flush.md)

控制器监听非回环地址时，若 `secret` 缺失、为空字符串或仅含空白字符，原生 TOML 和
mihomo YAML 都会触发配置警告 `[api-secret-blank]`。xudao 仍按原配置的监听地址和密钥启动。
密钥缺失或为空字符串时，任何能访问 API 的人都可以更改路由，无需认证。
密钥非空时，xudao 使用原值校验 `Authorization: Bearer <secret>`，包括所有空白字符。
[控制接口与代理端口的访问控制](config.md#控制接口与代理端口的访问控制)
