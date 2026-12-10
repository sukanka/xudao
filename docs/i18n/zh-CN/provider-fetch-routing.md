# HTTP 提供者下载路由

[English](../../provider-fetch-routing.md)

在 HTTP 代理提供者或 HTTP 规则提供者中设置 `proxy`，即可指定下载使用的出站或代理组。mihomo YAML 支持这两种提供者，原生 TOML 支持 HTTP 规则提供者。

```yaml
proxies:
  - { name: bootstrap, type: socks5, server: 192.0.2.10, port: 1080 }

proxy-groups:
  - { name: downloads, type: select, proxies: [bootstrap] }

proxy-providers:
  subscription:
    type: http
    url: https://providers.example/subscription.yaml
    path: cache/subscription.yaml
    interval: 3600
    proxy: downloads

rule-providers:
  ads:
    type: http
    behavior: domain
    url: https://providers.example/ads.yaml
    path: cache/ads.yaml
    interval: 3600
    proxy: downloads
```

```toml
[rule-providers.ads]
type = "http"
behavior = "domain"
url = "https://providers.example/ads.yaml"
path = "cache/ads.yaml"
interval = "1h"
proxy = "downloads"
```

## 启动与重载

加载器可以离线读取已有缓存。准备初始缓存时，请使用可信的订阅或规则集副本，并为每个提供者指定独立的缓存路径。[配置参考](config.md)

通过 `check` 或 `run` 冷启动时，缓存缺失的提供者可通过已知出站下载，也可经由嵌套的 `select` 组选择出站。有效的已保存选择优先，其次是匹配组成员的 `default-selected`，最后是首个成员。组成员可以来自本地文件、缓存或本次加载中暂存的订阅下载，并遵循组的筛选规则和成员顺序。例如，成员为 `[DIRECT, auto, default]` 且未配置默认项的 `select` 组会从 DIRECT 开始。`auto` 和 `default` 仍可使用正在下载的订阅。

如果有效的选择器需要运行时选择或暂不可用的订阅成员，提供者会等待初始化并记录 `provider-route-pending`。`check` 校验配置和可用的提供者内容。`run` 还会在更新工作线程启动后立即通过原选择器尝试下载。间隔为零或省略时只自动尝试一次，之后可手动更新。间隔为正值时会重试，恢复后定时刷新。已保存的选择无法读取且因此不能确定启动路由时，仍需要初始缓存。缺少可用的指定路由下载功能时，缓存缺失会报告 `provider-route-cache-required`。选中代理时使用运行时代理传输，路由失败会使下载失败。DIRECT 可按配置的直连 DNS 策略解析源站域名，DNS 上游可使用静态路由。省略 `proxy` 时沿用原有的直连下载方式。[CLI 状态持久化](cli-profile.md)

冷启动时，指定路由的下载使用配置的 TCP 并发拨号和 keep-alive 参数。选中 `DIRECT` 出站且源站为 IP 字面地址时，拨号器使用该 IP 和出站套接字标记。主机名解析使用启动解析器，可从本地 `.dat` 文件加载 GeoSite DNS 匹配器。加载器在展开提供者后才打开托管 Geo 数据库，因此仅依赖托管数据库的 DNS 策略会在最终引擎及其提供者刷新中生效。[托管 Geo 数据](geosite.md#linux-自动获取)

冷启动按指定路由下载时，如果某个代理组的运行时选择依赖订阅，该组可能暂时不在启动路由表中。此依赖可以经过其他代理组。启动时可确定的 `select` 组只沿选中的成员解析路由。显式配置的 `empty-fallback`（包括 `REJECT`）在运行时配置中仍然生效。启动解析器会跳过等待中的路由，并可继续尝试其他已配置的候选上游。如果候选上游只返回无地址、拒绝查询或临时传输错误，暂缺的 DNS 路由可使提供者推迟初始化并记录 `fetch-transport`。未知的 DNS 选择器和明确选中 `REJECT` 的路由仍属于硬错误。提供者继续使用原配置的下载路由。

加载器在内存中暂存缺失缓存的下载内容，直到完整配置通过验证。CLI 还会在发布新缓存前验证引擎快照。初始下载的暂存总量上限为 64 MiB。SIGHUP 重载时，指定下载路由的提供者使用已有缓存，显式选择 `DIRECT` 且源站为 IP 字面地址时仍可下载。这样可以避免用启动时的默认选择替代运行中的选择。

选择器按不区分大小写的方式匹配出站和代理组名称。校验沿展开后的嵌套 `select` 组检查默认成员。选中提供者节点会产生对该提供者的依赖。健康检查组和负载均衡组必须具备独立可用的分支，可由能独立初始化的提供者提供。空组的临时回退出站不能满足下载依赖。如果当前选择经过等待订阅成员的组并选中该组的临时回退出站，本次下载会失败。经独立分支选中同一出站时仍可下载。未知名称、缺少独立出站的循环依赖、空选择器以及在文件提供者上设置选择器都会导致校验失败。

`interval` 为正值时，冷启动下载遇到临时故障后，更新工作线程会在 1 秒后通过配置的路由重试。若连续失败，重试间隔逐步延长，最长为 30 秒。首次取得有效内容后按配置的间隔定时刷新，最短间隔为 60 秒。[冷启动恢复](provider-live-updates.md#http-提供者内容不可用时启动)

## 路由与 HTTP 限制

调度器根据指定出站或代理组当前的选择和健康检查策略建立连接。下载路由独立于流量模式和规则列表。路由或下载失败时保留缓存。如需直连，请显式选择 `DIRECT`，或在指定的代理组中选择配置好的 DIRECT 成员。连接使用引擎的出站套接字标记及 DNS 策略。通过代理访问源站时，出站收到的是源站域名。代理服务器域名使用代理服务器 DNS 策略，DIRECT 路由的源站域名使用直连 DNS 策略。

启用 `dns.ipv6` 后，使用 `DIRECT` 访问 HTTPS 提供者域名时，客户端会按直连 DNS 策略分别查询 A 和 AAAA 记录。两类连接都使用出站套接字标记。率先完成源站 TLS 验证的连接负责发送 GET 请求及配置的请求头。两次尝试共用同一个下载时限。如果某一地址族的 DNS 查询成功但未返回地址，另一地址族仍可完成下载。如果两者都未能建立连接并通过 TLS 验证，其中一个地址族缺少地址，而另一个遇到 DNS SERVFAIL、连接被拒绝或 TLS 套接字超时等临时故障，冷启动可以推迟该提供者的初始化。如果两者都未成功，硬错误优先于临时故障或超时。

指定路由的下载通过所选出站使用 HTTP/1.1。HTTPS 使用内置的公共信任根验证源站。单次下载总时限为 10 秒，响应正文上限为 8 MiB，最多跟随 10 次同源重定向，且始终使用同一出站。客户端接受未编码的正文和常规分块传输。可用 `header` 设置 `Authorization`、`User-Agent` 等源站请求头。请通过请求头或出站配置提供凭据。指定路由的 URL 禁止包含用户信息，客户端统一设置源站标识、连接、请求分帧和编码相关请求头。

所选代理遇到临时 DNS 或连接故障时，冷启动也可以推迟提供者的初始化。每次重试都使用配置的选择器和代理服务器 DNS 策略。对端在 TLS 握手期间关闭连接可以视为临时故障。证书验证失败、固定指纹验证失败、TLS 协议错误、HTTP 正文不完整、REJECT，以及设置套接字标记或保护套接字失败，仍属于硬错误。如果已配置的 DNS 路由均未等待启动所需的订阅成员，DNS 拒绝查询仍属于硬错误。

响应正文有变化时，守护进程依据当前配置和其他已生效的提供者，校验该提供者的筛选条件、代理组成员、规则展开及候选引擎快照。未被引用的规则提供者也须通过校验。下载中断或校验失败时，继续使用原缓存和快照。定时与手动更新使用同一事务，成功后以 `0600` 权限原子替换该提供者的缓存，并为新连接发布快照。[单个提供者热更新](provider-live-updates.md)

Android 保护模式会阻止远程提供者下载，包括首次下载和按指定路由定时下载。VPN 服务接入转发引擎后，启动前须检查提供者数据是否全部来自本地。[Android 套接字保护](../../android-socket-protection.md#socket-paths)

[ADR 0020](../../adr/0020-provider-fetch-routing.md)
