# HTTP 提供者下载路由

[English](../../provider-fetch-routing.md)

提供者热更新的中文说明待补充（2026-12-10）。[英文文档](../../provider-live-updates.md)

在 HTTP 代理提供者或 HTTP 规则提供者中设置 `proxy`，即可指定定时下载使用的出站或代理组。mihomo YAML 支持这两种提供者，原生 TOML 支持 HTTP 规则提供者。

```yaml
proxies:
  - {name: bootstrap, type: socks5, server: 192.0.2.10, port: 1080}

proxy-groups:
  - {name: downloads, type: select, proxies: [bootstrap]}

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

加载器可以离线读取已有缓存。配置了 `-d` 时，相对路径以该数据目录为基准，否则以配置文件所在目录为基准。准备初始缓存时，请使用可信的订阅或规则集副本，并为每个提供者指定独立的缓存路径。

如果缓存缺失，`check` 和 `run` 可以通过显式选择的 `DIRECT` 下载源站以 IPv4 或 IPv6 字面地址表示的内容。初始下载使用运行时的 DIRECT 传输和套接字标记，并遵循与定时下载相同的 HTTP 和 TLS 限制。使用源站域名时，引擎的直连 DNS 策略可能依赖提供者提供的出站或规则，因此需要初始缓存。选择命名代理或代理组时也需要初始缓存。错误 `provider-route-cache-required` 会指出需要准备的路径。省略 `proxy` 时沿用原有的直连下载方式。

加载器在内存中暂存缺失缓存的下载内容，直到完整配置通过验证。CLI 还会在发布新缓存前验证引擎快照。初始下载的暂存总量上限为 64 MiB。

选择器按不区分大小写的方式匹配出站和代理组名称。下载路由应独立于待下载的提供者。例如，即使代理组也有静态成员，订阅也不能选择通过 `use` 引用自身的代理组。只要依赖关系无环且所需缓存齐全，可以使用其他提供者提供的出站。未知名称、循环依赖、空选择器以及在文件提供者上设置选择器都会导致验证失败。正数 `interval` 启用定时刷新，最短间隔为 60 秒。省略间隔或设为零会禁用定时下载。

## 路由与 HTTP 限制

调度器根据指定出站或代理组当前的选择和健康检查策略建立连接。下载路由独立于流量模式和规则列表。路由或下载失败时保留缓存。如需直连，请显式选择 `DIRECT`，或在指定的代理组中选择配置好的 DIRECT 成员。连接使用引擎的出站套接字标记及 DNS 策略。通过代理访问源站时，出站收到的是源站域名。代理服务器域名使用代理服务器 DNS 策略，DIRECT 路由的源站域名使用直连 DNS 策略。

指定路由的下载通过所选出站使用 HTTP/1.1。HTTPS 使用内置的公共信任根验证源站。单次下载总时限为 10 秒，响应正文上限为 8 MiB，最多跟随 10 次同源重定向，且始终使用同一出站。客户端接受未编码的正文和常规分块传输。可用 `header` 设置 `Authorization`、`User-Agent` 等源站请求头。请通过请求头或出站配置提供凭据。指定路由的 URL 禁止包含用户信息，客户端统一设置源站标识、连接、请求分帧和编码相关请求头。

响应正文有变化时，调度器先按配置解析提供者，然后用候选内容和当前提供者文件重新验证已加载的配置。验证涵盖筛选条件、代理组成员、规则展开以及引擎能否构建候选快照。候选内容被拒绝或下载中断时，原缓存和正在使用的快照都会保留，下次刷新可以重试。即使 HTTP 规则提供者未被引用，调度器也会验证其内容。

通过验证的响应以 `0600` 权限原子替换对应的缓存。同一轮刷新中的变更合并为一次经验证的重载。进程内的缓存写入按顺序验证和发布，重载可以检测到读取期间发生的文件变更。每个缓存文件单独原子发布。依赖多个提供者同步变更的更新，在候选内容能与其他已发布缓存一起通过验证前可能被拒绝。监听器及内核相关操作仍由常规重载流程处理。

Android 保护模式会阻止远程提供者下载，包括以 IP 字面地址通过 `DIRECT` 首次下载和按指定路由定时下载。规划中的 VPN 服务仅接受本地文件提供者。[Android 套接字保护](../../android-socket-protection.md#socket-paths)

[ADR 0020](../../adr/0020-provider-fetch-routing.md)
