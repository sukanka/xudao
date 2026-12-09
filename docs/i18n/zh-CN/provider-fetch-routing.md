# HTTP 提供者下载路由

[English](../../provider-fetch-routing.md)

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

首次执行 `check` 或 `run` 之前，请为每个设置了 `proxy` 的提供者在 `path` 放置一份有效的初始缓存。配置了 `-d` 时，相对路径以该数据目录为基准，否则以配置文件所在目录为基准。请使用可信的订阅或规则集副本，并为每个提供者指定独立的缓存路径。加载器可以离线读取已有缓存。显式选择出站时，即使选择了 `DIRECT`，缺少缓存也会返回 `provider-route-cache-required`，并指出需要准备的缓存路径。省略 `proxy` 时，缓存缺失和定时刷新仍沿用原有的直连下载方式。

选择器按不区分大小写的方式匹配出站和代理组名称。下载路由应独立于待下载的提供者。例如，即使代理组也有静态成员，订阅也不能选择通过 `use` 引用自身的代理组。只要依赖关系无环且所需缓存齐全，可以使用其他提供者提供的出站。未知名称、循环依赖、空选择器以及在文件提供者上设置选择器都会导致验证失败。正数 `interval` 启用定时刷新，最短间隔为 60 秒。省略间隔或设为零会禁用定时下载。

## 路由与 HTTP 限制

调度器根据指定出站或代理组当前的选择和健康检查策略建立连接。下载路由独立于流量模式和规则列表。路由或下载失败时保留缓存。如需直连，请显式选择 `DIRECT`，或在指定的代理组中选择配置好的 DIRECT 成员。连接使用引擎的出站套接字标记及 DNS 策略。通过代理访问源站时，出站收到的是源站域名。代理服务器域名使用代理服务器 DNS 策略，DIRECT 路由的源站域名使用直连 DNS 策略。

指定路由的下载通过所选出站使用 HTTP/1.1。HTTPS 使用内置的公共信任根验证源站。单次下载总时限为 10 秒，响应正文上限为 8 MiB，最多跟随 10 次同源重定向，且始终使用同一出站。客户端接受未编码的正文和常规分块传输。可用 `header` 设置 `Authorization`、`User-Agent` 等源站请求头。请通过请求头或出站配置提供凭据。指定路由的 URL 禁止包含用户信息，客户端统一设置源站标识、连接、请求分帧和编码相关请求头。

响应正文有变化时，调度器以 `0600` 权限原子替换缓存。同一轮刷新中的变更合并为一次经验证的重载。如果下载内容格式有误，运行中的引擎会保留旧快照，缓存中则保留新下载的字节。重载前请恢复有效缓存，或等待后续刷新取得有效内容。

[ADR 0020](../../adr/0020-provider-fetch-routing.md)
