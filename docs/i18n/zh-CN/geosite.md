# GeoSite 支持

[英文配置指南](../../config.md#geo-data)

本页对应英文文档中的 GEOSITE 小节，说明匹配类型、正则资源限制和配置示例。

## 匹配类型

GeoSite 支持完整域名（exact）、域名后缀（suffix）、关键字（keyword）和
正则表达式（regex）四类条目。`GEOSITE,code@attr` 会先按条目的 attribute
过滤，再编译匹配器；`code` 和 `@attr` 均不区分 ASCII 大小写。

## 正则限制

正则条目使用 Rust `regex` 语法，匹配 ASCII 小写化并去掉末尾根点后的域名，
域名最长 253 字节。正则自身的大小写和内联标志（例如 `(?i)`）会保留。

对每个 code 与 attribute 组合，限制如下：

| 项目 | 上限 |
| --- | --- |
| 正则条目数 | 512 |
| 单个正则长度 | 2 KiB |
| 组合正则文本总长度 | 64 KiB |
| 编译后大小 | 1 MiB |
| 惰性 DFA 缓存 | 512 KiB |

选中的条目存在非法、不支持或超限的正则时，配置校验失败，并返回
`E_GEOSITE_REGEX` 以及受影响的 code。路由在加载配置时编译，DNS 策略则在构建引擎快照时编译。
DNS 策略选中了非法正则时，`check`、`run` 和热重载都会报错。重载失败后，原规则和监听器继续工作。

自动查找数据库失败时，`check`（包括 `--offline` 和 `--strict`）、SIGHUP 和普通重载
会拒绝尚未展开的 GEO 路由规则。未启用 `dns.strict` 时，Linux 冷启动 `run` 在配置了自动下载但直连超时、网络连接失败
或服务器返回错误状态时可以延迟下载，详见[下文](#linux-自动获取)和
[ADR 0056](../../adr/0056-deferred-managed-geo.md)。如果缺失的数据库没有配置来源且只有 DNS 策略或 fake-IP 过滤器
需要它，解析器会告警并跳过相应条目。显式指定的数据库路径不可读且被引用时，校验失败。

Go 专有写法（例如 `\Q...\E`）需要改写为 Rust 正则语法。

## Linux 自动获取

Linux 的 `run`、`check` 和 SIGHUP 加载 mihomo YAML 文件时，可以自动获取
V2Ray `.dat` 数据库。下例同时为运行中的守护进程启用定时更新。

```yaml
geodata-mode: true
geodata-loader: standard
geo-auto-update: true
geo-update-interval: 24
geox-url:
  geoip: https://data.example.invalid/geoip.dat
  geosite: https://data.example.invalid/geosite.dat
```

设置 `geodata-mode: true` 和 `geodata-loader: standard` 后，可通过
`geox-url.geoip` 和 `geox-url.geosite` 为所需数据库指定可信来源。未配置来源
的数据库继续使用本地查找逻辑。xudao 优先使用显式配置路径、环境变量、`-d`
数据目录和当前工作目录中的本地文件。显式路径被引用但无法读取时，配置校验失败。
省略 `-d` 时，CLI 使用配置文件所在目录。引用范围包括逻辑条件、已使用的 classical
规则提供器，以及 `nameserver-policy` 和 `fake-ip-filter` 中的 `geosite:CODE`。
`GEOIP,PRIVATE` 和 `GEOIP,LAN` 使用内置网段。

**启用 `dns.strict` 时**，`run`、`check` 和 SIGHUP 都要求事先为每个所需托管数据库准备可读的本地文件
或与来源 URL 匹配的有效缓存，包括由原生 TOML 引用的 YAML 和仅供 DNS 使用的 GeoSite。
更改 URL 后旧缓存不再匹配。缺少可用数据时，完整加载失败（`[dns-strict-geo]`），不会下载或推迟到启动后重试。
此时新配置的解析器还未就绪，即使来源使用 IP 字面地址，也可能重定向到域名。

**未启用 `dns.strict` 时**，Linux 冷启动 `run` 优先使用可读的本地文件或来源匹配的缓存。
每个缺失且配置了来源的数据库获得一次最多
5 秒的直连尝试。超时、网络连接失败或服务器返回错误状态时，xudao 先启动，把该数据库标记为
待获取，并记录一次 `[geo-download-deferred]` 告警。其他尝试使用下面的 180 秒总时限
及其他传输限制。无效 URL、不可读的显式路径、格式错误的数据、未知 code、缓存 I/O
错误、证书校验或重定向策略失败以及请求校验错误仍会中止加载。没有本地文件、缓存或配置
来源时，路由规则依赖的数据库缺失仍会使校验失败，Linux 冷启动 `run` 也不例外。Android、字符串加载器和
嵌入式加载器不变。

数据库待获取期间，依赖它的每条顶级规则整体跳过，包括通过嵌套 `AND`、`OR`、`NOT` 的
依赖。其他规则和最终回退仍会生效，因此流量可能落到后续规则，包括 `MATCH,DIRECT`。
如果该路由很重要，请在回退前为源站添加显式规则。例如，使用已有的 `Proxy` 出站：

```yaml
rules:
  - DOMAIN,geo-origin.example.net,Proxy
  - GEOSITE,cn,DIRECT
  - MATCH,DIRECT
```

依赖它的 DNS `geosite:CODE` 模式会被省略，其余 `nameserver-policy`、`fake-ip-filter`
和解析器规则继续生效。

如果 HTTP 规则提供器的在线更新引入了待获取数据库中的新 code，xudao 会返回
`provider-geo-pending` 并保留当前缓存。沿用或移除已有 code 的更新可以继续，
本地文件提供器不受影响。

监听器启动后，xudao 按当前模式立即重试每个待获取数据库。规则模式下，它按源站主机名或
IP 字面量加 TCP 端口匹配规则，再使用选中的组或成员，并在每次重定向时保持该选择。它不会
改用任意代理，也不会绕过 `REJECT`。选中 `DIRECT` 时保持直连。重试使用有上限的退避，
即使 `geo-auto-update` 为 false 或间隔为 0 也会继续。下载成功后，数据经校验并原子发布，
新流使用恢复后的规则和 DNS，无需重启，已有流保持原状态。此行为没有单独设置。普通
`check`（包括 `--offline` 和 `--strict`）、SIGHUP 和定时刷新不使用这种延迟方式，它们会
校验并发布数据，或保留最后接受的配置。[ADR 0056](../../adr/0056-deferred-managed-geo.md)

`run`、`check` 和 SIGHUP 会校验并复用来源相同的缓存，无论是否已到更新期限。
仅在未启用严格 DNS 时，缓存缺失或 URL 更换才会触发首次下载，即使省略 `geo-auto-update`、
将其设为 `false`，或将 `geo-update-interval` 设为 `0` 也一样。运行中的守护
进程只在 `geo-auto-update: true` 且间隔为正数时定时更新。间隔以小时为单位，默认
24 小时。任务启动后立即检查，之后每分钟检查一次，失败后等待五分钟再试。定时更新
使用生效中的配置和规则提供器数据。请通过 SIGHUP 应用 YAML 修改、新放入的本地数据库
或需要新增数据库的规则提供器变更。

打包服务使用 `/var/lib/xudao/.xudao-geo/`。自定义数据目录须位于 `/etc` 之外，
托管数据存放在其 `.xudao-geo/` 子目录。获取数据时，如有写权限，xudao 会创建缺失
的目录。请以守护进程用户运行 `check`。两个数据库由同一个缓存文件原子替换。候选数据
通过路由、DNS 和引擎校验后才会发布，失败时保留此前接受的缓存和生效中的快照。

定时更新默认使用 HTTP(S) 直连。若要按当前模式选路，可在 YAML 顶层设置
`geo-update-follow-mode: true`，或在引用该 YAML 的 TOML 文件中为 `[general]` 设置
`geo_update_follow_mode = true`。规则模式按源站域名或 IP 和 TCP 端口匹配，全局模式使用
`GLOBAL`，直连模式使用 `DIRECT`。重定向沿用已选出站。遇到 `REJECT`、无匹配路由或代理失败时
不会改用直连。此开关仅影响定时更新，不改变冷启动下载、`check`、SIGHUP 或待获取数据库的重试。

启用严格 DNS 后，运行时 `DIRECT` 下载都通过当前引擎解析源站和重定向目标域名，不会回退
到系统 DNS。未启用严格 DNS 时，直连下载使用系统 DNS，
包括冷启动和 SIGHUP 时的下载。启动后的重试使用当前模式选出的出站，并在重定向时沿用该出站。
经代理出站时由代理解析源站域名。SIGHUP 和定时更新时，每一跳的 TCP 连接都沿用
[当前出站接口策略](config.md#linux-出站接口)，按需绑定接口并设置绕过标记。冷启动和在线
`check` 引导时不使用全局接口设置。

HTTPS 使用公共根证书校验服务端。每个数据库最多跟随
十次重定向，响应体上限为 256 MiB。整个下载限时 180 秒，涵盖 DNS、连接、TLS、重定向
和响应体传输。每次 TLS 握手、读取响应头及等待响应体数据帧分别限时 30 秒。URL 中的
用户信息和从 HTTPS 降级到 HTTP 的重定向会被拒绝。

Linux 文件配置的离线加载可以只读复用来源相同且已接受的缓存，不会安排定时更新。
缓存缺失时沿用原有的缺失数据处理方式。字符串解析、原生 TOML 和私有嵌入式加载使用
本地数据。[ADR 0035](../../adr/0035-managed-mihomo-geo-data.md)

## 路由示例

```yaml
rules:
  - GEOSITE,cn,DIRECT
  - GEOSITE,steam@cn,DIRECT
  - GEOSITE,geolocation-!cn,proxy
  - MATCH,DIRECT
```

## DNS 策略示例

`nameserver-policy` 中的 `geosite:CODE` 会编译为单个紧凑匹配器，并保留
配置顺序。`fake-ip-filter`、`nameserver-policy` 与路由对相同的 code 和
attribute 共享同一个匹配器：

```yaml
dns:
  nameserver-policy:
    'geosite:private':
      - system
    'geosite:cn@cn':
      - 223.5.5.5
  fake-ip-filter:
    - geosite:private
```

DNS 的 `geosite:CODE` 与路由一样支持 exact、suffix、keyword 和有界正则。
