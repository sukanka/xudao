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

自动查找数据库失败时，`check` 和 `run` 会拒绝尚未展开的 GEO 路由规则。如果只有 DNS
策略或 fake-IP 过滤器需要该数据库，解析器会告警并跳过相应条目。显式指定的数据库
路径不可读且被引用时，校验失败。

Go 专有写法（例如 `\Q...\E`）需要改写为 Rust 正则语法。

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
