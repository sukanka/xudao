# xudao 命令行参考

[README](../../../README.zh-CN.md) · [安装指南](install.md) · [English](../../cli.md)

示例中的相对路径以仓库根目录为准。

## 构建

```sh
cargo build --workspace
cargo test --workspace
```

Linux 守护进程构建默认启用 eBPF 快速路径。发布二进制前请先构建并校验对象：

```sh
cargo xtask ebpf build            # target/ebpf/xudao-ebpf.o
cargo xtask ebpf verify           # 检查全部三个 ELF，包括 BTF
cargo build --locked --release -p xudao
# Android GKI 6.1 对象变体：
cargo xtask ebpf build --gki      # target/ebpf/xudao-ebpf-gki.o
cargo xtask ebpf verify --gki
```

使用仅含四张映射表的旧对象时，启用 UDP 或 TCP 套接字前需重新构建对象和守护进程。
跳过对象的开发者构建仍可编译。加载器报告 `ebpf.unavailable.object`，可选路径回退到
TPROXY/TUN。精简 CLI 构建
（`cargo build --release -p xudao --no-default-features`）不包含 `aya`、loader
和对象，并保持工作区 Rust 1.88 基线。默认守护进程依赖 `aya`，需要 Rust 1.98+；
`ssh` 依赖图需要 Rust 1.89+。eBPF 对象构建需要 nightly cargo/rustc、匹配的
`rust-src` 和 `bpf-linker`；不需要 `rustup`。`crates/xudao-ebpf/build-ebpf.sh`
是构建通用对象的等效脚本，主机构建时可用 `XUDAO_EBPF_OBJECT` 覆盖嵌入对象路径。

## 基准测试

Criterion 微基准覆盖规则匹配、快速路径编译、原生 TOML 与 mihomo YAML 解析，
以及中继原语。测试是确定性的，不需要网络、root 或内核特性：

```sh
cargo xtask bench          # cargo bench --workspace
cargo xtask bench --no-run # 仅编译基准目标
```

`tests/netns/ebpf_bench.py` 在独立的 Linux 网络命名空间中测量混合 TPROXY/TUN
和 eBPF 的转发性能。运行 `python3 tests/netns/ebpf_bench.py --smoke` 可进行
无特权自检。ABI 3 仍处于实验阶段，5% 性能回归门槛尚待专机复测、完整转发路径的 CPU
计数和物理网卡验证。用历史 ABI 2 与 ABI 1 二进制仍可运行原来的 `--bin`、`--abi1-bin` 命令。
[ABI 3 测量及限制](../../ebpf-port-rules.md#benchmark) · [历史 ABI 2 对比](../../ebpf-benchmarks.md#measured-three-mode-run)

> 翻译说明：CI 矩阵、依赖检查与基准测试方法目前仅在英文
> `docs/engineering.md` 中维护。

## 打包

Debian 和 RPM 软件包封装预构建的 `target/release/xudao`，并要求提供与二进制精确匹配的可信通用
eBPF 对象：默认 `target/ebpf/xudao-ebpf.o`，也可用 `--ebpf-object PATH` 或
`XUDAO_EBPF_OBJECT` 指定。对象和内嵌字节的校验是离线的，不会执行目标二进制。Arch 软件包
从干净源码构建并在内部校验对象。构建需要 nightly cargo/rustc、匹配的 `rust-src` 和
`bpf-linker`；校验使用 `python3` 以及 `readelf` 或 `llvm-readelf`。Arch 的构建、安装和升级步骤见
[打包指南第 4 节](packaging-linux.md#4-arch-软件包)，其他发行版见
[英文打包指南](../../packaging-linux.md)。手动安装 systemd 服务所需的权限、
provider 缓存设置及升级卸载步骤见[安装指南](../../../packaging/README.md)和[服务单元](../../../packaging/common/xudao.service)。
[Arch Linux 日常使用与验收指南](arch-linux.md)

`xudao.service` 仅为该服务及其子进程设置 `MALLOC_MMAP_THRESHOLD_=1048576`。
其他 C 库可能会忽略这个 glibc 环境变量。

glibc 在释放占用数 MiB 的临时 QUIC 缓冲区时，可能会自动调高 `mmap` 阈值。
后续缓冲区可能改从堆中分配，释放后内存仍可能留在堆中。将阈值固定为 1 MiB，
有利于 glibc 在释放大缓冲区时解除映射，也能避免因阈值过低而对较小的缓冲区
频繁调用 `mmap` 和 `munmap`。

如需恢复 glibc 的默认行为，运行 `sudo systemctl edit xudao.service`，
在 systemd drop-in 中加入以下内容。

```ini
[Service]
UnsetEnvironment=MALLOC_MMAP_THRESHOLD_
```

保存后重新加载 systemd 单元文件并重启服务，使新的环境变量设置生效。

```sh
sudo systemctl daemon-reload
sudo systemctl restart xudao.service
```

使用 GNU libc 时，可在仓库根目录直接启动 `xudao` 并设置相同的阈值。

```sh
MALLOC_MMAP_THRESHOLD_=1048576 xudao run --config examples/minimal.toml
```

GNU libc 在启动时读取此变量。若守护进程已在运行，必须重启才能更改阈值。
发送 `SIGHUP` 无法更改此设置。

## 运行

```sh
cargo run -p xudao -- run --config examples/minimal.toml
```

`run` 在所有配置的监听器绑定成功后才启动 [profile 写入线程](cli-profile.md)。
如果控制器端口已被占用，启动会失败，已保存的选择和 Fake-IP 状态不会被覆盖。

校验 TOML 或 mihomo YAML 配置时不会启动监听。导入前可组合 `--offline` 与 `--strict` 进行只读检查。

```sh
cargo run -p xudao -- check --offline --strict -f docs/i18n/zh-CN/full.toml
cargo run -p xudao -- check --offline --strict -f examples/minimal.yaml
cargo run -p xudao -- check --offline --strict -d /var/lib/mihomo -f /var/lib/mihomo/config.yaml
cargo run -p xudao -- check --offline --summary -f examples/minimal.toml
```

`-f/--config` 指定配置文件。`-d/--directory` 默认取配置文件所在目录，用于解析
provider 路径、查找地理数据库和读取命令行程序的 profile。普通 `check` 可能下载并发布缺少的 provider 和地理数据缓存。
冷启动 `run` 对下载失败的处理方式见 [GEO 数据](#geo-数据)。

- `--offline` 读取本地文件、直连或经代理下载的 HTTP provider 缓存、来源匹配的托管地理数据和已启用的 profile 快照。检查期间不发起远程请求，也不写入缓存或 profile。缺少 provider 内容或必需的地理数据（包括仅供 DNS 使用的 GeoSite）时检查失败。可先提供本地文件，或明确允许可信版本联网加载并建立缓存。
- `--strict` 将配置加载阶段的每条警告写入标准错误，并在发布缓存前以非零状态退出。即使设置了 `log-level: error` 或 `RUST_LOG=off` 也会报告。范围包括未知键、被忽略的设置、跳过的代理节点、延迟初始化的 provider、无法读取的选择快照及校验警告。引擎随后记录的过期选择、fake-IP 恢复失败等警告不计入。单独使用 `--strict` 仍允许下载。
- `--summary` 在成功校验后（在线模式还包括发布缓存）向标准错误输出简要概览。内容包括已配置规则、出站、策略组、代理 provider、规则 provider 和加载警告的数量，离线/在线状态，以及存在警告时的 `--strict` 提示。不会输出名称、URL 或配置值，也不改变标准输出中的 `configuration is valid`。出站数量包含内置的 `DIRECT` 和 `REJECT`。规则数量反映加载后的配置经过 classical 规则集展开后的结果，而非源文件原始行数。

启动、执行 `check` 或收到 SIGHUP 时，`[config-parse]` 会报告配置格式，并在能定位错误时给出
TOML 的字节偏移量或 YAML 的行号和列号。这类解析错误不会显示输入值。

独立原生 TOML 的 `[general]` 或 `[api]` 未知键与 overlay 一样会触发警告；`--summary` 统计数量，`--strict` 会将其视为失败。

导入 mihomo YAML 时，非零的顶层 `routing-mark` 会触发警告，因为 xudao 自行管理捕获标记。
**请检查已有的 `dns.respect-rules: true` 配置**：该设置以前被忽略，现在会按服务器端点而非查询域名
为未指定选择器的上游选路，包括 `system` 展开的每个地址。即使未开启 `dns.strict`，上游耗尽时
也会返回 `SERVFAIL`。
命令行 `--strict` 不会开启[严格 DNS](config.md#严格-dns)，需要在配置中设置 `dns.strict`。
另见 [Arch 升级步骤](packaging-linux.md#安装升级回滚与卸载)。

示例监听 `127.0.0.1:7890`，同时支持 SOCKS5 和 HTTP CONNECT：

```sh
curl --socks5-hostname 127.0.0.1:7890 https://example.com
curl --proxy http://127.0.0.1:7890 https://example.com
```

入站没有认证，并且只绑定回环地址。不要把端口暴露到不可信网络。

## 隔离执行与命名网络（Linux，实验性）

`xudao exec` 在私有网络命名空间中运行一个命令及其子进程，对外只能经所选代理路径访问。
它不需要 root。一次性启动在使用后即销毁。命名网络会在多条命令之间保留同一套私有环境。

```text
xudao exec -f FILE [-d DATA] --proxy NAME [--dns IP] -- PROGRAM ARGS...
xudao exec -f FILE [-d DATA] --policy NAME [--dns IP] -- PROGRAM ARGS...
xudao netns create NAME -f FILE [-d DATA] (--proxy NAME | --policy NAME) [--dns IP]
xudao netns list
xudao netns delete NAME
xudao exec --netns NAME -- PROGRAM ARGS...
```

`-f` 指定 TOML 或 mihomo YAML 配置。`-d` 与 `check`、`run` 一样设置数据目录。
`--proxy` 通过指定代理或 `select` 分组固定一个出口。启用
`profile.store-selected` 时，嵌套的 `select` 分组使用已保存的选择，否则使用默认或
第一个成员。`--policy` 使用原生 TOML `[policy.NAME]` 表启用受约束的选择。它不能与
`--proxy` 同时使用。守护进程路由和 mihomo YAML 的行为保持不变。

示例配置把一个支持 UDP 的 SOCKS5 代理放在选择组后面。示例中的监听仅在离线校验时使用，
永远不会绑定。请把示例里的保留地址替换为你实际使用的代理、DNS 服务器和目标地址。

```yaml
mixed-port: 7890
proxies:
  - { name: Japan, type: socks5, server: 203.0.113.10, port: 1080, udp: true }
proxy-groups:
  - { name: Edge, type: select, proxies: [Japan] }
rules: ["MATCH,DIRECT"]
```

```sh
xudao exec -f profile.yaml --proxy Edge --dns 192.0.2.53 -- curl https://example.com
xudao netns create work -f profile.yaml --proxy Edge --dns 192.0.2.53
xudao exec --netns work -- curl https://example.com
xudao netns list
xudao netns delete work
```

用原生 TOML 的 `[policy.NAME]` 表定义策略。[配置指南](config.md#隔离路径策略)提供了
完整示例。在 `exec` 或 `netns create` 中通过 `--policy` 传入策略名称。使用
`--policy` 时，只有环境启动时冻结的候选池是固定的。每条新流仍会从中选择。

```sh
xudao exec -f xudao.toml --policy work --dns 192.0.2.53 -- curl https://example.com
xudao netns create work -f xudao.toml --policy work --dns 192.0.2.53
```

示例中的 `192.0.2.53` 是保留地址。请替换为策略能够访问的 DNS 服务器。

命令以同一个非特权登录用户在私有的 user、mount 和 network 命名空间中运行。启动时创建
一个非持久 TUN，外部 IPv4 和 IPv6 默认路由只指向它，并启用 `lo`。子进程看到只读的
`/etc`，其中包含私有的 `/etc/resolv.conf` 和 `/etc/nsswitch.conf`。这通常需要
OverlayFS 支持，主机 `/etc` 存在子挂载时改用绑定挂载。私有 `/run` 保留桌面会话的
`/run/user`，但隐藏其他 `/run` 服务，包括系统总线。所有外部 TCP 和 UDP（含 DNS）都
带着原始目标经所选路径转发。主机路由、防火墙规则和主机解析器保持不变。子进程以
`no_new_privs` 且无任何 capability 运行。

命名网络在前台命令退出后继续保留监督进程和 TUN。创建一次后，可用多条命令加入，完成后
用 `netns delete` 删除。名称由 1–64 个 ASCII 字母、数字、`.`、`_` 或 `-` 组成，并以
字母或数字开头。重复创建同名网络会被拒绝，且不会影响正在运行的实例。`netns list` 列出
当前存活的名称。重启后名称不会保留。控制目录为 `$XDG_RUNTIME_DIR/xudao-netns`。
`XDG_RUNTIME_DIR` 必须是登录用户拥有的绝对规范目录，权限为 `0700`，控制目录也使用
`0700`。通信双方必须具有相同 UID。同一环境中的命令共享回环，可以访问彼此在本机回环上的
服务。它们信任同一用户的其他进程。这不是针对恶意代码的沙箱。

删除网络或监督进程丢失会移除 TUN，使已有进程失去外部网络，但不会终止它们。两种情况
都不会回退到主机路由或 DNS。加入命名网络时沿用已有的出口选择、私有 DNS 和解析器挂载，
不会重新加载配置。加入时保留调用者的 UID/GID 和参数。工作目录身份发生变化时，
加入会被拒绝。

一次性启动时，前台命令拥有整个生命周期。Ctrl-C、`SIGTERM` 和 `SIGHUP` 会转发给它，
因信号退出时状态为 `128 + signal`。前台命令退出后，已分离的孙进程会失去网络。命名
网络中的命令退出后环境继续运行。

`--dns` 应选一个所选路径能够访问的外部字面量地址，或让 xudao 使用配置中第一个可用且
字面量位于 53 端口的普通 DNS 服务器。回环、链路本地、组播和保留地址都不符合条件。
没有可用的配置项时必须传入 `--dns`。加入命名网络时使用创建时保存的 DNS。

`--policy` 从离线快照中展开一次允许路径，并在应用区域和费用约束后冻结一个候选池。每条
新的 TCP 或 UDP 流（包括 DNS）都从该池中选择一个叶子节点。选择过程不会按流重新展开分组
或重新应用约束。自动分组按配置顺序展开，`select` 分组使用已保存或默认的选择。启动时
不会发送测试请求。只有已确认的建立连接或传输失败才会触发 10 秒冷却。空闲过期和取消
不会触发冷却。所有符合条件的叶子节点都处于冷却期时，新流会被拒绝。观测数据只保存在
环境内存中，并在 5 分钟后过期。TCP 计时测量代理建立时间，UDP 计时测量首次成功发送到
首次收到应答的时间。两者都不是网络 RTT。区域和费用标签不验证位置，也不代表实际
计费。不会回退到直连。参见[路径策略](config.md#隔离路径策略)和
[ADR 0064](../../adr/0064-isolated-policy.md)。

以下限制适用。

- `--proxy` 必须解析到一个具有字面量 IP、非零端口并支持 UDP 的具名代理。`DIRECT`、
  `REJECT`、自动分组（`url-test`、`fallback`、`load-balance`）、主机名端点以及仅
  支持 TCP 的代理都会被拒绝。分组选择缺失、成环或已失效时不会启动，也不会等待无关的
  显式代理节点。
- `--policy` 的 `allowed_paths` 必须使用已配置的节点或代理组名称。`DIRECT`、
  `REJECT` 及其别名都会被拒绝。自动分组按候选列表展开。遍历最多 16 层嵌套分组和 4096
  次访问，冻结的候选池最多包含 64 个符合条件的代理。展开后的每个叶子节点都必须支持
  隔离环境中的 TCP 和 UDP，并具有字面量 IP 和非零端口。成员缺失、选择过期、出现环、
  超出限制、约束无效或没有符合条件的节点时不会启动。启动期间不会解析代理主机名，也不会
  刷新快照。
- `exec` 和 `netns create` 拒绝设有 `udp: false` 或 `udp=false` 的节点。若 `--proxy` 选中路径上的
  `select` 组或 `--policy` 遍历到的任何组设有 `disable-udp: true`，启动失败并报 `[exec-proxy-udp]`。
  `select` 未选中的分支不会触发此检查。
- 在两种隔离模式中，`xudao netns create` 都会被拒绝。
- 运行期间没有 provider 下载、守护进程设置、健康检查或规则切换。配置中的 `mode`
  和 `rules` 不生效。
- 子进程有自己的回环。主机回环上的服务不可访问，主机进程也无法访问子进程的回环。不同
  命名网络之间也各有独立的回环。
- 这里只隔离网络路由和解析器挂载，并不是程序沙箱。除这些挂载外，子进程沿用主机的
  文件系统，因此主机文件系统 IPC 仍然可用，浏览器也可能转交给已有实例。主机上已有的
  流量接管仍可能拦截监督进程的流量。
- 子进程需要非特权的 user、mount 和 network 命名空间、`/dev/net/tun` 以及可信的
  `iproute2` `ip`。root 或提升的 capability 会被拒绝，基于套接字的标准输入、输出
  或错误也会被拒绝。
- 隔离使用的 SOCKS5 UDP 中继应答必须给出对端 IP 或未指定地址。控制连接丢失会关闭
  关联。
- 代理或叶子节点失效会终止受影响的流，监督进程丢失会移除 TUN。两种情况都不会回退到
  直连。

参见 [ADR 0062](../../adr/0062-linux-isolated-exec.md)、
[ADR 0063](../../adr/0063-named-linux-netns.md) 和
[ADR 0064](../../adr/0064-isolated-policy.md)。

## 配置

- [最简 TOML](../../../examples/minimal.toml) 只监听回环地址，默认走 `DIRECT`。
- [完整注释版 TOML](full.toml) 供查阅，可选配置均已注释。[随包安装的示例](install.md#准备服务配置)不是服务的实际配置。
- [最简 YAML](../../../examples/minimal.yaml) 使用 mihomo 兼容前端。[引用本地 YAML](config.md#引用单个-mihomo-yaml-文件) 时，除非要替换全部 YAML 规则，否则应省略 TOML 中的 `rules`。
- [混合 TUN](../../../examples/tun.toml) 和[显式 TPROXY](../../../examples/tproxy.toml) 用于 [Linux 流量接管](linux-capture.md)。
- Linux 上可在 TOML 的 `[general]` 下设置 `interface_name`，或在 YAML 顶层设置 `interface-name`，
  为代理和 DNS 套接字[指定出站接口](config.md#linux-出站接口)。无需启用 TUN，重载后对新流生效。
- 配置格式与兼容性说明见[中文配置指南](config.md)和 [`docs/config.md`](../../config.md)。
- mihomo 兼容性语料位于 `tests/compat/mihomo/`，覆盖已记录的前端子集，包括
  `hosts` 映射。使用 `cargo xtask compat --suite mihomo` 运行。语料自包含
  （HTTP provider 缓存已提交），不需要网络、root 或 eBPF 支持。

启用健康检查的代理组可设置 `url`、`interval`（秒，或 `"5m"` 这类时长字符串）、
`timeout`（毫秒）、`expected-status`、`max-failed-times`、`lazy` 和 `tolerance`
（毫秒，仅 url-test）。默认值分别是 mihomo 健康检查 URL、300 秒、5000 毫秒、
任意 2xx 状态、失败阈值 1 和 50 毫秒。

`max-failed-times` 按成员统计连续失败次数，成功后清零；达到阈值的成员会被
`fallback`、`url-test` 和 `load-balance` 跳过。`lazy: true` 是对 mihomo 的近似：
首次被路由解析或 API 查询使用前不执行周期性检查，首次使用会立即检查一次，之后
正常轮询。未设置 `url` 的组会采用 `use:` 列表中首个启用健康检查的 provider 设置，
组级字段优先。

proxy provider 的 `health-check` 定时检查其所有节点。设置 `lazy: true` 后，首次
路由到该 provider 的节点、查询节点健康状态，或使用共享其检查结果的组时，才开始
检查。若 URL、超时及预期状态相同，且 provider 的检查频率和启动时机满足组的要求，
组就会复用 provider 的结果。需要单独检查的组使用自己的结果进行路由选择。

HTTP 和文件型的 proxy provider 与 rule provider 会按配置的正 `interval` 定时刷新；
最短间隔为 60 秒。间隔缺失或为零时仍可手动 PUT。下载沿用 HTTP(S) 请求头校验、
10 秒超时和 8 MiB 上限。守护进程用当前配置和其他已生效的提供者校验新内容，
成功后以 `0600` 权限原子替换该提供者的 HTTP 缓存。抓取或校验失败时保留原缓存和路由。

用 `proxy` 选择下载出站或组。首次启动时可通过静态出站下载缺失的缓存，也可经由初始
选择指向该出站的嵌套 `select` 组下载。开启 `dns.strict` 后，省略 `proxy` 时仍直连下载，但使用引擎 DNS。
没有可用的安全引导路径时请预先准备缓存。选定路由连接失败时，本次下载终止。[HTTP 提供者下载路由](provider-fetch-routing.md)

文件型 provider 轮询文件的修改时间与长度。文件不可读或内容无效时，保留上一份可用快照。
最多监视 512 个文件型 provider，每轮轮询最多执行 64 次文件元数据检查。每个提供者独立提交。

原生 TOML rule provider 除 `type = "file"` 外，也支持 `type = "http"`，可设置
`url`、`interval`（秒，或 `30s`、`5m`、`1h` 这类时长）、`proxy` 和 `header`
（头名称到字符串或字符串列表的映射）。HTTP provider 的 `path` 是缓存路径。

两种前端均可用 `find-process-mode` 配置 Linux 进程归属（原生 TOML 使用 `[general]` 下的
`find-process-mode` 或 `find_process_mode`）：`off` 关闭归属；`strict`（默认）
只在已加载规则需要 UID 或进程元数据时解析。`always` 会为每个 TCP 连接和透明
UDP 流解析，但只有存在进程规则时才执行 `/proc` 扫描。原生 TOML 和 mihomo YAML
都可表达 `UID`/`PROCESS-*` 规则。UID 对本机 TCP 和透明 UDP 有效。
进程名/路径是尽力而为，需要可读的 `/proc`（同 UID，或 root/`CAP_SYS_PTRACE`）。
转发或容器流量以及 SOCKS UDP 没有可归属的元组，因此这些条件为假，连接继续。
详见 [Linux 连接进程归属](linux-process.md)和 [`docs/config.md`](../../config.md#56-process-and-uid-attribution-linux)。

## GEO 数据

原生 TOML 可以显式指定 `GEOIP` 和 `GEOSITE` 规则使用的标准 V2Ray 数据库。

```toml
[general]
geoip_path = "/path/to/geoip.dat"
geosite_path = "/path/to/geosite.dat"
```

使用 mihomo YAML 时，可以预先将可信的 `GeoIP.dat` 和 `GeoSite.dat`
（或小写 `geoip.dat`、`geosite.dat`）放在 `-d` 数据目录或工作目录。省略 `-d` 时，
默认使用配置文件所在目录。原生 TOML 中显式指定的路径和环境变量 `XUDAO_GEOIP_PATH` /
`XUDAO_GEOSITE_PATH` 优先于数据目录中的文件。

`GEOIP,LAN` 和 `GEOIP,PRIVATE` 使用内置私有地址段。GEOSITE 支持精确、后缀、
关键字和正则条目；`GEOSITE,code@attr` 会在编译前按条目属性过滤。正则条目使用
Rust regex 语法，并按 code 与 attribute 组合限制为最多 512 条、每条 2 KiB、
合计 64 KiB。无效、不支持或超限的选择会以 `E_GEOSITE_REGEX` 和受影响的 code
使配置校验失败。重载失败时会保留当前快照。每个 code 的紧凑匹配器可在多处引用间共享。
见 [GeoSite 匹配语义和限制](geosite.md)和 [ADR 0017](../../adr/0017-bounded-geosite-regex.md)。

在 Linux 上，使用 mihomo YAML 文件（包括由原生 TOML 引用的 YAML）时，可设置
`geodata-mode: true` 和 `geodata-loader: standard`，从 `geox-url.geoip` 和
`geox-url.geosite` 获取缺失的数据库。xudao 优先使用可读的本地文件和来源 URL 匹配的缓存。

开启 `dns.strict` 后，`run`、`check` 和 SIGHUP 都要求事先备好所需托管数据库的本地文件或来源匹配的缓存，
包括仅供 DNS 使用的 GeoSite。缺失时加载失败（`[dns-strict-geo]`），不会首次下载或推迟到启动后重试。
直连定时更新时，源站和重定向目标域名由当前引擎解析。此行为与命令行 `--strict` 无关。

未开启 `dns.strict` 时：

- 冷启动 `run` 时，xudao 对每个缺失且已配置来源的数据库尝试直连下载一次，分别限时 5 秒。超时、
  连接失败或服务器返回错误状态时，xudao 记录 `[geo-download-deferred]` 告警并继续启动。
  开始监听后，xudao 立即通过当前模式选出的出站重试，即使关闭 `geo-auto-update` 也会重试。
- 在线 `check`（包括 `--strict`）和 SIGHUP 可以直连下载并缓存数据。下载失败时，
  检查或重载也会失败，不会延迟下载。

无论是否启用严格 DNS，`check --offline` 都仅读取本地文件和来源匹配的缓存。
缺少必需的数据时检查失败，即使只有 DNS 需要 GeoSite 也一样。

对于延迟下载，如果只能通过代理访问 `geox-url` 的源站，可以让 xudao 通过不依赖 GEO 数据的可用出站重试。
在 `rule` 模式下，可为每个源站域名显式添加 `DOMAIN` 或 `DOMAIN-SUFFIX` 规则，
放在最终回退规则和其他可能先匹配该域名的规则之前。例如，在 `MATCH,DIRECT`
之前添加 `DOMAIN,geo-origin.example.net,Proxy`，让该源站的重试使用已有的 `Proxy` 出站。

**数据库待获取期间**，xudao 会跳过每条依赖它的顶级规则，即使依赖项位于嵌套的
`AND`、`OR` 或 `NOT` 条件中，也会跳过整条规则。流量可能命中后续的 `MATCH,DIRECT`
等规则，绕过代理直接连接。解析器会跳过 `nameserver-policy` 和 `fake-ip-filter` 中
依赖该数据库的 `geosite:CODE` 条目，其余 DNS 模式继续生效。下载的数据通过校验后，
新流就会使用恢复的路由规则和 DNS 条目，无需重启。

如果找不到本地文件或来源匹配的缓存，也未配置下载来源，加载器会告警并保留未展开的
路由规则。`check` 和冷启动 `run` 都会拒绝这些规则。如果只有 DNS 需要缺失的 GeoSite
数据库，`run` 会告警并跳过这些条目。所需数据库的显式路径不可读、数据格式错误或证书校验
失败时，加载仍会中止。[Linux 自动获取](geosite.md#linux-自动获取) · [ADR 0056](../../adr/0056-deferred-managed-geo.md)

## 重载

发送 SIGHUP 校验并重载配置：

```sh
kill -HUP "$(pidof xudao)"
```

守护进程加载并校验新文件，构建并校验完整的新路由快照，然后原子发布；不会
重新 exec，也不会重启进程。新的 TCP 连接和 UDP 流使用新快照；已建立的流继续
使用其启动时的快照。规则、出站、代理组、同一监听地址上的 DNS nameserver 和
策略、嗅探设置、模式、geo 数据、provider 定义以及 eBPF 规则映射计划都在进程
内生效。连接跟踪、健康历史、真实 IP 到域名的映射和仍然有效的 select 组选择
都会保留。

重载前后都启用 fake-IP 且 IPv4 网络地址和前缀长度相同时，Linux 守护进程会保留符合条件的映射、
分配游标和仍在保留期内的地址。`profile.store-fake-ip` 只控制磁盘持久化。
单独更新提供者和定时更新 geo 数据时沿用当前分配器。[重载详情](config.md#linux-配置重载)

重载会在发布用户态快照前暂停转发 TC 和本机 TCP DIRECT 对新流的准入。只有在 `rule`
模式下才会启用符合条件的内核计划。若新配置不支持必需的[快速路径](linux-capture.md#ebpf-快速路径linux)，`ebpf.require = true`
会拒绝重载并保留旧配置。交换前的映射或安装失败会保留旧配置。交换后若恢复失败，
快速路径保持禁用，新配置继续生效。已有直连流的 conntrack 决策保持不变。
[重载规则](../../config.md#57-in-process-reload)期间，UDP 套接字投递保持运行。

无效重载会保留上一份快照并记录错误。更改 `max_tcp_connections` 或以下设置需要重启守护进程。

- 非透明入站的集合、名称、监听地址或协议；
- 透明入站的集合、名称、监听地址或 `block_quic`；
- 任意 `tun` 变更；
- 任意 `[ebpf]` 变更（`enable`、`interfaces`、`require`、`max_rules`、
  `local_tcp`、`udp_socket` 或 `tcp_socket`）；
- 启用/禁用 DNS 监听器或修改其监听地址；
- 派生出的出站套接字 mark 发生变化。

API 监听地址或 secret 变更会在重载前被拒绝；日志级别过滤器只安装一次，因此
`log-level` 变更会通过 [API](control-api.md) 反映配置值，但要重启进程才会生效。

单个提供者的更新与 SIGHUP 串行发布。更新依据正在使用的提供者定义，仅校验该提供者及其
关联的路由和组。[单个提供者热更新](provider-live-updates.md)
