# Android 应用

[Android VPN 服务库](../../android-service.md) · [私有配置](../../android-private-config.md) · [ADR 0067](../../adr/0067-android-client.md)

**状态：客户端界面已实现，除范围很窄的 CI 门禁外，验证尚未完成。** Compose 客户端及其配置、订阅、
监控和设置流程已经实现。CI 仅在 API 24 和 API 34 x86_64 模拟器上运行真实
APK/界面/VpnService 流量冒烟和可选的转发插桩；更广泛的模拟器、真机、arm64、16 KB 页面、
电池和吞吐量验证仍在进行中。API 24 模拟器运行不等同于 minSdk 真机资格。
以下构建命令与当前 Gradle 配置一致。

原生客户端采用 Kotlin Jetpack Compose 和 Material 3（包名 `io.xudao.android`，
`minSdk` 24），后端是 `:vpn` 库和内嵌的 Rust 引擎。客户端只使用一个进程内、有界的 JNI
桥接：没有 HTTP 控制器、本地控制端口、WebSocket 或 WebView。应用进程始终不以 root 身份运行。

## 客户端布局

- **仪表盘** — 通过 Android VPN 授权流程连接和断开，显示生命周期与错误状态、流量累计与实时速率曲线、
  路由模式、当前配置、代理组预览和连接数。
- **代理** — 显示运行中引擎的代理组和成员；支持搜索和排序、选择成员、为 `url-test` 和 `fallback`
  恢复自动选择，以及按需探测延迟。
- **配置** — 添加或刷新订阅、导入文件、创建和编辑本地 YAML/TOML 配置（含内置直连模板），
  也可以切换配置或删除未使用的配置。连接期间切换配置会先验证再重载，重载失败时继续使用当前配置。
- **更多** — 连接、活动日志、主题与动态配色、分应用路由、接口信息、需手动开启的前台订阅更新、
  版本和内置许可。

VPN 在前台运行期间，只有仪表盘和代理页会定期读取代理组。代理组刷新失败后会独立退避，
不影响流量计数。

**连接**页显示实时目标、规则类型、路由、上传和下载计数，支持搜索，以及在不停止 VPN 的情况下断开
单个或全部连接。**日志**页在内存中最多保留最近 200 条应用事件，支持搜索、仅显示错误和清空。
它是生命周期变化、用户操作和清理后错误的活动日志，不是引擎原始日志或数据包捕获，
也不包含配置内容、凭据、载荷或订阅 URL。两个页面在滚动时都保持搜索可见，
日志页还把仅显示错误开关与搜索放在一起。

## 快速开始

1. 构建并安装调试版或已签名的发布版 APK（[构建](#构建)）。
2. 打开**配置**，选择**新建本地配置**，点击**使用直连模板**，会填入：

   ```yaml
   mode: rule
   proxy-groups:
     - name: Route
       type: select
       proxies: [DIRECT, REJECT]
   rules:
     - MATCH,Route
   ```

3. 保存、选择该配置并连接，接受 Android 的 VPN 授权请求。

模板将所有连接都交给 `DIRECT`。它可以验证启动和隧道，但**不会代理任何流量**；
实际使用请换成包含可用代理和规则的配置或订阅。TUN 由 Android 管理。内嵌加载器会清除桌面端
监听器和控制 API。如果指定了 `tun.mtu`，其值必须与 VPN 的 MTU 一致。遇到不支持的流量捕获设置时，
加载器会返回 `E_UNSUPPORTED`。

## 配置与订阅

配置保存在应用不参与备份的私有目录中，以 `0600` 权限原子写入，大小上限为 4 MiB，
并按扩展名选择 YAML（`.yaml`、`.yml`）或 TOML（`.toml`）。每份配置在安装前都会验证；
验证失败时不会替换或应用它。加载器会拒绝符号链接和不安全路径。
[私有配置](../../android-private-config.md)

应用通过 HTTPS 请求订阅，使用 `User-Agent: clashmeta`。订阅须直接返回**原始配置文件**，
不接受 Base64 编码的节点列表、分享链接或 HTML 页面。

- 仅支持 `https`，必须包含主机名，不能包含 userinfo 或 fragment，URL 最长 8192 个字符。
- 总时限 30 秒，解码后的正文上限为 4 MiB。
- 只接受 HTTP 200；不跟随重定向，拒绝 `Content-Range`。
- 使用 OkHttp 并校验证书，不走代理，也不跨启动复用连接。支持分块响应和 gzip 内容编码；
  OkHttp 会自动解压 gzip。
- 套接字通过 VPN 服务保护，因此下载会绕过隧道；保护被拒绝时返回 `E_PROTECT`。
- 响应会先按私有配置验证，然后才安装。订阅名称和 URL 使用 Android Keystore 密钥加密保存。
- 配置必须包含规则、代理组或内置 `DIRECT` 和 `REJECT` 以外的命名出站。

在默认的**规则**模式下，没有分流规则就无法转发普通流量。添加纯节点订阅时，可选择
**使用全局代理**或**取消**，连接后可在**代理**中更换节点。纯节点列表须至少有一个
Android 支持的代理节点，不能包含代理组、名为 `GLOBAL` 的出站或 `DIRECT`、`REJECT`
的别名。其他无规则列表会提示 `E_ROUTING_REQUIRED`，请提供分流规则或显式设置
`global` 或 `direct` 模式。`MATCH,REJECT` 等规则仍然生效。

隧道保留订阅原文，把授权保存到加密的订阅记录中。文件名不代表授权。记录丢失或无法解密时，
应用会阻止启用和更新该配置。只有新旧版本都是纯节点列表时才沿用授权。保存或刷新为带规则
或显式模式的配置后，授权随即失效。再次收到纯节点更新时，隧道保留原配置并提示
`E_SUBSCRIPTION_RULES`。如需使用全局代理，请单独添加该订阅。
[ADR 0073](../../adr/0073-android-subscription-routing.md)

**刷新**仅适用于订阅。手动开启每日更新后，应用只在前台刷新距上次更新已满 24 小时的订阅。

### 离线导入 Clash YAML

导入文件、在编辑器中新建本地配置或首次添加订阅时，如果 Clash YAML 中的 `proxy-providers`
或 `rule-providers` 使用 HTTPS，或配置了受支持的 `tun.route-exclude-address`，应用会提示确认
**离线导入**，并显示要下载的资源数量。只有明确同意后，应用才会**绕过 VPN 直接下载**这些资源，
本次下载会忽略提供器的 `proxy` 设置。取消导入就不会访问这些链接。

应用会离线验证生成的配置及其本地数据，再将它们作为不可修改的快照保存在应用私有目录中，
与原始配置分开存放。内嵌加载器始终离线。导入失败时，当前配置保持不变。
**要更新快照，请重新导入原始配置。** 在编辑器中保存修改或自动刷新订阅时，应用都不会下载关联资源。
[ADR 0068](../../adr/0068-android-profile-import.md)

- 每次最多下载 32 个关联资源，仅允许通过 HTTPS 访问公网单播地址，不跟随重定向。
  自定义请求头只允许一个 `User-Agent`，默认值为 `clashmeta`。
- 每个提供器的文件上限为 8 MiB，合计不超过 64 MiB。代理提供器必须返回 Clash YAML，
  顶层必须是包含 `proxies` 列表的映射。
- 通过 `geox-url` 指定的 GeoIP 和 GeoSite `.dat` 文件每个最多 64 MiB。

`tun.route-exclude-address` 最多可排除 64 个互不重叠的 IPv4 或 IPv6 网段。请使用规范的 CIDR
格式填写数字 IP 地址和前缀长度。发往这些网段的流量会绕过 VPN，应用通过 `VpnService.Builder`
将其余所有地址的流量交给 VPN。如果所需路由超过 512 条，导入会失败。路由变更后必须重启 VPN，
请先断开再重新连接。

| 错误码                    | 失败原因                        |
| ------------------------- | ------------------------------- |
| `E_SUBSCRIPTION_DOCUMENT` | 订阅文档无效                    |
| `E_PROVIDER_IMPORT`       | 代理或规则提供器导入失败        |
| `E_GEO_IMPORT`            | GeoIP 或 GeoSite 数据库导入失败 |
| `E_SNAPSHOT_CONFIG`       | 生成的快照配置未通过离线验证    |

## DNS、MTU 与实时状态

VPN 接口为双栈，MTU 为 1500。配置未启用 DNS 时，应用不会向系统声明 VPN DNS 服务器，
Android 会继承默认网络的 DNS；在配置中启用 DNS 后，客户端使用内嵌且受保护的代理 DNS 解析器。

切换到不同配置时，会使用新配置的默认值。刷新或保存同一活动配置路径时，
会保留仍然有效的代理组覆盖项和运行时修改过的路由模式。

## 分应用路由

在**更多**中选择**全部**、**白名单**或**黑名单**（`ALL`、`ALLOW`、`DENY`）。
`ALLOW` 至少需要选择一个应用。应用自身始终被排除在隧道之外。修改在下次启动时生效，
因此需要先停止再重新连接；不可用或无效的包选择会被拒绝，而不会回退为接管所有应用。

## 限制

- 仅支持免 root 的 `VpnService`。eBPF 和 root helper 不属于此客户端。
- [TUIC v5](tuic-v5.md) 支持 TCP 和 UDP。每次连接都需由 `VpnService` 批准保护其 UDP 套接字，拒绝时拨号终止并返回 `E_PROTECT`。
- 不支持后台启动、始终开启 VPN、锁定模式、开机启动、电池优化豁免、
  快捷设置磁贴、HTTP 控制 API、WebView 或遥测。
- 不按数据包或域名逐条记录日志，界面不显示原始连接和 DNS 载荷数据。
- 超过 4 MiB 的配置、不支持的功能和非 HTTPS 订阅都会失败关闭。
- 客户端界面已实现。CI 仅在 API 24 和 API 34 x86_64 上执行真实流量冒烟和服务插桩；
  更广泛的模拟器、真机、arm64、16 KB 页面、电池和吞吐量验证仍未完成。

## 构建

需要 JDK 17、Gradle 8.13、Android Gradle Plugin 8.11.1、Kotlin 2.2.21、
SDK platform 36、Build Tools 35.0.0，以及 NDK r27 或更高版本和 `cargo-ndk`。
在仓库根目录执行。

### 调试版

调试版使用 `jniLibs` 目录，并且只声明其中存在 `libxudao_android.so` 的 ABI。
在 API 24 的 arm64 设备或模拟器上：

```sh
cargo ndk --platform 24 -t arm64-v8a -o target/android/jniLibs \
  build --locked -p xudao-android --features jni
gradle -p android -PxudaoJniDir="$PWD/target/android/jniLibs" :app:assembleDebug
```

`target/android/jniLibs` 是默认位置；其他位置使用
`-PxudaoJniDir=/absolute/path/to/jniLibs`。如需其他 ABI，在 `cargo ndk` 命令中增加
`-t x86_64` 或 `-t armeabi-v7a`（也可以加 `-t x86`）。调试版还会打包仓库中的 `LICENSE`。

### 发布版

原生库和 APK 必须来自同一份检出、同一个 `Cargo.lock` 和同一组 feature。
`:vpn` 要求三个 ABI 和两份许可文件齐全；缺少 `-PxudaoNativeBundle` 时 `:app` 会拒绝构建。

```sh
set -eu
bundle=$(mktemp -d)
cargo ndk --platform 24 -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o "$bundle/jniLibs" build --locked --release -p xudao-android --features jni
export LLVM_READELF="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
crates/xudao-android/verify-load-alignment.sh "$bundle"/jniLibs/*/libxudao_android.so
mkdir -p "$bundle/assets/xudao/licenses"
cp LICENSE "$bundle/assets/xudao/licenses/LICENSE"
cp "$XUDAO_THIRD_PARTY_NOTICES" "$bundle/assets/xudao/licenses/THIRD-PARTY-NOTICES.txt"
gradle -p android -PxudaoNativeBundle="$bundle" :app:assembleRelease
```

如需 SSH，使用 `--features jni,ssh`（Rust 1.89+）。三个 ABI 必须保留；
缺少任一 `libxudao_android.so` 或任一许可文件时 `:vpn` 会失败。打包前必须通过
对齐检查脚本。

**签名：** 项目没有配置发布签名。`:app:assembleRelease` 生成的 APK 未签名，位于
`android/app/build/outputs/apk/release/`；安装前需用自己的密钥签名，例如
`apksigner sign --ks <keystore> <apk>`。请妥善保管该密钥：使用不同密钥签名的应用
无法更新已安装的副本。调试版使用临时调试签名密钥，不适合分发。

Gradle 单元测试在宿主机 JVM 上运行：

```sh
gradle -p android --max-workers=1 :app:testDebugUnitTest
```

设备插桩测试需要手动开启，并使用一台专用的免 root 设备；参见
[设备插桩测试](../../android-service.md#device-instrumentation)。CI 会在 API 24（支持的最低级别）
和 API 34 x86_64 模拟器上运行真实流量冒烟和同一测试，向插桩目标应用授予 VPN app-op，
并仅在 API 28 及以上（该 app-op 存在）授予后台前台服务 app-op；这只是范围很窄的冒烟门禁，
不代表设备或 minSdk 真机资格，也不覆盖 arm64、16 KB 页面系统、电池消耗或吞吐量。

## 持续集成

GitHub Actions 工作流 `.github/workflows/android.yml` 会在与 Android 相关的推送、拉取请求和手动触发时运行。
其 host-jni 任务执行格式检查、clippy、Rust 测试和宿主 JNI 测试。APK 任务构建 API 24 的三个 ABI，
校验 16 KB ELF 与 ZIP 对齐以及打包后的库，并上传
`xudao-android-debug` 制品，包含 `xudao-debug.apk`、`xudao-debug.apk.sha256` 和
`xudao-vpn-debug-androidTest.apk` 插桩 APK（保留 7 天）。
依赖它的 smoke 任务会校验校验和，并在 API 24 和 API 34 x86_64、SELinux enforcing 模拟器矩阵中
复用同一 `xudao-android-debug` 制品。API 24 使用适用于旧系统镜像的 `swiftshader_indirect` GPU 模式，
API 34 保留 `swiftshader`。两个矩阵任务都通过 `--api` 校验预期级别并运行
`.github/scripts/android_smoke.py`；脚本会拒绝实际 API/ABI 不匹配、非模拟器或 SELinux 非 enforcing 的设备。
每个任务上传 `android-smoke-screenshots-api<api>`（保留 7 天，脚本失败时也上传）。
另有独立的 instrumentation 任务，同样仅覆盖 API 24 和 API 34 x86_64：它安装调试应用和测试 APK，
向插桩目标应用授予 VPN app-op，并仅在 API 28 及以上授予后台前台服务 app-op，然后运行
`.github/scripts/android_instrumentation.sh`。这些门禁不覆盖其他 API 级别、ABI、真机、arm64、
16 KB 页面系统、电池消耗或吞吐量；API 24 模拟器通过也不等同于 minSdk 真机资格。

调试版 APK 使用临时调试签名密钥，不能用于分发。本文不声明 CI 已通过。
