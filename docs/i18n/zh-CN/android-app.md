# Android 应用

[Android VPN 服务库](../../android-service.md) · [私有配置](../../android-private-config.md) · [ADR 0067](../../adr/0067-android-client.md)

**状态：客户端界面已实现，验证尚未完成。** Compose 客户端及其配置、订阅、监控和设置流程已经实现；
模拟器、设备、电池和吞吐量验证仍在进行中。以下构建命令与当前 Gradle 配置一致。

原生客户端采用 Kotlin Jetpack Compose 和 Material 3（包名 `io.xudao.android`，
`minSdk` 24），后端是 `:vpn` 库和内嵌的 Rust 引擎。客户端只使用一个进程内、有界的 JNI
桥接：没有 HTTP 控制器、本地控制端口、WebSocket 或 WebView。应用进程始终不以 root 身份运行。

## 客户端布局

- **仪表盘** — 通过 Android VPN 授权流程连接和断开，显示生命周期与错误状态、流量累计与实时速率曲线、
  路由模式、当前配置、代理组预览和连接数。
- **代理** — 显示运行中引擎的代理组和成员；支持搜索和排序、选择成员、为 `url-test` 和 `fallback`
  恢复自动选择，以及按需探测延迟。
- **配置** — 添加订阅、导入文件，或创建和编辑本地 YAML/TOML 配置（含内置直连模板）。可刷新、
  删除非活动配置和切换配置；连接状态下切换会先验证再重载，重载被拒绝时继续使用当前配置。
- **更多** — 连接、活动日志、主题与动态配色、分应用路由、接口信息、需手动开启的前台订阅更新、
  版本和内置许可。

**连接**页显示实时目标、规则类型、路由、上传和下载计数，支持搜索，以及在不停止 VPN 的情况下断开
单个或全部连接。**日志**页在内存中最多保留最近 200 条应用事件，支持搜索、仅显示错误和清空。
它是生命周期变化、用户操作和清理后错误的活动日志，不是引擎原始日志或数据包捕获，
也不包含配置内容、凭据、载荷或订阅 URL。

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
实际使用请换成包含可用代理和规则的配置或订阅。内嵌加载器会清除桌面端监听器和控制 API、
禁用配置自身的 TUN 设置，要求显式 `tun.mtu` 与 VPN MTU 一致，并对无法支持的捕获设置以
`E_UNSUPPORTED` 失败关闭。

## 配置与订阅

配置保存在应用不参与备份的私有目录中，以 `0600` 权限原子写入，大小上限为 4 MiB，
并按扩展名选择 YAML（`.yaml`、`.yml`）或 TOML（`.toml`）。每份配置在安装前都会验证；
验证失败时不会替换或应用它。加载器会拒绝符号链接和不安全路径。
[私有配置](../../android-private-config.md)

订阅是从 HTTPS 获取的**原始配置文件**，不是 base64 节点列表、分享链接或 HTML 页面：

- 仅支持 `https`，必须包含主机名，不能包含 userinfo 或 fragment，URL 最长 8192 个字符。
- 总时限 30 秒，解码后的正文上限为 4 MiB。
- 只接受 HTTP 200；不跟随重定向，拒绝 `Content-Range`。
- 使用 OkHttp 并校验证书，不走代理，也不跨启动复用连接。支持分块响应和 gzip 内容编码；
  OkHttp 会自动解压 gzip。
- 套接字通过 VPN 服务保护，因此下载会绕过隧道；保护被拒绝时返回 `E_PROTECT`。
- 响应会先按私有配置验证，然后才安装。订阅名称和 URL 使用 Android Keystore 密钥加密保存。
- 正文必须包含实际路由内容：规则、代理组，或至少一个非 `DIRECT` 出站；
  只有通用设置的文档会以 `E_CONFIG` 被拒绝。

配置中通过 URL 声明的远程代理提供器或规则提供器仍返回 `E_UNSUPPORTED`；
不会静默回退到未受保护的下载。本地文件提供器和本地 Geo 数据库可以正常使用。

**每日更新需手动开启，且仅在前台运行。** 应用可见且该选项开启时，最后更新时间超过
24 小时的订阅会被刷新。没有后台调度器、开机广播接收器或 WorkManager 任务。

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
- Android 不支持 TUIC v5 出站：强制套接字保护会在打开套接字前以 `E_PROTECT` 拒绝 TUIC 流。
- 不支持后台启动、始终开启 VPN、锁定模式、开机启动、电池优化豁免、
  快捷设置磁贴、HTTP 控制 API、WebView 或遥测。
- 不支持远程提供器获取，不记录逐数据包或逐域名日志，界面中也不显示原始连接和 DNS 载荷数据。
- 超过 4 MiB 的配置、不支持的功能和非 HTTPS 订阅都会失败关闭。
- 客户端界面已实现，但模拟器、设备、电池和吞吐量验证仍未完成。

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
[设备插桩测试](../../android-service.md#device-instrumentation)。宿主机构建通过
并不代表设备行为、电池消耗或吞吐量已经验证。

## 持续集成

GitHub Actions 工作流 `.github/workflows/android.yml` 会在与 Android 相关的推送、拉取请求和手动触发时运行。
其 host-jni 任务执行格式检查、clippy、Rust 测试和宿主 JNI 测试。APK 任务构建 API 24 的三个 ABI，
校验 16 KB ELF 与 ZIP 对齐以及打包后的库，并上传
`xudao-android-debug` 制品，包含 `xudao-debug.apk` 和 `xudao-debug.apk.sha256`（保留 7 天）。
依赖它的 smoke 任务会校验校验和，启动 Android 14（API 34、x86_64、SELinux enforcing）模拟器运行
`.github/scripts/android_smoke.py`，并上传 `android-smoke-screenshots`（保留 7 天，脚本失败时也上传）。

调试版 APK 使用临时调试签名密钥，不能用于分发。本文不声明 CI 已通过。
