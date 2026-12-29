# Linux 发行版打包

本页涵盖[英文指南](../../packaging-linux.md)的配置文件说明、发布流程、Debian 架构检查和第 4 节，其余章节待翻译。以英文版为准。

## 配置文件

Debian、RPM 和 Arch 软件包均将[最简 TOML](../../../examples/minimal.toml) 安装为
`/usr/share/xudao/config.toml.example`，并提供[英文](../../../examples/full.toml)和[中文](full.toml)两份原生 TOML 完整注释版。
Linux 压缩包中的 `config.full.toml` 和 `config.full.zh-CN.toml` 与 `minimal.toml` 位于同一目录。
两份参考示例都不是服务的实际配置。启动前请[准备并检查服务配置](install.md#准备服务配置)。

## 发布 Linux 版

1. 将 `Cargo.toml` 中 `[workspace.package]` 下的 `version` 更新为 `X.Y.Z`，并更新 `Cargo.lock`。
   在 `packaging/arch/PKGBUILD` 中设置 `pkgver=X.Y.Z`，将 `pkgrel` 重置为 `1`。
2. 可在 `docs/releases/vX.Y.Z.md` 和 `docs/i18n/zh-CN/releases/vX.Y.Z.md` 中分别撰写英文和简体中文亮点，
   只写 Markdown 无序列表，不加标题。CI 会自动汇总自上一个可达的稳定版标签以来的约定式提交，生成中英文摘要。
3. 最后一次提交的标题必须严格写成 `release: vX.Y.Z`，版本号与工作区一致。
   推送到 `master` 时，确保该提交位于分支顶端。该推送由 Release 工作流处理，不经过可复用的常规 CI 与 netns 检查，
   随后自动创建标签，在 GitHub 上发布正式版并标为 [Latest](https://github.com/sukanka/xudao/releases/latest)，无需手动打标签。

向 `master` 的其他推送会发布[每夜预发布版](https://github.com/sukanka/xudao/releases)，不会改变 Latest。
可复用的 CI 与 netns 检查与打包并行执行，每夜发布需等待两者完成。Android 和 Linux 交叉构建等独立工作流也可能在同一次推送中运行，
但 Release 既不等待它们，也不会被它们阻塞。
标签 `nightly-YYYY-MM-DDTHHMMSSZ-<sha>` 使用 UTC 提交时间，软件包版本号为 `<Cargo 版本号>.r<工作流运行编号>.g<提交 SHA 前 7 位>`。

## Debian 架构检查

跨架构构建 Debian 软件包时，须同时指定 `--arch ARCH` 和 `--version VERSION`。
支持 `amd64`、`arm64`、`armhf`、`i386` 和 `riscv64`。构建脚本在可选的符号剥离后用 `python3`
核对暂存程序的 ELF 位数、字节序和机器类型。只有未指定 `--version` 的本机架构构建才会运行输入程序读取版本号。
`packaging/debian/validate-deb.sh` 使用 `dpkg-deb`、`tar` 和 `python3`，按包内 `Architecture`
字段核对解包后的程序，无需运行该程序。[完整构建步骤](../../packaging-linux.md#3-debian-deb)

## 4. Arch 软件包

### 构建

使用普通用户运行构建脚本。构建主机需要 `base-devel`、`makepkg`、`bsdtar`（libarchive）、`cmp`、`git` 以及 [PKGBUILD](../../../packaging/arch/PKGBUILD) 声明的依赖。默认情况下，`makepkg` 通过 pacman 检查构建和运行时依赖，也会识别软件包的 `provides`。缺少依赖时构建会停止，脚本不会自动安装软件包。

```sh
packaging/arch/build-arch.sh
# 下次上游版本不变、仅调整打包方式时递增 pkgrel
packaging/arch/build-arch.sh --pkgrel 2
```

仅在已通过其他方式预装依赖的非 Arch 构建主机（如执行每夜构建的 Ubuntu 运行器）上使用 `build-arch.sh --host-deps`。由于这些依赖不由 pacman 管理，脚本会用 `makepkg --nodeps` 跳过依赖检查。两种模式都会从源码编译、执行 `check()`，并校验 eBPF 对象和软件包内容。

默认使用 `xudao` 的 Cargo 版本号。`--version` 的首字符必须是 ASCII 字母或数字，后续字符可用 ASCII 字母、数字、`.`、`_`、`+` 或 `-`。生成 `pkgver` 时会把连字符替换为下划线。发行号默认取自 `packaging/arch/PKGBUILD` 中的 `pkgrel`。同一上游版本重新打包时递增发行号，更新上游版本时将它重置为 1。`--pkgrel` 接受无前导零的十进制正整数，仅修改本次构建使用的临时副本。

`build-arch.sh` 将已提交的 HEAD 源码归档为 `xudao-<pkgver>.tar.gz`，并将同一归档中的 [`xudao.install`](../../../packaging/arch/xudao.install) 和 `PKGBUILD` 的临时副本放在同一目录。脚本填写 `pkgver`、`pkgrel` 和 `sha256sums` 后运行 `makepkg --check --nosign`。`prepare()` 获取锁定版本的 Cargo 依赖。`build()` 构建并验证 `target/ebpf/xudao-ebpf.o`，再以默认启用 eBPF 的方式编译守护进程。脚本逐字节核对构建产物和包内程序嵌入的 eBPF 对象，检查通过后将软件包写入以下路径。

```
target/packages/xudao-<pkgver>-<pkgrel>-<arch>.pkg.tar.zst
```

仓库只提供 `PKGBUILD` 模板，不包含发布用的源码归档，请通过脚本构建。软件包名为 `xudao`，与 `xudao-bin` 冲突并替代它。服务单元和账号定义来自 `packaging/common/`，[配置文件](#配置文件)取自同一份源码归档。

构建需要 nightly 版 Cargo 和 rustc、配套的 Rust 源码和 `bpf-linker`。在拆分打包的环境下，`cargo-nightly` 依赖 `rust-nightly`。可运行 `pacman -T glibc gcc-libs cargo-nightly rust-src-nightly bpf-linker binutils python` 检查依赖。缓存好 Cargo 和 nightly `build-std` 的依赖后，可设置 `CARGO_NET_OFFLINE=true` 离线构建。如果 `/tmp` 空间不足，将 `TMPDIR` 设为有足够空间的目录的绝对路径。可以用 `CARGO_TARGET_DIR` 在多次构建间复用守护进程的编译缓存。由于 `xtask` 会记录源码目录的路径，每次构建都在独立的临时目录中编译它。

下列文件均归 `root:root` 所有。

| 路径                                                         | 权限   | 用途                         |
| ------------------------------------------------------------ | ------ | ---------------------------- |
| `/usr/bin/xudao`                                             | `0755` | 守护进程                     |
| `/usr/lib/systemd/system/xudao.service`                      | `0644` | 服务单元                     |
| `/usr/lib/systemd/system/xudao-process@.socket`              | `0644` | 进程归属查询套接字           |
| `/usr/lib/systemd/system/xudao-process@.service`             | `0644` | 进程归属查询服务             |
| `/usr/lib/systemd/system/user@.service.d/xudao-process.conf` | `0644` | 登录时启用进程归属查询的配置 |
| `/usr/lib/sysusers.d/xudao.conf`                             | `0644` | 服务账号                     |
| `/usr/lib/tmpfiles.d/xudao.conf`                             | `0644` | 配置和状态目录               |
| `/usr/share/xudao/config.toml.example`                       | `0644` | 用于新建配置的最简示例       |
| `/usr/share/xudao/config.full.toml`                          | `0644` | 英文 TOML 参考示例           |
| `/usr/share/xudao/config.full.zh-CN.toml`                    | `0644` | 中文 TOML 参考示例           |
| `/usr/share/licenses/xudao/LICENSE`                          | `0644` | GPL-3.0-only 许可证          |
| `/usr/share/licenses/xudao/SOURCE-NOTICES.txt`               | `0644` | 随附源码声明                 |

systemd 的 pacman 钩子会应用 sysusers 和 tmpfiles 文件。软件包不包含 `/etc` 或 `/var` 下的文件。安装和升级时，`xudao.install` 只打印提示，不查询 UID、不修改配置，也不操作任何单元。

### 检查与验证

即使本机的 `BUILDENV` 禁用了检查，构建脚本也会让 `makepkg` 执行 `check()`。它调用刚编译的 release 程序运行 `--version`，再用 `check -d` 指定独立的临时数据目录。随包提供的 `examples/minimal.toml` 必须通过检查，`version = 0` 的配置必须返回预期错误。检查全程离线，不启动监听器或服务。

发布前，`build-arch.sh` 核对文件名和 `.PKGINFO` 中的版本、发行号及主机架构，并检查文件清单、属主、权限、ELF 文件头、服务账号、能力集以及 sysusers 和 tmpfiles 条目。包内不得包含 `/etc` 或 `/var`，且 `.INSTALL` 必须与已提交的 `xudao.install` 逐字节一致。可以手动检查本地构建的包。

```sh
candidate=./target/packages/xudao-0.2.6-1-x86_64.pkg.tar.zst
bsdtar -xOf "$candidate" .PKGINFO
bsdtar -xOf "$candidate" .INSTALL
bsdtar -tvf "$candidate"
```

安装前可对解包后的程序运行 [Linux 离线稳定性测试](linux-soak.md)，检查配置重载与规则提供者中断后的恢复。

### 安装、升级、回滚与卸载

以下步骤由管理员手动执行。构建脚本和软件包不会写入运行配置，也不会自动启用、启动、重新加载或重启 `xudao.service`。首次安装时运行 `sudo pacman -U "$candidate"`。等 pacman 钩子创建账号和目录后，仅在配置文件不存在时复制示例。命令行程序根据扩展名识别格式，副本应以 `.toml` 结尾。编辑并检查配置后再启动服务。

```sh
if sudo test ! -e /etc/xudao/config.toml && sudo test ! -L /etc/xudao/config.toml; then
    sudo install -o xudao -g xudao -m0600 \
      /usr/share/xudao/config.toml.example /etc/xudao/config.toml
fi
sudoedit /etc/xudao/config.toml
sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
  /usr/bin/xudao check --offline --strict -d /etc/xudao -f /etc/xudao/config.toml
```

**在现有会话中获取进程名（可选）。** 启动 `xudao.service` 不会启动 `xudao-process@<uid>.socket`。systemd 启动新的用户管理器（`user@<uid>.service`）时，会根据随包提供的 drop-in 配置拉起对应的套接字。如果安装或升级时用户管理器已在运行，想让新连接显示[进程名](linux-process.md)，可以在该普通用户的登录 shell 中执行以下命令。这样，shell 会在运行 `sudo` 前展开 `$(id -u)`。

```sh
sudo systemctl start "xudao-process@$(id -u).socket"
```

systemd 会按需启动 `xudao-process@<uid>.service`。

**升级前**保留旧软件包，妥善备份 `/etc/xudao` 和 `/var/lib/xudao`。此时 `/usr/bin/xudao` 仍是旧版本，应从可信的候选软件包中提取新程序，用它检查当前配置。临时目录所在的文件系统必须允许执行程序，且 `xudao` 账号要能访问该路径。以服务账号在单元指定的工作目录中运行 `check --offline`。若覆盖过 `-d` 或 `-f`，请使用服务实际采用的参数。随包提供的 `-d /etc/xudao` 会在 `/etc/xudao` 下解析文件型 provider 的相对路径，在 `/var/lib/xudao` 下查找相对路径的 HTTP 缓存、托管地理数据和命令行程序的 profile。

```sh
previous=./target/packages/xudao-0.2.3-1-x86_64.pkg.tar.zst
check_arch_package() (
    work=$(mktemp -d /var/tmp/xudao-check.XXXXXX) || exit 1
    trap 'rm -rf -- "$work"' EXIT
    bsdtar -xOf "$1" usr/bin/xudao >"$work/xudao" &&
        chmod 0755 "$work/xudao" && chmod 0711 "$work" &&
        sudo -u xudao /usr/bin/env --chdir=/var/lib/xudao \
            "$work/xudao" check --offline -d /etc/xudao -f /etc/xudao/config.toml
)
check_arch_package "$candidate" && sudo pacman -U "$candidate"
```

离线检查会按配置读取 profile 快照并校验引擎，不发起远程请求、不启动监听，也不写入缓存或 profile。直连或经代理下载的 HTTP provider 都需要有效的本地缓存。程序按路径选择 provider 缓存，更换订阅 URL 时请核实缓存来源。地理数据库优先使用本地文件。mihomo 托管缓存必须与 `geox-url` 来源匹配，仅供 DNS 使用的 GeoSite 也需要满足这一条件。离线检查无法确认数据是否最新、网络是否可达、目录是否可写或内核是否满足运行条件。若缺少数据，请检查路径和权限，提供可信的本地文件，或明确允许可信版本联网建立缓存，然后重新离线检查。普通 `check` 可以下载并发布数据，也可能推迟初始化暂时不可用的 provider。

[导入 mihomo 配置](cli.md#运行)时，可在 `--offline` 旁加上 `--strict`，让所有配置加载警告（包括被忽略的路由选项）都导致检查失败。即使关闭日志，警告也会写入标准错误。单独使用 `--strict` 时仍可能下载并暂存数据，因警告被拒绝时不会发布这些缓存。

**回滚时**，如需从备份恢复与旧版本兼容的配置和状态，先停止服务。用旧包中的程序检查配置，通过后安装该软件包。如果旧版本不支持 `--offline`，让命令失败并在禁用网络的隔离环境中用输入文件的副本验证旧版本。避免自动退回到对运行数据执行普通 `check`。

```sh
check_arch_package "$previous" && sudo pacman -U "$previous"
```

检查失败时保留已安装的版本，先解决配置问题。安装成功后，在准备好切换版本时手动执行 `sudo systemctl restart xudao.service`，再用 `systemctl status xudao.service` 确认运行状态。重新加载配置不会切换正在运行的程序。

卸载时先停止服务，再执行 `sudo pacman -R xudao`。pacman 会保留 `/etc/xudao` 和 `/var/lib/xudao`。如需手动删除这些目录，请先备份凭据。
