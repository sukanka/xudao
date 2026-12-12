# Linux 发行版打包

本页翻译了[英文指南](../../packaging-linux.md)的第 4 节，其余章节待翻译。以英文版为准。

## 4. Arch 软件包

### 构建

使用普通用户运行构建脚本。构建主机需要 `base-devel`、`makepkg`、`bsdtar`（libarchive）、`git` 以及 [PKGBUILD](../../../packaging/arch/PKGBUILD) 声明的依赖。`makepkg` 通过 pacman 检查构建和运行时依赖，也会识别软件包的 `provides`。缺少依赖时构建会停止，脚本不会自动安装软件包。

```sh
packaging/arch/build-arch.sh
# 上游版本不变，仅调整打包方式时递增 pkgrel
packaging/arch/build-arch.sh --pkgrel 2
```

默认使用 `xudao` 的 Cargo 版本号。`--version` 的首字符必须是 ASCII 字母或数字，后续字符可用 ASCII 字母、数字、`.`、`_`、`+` 或 `-`。生成 `pkgver` 时会把连字符替换为下划线。发行号默认取自 `packaging/arch/PKGBUILD` 中的 `pkgrel`。同一上游版本重新打包时递增发行号，更新上游版本时将它重置为 1。`--pkgrel` 接受无前导零的十进制正整数，仅修改本次构建使用的临时副本。

`build-arch.sh` 将已提交的 HEAD 源码归档为 `xudao-<pkgver>.tar.gz`，在私有临时目录中填写 `pkgver`、`pkgrel` 和 `sha256sums`，然后运行 `makepkg --check --nosign`。`prepare()` 获取锁定版本的 Cargo 依赖。`build()` 构建并验证 `target/ebpf/xudao-ebpf.o`，再以默认启用 eBPF 的方式编译守护进程。脚本逐字节核对构建产物和包内程序嵌入的 eBPF 对象，检查通过后将软件包写入以下路径。

```
target/packages/xudao-<pkgver>-<pkgrel>-<arch>.pkg.tar.zst
```

仓库只提供 `PKGBUILD` 模板，不包含发布用的源码归档，请通过脚本构建。软件包名为 `xudao`，与 `xudao-bin` 冲突并替代它。运行时文件来自 `packaging/common/` 和 `examples/minimal.toml`。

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
| `/usr/share/xudao/config.toml.example`                       | `0644` | 示例配置                     |
| `/usr/share/licenses/xudao/LICENSE`                          | `0644` | GPL-3.0-only 许可证          |
| `/usr/share/licenses/xudao/SOURCE-NOTICES.txt`               | `0644` | 随附源码声明                 |

systemd 的 pacman 钩子会应用 sysusers 和 tmpfiles 文件。软件包不包含 `/etc/xudao`、`/var/lib/xudao` 或 `.install` 钩子。

### 检查与验证

即使本机的 `BUILDENV` 禁用了检查，构建脚本也会让 `makepkg` 执行 `check()`。它调用刚编译的 release 程序运行 `--version`，再用 `check -d` 指定独立的临时数据目录。随包提供的 `examples/minimal.toml` 必须通过检查，`version = 0` 的配置必须返回预期错误。检查全程离线，不启动监听器或服务。

发布前，`build-arch.sh` 核对文件名和 `.PKGINFO` 中的版本、发行号及主机架构，并检查文件清单、属主、权限、ELF 文件头、服务账号、能力集以及 sysusers 和 tmpfiles 条目。包内不得包含 `/etc`、`/var` 或 `.INSTALL`。可以手动检查本地构建的包。

```sh
candidate=./target/packages/xudao-0.1.0-2-x86_64.pkg.tar.zst
bsdtar -xOf "$candidate" .PKGINFO
bsdtar -tvf "$candidate"
```

### 安装、升级、回滚与卸载

以下步骤由管理员手动执行。构建脚本和软件包不会写入运行配置，也不会自动启用、启动、重新加载或重启 `xudao.service`。首次安装时运行 `sudo pacman -U "$candidate"`。等 pacman 钩子创建账号和目录后，仅在配置文件不存在时复制示例。命令行程序根据扩展名识别格式，副本应以 `.toml` 结尾。编辑并检查配置后再启动服务。

```sh
if ! sudo test -e /etc/xudao/config.toml; then
    sudo install -o xudao -g xudao -m0600 \
      /usr/share/xudao/config.toml.example /etc/xudao/config.toml
fi
sudoedit /etc/xudao/config.toml
sudo -u xudao /usr/bin/xudao check -d /etc/xudao -f /etc/xudao/config.toml
```

**升级前**保留旧软件包，妥善备份 `/etc/xudao` 和 `/var/lib/xudao`。此时 `/usr/bin/xudao` 仍是旧版本，应从可信的候选软件包中提取新程序，用它检查当前配置。临时目录所在的文件系统必须允许执行程序，且 `xudao` 账号要能访问该路径。检查实际配置时可能会下载订阅并更新缓存。

```sh
previous=./target/packages/xudao-0.1.0-1-x86_64.pkg.tar.zst
check_arch_package() (
    work=$(mktemp -d /var/tmp/xudao-check.XXXXXX) || exit 1
    trap 'rm -rf -- "$work"' EXIT
    bsdtar -xOf "$1" usr/bin/xudao >"$work/xudao" &&
        chmod 0755 "$work/xudao" && chmod 0711 "$work" &&
        sudo -u xudao "$work/xudao" check -d /etc/xudao -f /etc/xudao/config.toml
)
check_arch_package "$candidate" && sudo pacman -U "$candidate"
```

**回滚时**，如需从备份恢复与旧版本兼容的配置和状态，先停止服务。用旧包中的程序检查配置，通过后安装该软件包。

```sh
check_arch_package "$previous" && sudo pacman -U "$previous"
```

检查失败时保留已安装的版本，先解决配置问题。安装成功后，在准备好切换版本时手动执行 `sudo systemctl restart xudao.service`，再用 `systemctl status xudao.service` 确认运行状态。重新加载配置不会切换正在运行的程序。

卸载时先停止服务，再执行 `sudo pacman -R xudao`。pacman 会保留 `/etc/xudao` 和 `/var/lib/xudao`。如需手动删除这些目录，请先备份凭据。
