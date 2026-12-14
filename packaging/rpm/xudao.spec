%global xudao_version @VERSION@
%global xudao_release @RELEASE@
%global debug_package %{nil}
%global __os_install_post %{nil}
%global use_source_date_epoch_as_buildtime 1

# Some RPM distributions do not ship the systemd RPM macros. Define compatible
# fallbacks so the recipe does not depend on a particular macro package.
%{!?_unitdir:%global _unitdir %{_prefix}/lib/systemd/system}
%{!?_sysusersdir:%global _sysusersdir %{_prefix}/lib/sysusers.d}
%{!?_tmpfilesdir:%global _tmpfilesdir %{_prefix}/lib/tmpfiles.d}
%{!?_licensedir:%global _licensedir %{_datadir}/licenses}

Name:           xudao
Version:        %{xudao_version}
Release:        %{xudao_release}%{?dist}
Summary:        High-performance transparent proxy
License:        GPL-3.0-only
URL:            https://github.com/sukanka/xudao
Source0:        xudao
Source1:        xudao.service
Source2:        xudao.sysusers
Source3:        xudao.tmpfiles
Source4:        config.toml.example
Source5:        LICENSE
Source6:        SOURCE-NOTICES.txt
Source7:        xudao-process@.socket
Source8:        xudao-process@.service
Source9:        xudao-process-login.conf
Source10:       config.full.toml
Source11:       config.full.zh-CN.toml

Requires(pre):  /usr/bin/getent
Requires(pre):  /usr/sbin/groupadd
Requires(pre):  /usr/sbin/useradd
Recommends:     nftables
Recommends:     iproute

%description
xudao is a transparent proxy for Linux with a userspace proxy pipeline and a
hybrid TPROXY/TUN datapath. It supports SOCKS5, HTTP, Shadowsocks, Trojan,
VLESS, VMess, Hysteria2, DNS, rules, and proxy groups.

Transparent capture requires nftables and iproute2. The optional eBPF fast path
requires a binary built with the ebpf feature, a kernel with BTF at
/sys/kernel/btf/vmlinux, and CAP_BPF plus CAP_NET_ADMIN.

%prep
# No source tree: Source0 is a prebuilt xudao release binary.

%build
# Nothing to build.

%install
install -Dm0755 %{SOURCE0} %{buildroot}%{_bindir}/xudao
install -Dm0644 %{SOURCE1} %{buildroot}%{_unitdir}/xudao.service
install -Dm0644 %{SOURCE7} %{buildroot}%{_unitdir}/xudao-process@.socket
install -Dm0644 %{SOURCE8} %{buildroot}%{_unitdir}/xudao-process@.service
install -Dm0644 %{SOURCE9} %{buildroot}%{_unitdir}/user@.service.d/xudao-process.conf
install -Dm0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/xudao.conf
install -Dm0644 %{SOURCE3} %{buildroot}%{_tmpfilesdir}/xudao.conf
install -Dm0644 %{SOURCE4} %{buildroot}%{_datadir}/xudao/config.toml.example
install -Dm0644 %{SOURCE10} %{buildroot}%{_datadir}/xudao/config.full.toml
install -Dm0644 %{SOURCE11} %{buildroot}%{_datadir}/xudao/config.full.zh-CN.toml
install -Dm0644 %{SOURCE5} %{buildroot}%{_licensedir}/xudao/LICENSE
install -Dm0644 %{SOURCE6} %{buildroot}%{_licensedir}/xudao/SOURCE-NOTICES.txt
find %{buildroot} -type f -exec touch -d "@%{xudao_source_date_epoch}" {} +

%pre
# Runs for an initial install and on upgrade. Account creation is idempotent.
if ! getent group xudao >/dev/null 2>&1; then
    groupadd -r xudao || exit 1
fi
if ! getent passwd xudao >/dev/null 2>&1; then
    if [ -x /usr/sbin/nologin ]; then
        nologin=/usr/sbin/nologin
    else
        nologin=/sbin/nologin
    fi
    useradd -r -g xudao -d /var/lib/xudao -s "$nologin" \
        -c "xudao transparent proxy" xudao || exit 1
fi
if ! getent passwd xudao >/dev/null 2>&1; then
    echo "xudao: failed to create the xudao system user" >&2
    exit 1
fi

%post
# $1 is 1 on a fresh install and greater than 1 on upgrade.
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers %{_sysusersdir}/xudao.conf >/dev/null 2>&1 || :
fi
if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create %{_tmpfilesdir}/xudao.conf >/dev/null 2>&1 || :
fi
install -d -o xudao -g xudao -m 0700 /etc/xudao /var/lib/xudao || exit 1
if [ "${1:-0}" -eq 1 ] && [ ! -e /etc/xudao/config.toml ] && [ ! -L /etc/xudao/config.toml ]; then
    (umask 077; cp -nT %{_datadir}/xudao/config.toml.example /etc/xudao/config.toml) || exit 1
fi
if [ -f /etc/xudao/config.toml ] && [ ! -L /etc/xudao/config.toml ]; then
    if [ "$(stat -c '%U' /etc/xudao/config.toml 2>/dev/null || echo '')" = "root" ]; then
        chown xudao:xudao /etc/xudao/config.toml >/dev/null 2>&1 || :
    fi
    chmod 0600 /etc/xudao/config.toml >/dev/null 2>&1 || :
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "${1:-0}" -ge 2 ] && [ -f /etc/xudao/config.toml ]; then
        systemctl try-restart xudao.service >/dev/null 2>&1 || :
    fi
fi

%preun
# $1 is 0 only on final removal; upgrades must leave the service running.
if [ "${1:-1}" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl --no-reload disable --now xudao.service >/dev/null 2>&1 || :
fi

%postun
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
%defattr(-,root,root,-)
%attr(0755,root,root) %{_bindir}/xudao
%attr(0644,root,root) %{_unitdir}/xudao.service
%attr(0644,root,root) %{_unitdir}/xudao-process@.socket
%attr(0644,root,root) %{_unitdir}/xudao-process@.service
%attr(0644,root,root) %{_unitdir}/user@.service.d/xudao-process.conf
%attr(0644,root,root) %{_sysusersdir}/xudao.conf
%attr(0644,root,root) %{_tmpfilesdir}/xudao.conf
%attr(0644,root,root) %{_datadir}/xudao/config.toml.example
%attr(0644,root,root) %{_datadir}/xudao/config.full.toml
%attr(0644,root,root) %{_datadir}/xudao/config.full.zh-CN.toml
%license %{_licensedir}/xudao/LICENSE
%license %{_licensedir}/xudao/SOURCE-NOTICES.txt

%changelog
* @CHANGELOG_DATE@ @MAINTAINER@ - %{version}-%{release}
- Package the prebuilt release binary.
