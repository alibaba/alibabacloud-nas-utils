#
# Copyright 2021-2022 Alibaba Group Holding Limited
# Copyright 2017-2018 amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

%global with_systemd 1
%global python_requires python3
%global platform %{dist}
%global __strip /bin/true

%undefine __brp_mangle_shebangs

Name      : aliyun-alinas-utils
Version   : %{version}
Release   : %{build_id}%{platform}
Summary   : This package provides utilities for simplifying the use of alinas and cpfs file systems

Group     : aliyun/Tools
License   : MIT
URL       : https://www.aliyun.com/product/nas

Packager  : aliyun.com, Inc. <https://www.aliyun.com/>
Vendor    : aliyun.com

BuildArch : %{arch}

Requires  : nfs-utils
Requires  : haproxy >= 1.5.0
Requires  : stunnel >= 4.56
Requires  : openssl >= 1.0.2
Requires  : bind-utils
Requires  : iproute
Requires  : curl
Requires  : %{python_requires}
Recommends: numactl

%if %{with_systemd}
BuildRequires    : systemd
%{?systemd_requires}
%else
Requires(post)   : /sbin/chkconfig
Requires(preun)  : /sbin/service /sbin/chkconfig
Requires(postun) : /sbin/service
%endif

Source    : %{name}.tar.gz

%description
This package provides utilities for simplifying the use of alinas and cpfs file systems

%prep
%setup -n %{name}

%install
mkdir -p %{buildroot}%{_sysconfdir}/aliyun/cpfs
mkdir -p %{buildroot}%{_sysconfdir}/aliyun/alinas
%if %{with_systemd}
mkdir -p %{buildroot}%{_unitdir}
install -p -m 644 %{_builddir}/%{name}/dist/cpfs/aliyun-cpfs-mount-watchdog.service %{buildroot}%{_unitdir}/aliyun-cpfs-mount-watchdog.service
install -p -m 644 %{_builddir}/%{name}/dist/alinas/aliyun-alinas-mount-watchdog.service %{buildroot}%{_unitdir}/aliyun-alinas-mount-watchdog.service
install -p -m 644 %{_builddir}/%{name}/dist/system-efc.slice %{buildroot}%{_unitdir}/system-efc.slice
%else
mkdir -p %{buildroot}%{_sysconfdir}/init
install -p -m 644 %{_builddir}/%{name}/dist/cpfs/aliyun-cpfs-mount-watchdog.conf %{buildroot}%{_sysconfdir}/init/aliyun-cpfs-mount-watchdog.conf
install -p -m 644 %{_builddir}/%{name}/dist/alinas/aliyun-alinas-mount-watchdog.conf %{buildroot}%{_sysconfdir}/init/aliyun-alinas-mount-watchdog.conf
%endif

mkdir -p %{buildroot}/sbin
mkdir -p %{buildroot}/usr/sbin
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}%{_localstatedir}/log/aliyun/alinas
mkdir -p %{buildroot}%{_localstatedir}/log/aliyun/cpfs
mkdir -p %{buildroot}/opt/aliyun/cpfs
mkdir -p %{buildroot}/opt/aliyun/cpfs/tools
mkdir -p %{buildroot}/opt/aliyun/alinas
mkdir -p %{buildroot}/usr/local/nas-agent
mkdir -p %{buildroot}/etc/nas-agent

install -p -m 644 %{_builddir}/%{name}/dist/alinas/alinas-utils.conf %{buildroot}%{_sysconfdir}/aliyun/alinas/alinas-utils.conf
install -p -m 444 %{_builddir}/%{name}/dist/alinas-utils.crt %{buildroot}%{_sysconfdir}/aliyun/alinas/alinas-utils.crt
install -p -m 755 %{_builddir}/%{name}/src/alinas/mount_alinas/__init__.py %{buildroot}/sbin/mount.alinas
install -p -m 644 %{_builddir}/%{name}/dist/alinas/apsara_log_conf.json %{buildroot}%{_sysconfdir}/aliyun/alinas/apsara_log_conf.json
install -p -m 755 %{_builddir}/%{name}/src/alinas/mount_alinas/umount.efc.sh %{buildroot}/sbin/umount.alifuse.aliyun-alinas-efc
install -p -m 755 %{_builddir}/%{name}/src/alinas/mount_alinas/umount.efc.sh %{buildroot}/sbin/umount.alifuse.aliyun-alinas-eac
install -p -m 755 %{_builddir}/%{name}/src/alinas/mount_alinas/umount.efc.sh %{buildroot}/sbin/umount.fuse.aliyun-alinas-efc
install -p -m 755 %{_builddir}/%{name}/src/alinas/watchdog/__init__.py %{buildroot}/usr/bin/aliyun-alinas-mount-watchdog
install -p -m 644 %{_builddir}/%{name}/src/alinas/efc_process.py %{buildroot}/opt/aliyun/alinas/efc_process.py
install -p -m 644 %{_builddir}/%{name}/src/alinas/process_probe.py %{buildroot}/opt/aliyun/alinas/process_probe.py
install -p -m 644 %{_builddir}/%{name}/src/alinas/arms_bootstrap.py %{buildroot}/opt/aliyun/alinas/arms_bootstrap.py
install -p -m 755 %{_builddir}/%{name}/src/alinas/arms_dependency_install.sh %{buildroot}/opt/aliyun/alinas/arms_dependency_install.sh

install -p -m 644 %{_builddir}/%{name}/dist/cpfs/cpfs-utils.conf %{buildroot}%{_sysconfdir}/aliyun/cpfs/cpfs-utils.conf
install -p -m 444 %{_builddir}/%{name}/dist/alinas-utils.crt %{buildroot}%{_sysconfdir}/aliyun/cpfs/alinas-utils.crt
install -p -m 755 %{_builddir}/%{name}/src/cpfs/mount_cpfs/__init__.py %{buildroot}/sbin/mount.cpfs-nfs
install -p -m 755 %{_builddir}/%{name}/src/cpfs/watchdog/__init__.py %{buildroot}/usr/bin/aliyun-cpfs-mount-watchdog
install -p -m 755 %{_builddir}/%{name}/src/cpfs/cpfs_nfs_common/__init__.py %{buildroot}/opt/aliyun/cpfs/cpfs_nfs_common.py
install -p -m 755 %{_builddir}/%{name}/src/cpfs/cpfs_nfs_tool/cpfsu.sh %{buildroot}/usr/sbin/cpfsu
install -p -m 755 %{_builddir}/%{name}/src/cpfs/cpfs_nfs_tool/ping.py %{buildroot}/opt/aliyun/cpfs/tools/ping
install -p -m 755 %{_builddir}/%{name}/src/cpfs/cpfs_nfs_tool/switch_server.py %{buildroot}/opt/aliyun/cpfs/tools/switch_server

install -p -m 755 %{_builddir}/%{name}/src/alinas/nas_agent/nas-agent_%{arch} %{buildroot}/usr/local/nas-agent/nas-agent
install -p -m 755 %{_builddir}/%{name}/src/alinas/nas_agent/ca-bundle.crt %{buildroot}/usr/local/nas-agent/ca-bundle.crt
install -p -m 755 %{_builddir}/%{name}/src/alinas/nas_agent/identifier-generator %{buildroot}/usr/local/nas-agent/identifier-generator
install -p -m 755 %{_builddir}/%{name}/src/alinas/nas_agent/aliyun-alinas-nfsiostat %{buildroot}/sbin/aliyun-alinas-nfsiostat
install -p -m 755 %{_builddir}/%{name}/src/alinas/cpu_resource.py %{buildroot}/usr/sbin/alinas-cpu-resource-snapshot
install -p -m 644 %{_builddir}/%{name}/dist/nas_agent/nas-agent-commands-local.json %{buildroot}%{_sysconfdir}/aliyun/alinas/nas-agent-commands-local.json
install -p -m 644 %{_builddir}/%{name}/dist/alinas/aliyun-alinas-efc-minimum-supported-kernel-versions.json %{buildroot}%{_sysconfdir}/aliyun/alinas/aliyun-alinas-efc-minimum-supported-kernel-versions.json
install -p -m 755 %{_builddir}/%{name}/src/alinas/mount_alinas/tls_cert_refresh.py %{buildroot}/sbin/alinas-tls-cert-refresh
install -p -m 755 %{_builddir}/%{name}/dist/alinas/alinas-keygen %{buildroot}/usr/sbin/alinas-keygen

# ARMS agent packages (fetched at build time; use globs so version bumps need no spec change)
mkdir -p %{buildroot}/opt/aliyun/alinas/arms-agent/pyki
mkdir -p %{buildroot}/opt/aliyun/alinas/arms-agent/pip
mkdir -p %{buildroot}/opt/aliyun/alinas/arms-agent/urls
mkdir -p %{buildroot}/opt/aliyun/alinas/arms-agent/prebuilt
install -p -m 644 %{_builddir}/%{name}/dist/arms-agent/*.whl %{buildroot}/opt/aliyun/alinas/arms-agent/
install -p -m 644 %{_builddir}/%{name}/dist/arms-agent/pip/pip-21.3.1-py3-none-any.whl %{buildroot}/opt/aliyun/alinas/arms-agent/pip/
install -p -m 644 %{_builddir}/%{name}/dist/arms-agent/pyki_version %{buildroot}/opt/aliyun/alinas/arms-agent/
install -p -m 644 %{_builddir}/%{name}/dist/arms-agent/pyki/*.whl %{buildroot}/opt/aliyun/alinas/arms-agent/pyki/
# Per-version frozen URL manifests (urls/py<ver>.txt, vendored in scripts/arms/urls/) +
# prebuilt universal wheels (prebuilt/*.whl, vendored in scripts/arms/prebuilt/). Globs keep
# version bumps spec-free; tar.sh pre-expands them per file.
install -p -m 644 %{_builddir}/%{name}/dist/arms-agent/urls/*.txt %{buildroot}/opt/aliyun/alinas/arms-agent/urls/
install -p -m 644 %{_builddir}/%{name}/dist/arms-agent/prebuilt/*.whl %{buildroot}/opt/aliyun/alinas/arms-agent/prebuilt/

%files
%defattr(-,root,root,-)
%if %{with_systemd}
%{_unitdir}/aliyun-cpfs-mount-watchdog.service
%{_unitdir}/aliyun-alinas-mount-watchdog.service
%{_unitdir}/system-efc.slice
%else
%config(noreplace) %{_sysconfdir}/init/aliyun-cpfs-mount-watchdog.conf
%config(noreplace) %{_sysconfdir}/init/aliyun-alinas-mount-watchdog.conf
%endif
%{_sysconfdir}/aliyun/cpfs/alinas-utils.crt
%{_sysconfdir}/aliyun/alinas/alinas-utils.crt
%{_sysconfdir}/aliyun/alinas/nas-agent-commands-local.json
/sbin/mount.alinas
/sbin/umount.alifuse.aliyun-alinas-efc
/sbin/umount.alifuse.aliyun-alinas-eac
/sbin/umount.fuse.aliyun-alinas-efc
/sbin/aliyun-alinas-nfsiostat
/sbin/alinas-tls-cert-refresh
/usr/sbin/alinas-keygen
/usr/sbin/alinas-cpu-resource-snapshot
/sbin/mount.cpfs-nfs
/opt/aliyun/cpfs/cpfs_nfs_common.py
%exclude /opt/aliyun/cpfs/cpfs_nfs_common.pyc
%exclude /opt/aliyun/cpfs/cpfs_nfs_common.pyo
/usr/sbin/cpfsu
/opt/aliyun/cpfs/tools/ping
/opt/aliyun/cpfs/tools/switch_server
/usr/bin/aliyun-cpfs-mount-watchdog
/usr/bin/aliyun-alinas-mount-watchdog
/opt/aliyun/alinas/efc_process.py
/opt/aliyun/alinas/process_probe.py
/opt/aliyun/alinas/arms_bootstrap.py
/opt/aliyun/alinas/arms_dependency_install.sh
%exclude /opt/aliyun/alinas/efc_process.pyc
%exclude /opt/aliyun/alinas/efc_process.pyo
%exclude /opt/aliyun/alinas/process_probe.pyc
%exclude /opt/aliyun/alinas/process_probe.pyo
%exclude /opt/aliyun/alinas/arms_bootstrap.pyc
%exclude /opt/aliyun/alinas/arms_bootstrap.pyo
%config(noreplace) %{_sysconfdir}/aliyun/alinas/apsara_log_conf.json

/var/log/aliyun

%config(noreplace) %{_sysconfdir}/aliyun/cpfs/cpfs-utils.conf
%config(noreplace) %{_sysconfdir}/aliyun/alinas/alinas-utils.conf
%{_sysconfdir}/aliyun/alinas/aliyun-alinas-efc-minimum-supported-kernel-versions.json

/usr/local/nas-agent
/etc/nas-agent
/opt/aliyun/alinas/arms-agent

%if %{with_systemd}
%post
%systemd_post system-efc.slice
%systemd_post aliyun-cpfs-mount-watchdog.service
%systemd_post aliyun-alinas-mount-watchdog.service
# 安装成功后清理tar包安装目录
rm -rf /usr/bin/efc/aliyun-alinas-utils

# Install ARMS deps into a private dir (never the global site-packages; the scripts add
# arms-agent/lib to sys.path only in their own processes). Gated by the EFFECTIVE [arms]
# enabled (env ALINAS_ARMS_ENABLED > conf flag > false) -- the SAME switch that gates
# runtime activation in arms_bootstrap.py, so "installed" and "active" never diverge.
# Ships enabled=false, so a DEFAULT install fetches nothing (no mirror probe, no pip,
# empty lib); opt in by setting the flag/env true and (re)installing. The whole install
# lives in arms_dependency_install.sh -- kept OUT of the spec so it needs no rpm macro escaping and
# can be tested standalone (scp + sh) without a full rebuild. x86_64-gated here and
# best-effort (|| true): any failure only disables ARMS, never the RPM or business. Must
# run BEFORE the watchdog starts below: bootstrap instruments at process start, so lib/
# must be populated first or ARMS stays disabled until restart.
if [ "$(uname -m)" = "x86_64" ]; then
    /bin/sh /opt/aliyun/alinas/arms_dependency_install.sh || true
fi

# 首次安装和升级都强制启动 alinas watchdog。
# %systemd_post 只在首次安装时按 preset 处理、升级时 no-op，这里显式补齐；
# 升级时已在运行的进程由 old %postun 的 %systemd_postun_with_restart
# 在本次 %post 之后 try-restart，加载被替换后的新脚本。
/bin/systemctl daemon-reload &> /dev/null || true
/bin/systemctl reset-failed aliyun-alinas-mount-watchdog.service &> /dev/null || true
/bin/systemctl enable aliyun-alinas-mount-watchdog.service &> /dev/null || true
/bin/systemctl start aliyun-alinas-mount-watchdog.service &> /dev/null || true

# cpfs watchdog 保持原有行为：仅首次安装且检测到 haproxy 时启动
if [ "$1" = 1 ]; then
    ps -eww -o pid,cmd,args | grep -v grep | grep haproxy | grep cpfs.aliyuncs.com
    if [ $? -eq 0 ]; then
        /bin/systemctl enable aliyun-cpfs-mount-watchdog.service &> /dev/null || true
        /bin/systemctl start aliyun-cpfs-mount-watchdog.service &> /dev/null || true
    fi
fi

%preun
%systemd_preun system-efc.slice
%systemd_preun aliyun-cpfs-mount-watchdog.service
%systemd_preun aliyun-alinas-mount-watchdog.service
/usr/bin/env python3 /opt/aliyun/alinas/process_probe.py kill-exe /usr/local/nas-agent/nas-agent || true

%postun
%systemd_postun_with_restart system-efc.slice
%systemd_postun_with_restart aliyun-cpfs-mount-watchdog.service
%systemd_postun_with_restart aliyun-alinas-mount-watchdog.service

if [ $1 -eq 1 ]; then
    systemctl is-active --quiet aliyun-alinas-mount-watchdog.service
    if [ $? -ne 0 ]; then
        # 在多租容器场景下进行rpm升级，需要用kill来重启watchdog
        ps -eww -o pid,cmd,args | grep aliyun-alinas-mount-watchdog | grep -v grep | awk '{print $1}' | xargs -I {} kill -9 {}
    fi
fi

if [ $1 -eq 0 ]; then
    rm -rf /usr/local/nas-agent
    rm -rf /etc/nas-agent
    rm -rf /etc/aliyun/alinas/nas-agent-commands-remote
    rm -f /etc/aliyun/alinas/last-mountpoint
    rm -rf /opt/aliyun/alinas/arms-agent
fi

%else

%post
# 安装成功后清理tar包安装目录
rm -rf /usr/bin/efc/aliyun-alinas-utils
if [ "$1" = 1 ]; then
    ps -eww -o pid,cmd,args | grep -v grep | grep haproxy | grep cpfs.aliyuncs.com
    if [ $? -eq 0 ]; then
        /sbin/restart aliyun-cpfs-mount-watchdog.service &> /dev/null || true
    fi
fi

%preun
if [ $1 -eq 0 ]; then
   /sbin/stop aliyun-cpfs-mount-watchdog &> /dev/null || true
   /sbin/stop aliyun-alinas-mount-watchdog &> /dev/null || true
fi
/usr/bin/env python3 /opt/aliyun/alinas/process_probe.py kill-exe /usr/local/nas-agent/nas-agent || true

%postun
if [ $1 -eq 1 ]; then
    /sbin/restart aliyun-cpfs-mount-watchdog &> /dev/null || true
    /sbin/restart aliyun-alinas-mount-watchdog &> /dev/null || true
fi

if [ $1 -eq 0 ]; then
    rm -rf /usr/local/nas-agent
    rm -rf /etc/nas-agent
    rm -rf /etc/aliyun/alinas/nas-agent-commands-remote
    rm -f /etc/aliyun/alinas/last-mountpoint
    rm -rf /opt/aliyun/alinas/arms-agent
fi

%endif

%clean
