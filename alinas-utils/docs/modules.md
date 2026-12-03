# alinas-utils 模块说明

本文说明本仓库各模块的职责、协作关系与排查入口。文中结论均可在给出的文件/函数位置核对；标注「未确认」的表示尚未从代码取得确切依据。

## 1. 仓库定位

阿里云 NAS / CPFS 的**客户端挂载工具集**（Python 为主，代码中已使用 f-string，实际要求 **Python 3.6+**；RPM spec 仅声明依赖 `python3`，而 `README.md` 里的「3.4+」已过时）。它不实现文件系统本身，而是负责：

- 作为 `mount(8)` 的挂载助手，把用户给的挂载选项翻译成实际挂载动作（NFS 挂载、TLS 隧道、或拉起 EFC 用户态客户端）；
- 挂载后的保活与自愈（watchdog）；
- 配套运维工具（证书轮转、iostat、CPFS 主备切换等）。

真正的用户态文件系统客户端 EFC 在 **unas 仓库**（二进制 `/usr/bin/aliyun-alinas-efc` 等），本仓库通过命令行、Unix socket 与它交互。

## 2. 安装产物与源码对应

依据 `dist/aliyun-alinas-utils.spec`：

| 源文件 | 安装路径 | 说明 |
|---|---|---|
| `src/alinas/mount_alinas/__init__.py` | `/sbin/mount.alinas` | NAS 挂载助手，`mount -t alinas` 的入口 |
| `src/alinas/mount_alinas/umount.efc.sh` | `/sbin/umount.alifuse.aliyun-alinas-efc`（另有 `umount.fuse.*`、`*-eac` 兼容名） | EFC fuse 挂载的卸载助手 |
| `src/alinas/mount_alinas/tls_cert_refresh.py` | `/sbin/alinas-tls-cert-refresh` | TLS 证书轮转 |
| `src/alinas/watchdog/__init__.py` | `/usr/bin/aliyun-alinas-mount-watchdog` | NAS 侧守护进程 |
| `src/cpfs/mount_cpfs/__init__.py` | `/sbin/mount.cpfs-nfs` | CPFS-NFS 挂载助手 |
| `src/cpfs/watchdog/__init__.py` | `/usr/bin/aliyun-cpfs-mount-watchdog` | CPFS 侧守护进程 |
| `src/cpfs/cpfs_nfs_common/__init__.py` | `/opt/aliyun/cpfs/cpfs_nfs_common.py` | CPFS 侧公共库 |
| `src/cpfs/cpfs_nfs_tool/cpfsu.sh` | `/usr/sbin/cpfsu` | CPFS 运维统一入口 |
| `src/cpfs/cpfs_nfs_tool/{ping.py,switch_server.py}` | `/opt/aliyun/cpfs/tools/{ping,switch_server}` | 探活与主备切换 |
| `src/alinas/nas_agent/nas-agent_<arch>` | `/usr/local/nas-agent/nas-agent` | NAS agent 二进制（x86_64 / aarch64 两份源文件） |
| `src/alinas/nas_agent/aliyun-alinas-nfsiostat` | `/sbin/aliyun-alinas-nfsiostat` | NFS IO 统计工具 |
| `src/alinas/nas_agent/identifier-generator` | `/usr/local/nas-agent/identifier-generator` | 客户端标识生成（由 `identifier-generator.c` 编译，`make id-gen`） |
| `src/alinas/nas_agent/ca-bundle.crt` | `/usr/local/nas-agent/ca-bundle.crt` | agent 使用的根证书 |
| `dist/alinas/alinas-keygen` | `/usr/sbin/alinas-keygen` | TLS 私钥预生成工具 |

systemd / init 配置：`aliyun-alinas-mount-watchdog.service`、`aliyun-cpfs-mount-watchdog.service`、`system-efc.slice`（EFC 的 cgroup slice），以及 `/etc/init/*.conf`（非 systemd 环境）。运行时配置在 `/etc/aliyun/alinas/`（`alinas-utils.conf`、证书、apsara 日志配置、最低内核版本白名单）与 `/etc/aliyun/cpfs/`。

## 3. src/alinas/mount_alinas —— NAS 挂载助手

### 调用契约

由 `mount(8)` 以 `mount.alinas <server:/path> <mountpoint> -o <options>` 形式调起（`mount -t alinas` 或 fstab 中 `alinas` 类型）。因此它必须解析 mount 传入的选项串、只把 NFS 认识的选项透传下去、把本仓库自有选项消费掉。

### 主流程阶段

`main()` 大致按此顺序推进：

1. 参数与选项解析、校验、补全（`parse_arguments`、`validate_options`、`check_unsupported_options`、`fix_nfs_vers_compatibility`、`get_nfs_mount_options`）
2. 运行模式判定：走 NFS(+TLS) 还是走 EFC fuse（`get_efc_run_mode`）
3. 网络连通性检查（`check_network_status`）
4. TLS 准备：选代理端口、生成/复用证书、写 stunnel 配置并启动（`bootstrap_tls`、`choose_proxy_addr`、`create_self_signed_cert`、`write_stunnel_config_file`、`wait_for_proxy_ready`）
5. 本地 DNS 改写（`setup_local_dns`，写 `/etc/hosts`，使 `df -h` 显示可读域名）
6. cgroup 限制（`add_cgroup_limit`，`no_add_cgroup` 可关）
7. EFC 场景下按需拉起 sessmgrd（`aliyun-alinas-efc-sessmgrd`）
8. 执行挂载（`mount_nfs` / `mount_tls` / `mount_unas`），并等待挂载完成
9. 状态落盘（`write_state_file` / `write_unas_state_file`，带 `sign_state` 签名）
10. 拉起 watchdog（`start_watchdog`，`no_start_watchdog` 可关）
11. 上报挂载统计（`mount_stats`）

### 挂载模式

- **NFS 明文**：直接 `mount -t nfs`，仅做选项补全与状态记录。
- **NFS over TLS**：本机起 stunnel 监听回环端口，NFS 挂到 `127.0.0.1:<port>`，由 stunnel 加密转发到服务端；`/etc/hosts` 改写让挂载源看起来仍是真实域名。
- **EFC / fuse**：拉起 `/usr/bin/aliyun-alinas-efc`（unas 仓库的 daemon），传入 `server`、`mountpoint`、`protocol=efc|nfs3`、`fstype`、`net`、`fd_store=sessmgrd`、`mount_uuid` 等。
- **nonfuse**：`g_nonfuse_Enable=true` 时，`wait_mount_completed` 跳过 fuse stats 检查，只以 `/proc/mounts` 中的 server 匹配作为挂载完成依据。

### 自有选项族（`ALINAS_ONLY_OPTIONS`）

- TLS 与代理：`tls`、`proxy`、`proxy_port`、`verify`、`nas_ip`、`direct`
- 超时与行为：`alitimeo`、`no_start_watchdog`、`no_add_cgroup`、`numa_node`、`auto_fallback_nfs`
- 鉴权：`accesspoint`、`access_key_id`、`security_token`、`ram`、`ram_config_file`
- 其他：`overlaybd_mount` 等

不支持的选项由 `check_unsupported_options` 拦截并给出明确报错。

### 关键子系统

- **state 文件**：`STATE_FILE_DIR = /var/run/alinas`，JSON 记录 mountuuid / mountpoint / mountcmd / pid / 证书等。`sign_state` 对排序后的字段值做**无密钥 MD5 摘要**（`hashlib.md5`，不含任何密钥或 HMAC），watchdog 读取前重算比对（`saved_sign == computed_sign`）。因此它的定位是**完整性校验，用于发现半写、损坏或与预期不一致的残留状态，不构成防篡改**——任何能写该文件的主体都能重算出正确摘要。校验不通过时 watchdog 记 `State file for %s is modified by others, ignored` 并**跳过该 state 文件**（不加载、不据此自愈）。EFC 侧工作目录 `EFC_WORKSPACE_DIR = /var/run/efc`（socket、monitor.sock 等）。
- **锁**：`lock_alinas` 与 DNS 专用锁基于 `fcntl` 文件锁，避免并发挂载互相破坏 `/etc/hosts` 与端口选择。
- **stunnel 配置与自签证书**：`write_stunnel_config_file` 生成配置，`create_self_signed_cert` 生成客户端证书；`add_stunnel_ca_options`、`is_stunnel_option_supported` 处理不同 stunnel 版本的选项差异。客户端私钥固定在 `PRIVATE_KEY_FILE = /etc/aliyun/alinas/privateKey.pem`，落盘后置为 `0o400`（仅 owner 可读）；`tls_cert_refresh.py` 轮转时同样按 `0o400` 处理私钥，中间临时文件用 `0o600`、工作目录用 `0o700`。私钥可由 `/usr/sbin/alinas-keygen` 预先生成。
- **鉴权与凭证来源**：凭证默认从 RAM 配置文件读取（`ram_config_file` 选项指定，未指定则用内置默认路径），挂载选项 `access_key_id` / `security_token` 可覆盖其中对应字段；仅有 `security_token` 时走 ID token-only 模式。凭证不直接明文发往服务端，而是参与构造自签证书里的客户端认证串（含公钥指纹、日期、region、fs_id 等）。日志侧有 `sanitize_options_for_log` / `_mask_value_for_log` 对敏感选项打码。**用配置文件传凭证优于写在挂载选项里**：后者会出现在 mount 命令行上，可能被同机其他进程通过进程表观察到。
- **防 hang 死超时**：`execute_with_timeout` 给外部命令加硬超时，`UNAS_MOUNT_TIMEOUT = 120`（秒）限制挂载动作整体时长，避免 mount 卡死拖住调用方。
- **统计上报**：挂载信息写入 EFC 工作目录，供 exporter / 监控采集。

### 与 EFC 二进制的交互点

| 二进制 / 接口 | 用途 |
|---|---|
| `aliyun-alinas-efc` | fuse daemon 主体，由本模块拉起并传参 |
| `aliyun-alinas-efc-sessmgrd` | 会话与 fd 托管，`fd_store=sessmgrd` 时需要（对应状态字段 `sessmgr_required`） |
| `aliyun-alinas-efc-cmd` | 挂载前预检、配置查询 |
| `aliyun-alinas-efc-vsutils` | VSC 场景查询 |
| `/var/run/efc/<uuid>.monitor.sock` | EFC 运行时状态 HTTP 接口，watchdog 也用它 |

卸载路径：`umount.efc.sh` 被内核以 `umount.fuse.aliyun-alinas-efc` 形式调起，向 daemon 发卸载消息并做清理。

## 4. src/alinas/watchdog —— NAS 侧守护进程

常驻进程（systemd 单元 `aliyun-alinas-mount-watchdog.service`），轮询检查并自愈。**只识别 systemd 与 init 两种 init 系统**；容器等无 init 环境需用 `no_start_watchdog` 并由外部托管其生命周期。

主要检查项（函数级）：

- `check_nfs_mounts` / `check_unas_mounts`：挂载点是否仍存在、state 与 `/proc/mounts` 是否一致
- `check_unas_sessmgr` / `check_sessmgr_required`：sessmgrd 是否需要且存活，缺失则重新拉起（带重启告警抑制）
- `check_unas_process_mem`：EFC 进程内存水位。热升级期间可能同时存在多个 PID，需按行处理 `awk` 输出，不能假定单 PID
- `check_nas_agent_state` / `check_pexporter_state`：agent 与 exporter 存活
- `check_certificate` / `check_certificate_override` / `check_and_create_private_key`：TLS 证书有效期与轮转
- `check_child_procs`、`check_env`：自身子进程与运行环境
- `discover_dadi`、`clean_up_dadi_caches`：DADI 缓存发现与清理
- `update_monitor_metrics`：汇总监控指标

清理与宽限期：

- 挂载消失后不立即清理，先记 `mark_as_unmounted` 时间戳，等 `unmount_grace_period_sec` / `UNAS_MOUNT_FAIL_MAX_CHECK_TIME = 60`（秒）后再动手，避免热升级或瞬态抖动被误判。
- `clean_shm_files` 按 mount uuid 删除 `/dev/shm` 下 `volume_*`、`journal_*`、`page_*`、`file_*`、`fh_*`、`eos_*` 等文件（完整前缀清单见该函数），漏删会导致下次挂载复用脏共享内存。
- `clean_up_local_dns` 清 `/etc/hosts` 条目；`clean_up_unas_workspace` / `clean_up_cgroup_workspace` 清工作目录与 cgroup；`clean_up_mount_state` / `clean_up_unas_state` 清 state 文件。

内存与 cgroup：`add_cgroup_limit` 基于 `/sys/fs/cgroup/memory/system.slice/system-efc.slice` 动态调整 EFC 内存上限，并兼容清理旧路径。

### watchdog 自身的故障与重启策略

依据 `dist/alinas/aliyun-alinas-mount-watchdog.service`：

- `Restart=always` + `RestartSec=15s`：异常退出后 15 秒重拉
- `StartLimitIntervalSec=0` 与 `StartLimitBurst=0`（并保留旧名 `StartLimitInterval` 以兼容 systemd < 230）：**有意关掉 start-limit**。单元文件里的注释说明了原因——一旦因达到重启次数上限而进入 `failed (start-limit)`，就再没有任何东西会拉起 EFC；所以重启只用时间节制（`RestartSec`），不用次数封顶
- `KillMode=process` + `KillSignal=SIGKILL`：只杀主进程，不连带同 cgroup 内的其他进程（避免误杀 EFC）
- `Slice=system-efc.slice`，`Requires` / `After` 均指向该 slice
- `ExecStopPost` 会杀掉 `/usr/local/nas-agent/nas-agent`

**watchdog 不在 IO 路径上**：它挂掉不会中断已建立的挂载（`no_start_watchdog` 选项允许完全不启它即是佐证），代价是失去自愈与清理：证书不再轮转、sessmgrd 挂了不会被拉起、卸载后的 shm / DNS / cgroup / state 残留不会被清理。

## 5. src/alinas/nas_agent

随包分发的二进制与资源，除 `identifier-generator.c` 外不在本仓库编译：`nas-agent`（按架构选 `nas-agent_x86_64` / `nas-agent_aarch64`）、`aliyun-alinas-nfsiostat`、`identifier-generator`、`ca-bundle.crt`。agent 可执行的命令集由 `/etc/aliyun/alinas/nas-agent-commands-local.json` 描述，watchdog 侧有对应的配置与命令下发任务。

## 6. src/cpfs —— CPFS-NFS 侧

与 alinas 侧同构，但**高可用方式不同：用 HAProxy 而非 stunnel**。

- `mount_cpfs`：CPFS-NFS 挂载助手（`/sbin/mount.cpfs-nfs`），经 HAProxy 做主备（primary / backup）转发，支持 SSL 模板；由 `bootstrap_proxy` 起 HAProxy。
- `watchdog`：整合三个子检测器 —— `LiveDetector`（周期 ping，超时重启 HAProxy）、`DnsRefresher`（周期刷新 DNS 解析）、`ZombieSessionDetector`（检测 HAProxy 僵尸连接并周期重启）。
- `cpfs_nfs_common`：CPFS 侧公共逻辑。
- `cpfs_nfs_tool`：`cpfsu`（运维入口）、`ping`（探活）、`switch_server`（手动主备切换）。

## 7. 工程与测试

- **构建**（`Makefile`）：`make rpm`（al7 / al8 / el7 / el8 / lp15 / generic）、`make rpm-arm`、`make deb`（`build-deb.sh`）、`make tar`（`tar.sh`）、`make test`（`test.sh`）、`make id-gen`。打包元数据在 `dist/`（spec、control、conffiles、scriptlets）。
- **测试**：pytest，目录与源码一一对应 —— `test/alinas/mount_alinas_test/`、`test/alinas/watchdog_test/`、`test/alinas/function_test/`、`test/cpfs/*`。`setup.cfg` 中 `--cov mount_alinas --cov watchdog --cov-fail-under 80`，覆盖率不足 80% 直接失败；报告输出到 `build/coverage`、`build/pytest`。
- **CI**：`.janus-ci.yml` 引用 `scripts/janus-ci/release.yml`（Janus 门禁），并通过 `codeReview.documentDir: docs` 开启 Janus AI 代码评审；`.fw.yml` / `.fw.aarch64.yml` / `.ubuntu.fw.yml` 是 RPM/DEB 构建流水线配置（执行 `make all` 一类动作）。

## 8. 排查入口速查

| 想看什么 | 去哪看 |
|---|---|
| 挂载是否被本工具接管、参数是什么 | `/var/run/alinas/` 下 state 文件（JSON，带签名） |
| EFC 运行时状态（缓存 / shm / journal / inode） | `/var/run/efc/<uuid>.monitor.sock` 上的 HTTP 接口，或 `aliyun-alinas-efc-cli` |
| watchdog 行为 | watchdog 日志与 `/var/log/aliyun/alinas/` 下日志 |
| TLS 隧道问题 | stunnel 配置与日志、`/etc/hosts` 改写结果、证书目录 |
| 共享内存残留 | `ls /dev/shm/*_<mount_uuid>`（`volume_* / journal_* / page_* / file_* / fh_* / eos_*`）；EFC 启动异常时优先排查是否复用了上一任期的脏共享内存 |
| state 文件被忽略 | watchdog 日志中的 `is modified by others, ignored`（摘要不匹配，可能是半写或被外部改过） |
| CPFS 主备状态 | `cpfsu`、HAProxy 配置与统计 |

## 9. 待补充（尚未从代码确认）

- watchdog 各子任务的默认轮询周期与可配项完整清单（散落在配置解析处，需逐项核对）
- `nas-agent` 二进制自身行为（不在本仓库源码内）
- `overlaybd_mount`、`auto_fallback_nfs` 等较新选项的完整语义与适用边界
- 证书轮转失败时的完整降级行为（已知 watchdog 会记 `Cannot recreate self-signed certificate` 错误日志，但是否阻断新挂载、旧连接如何处理未逐一核实）
- 卸载宽限期取 60 秒的设计依据（代码中仅为常量 `UNAS_MOUNT_FAIL_MAX_CHECK_TIME`，未附结论或实测数据，调整前建议先确认热升级实际耗时）
