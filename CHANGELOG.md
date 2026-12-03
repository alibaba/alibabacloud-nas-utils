# Release 2026-12-03

[中文](#中文) | [English](#english)

## 中文

### CPFS 代理生命周期

- watchdog 对账运行中的 HAProxy 与挂载 state，回收中断事务残留的孤儿代理。
- 清理中断事务残留的 `~` 临时 state 文件（`stale_tmp_scan_interval_sec`、`stale_tmp_age_sec`
  默认均 60）；进行中的挂载会跳过。
- 复用代理前先校验身份，避免 PID 撞号误判（`proxy_start_time_tolerance_sec` 默认 2）。
- state 读失败时重试（`reuse_check_retry_times` 默认 3、`reuse_check_retry_interval_sec`
  默认 5），仍失败则删除坏文件并让挂载报错退出，不再静默拉起第二个代理。

### CPFS 后端选择

- 后端按 TCP 可达性选择。watchdog 会先探测有限组随机的主备组合，再回退到扫描全部 DNS 记录
  （`resolve_available_retry_times` 默认 3，取值范围 1–10）。
- 挂载 state 中记录的主、备 IP 会被合并进 HAProxy 配置，使 mount、`cpfsu switch-server` 与
  watchdog 不再产生互不一致的后端集合。

### CPFS 进程存活判定

- 代理存活判定会校验线程组 ID（Tgid），因此某个线程 ID 恰好等于记录的 PID 时，watchdog 不会再把
  已死的代理误判为存活而跳过重启。

### CPFS 执行时间收敛

此前没有明确时间预算的本地命令，现在都会确定性超时。`cpfs-utils.conf` 新增配置项：

| 配置项 | 默认值（秒） | 作用范围 |
|---|---|---|
| `dns_query_timeout_sec` | 10 | 单条 DNS 查询命令，含每次 dig/host 重试 |
| `haproxy_config_validation_timeout_sec` | 30 | 本地 HAProxy 配置校验 |
| `version_query_timeout_sec` | 30 | 软件包版本查询 |
| `proxy_connect_timeout_sec` | 1 | 单次代理就绪 TCP 连接尝试 |
| `command_reap_timeout_sec` | 1 | 返回超时错误前，回收已被 kill 的命令的额外时间 |
| `port_check_timeout_sec` | 5 | 本地端口检查 |
| `service_manager_query_timeout_sec` | 10 | init 系统服务状态查询 |

### 其他 CPFS 变更

- 软件包版本探测强制 `LC_ALL=C`，使解析结果不受 locale 影响。

### 行为变更

- 当 state 文件存在但重试后仍读不出来时，CPFS 挂载现在会以非零码退出，而不是静默启动第二个代理。
  坏文件已被删除，重试挂载即可成功。
- 可达性探测默认启用，因此在某一侧不可达的机器上，写入 HAProxy 配置的主备组合可能与之前不同。

## English

### CPFS proxy lifecycle

- The watchdog reconciles running HAProxy processes against mount state and reaps orphans left
  behind by interrupted transactions.
- Cleans up `~` temporary state files left behind by interrupted transactions
  (`stale_tmp_scan_interval_sec` and `stale_tmp_age_sec`, both default 60); in-flight mounts are
  skipped.
- Verifies proxy identity before reuse, avoiding misjudgement caused by PID reuse
  (`proxy_start_time_tolerance_sec`, default 2).
- Retries a failed state read (`reuse_check_retry_times`, default 3;
  `reuse_check_retry_interval_sec`, default 5). If it still fails, the corrupted file is removed
  and the mount exits with an error instead of silently starting a second proxy.

### CPFS backend selection

- Backends are selected by TCP reachability. The watchdog probes a bounded number of randomized
  primary/backup pairs before falling back to scanning all DNS records
  (`resolve_available_retry_times`, default 3, range 1–10).
- Primary and secondary IPs recorded in mount state are merged into the HAProxy configuration,
  so mount, `cpfsu switch-server` and the watchdog no longer produce divergent backend sets.

### CPFS process liveness

- Liveness checks validate the thread group ID (Tgid), so a thread ID that happens to match a
  recorded PID no longer makes the watchdog treat a dead proxy as alive and skip restarting it.

### CPFS bounded execution time

Local commands that previously had no explicit budget now time out deterministically.
New settings in `cpfs-utils.conf`:

| Setting | Default (s) | Applies to |
|---|---|---|
| `dns_query_timeout_sec` | 10 | one DNS query command, including each dig/host retry |
| `haproxy_config_validation_timeout_sec` | 30 | local HAProxy config validation |
| `version_query_timeout_sec` | 30 | package version queries |
| `proxy_connect_timeout_sec` | 1 | one proxy readiness TCP connection attempt |
| `command_reap_timeout_sec` | 1 | extra time to reap a killed command before returning a timeout |
| `port_check_timeout_sec` | 5 | local port checks |
| `service_manager_query_timeout_sec` | 10 | init-system service status queries |

### Other CPFS changes

- Package version detection forces `LC_ALL=C`, so parsing is locale-independent.

### Behavior changes

- A CPFS mount now exits non-zero when the state file exists but is still unreadable after
  retries, instead of silently starting a second proxy. The corrupted file is removed, so
  retrying the mount succeeds.
- Reachability probing is enabled by default, so on hosts where one side is unreachable the
  primary/backup pair written into the HAProxy config may differ from before.