#!/usr/bin/env python3
#
# Copyright 2021-2022 Alibaba Group Holding Limited
# Copyright 2017-2018 amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import errno
import fcntl
import heapq
import json
import logging
import logging.handlers
import os
import site
import socket
import sys
import tempfile
import threading
import time
from collections import namedtuple
from multiprocessing.pool import ThreadPool as Pool
from signal import SIGHUP, signal

PACKAGE_PATH = "/opt/aliyun/cpfs/"
site.addsitedir(PACKAGE_PATH)

try:
    import cpfs_nfs_common
    from cpfs_nfs_common import fatal_error
except ImportError:
    sys.stderr.write("not found aliyun cpfs path: {}cpfs_nfs_commmon".format(PACKAGE_PATH))
    sys.exit(-1)

VERSION = 'unknown'

CONFIG_FILE = '/etc/aliyun/cpfs/cpfs-utils.conf'
CONFIG_SECTION = 'mount-watchdog'

LOG_DIR = '/var/log/aliyun/cpfs'
LOG_FILE = 'mount-watchdog.log'

STATE_FILE_DIR = '/var/run/cpfs'
STATE_SIGN = 'sign'

Mount = namedtuple('Mount', ['server', 'mountpoint', 'type', 'options', 'freq', 'passno'])


def get_version():
    global VERSION

    if VERSION == 'unknown':
        command = "yum list --installed aliyun-alinas-utils | grep aliyun-alinas | awk '{ print $2 }'"
        try:
            returncode, stdout, _ = cpfs_nfs_common.run_command_with_timeout(
                command, cpfs_nfs_common.VERSION_QUERY_TIMEOUT_SEC, shell=True)
        except cpfs_nfs_common.CommandTimeoutError as e:
            logging.warning('Failed to detect package version: %s', e)
            return VERSION
        stdout = stdout.decode().strip()

        if returncode == 0 and stdout:
            VERSION = stdout

    return VERSION


def get_local_dns(mount):
    return mount.server.split(':')[0]

# strong guarantee
def clean_up_mount_state(state_file_dir, state_file, pid, is_running):
    if is_running:
        cpfs_nfs_common.kill_proxy(pid)

    if cpfs_nfs_common.is_hp_running(pid, state_file):
        logging.info('Proxy: %d is still running, will retry termination', pid)
    else:
        logging.info('Proxy: %d is no longer running, cleaning up state', pid)
        state_file_path = os.path.join(state_file_dir, state_file)
        lock_file_path = state_file_path + '.lock'
        try:
            with open(state_file_path) as f:
                state = json.load(f)
        except IOError as e:
            if e.errno == errno.ENOENT:
                # someone removes the state file, we can do nothing better than ignoring it
                return

            raise

        for f in state.get('files', list()):
            logging.debug('Deleting %s', f)
            try:
                os.remove(f)
            except OSError as e:
                if e.errno != errno.ENOENT:
                    raise

        try:
            os.remove(state_file_path)
            os.remove(lock_file_path)
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise

def is_proxy_config_changed_after_start(state, state_file_dir, state_file, tolerance_sec=2):
    config_file = state.get('config_file')
    if not config_file or not state.get('cmd'):
        return False
    try:
        config_mtime = os.path.getmtime(config_file)
        proc_start_time = cpfs_nfs_common.get_process_start_epoch(state['pid'])
    except OSError as e:
        logging.warning('Read config or process timestamp failed for %s: %s', state_file, str(e))
        return False
    if proc_start_time is None:
        logging.warning('Process start time unavailable for %s pid=%s; skip config freshness check',
                        state_file, state['pid'])
        return False
    if config_mtime <= proc_start_time:
        return False

    try:
        state_mtime = os.path.getmtime(os.path.join(state_file_dir, state_file))
    except OSError as e:
        logging.warning('Read state timestamp failed for %s: %s', state_file, str(e))
        return False
    verdict = cpfs_nfs_common.inspect_proxy_identity(state['pid'], state['cmd'], state_mtime, tolerance_sec)
    if verdict != 'match':
        logging.warning('Config is newer than proxy pid=%s for %s, but process identity is %s; skip automatic reload',
                        state['pid'], state_file, verdict)
        return False
    return True


def check_alinas_mounts(watchdog, unmount_grace_period_sec_cfg, state_file_dir=STATE_FILE_DIR):
    nfs_mounts = cpfs_nfs_common.get_current_local_nfs_mounts()
    logging.debug('Current local NFS mounts: %s', list(nfs_mounts.values()))

    state_files = cpfs_nfs_common.get_state_files(state_file_dir)
    logging.debug('Current state files in "%s": %s', state_file_dir, list(state_files.values()))

    for local_dns, state_file in state_files.items():
        try:
            with cpfs_nfs_common.lock_file(state_file) as _:
                state = watchdog.load_state_file(state_file_dir, state_file)
                if not state:
                    continue
                
                is_hp_running = cpfs_nfs_common.is_hp_running(state['pid'], state_file)

                current_time = time.time()
                if 'unmount_time' in state:
                    unmount_grace_period_sec = int(state.get('unmount_grace_period_sec', unmount_grace_period_sec_cfg))
                    if state['unmount_time'] + unmount_grace_period_sec < current_time:
                        logging.info('Unmount grace period expired for %s', state_file)
                        if 'hp_terminating' not in state:
                            state['hp_terminating'] = True
                            logging.debug('Marking ha proxy for %s as terminated', state_file)
                            cpfs_nfs_common.rewrite_state_file(state, STATE_FILE_DIR, state_file)
                            logging.info('rewrite state file:{}'.format(state))
                        clean_up_mount_state(state_file_dir, state_file, state['pid'], is_hp_running)

                elif local_dns not in nfs_mounts:
                    logging.info('recheck mount for "%s', state_file)
                    nfs_mounts = cpfs_nfs_common.get_current_local_nfs_mounts()
                    if local_dns not in nfs_mounts:
                        logging.info('No mount found for "%s"', state_file)
                        cpfs_nfs_common.mark_as_unmounted(state, state_file_dir, state_file, current_time)

                else:
                    if is_hp_running:
                        if is_proxy_config_changed_after_start(state, state_file_dir, state_file):
                            logging.warning('Config for %s changed after proxy started, reloading it', state_file)
                            cpfs_nfs_common.reload_proxy(watchdog.child_procs, state, state_file_dir, state_file)
                        else:
                            logging.debug('Proxy for %s is running, config not changed.', state_file)
                    else:
                        # is_hp_running 的假阴性不能单独作为重拉依据：用严格身份判定区分原代理仍活、
                        # 身份暂不可读、PID 已死或被复用。只有 mismatch 才能安全绕过当前 PID 启动替代实例。
                        try:
                            state_mtime = os.path.getmtime(os.path.join(state_file_dir, state_file))
                        except OSError as e:
                            logging.warning('Read state timestamp failed for %s; skip proxy identity check: %s',
                                            state_file, str(e))
                            continue
                        verdict = cpfs_nfs_common.inspect_proxy_identity(state['pid'], state['cmd'], state_mtime)
                        if verdict == 'mismatch':
                            logging.warning('Proxy identity for %s pid=%s is mismatch; '
                                            'starting replacement without signaling it', state_file, state['pid'])
                            cpfs_nfs_common.start_and_record_proxy(
                                watchdog.child_procs, state, state_file_dir, state_file)
                            cpfs_nfs_common.wait_for_proxy_ready(state_file, state)
                        elif verdict == 'unknown':
                            logging.warning('Proxy identity for %s pid=%s is unconfirmed; '
                                            'refusing to start a duplicate', state_file, state['pid'])
                        else:
                            logging.warning('Proxy identity for %s pid=%s still matches after liveness probe '
                                            'false negative; refusing to start a duplicate', state_file, state['pid'])
        except MemoryError:
            raise
        except Exception as e:
            logging.exception('OS errors, just retry later: local_dns=%s, error=%s', local_dns, str(e))
            time.sleep(30)

    watchdog.handle_events(nfs_mounts)


def check_child_procs(child_procs):
    for proc in child_procs:
        proc.poll()
        if proc.returncode is not None:
            logging.warning('Child proxy process %d has exited, returncode=%d', proc.pid, proc.returncode)
            child_procs.remove(proc)


def _safe_remove(path):
    try:
        os.remove(path)
    except OSError as e:
        if e.errno != errno.ENOENT:
            logging.warning('Remove %s failed: %s', path, str(e))


def clean_stale_tmp_state(state_file_dir, tmp_name, dns, start_time_tolerance_sec=2):
    """
    清理超龄的 '~<dns>' 残留。写者有两类：mount 事务（write_state_file 与 rename 之间）与
    改写链（start_and_record_proxy/mark_as_unmounted/ZombieSessionDetector 等经 rewrite_state_file 同样
    先写 '~<dns>' 再 rename），信号杀都会留下残留；调用方必须已试锁 <dns>.lock 成功，
    保证没有持该锁的在途写者。
    处置分级（tmp 里的活代理可能正在服务已生效的内核挂载，杀掉会打断活挂载；
    tmp 与正式 state 的 pid 均按 inspect_proxy_identity 三态判定——is_pid_running
    只探存活不探身份，pid 被复用时会把死代理误判成活，不能单独作为开杀依据）：
      - tmp 记录的身份匹配（'match'），且正式 state 缺失/读不出或其 pid 确认不对应
        原代理（'mismatch'，已死或被复用）
        -> 采纳：rename 为正式 state 补完被中断的 commit，交还 check_alinas_mounts 管理；
      - tmp 与正式 state 的 pid 身份均匹配（双 'match'）-> tmp 代理是多余孤儿，杀掉；
        确认已死才删文件，kill_proxy_gracefully 不保证死亡（SIGTERM 超时后身份复核
        非 match 会跳过 SIGKILL），未确认死亡则保留 tmp 交下轮重试；
      - 任一侧身份核实不了（'unknown'，/proc 信息读不出）-> 保留 tmp 下轮重试：
        tmp 侧 unknown 时 tmp 可能是该代理的唯一引用，删除会使服务活挂载的代理脱管成孤儿；
        formal 侧 unknown 时既不得杀 tmp（formal 可能已死，tmp 才是真身）也不得采纳
        （formal 若真活着，覆盖其 state 会使其脱管）；
      - tmp 的 pid 确认不对应记录的目标进程（'mismatch'，已死或被复用）-> 只删文件。
    """
    tmp_path = os.path.join(state_file_dir, tmp_name)
    try:
        state_mtime = os.path.getmtime(tmp_path)
    except OSError as e:
        # 持锁调用方锁内重判与本函数读取之间，文件被写者 rename/删除，无可清理；
        # 不护则 ENOENT 冒泡到调用方 except 打出一条误导性的 logging.exception
        logging.info('Stale tmp state %s vanished before cleanup, nothing to do: %s', tmp_name, str(e))
        return
    state = cpfs_nfs_common.load_state_file(state_file_dir, tmp_name)
    if not state:
        logging.warning('Unparsable stale tmp state file %s, removing it', tmp_path)
        _safe_remove(tmp_path)
        return

    pid = state.get('pid')
    formal_state = cpfs_nfs_common.load_state_file(state_file_dir, dns)
    if formal_state and formal_state.get('pid') == pid:
        # 改写链残留可达（rewrite 前后 pid 不变，如 mark_as_unmounted）；tmp 里新增的标记丢了也能自愈：
        # check_alinas_mounts 下一轮会重新推导并重写；绝不杀正式 state 管理中的 pid
        logging.warning('Tmp state %s references pid=%s also referenced by formal state, only removing tmp file',
                        tmp_name, pid)
        _safe_remove(tmp_path)
        return

    if state.get('nas_dns') != dns:
        # 文件名与内容不一致的病态 state，无法确定 pid 归属，只删文件不杀进程
        logging.warning('Tmp state %s records mismatched nas_dns=%s, only removing tmp file',
                        tmp_name, state.get('nas_dns'))
        _safe_remove(tmp_path)
        return

    verdict = cpfs_nfs_common.inspect_proxy_identity(
        pid, state.get('cmd'), latest_allowed_start_time=state_mtime,
        tolerance_sec=start_time_tolerance_sec)
    if verdict == 'match':
        formal_path = os.path.join(state_file_dir, dns)
        formal_pid = formal_state.get('pid') if formal_state else None
        if formal_pid:
            # 正式 state 的 pid 同样按三态身份判定：is_pid_running 只探存活不探身份，
            # 正式代理死掉且 pid 被无关进程复用后（容器/小 pid 空间下并非罕见），
            # 裸探活会误判“正式指向另一活进程”而杀掉正在服务活挂载的 tmp 代理
            try:
                formal_mtime = os.path.getmtime(formal_path)
            except OSError:
                # 正式 state 的 mtime 读不出（恰被删除/异常）：无启动时间上界可校验，
                # 按 'unknown' 保守处置
                formal_mtime = None
            formal_verdict = ('unknown' if formal_mtime is None else
                              cpfs_nfs_common.inspect_proxy_identity(
                                  formal_pid, formal_state.get('cmd'),
                                  latest_allowed_start_time=formal_mtime,
                                  tolerance_sec=start_time_tolerance_sec))
        else:
            # 正式 state 缺失/读不出：没有可核实的正式代理，等价于 'mismatch'
            formal_verdict = 'mismatch'

        if formal_verdict == 'unknown':
            # 正式代理活着但身份核实不了：既不得杀 tmp（正式可能已死，tmp 才是真身），
            # 也不得采纳（正式若真活着，覆盖其 state 会使其脱管），保留 tmp 下轮重试
            logging.warning('Formal state pid=%s identity unverified, keeping tmp %s for next scan',
                            formal_pid, tmp_name)
            return
        if formal_verdict == 'mismatch':
            # 正式 state 缺失/读不出，或其 pid 确认已死/被复用：同一 config 的 ip:port 不可能被两个
            # haproxy 同时 bind，tmp 里身份确认的活代理就是唯一存活者，典型来自被中断的 start_and_record_proxy
            # （先拉新代理再改写 state），它正在服务活挂载，杀它会打断在线 NFS IO；采纳补完被中断的
            # commit，交还 check_alinas_mounts 管理（有挂载则管理，无挂载则宽限期回收）
            logging.warning('Adopting live proxy pid=%d from stale tmp state: rename %s to %s, dns=%s, formal_pid=%s',
                            pid, tmp_path, formal_path, dns, formal_pid)
            try:
                os.rename(tmp_path, formal_path)
            except OSError as e:
                # 采纳失败不杀进程不回退删除，留下 tmp 等下一轮扫描重试
                logging.warning('Adopt %s failed, will retry next scan: %s', tmp_path, str(e))
            return
        # 双 'match'：正式 state 指向另一个身份确认的活进程，tmp 代理才是多余孤儿（端口绑定互斥下几乎不可达，逻辑完整性保留）
        logging.warning('Killing orphan haproxy pid=%d while formal state references live pid=%s: dns=%s, cmd=%s',
                        pid, formal_pid, dns, state.get('cmd'))
        cpfs_nfs_common.kill_proxy_gracefully(
            pid, cmd=state.get('cmd'), latest_allowed_start_time=state_mtime,
            tolerance_sec=start_time_tolerance_sec)
        if cpfs_nfs_common.is_pid_running(pid):
            # kill_proxy_gracefully 不保证死亡：SIGTERM 超时后身份复核非 match（unknown/mismatch）
            # 只记日志就 return，不发 SIGKILL。未确认死亡不删 tmp——它可能仍是这个活代理的
            # 唯一引用，删了会脱管成永久孤儿；保留交下轮扫描重试（若实为 pid 被复用，
            # 下轮 inspect_proxy_identity 会因启动时间过新判 mismatch 再删）
            logging.warning('Orphan haproxy pid=%d still alive after kill attempt, keeping tmp %s for next scan',
                            pid, tmp_name)
            return
    elif verdict == 'unknown':
        # 进程活着但 /proc 信息读不出：无法区分原代理与 pid 复用。若正式 state 缺失，tmp 是该代理
        # 的唯一引用，它可能正在服务已生效的内核挂载，删 tmp 会造成脱管孤儿；
        # 保留 tmp 下轮重试：信息可读后走采纳/杀，进程确认死亡后走删除
        logging.warning('Stale tmp state %s: pid=%s is alive but identity unverified, keeping tmp for next scan',
                     tmp_name, pid)
        return
    else:
        logging.info('Stale tmp state %s: pid=%s is not a live matching haproxy, only removing tmp file',
                     tmp_name, pid)
    _safe_remove(tmp_path)


def check_stale_tmp_state_files(last_scan_time, state_file_dir=STATE_FILE_DIR,
                                scan_interval_sec=60,
                                stale_age_sec=60,
                                start_time_tolerance_sec=2):
    """
    周期扫描超龄的 '~<dns>' state 残留（dns 须符合 is_state_file_name 规则，排除 '~~<dns>'、
    '~haproxy-config.<dns>' 等非 state 改写 tmp），回收写者被信号杀后遗留的孤儿/未完成 commit。
    '~<dns>' 的写者有两类：mount 事务（write_state_file 与 rename，全程持 <dns>.lock）与改写链
    （rewrite_state_file 同样先写 '~<dns>' 再 rename，多数在 <dns>.lock 下执行，不持锁者如
    ZombieSessionDetector 线程仅为毫秒级写入；lockf 按 (进程, inode) 归属，对本进程内不持锁
    的写者试锁拦不住，由年龄阈值锁外初判 + 锁内重判双重兜底），故：
      - 试锁失败 -> 有持锁写者在途，跳过（绝不动合法在途文件）；
      - 试锁成功且锁内重取 mtime 仍超龄 -> 写者已死，交 clean_stale_tmp_state 分级处置
        （采纳/杀/仅删文件）；锁内未超龄 -> 锁外初判后被不持锁写者重写过的在途文件，跳过。
    返回本次扫描时间供主循环节流。
    """
    now = time.time()
    if now - last_scan_time < scan_interval_sec:
        return last_scan_time

    try:
        names = os.listdir(state_file_dir)
    except OSError as e:
        if e.errno != errno.ENOENT:
            # 目录尚不存在（ENOENT）属正常；其它错误（EACCES/ENOTDIR 等）必须留线索，
            # 否则对账扫长期静默失效无从发现
            logging.warning('List state dir %s failed, stale tmp scan skipped: %s', state_file_dir, str(e))
        return now

    for name in names:
        if not name.startswith('~'):
            continue
        dns = name[1:]
        if not cpfs_nfs_common.is_state_file_name(dns):
            # '~~<dns>'（mark_as_unmounted 重写 '~<dns>' 的二级 tmp）与 '~haproxy-config.<dns>'（config 重写 tmp）
            # 不是事务临时 state：解析出的 dns 会使 try_lock 探向 '~<dns>.lock' 等错误锁文件，
            # 在途挂载保护失效，且清理动作可能干扰 in-flight 重写，一律跳过
            continue
        tmp_path = os.path.join(state_file_dir, name)
        try:
            if not os.path.isfile(tmp_path) or now - os.path.getmtime(tmp_path) < stale_age_sec:
                continue
            # mount 过程中会拿 dns 的锁，这里是防止正在 mount，清理的是tmp文件及对应的haproxy
            with cpfs_nfs_common.try_lock_file(dns, state_file_dir) as acquired:
                if not acquired:
                    logging.debug('Skip stale tmp state %s: mount transaction in progress', name)
                    continue
                if not os.path.exists(tmp_path):
                    continue
                try:
                    mtime = os.path.getmtime(tmp_path)
                except OSError:
                    # 锁内重判前文件被写者 rename/删除（如不持 dns 锁的线程恰好完成改写），无可清理
                    continue
                if now - mtime < stale_age_sec:
                    # 不持 dns 锁的写者（如本进程 ZombieSessionDetector 线程，lockf 对同进程不互斥）
                    # 可能在锁外年龄判定与加锁之间把 '~<dns>' 重写成全新文件（open 'w' truncate
                    # 并刷新 mtime）：未超龄说明是在途新文件而非锁外判定的那份超龄残留，跳过，
                    # TOCTOU 窗口收敛到锁内判定与后续读取之间的毫秒级
                    continue
                clean_stale_tmp_state(state_file_dir, name, dns, start_time_tolerance_sec)
        except MemoryError:
            raise
        except Exception:
            logging.exception('Clean stale tmp state %s failed', name)

    return now


def parse_arguments(args=None):
    if args is None:
        args = sys.argv

    if '-h' in args[1:] or '--help' in args[1:]:
        sys.stdout.write('Usage: %s [--version] [-h|--help]\n' % args[0])
        sys.exit(0)

    if '--version' in args[1:]:
        sys.stdout.write('%s Version: %s\n' % (args[0], get_version()))
        sys.exit(0)

# kill and restart, don't resort to more complicated methods since it's a nontrivial task
# and should happens rather rarely
class RestartCommand(object):
    def __init__(self, local_id, state_file_dir):
        self._state_file_dir = state_file_dir
        self._local_id = local_id

    @property
    def state_file_path(self):
        return os.path.join(self._state_file_dir, self._local_id)

    def run(self, nfsmounts, watchdog):
        if self._local_id not in nfsmounts:
            logging.warning('Local id not found: local_id=%s', self._local_id)
            return

        with cpfs_nfs_common.lock_file(self._local_id, self._state_file_dir) as _:
            state = watchdog.load_state_file(self._state_file_dir, self._local_id)
            if not state:
                logging.warning('State file not found: local_id=%s, dir=%s', self._local_id, self._state_file_dir)
                return

            logging.info('Restart proxy: local_dns=%s', self._local_id)
            self._reload(state, watchdog.child_procs)

    def _reload(self, state, child_procs):
        cpfs_nfs_common.reload_proxy(child_procs, state, self._state_file_dir, self._local_id)


class RefreshDnsCommand(RestartCommand):
    def __init__(self, local_id, state_file_dir, resolve_available_retry_times=cpfs_nfs_common.DEFAULT_RESOLVE_AVAILABLE_RETRY_TIMES):
        RestartCommand.__init__(self, local_id, state_file_dir)
        self._resolve_available_retry_times = resolve_available_retry_times

    def run(self, nfsmounts, watchdog):
        if self._local_id not in nfsmounts:
            logging.warning('Local id not found: local_id=%s', self._local_id)
            return

        state = watchdog.load_state_file(self._state_file_dir, self._local_id)
        if not state:
            logging.warning('State file not found: local_id=%s, dir=%s', self._local_id, self._state_file_dir)
            return

        old_primary_server, old_backup_server = cpfs_nfs_common.get_haproxy_backends(state['config_file'])
        nas_dns = state['nas_dns']
        need_resolve = False

        mount_port = cpfs_nfs_common.get_mount_port_from_haproxy_config(state['config_file'])

        if not cpfs_nfs_common.cpfs_dns_contains_ip(nas_dns, old_primary_server):
            logging.warning('cpfs primary server:{} is shrunk, will resolve dns: {}'.format(old_primary_server, nas_dns))
            need_resolve = True
        else:
            if not cpfs_nfs_common.is_server_ready(old_primary_server, mount_port):
                logging.warning('cpfs primary server:{} is down, try backup server:{}'.format(old_primary_server, old_backup_server))
                if not cpfs_nfs_common.is_server_ready(old_backup_server, mount_port):
                    logging.warning('both cpfs primary server:{} and backup server:{} are down'.format(old_primary_server, old_backup_server))
                    need_resolve = True

        if not need_resolve:
            return

        new_primary_server, new_backup_server = cpfs_nfs_common.resolve_available_cpfs_dns(
            nas_dns, mount_port, self._resolve_available_retry_times)
        if new_primary_server is None:
            logging.error('Refresh dns failed, no reachable server found: local_id=%s, dns=%s, mount_port=%s, '
                          'old_primary_server=%s, old_backup_server=%s; keeping the current configuration',
                          self._local_id, nas_dns, mount_port, old_primary_server, old_backup_server)
            return

        logging.info('Refresh dns: local_id=%s, old_primary_server=%s, old_backup_server=%s, new_primary_server=%s, new_backup_server=%s',
                    self._local_id, old_primary_server, old_backup_server, new_primary_server, new_backup_server)

        cpfs_nfs_common.update_haproxy_backends_and_restart(
            watchdog.child_procs, self._local_id, new_primary_server, new_backup_server, self._state_file_dir)

class ReloadCommand(object):
    def run(self, nfsmounts, watchdog):
        for local_dns in nfsmounts:
            logging.info('Reload proxy: local_dns=%s', local_dns)

            watchdog.queue_restart_for(local_dns)


class EventBus(object):
    def __init__(self):
        self._lock = threading.Lock()
        self._q = []

    def __len__(self):
        self._lock.acquire()
        try:
            return len(self._q)
        finally:
            self._lock.release()

    def append(self, cmd):
        self._lock.acquire()
        try:
            self._q.append(cmd)
        finally:
            self._lock.release()

    def fetch_and_remove(self):
        result = []

        self._lock.acquire()
        try:
            result, self._q = self._q, result
        finally:
            self._lock.release()

        return result


class PingTask(object):
    def __init__(self, local_dns, mountpoint, timeout):
        self._local_dns = local_dns
        self._mountpoint = mountpoint
        self._timeout = timeout
        self._done = False

    @property
    def done(self):
        return self._done

    @property
    def timeout(self):
        return self._timeout

    @property
    def local_dns(self):
        return self._local_dns

    @property
    def mountpoint(self):
        return self._mountpoint

    def run(self):
        try:
            logging.debug('Ping %s on %s at %s', self._local_dns, self._mountpoint, time.time())

            os.statvfs(self._mountpoint)
        except Exception as e:
            logging.error('Ping %s on %s failed: %s', self._local_dns, self._mountpoint, str(e))

    def complete(self):
        logging.debug('Ping completed: local_dns=%s, mountpoint=%s', self.local_dns, self.mountpoint)
        self._done = True


class EventWaiter(object):
    def __init__(self):
        self._interrupted = threading.Condition()
        self._has_pending_interruption = False
        self._events = []

    # basic guarantee
    def wait(self, timeout=60):
        sleep_interval = timeout if len(self._events) == 0 else max(0, self._events[0][0] - time.time())

        self._do_wait(sleep_interval)
        return self._do_poll()

    def _do_wait(self, sleep_interval):
        if sleep_interval > 0:
            self._interrupted.acquire()
            try:
                if self._has_pending_interruption:
                    self._has_pending_interruption = False
                else:
                    self._interrupted.wait(sleep_interval)
            finally:
                self._interrupted.release()

    def _do_poll(self):
        tasks = []
        now = time.time()
        while len(self._events) > 0 and self._events[0][0] <= now:
            tasks.append(heapq.heappop(self._events))

        return tasks

    # no except
    def interrupt(self):
        self._interrupted.acquire()
        try:
            if not self._has_pending_interruption:
                self._has_pending_interruption = True
                self._interrupted.notify_all()
        finally:
            self._interrupted.release()

    # strong guarantee
    def add_timer(self, timeout, data, callback):
        expired_at = time.time() + max(1, timeout)
        need_wakeup = self._need_wakeup(expired_at)
        heapq.heappush(self._events, (expired_at, data, callback))

        if need_wakeup:
            self.interrupt()

    def _need_wakeup(self, expired_at):
        blocking_at = None if len(self._events) == 0 else self._events[0]
        return not blocking_at or blocking_at[0] > expired_at

    # strong guarantee
    def event_count(self):
        return len(self._events)


class LiveDetector(object):
    PING_TIMEOUT_IN_SEC = 60 * 5

    def __init__(self, config, eventbus, watchdog, state_file_dir=STATE_FILE_DIR):
        self._state_file_dir = state_file_dir
        self._eventbus = eventbus
        self._watchdog = watchdog

        self._executor = None
        self._worker = threading.Thread(target=self._run)
        self._running = True

        self._event_waiter = EventWaiter()
        self._pending_refresh = None

        self._volumes = {}

    def _run(self):
        logging.info('LiveDetector is started')

        while self._running:
            try:
                tasks = self._event_waiter.wait()
                self._run_tasks(tasks)
            except Exception as e:
                fatal_error('Run tasks failed, cannot recover without loss: {0}'.format(str(e)))
            except:
                logging.warning('Exit the process')
                os._exit(-1)

            try:
                self._refresh()
            except Exception:
                logging.exception('Refresh failed, retry later')
            except:
                logging.warning('Exit the process')
                os._exit(-1)

        logging.info('LiveDetector is stopped')

    def _run_tasks(self, tasks):
        for expired_at, data, cb in tasks:
            cb(data)

    def _do_ping(self, data):
        local_dns, mountpoint, timeout = data

        if local_dns not in self._volumes:
            logging.debug('Ping a non exist mount, skipped: local_dns=%s', local_dns)
            return

        try:
            task = PingTask(local_dns, mountpoint, timeout)
            self._executor.apply_async(task.run, callback=lambda _: self._on_task_done(self, task))
        except:
            logging.exception('Init ping task failed, retry later')
            self._schedule_ping(local_dns, mountpoint, timeout)
        else:
            self._event_waiter.add_timer(self.PING_TIMEOUT_IN_SEC, task, self._do_ping_timeout)

    # called in executor threads
    @staticmethod
    def _on_task_done(detector, task):
        try:
            detector._event_waiter.add_timer(0, task, detector._do_ping_complete)
        except:
            fatal_error('Handle task completion callback failed: local_dns={0}'.format(task.local_dns))

    def _do_ping_complete(self, pingtask):
        # we don't care if the task is timed out or not, just schedule it
        pingtask.complete()
        self._schedule_ping(pingtask.local_dns, pingtask.mountpoint, pingtask.timeout)

    def _do_ping_timeout(self, pingtask):
        # won't reschedule here, restart and wait previous task to finish
        if pingtask.done:
            return

        logging.warning('Ping timeout, prepare to restart proxy: local_dns=%s, mountpoint=%s, timeout=%s',
                        pingtask.local_dns,
                        pingtask.mountpoint,
                        pingtask.timeout)
        self._eventbus.append(RestartCommand(pingtask.local_dns, self._state_file_dir))

    # strong guarantee
    def _refresh(self):
        if self._pending_refresh is None:
            return

        pending_refresh = self._pending_refresh
        self._pending_refresh = None  # loss is okay

        removed = [local_dns for local_dns in self._volumes if local_dns not in pending_refresh]
        added = [local_dns for local_dns in pending_refresh if local_dns not in self._volumes]

        for local_dns in removed:
            del self._volumes[local_dns]

        for local_dns in added:
            state = self._watchdog.load_state_file(self._state_file_dir, local_dns)
            if not state:
                logging.error('State file not found for %s', local_dns)
                continue

            timeout = state.get('timeo', 30) / 2
            mountpoint = state.get('mountpoint', None)
            if not mountpoint:
                logging.error('Mountpath is not specified: local_dns=%s', local_dns)
                mountpoint = '/'

            self._volumes[local_dns] = state
            try:
                self._schedule_ping(local_dns, mountpoint, timeout, force=True)
            except:
                del self._volumes[local_dns]

                raise

    def _schedule_ping(self, local_dns, mountpoint, timeout, force=False):
        if not force and local_dns not in self._volumes:
            return

        logging.debug('Schedule ping: local_dns=%s, mountpoint=%s, timeout=%s', local_dns, mountpoint, timeout)
        self._event_waiter.add_timer(timeout, (local_dns, mountpoint, timeout), self._do_ping)

    def start(self):
        self._running = True
        self._executor = Pool(4)
        self._worker.start()

    def stop(self):
        worker = self._worker
        executor = self._executor

        self._worker = None
        self._executor = None

        if worker:
            try:
                self._running = False
                self._event_waiter.interrupt()
            except:
                pass
            finally:
                worker.join()

        if executor:
            try:
                executor.close()
            except:
                pass
            finally:
                executor.join()

    def refresh(self, local_mounts):
        self._pending_refresh = local_mounts  # atomic
        self._wakeup()

    def _wakeup(self):
        self._event_waiter.interrupt()


# stateless
class DnsRefresher(object):
    def __init__(self, config, eventbus, watchdog, state_file_dir=STATE_FILE_DIR):
        self._refresh_interval = config.getint(CONFIG_SECTION, 'dns_refresh_interval',
                                               default=120,
                                               minvalue=60,
                                               maxvalue=24 * 3600)
        self._resolve_available_retry_times = config.getint(
            CONFIG_SECTION, 'resolve_available_retry_times',
            default=cpfs_nfs_common.DEFAULT_RESOLVE_AVAILABLE_RETRY_TIMES, minvalue=1, maxvalue=10)
        self._eventbus = eventbus
        self._watchdog = watchdog
        self._state_file_dir = state_file_dir

        self._worker = threading.Thread(target=self._run)
        self._running = True
        self._quit_signaled = threading.Condition()

    def _run(self):
        logging.info('DnsRefresher started: interval=%s', self._refresh_interval)

        while self._running:
            self._quit_signaled.acquire()
            try:
                self._quit_signaled.wait(self._refresh_interval)

                state_files = cpfs_nfs_common.get_state_files(self._state_file_dir)

                for local_id in state_files:
                    self._check_dns(local_id)
            except Exception as e:
                logging.exception('Unexpected exception: msg=%s', str(e))
            except:
                logging.warning('Exit the process')
                os._exit(-1)
            finally:
                self._quit_signaled.release()

        logging.info('DnsRefresher stopped')

    # strong guarantee
    def _check_dns(self, local_id):
        state = self._watchdog.load_state_file(self._state_file_dir, local_id)
        if not state:
            logging.warning('State file not found: local_id=%s', local_id)
            return

        nas_dns = state['nas_dns']
        nas_ip, backup_ip = cpfs_nfs_common.get_haproxy_backends(state['config_file'])
        mount_port = cpfs_nfs_common.get_mount_port_from_haproxy_config(state['config_file'])
        
        primary_die = not cpfs_nfs_common.is_server_ready(nas_ip, mount_port)
        primary_shrink = not cpfs_nfs_common.cpfs_dns_contains_ip(nas_dns, nas_ip)
        if primary_shrink or (primary_die and not cpfs_nfs_common.is_server_ready(backup_ip, mount_port)):
            logging.warning('Old server has died, try to change dns to new server: local_id=%s, dns=%s, old_primary_server=%s, old_backup_server=%s', local_id, nas_dns, nas_ip, backup_ip)
            self._eventbus.append(RefreshDnsCommand(
                local_id, self._state_file_dir, self._resolve_available_retry_times))

    def start(self):
        logging.info('DnsRefresher is starting')

        self._running = True
        self._worker.start()

    def stop(self):
        logging.info('DnsRefresher is stopping')

        worker = self._worker
        self._worker = None

        if not worker:
            return

        self._quit_signaled.acquire()
        try:
            self._running = False
            self._quit_signaled.notify_all()
        except:
            pass
        finally:
            self._quit_signaled.release()
            worker.join()


class ZombieSessionDetector(object):
    """检测 HAProxy 僵尸 session 并触发重启

    设计考量：
    - 重启 HAProxy 后，所有 session（包括僵尸）都会被清理
    - 重启间隔（默认 70 秒）确保不会频繁重启影响系统稳定性
    - 重启时间记录在状态文件中（last_zombie_restart_time），watchdog 重启后也能恢复
    """

    def __init__(self, config, eventbus, watchdog, state_file_dir=STATE_FILE_DIR):
        self._config = config
        self._eventbus = eventbus
        self._watchdog = watchdog
        self._state_file_dir = state_file_dir

        # 从配置读取参数
        self._threshold_sec = config.getint(CONFIG_SECTION,
            'zombie_session_threshold_sec', default=5, minvalue=1, maxvalue=60)
        self._restart_interval_sec = config.getint(CONFIG_SECTION,
            'zombie_session_restart_interval_sec', default=70, minvalue=10, maxvalue=300)

        # 记录首次检测时间（内存中，重启后丢失没关系，下次检测会重新开始）
        self._zombie_detected_time = {}  # {local_dns: first_detected_time}

        self._worker = threading.Thread(target=self._run)
        self._running = True

    def detect_zombie_sessions(self, socket_path):
        """
        通过 HAProxy stats socket 检测僵尸 session

        僵尸 session 特征:
        - scf=[8,...] 前端 state=EST
        - scb=[10,...] 后端 state=CLO
        - exp= 空（无超时）

        show sess 输出支持两种格式：

        单行格式（新版本）：
        0x7f0a8c02ebe0: proto=tcpv4 ... scf=[8,14200h,fd=40,rex=,wex=] scb=[10,34005h,fd=41,rex=,wex=] exp= rc=0 c_exp=

        多行格式（旧版本）：
        0x7f0a8c02ebe0: proto=tcpv4 src=...
            scf=[8,14200h,fd=40,rex=,wex=]
            scb=[10,34005h,fd=41,rex=,wex=]
            exp=

        需要解析两种格式，提取 scf_state、scb_state 和 exp 值判断是否为僵尸。
        """
        try:
            output = self._query_stats_socket(socket_path)

            zombie_count = 0
            current_session = {}
            session_id = None

            for line in output.split('\n'):
                line = line.strip()
                if not line:
                    continue

                # 检测 session ID 行（以 0x 开头）
                if line.startswith('0x') and ':' in line:
                    # 新 session 开始，检查上一个 session
                    if session_id and self._is_zombie_session(current_session):
                        zombie_count += 1
                    # 开始新 session
                    session_id = line.split(':')[0]
                    current_session = {}

                    # 单行格式：检查行中是否已包含 scf/scb/exp 信息
                    # 例如: scf=[8,14200h,fd=40,rex=,wex=] scb=[10,34005h,fd=41,rex=,wex=] exp=30s
                    self._parse_session_fields(line, current_session)
                    continue

                # 多行格式：收集 session 信息
                self._parse_session_fields(line, current_session)

            # 检查最后一个 session
            if session_id and self._is_zombie_session(current_session):
                zombie_count += 1

            return zombie_count
        except Exception as e:
            logging.warning('Failed to detect zombie sessions via %s: %s', socket_path, e)
            return 0

    def _query_stats_socket(self, socket_path, command='show sess\n', timeout=5):
        """通过 AF_UNIX socket 直接向 HAProxy stats socket 发送命令并读取完整响应

        使用 Python 原生 socket 通信，避免依赖外部工具（如 socat）。
        HAProxy 在非交互模式下处理完单条命令后会主动关闭连接，
        因此读取到 EOF 即表示响应完整。
        """
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(socket_path)
            sock.sendall(command.encode('utf-8'))
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b''.join(chunks).decode('utf-8', 'replace')
        finally:
            sock.close()

    def _parse_session_fields(self, line, session_info):
        """从行中解析 session 字段（兼容单行和多行格式）

        单行格式示例：
        0x7f0a8c02ebe0: proto=tcpv4 ... scf=[8,14200h,fd=40,rex=,wex=] scb=[10,34005h,fd=41,rex=,wex=] exp=30s rc=0

        多行格式示例：
        scf=[8,14200h,fd=40,rex=,wex=]
        """
        # 解析 scf=（可能在行首或行中）
        if 'scf=[' in line:
            start = line.find('scf=[')
            end = line.find(']', start)
            if start >= 0 and end > start:
                field = line[start+4:end+1]  # scf=[...]
                session_info['scf_state'] = self._parse_sc_state(field)
                session_info['scf_line'] = field

        # 解析 scb=（可能在行首或行中）
        if 'scb=[' in line:
            start = line.find('scb=[')
            end = line.find(']', start)
            if start >= 0 and end > start:
                field = line[start+4:end+1]  # scb=[...]
                session_info['scb_state'] = self._parse_sc_state(field)
                session_info['scb_line'] = field

        # 解析 exp=（可能在行首或行中）
        # exp= 后面可能没有值（如 "exp=" 或 "exp= rc=0"）或有值（如 "exp=30s" 或 "exp=30s rc=0"）
        # 判断方法：检查 exp= 后面的第一个字符，如果是空格或到行尾，就是空值
        if 'exp=' in line:
            start = line.find('exp=')
            rest = line[start+4:]  # 取 exp= 后面的内容
            # 检查第一个字符：空格或空字符串表示无超时值
            if rest == '' or rest[0] == ' ':
                session_info['exp_empty'] = True
            else:
                # 有值，如 exp=30s 或 exp=30s rc=0
                session_info['exp_empty'] = False

    def _parse_sc_state(self, line):
        """解析 stconn 的 state 值

        格式: scf=[8,14200h,fd=40,rex=,wex=]
        第一个数字是 state (8=EST, 10=CLO)
        """
        try:
            # 提取括号内容
            start = line.find('[')
            end = line.find(',')
            if start >= 0 and end > start:
                state_str = line[start+1:end]
                return int(state_str)
        except:
            pass
        return None

    def _is_zombie_session(self, session_info):
        """判断是否为僵尸 session

        僵尸 session 条件:
        - scf_state = 8 (EST)
        - scb_state = 10 (CLO)
        - exp_empty = True (无超时)

        参考 HAProxy 源码 stconn-t.h:
        - SC_ST_EST = 8 (Established)
        - SC_ST_CLO = 10 (Closed)
        """
        scf_state = session_info.get('scf_state')
        scb_state = session_info.get('scb_state')
        exp_empty = session_info.get('exp_empty', False)

        return scf_state == 8 and scb_state == 10 and exp_empty

    def _run(self):
        """每秒检测一次"""
        logging.info('ZombieSessionDetector started: threshold=%s, restart_interval=%s',
                     self._threshold_sec, self._restart_interval_sec)

        while self._running:
            try:
                self._check_all_haproxy()
            except Exception as e:
                logging.exception('ZombieSessionDetector error: %s', e)

            time.sleep(1)

        logging.info('ZombieSessionDetector stopped')

    def _check_all_haproxy(self):
        """检查所有 HAProxy 实例

        重启时间从状态文件读取（持久化），watchdog 重启后也能恢复
        """
        state_files = cpfs_nfs_common.get_state_files(self._state_file_dir)
        current_time = time.time()

        for local_dns, state_file in state_files.items():
            state = self._watchdog.load_state_file(self._state_file_dir, state_file)
            if not state:
                continue

            # 获取 stats socket 路径
            socket_path = state.get('stats_socket')
            if not socket_path:
                logging.debug('No stats_socket in state for %s', local_dns)
                continue

            if not os.path.exists(socket_path):
                logging.debug('Stats socket not found: %s', socket_path)
                continue

            # 检测僵尸 session
            zombie_count = self.detect_zombie_sessions(socket_path)

            if zombie_count > 0:
                logging.warning('Detected %d zombie sessions for %s', zombie_count, local_dns)

                # 记录首次检测时间
                if local_dns not in self._zombie_detected_time:
                    self._zombie_detected_time[local_dns] = current_time

                # 检查是否满足重启条件
                first_detected = self._zombie_detected_time[local_dns]
                # 从状态文件读取上次重启时间（持久化，watchdog 重启后也能恢复）
                last_restart = state.get('last_zombie_restart_time', 0)

                if current_time - first_detected >= self._threshold_sec:
                    logging.debug('Zombie session detected for %s for %ds', local_dns, current_time - first_detected)
                    if current_time - last_restart >= self._restart_interval_sec:
                        logging.warning('Triggering restart for %s due to zombie sessions (detected for %ds)',
                                        local_dns, current_time - first_detected)
                        # 把重启时间写入状态文件（持久化，watchdog 重启后也能恢复）
                        state['last_zombie_restart_time'] = current_time
                        cpfs_nfs_common.rewrite_state_file(state, self._state_file_dir, state_file)
                        self._eventbus.append(RestartCommand(local_dns, self._state_file_dir))
                        # 重置检测时间
                        del self._zombie_detected_time[local_dns]
                    else:
                        logging.debug('Not triggering restart for %s due to zombie sessions (detected for %ds) because restart interval is not reached',
                                      local_dns, current_time - first_detected)
            else:
                # 无僵尸 session，重置检测时间
                if local_dns in self._zombie_detected_time:
                    del self._zombie_detected_time[local_dns]

    def start(self):
        self._running = True
        self._worker.start()

    def stop(self):
        self._running = False
        worker = self._worker
        self._worker = None
        if worker:
            worker.join()


class Watchdog(object):
    def __init__(self, config, state_file_dir=STATE_FILE_DIR):
        self._config = config
        self._state_file_dir = state_file_dir
        self._eventbus = EventBus()
        self._child_procs = []
        self._reload_requested = False
        self._detector = LiveDetector(self._config, self._eventbus, self, state_file_dir)
        self._refresher = DnsRefresher(self._config, self._eventbus, self, state_file_dir)
        self._zombie_detector = ZombieSessionDetector(self._config, self._eventbus, self, state_file_dir)
        self._file_manager = cpfs_nfs_common.StateFileManager()

    @property
    def child_procs(self):
        return self._child_procs

    def start(self):
        signal(SIGHUP, self._on_sighup)
        self._detector.start()
        self._refresher.start()
        self._zombie_detector.start()

    def _on_sighup(self, *args):
        self._reload_requested = True

    def stop(self):
        self._zombie_detector.stop()
        self._refresher.stop()
        self._detector.stop()

    def handle_events(self, nfsmounts):
        self._handle_signals()
        self._run_commands(nfsmounts)
        self._detector.refresh(nfsmounts)

    def _handle_signals(self):
        reload_request = self._reload_requested

        if reload_request:
            self._eventbus.append(ReloadCommand())
            self._reload_requested = False

    def _run_commands(self, nfsmounts):
        for cmd in self._eventbus.fetch_and_remove():
            try:
                cmd.run(nfsmounts, self)
            except Exception as e:
                logging.exception('Run command failed: msg=%s', str(e))

    def queue_restart_for(self, local_dns):
        self._eventbus.append(RestartCommand(local_dns, self._state_file_dir))

    def load_state_file(self, state_file_dir, state_file):
        return self._file_manager.load_state_file(state_file_dir, state_file)


def main():
    parse_arguments()
    cpfs_nfs_common.check_env()

    config = cpfs_nfs_common.read_config(CONFIG_FILE)
    cpfs_nfs_common.configure_timeouts(config, CONFIG_SECTION)
    cpfs_nfs_common.bootstrap_logging(config, LOG_DIR, LOG_FILE, CONFIG_SECTION)

    poll_interval_sec = config.getint(CONFIG_SECTION, 'poll_interval_sec', default=1, minvalue=1, maxvalue=60)
    unmount_grace_period_sec = config.getint(CONFIG_SECTION, 'unmount_grace_period_sec',
                                             default=30, minvalue=10, maxvalue=600)
    stale_tmp_scan_interval_sec = config.getint(CONFIG_SECTION, 'stale_tmp_scan_interval_sec',
                                                default=60, minvalue=10, maxvalue=3600)
    stale_tmp_age_sec = config.getint(CONFIG_SECTION, 'stale_tmp_age_sec',
                                      default=60, minvalue=10, maxvalue=3600)
    proxy_start_time_tolerance_sec = config.getint(CONFIG_SECTION, 'proxy_start_time_tolerance_sec',
                                                   default=2, minvalue=0, maxvalue=60)

    watchdog = Watchdog(config)
    try:
        watchdog.start()

        last_tmp_scan_time = 0
        while True:
            check_alinas_mounts(watchdog, unmount_grace_period_sec)
            check_child_procs(watchdog.child_procs)
            last_tmp_scan_time = check_stale_tmp_state_files(last_tmp_scan_time,
                                                             scan_interval_sec=stale_tmp_scan_interval_sec,
                                                             stale_age_sec=stale_tmp_age_sec,
                                                             start_time_tolerance_sec=proxy_start_time_tolerance_sec)

            time.sleep(poll_interval_sec)
    finally:
        watchdog.stop()


if '__main__' == __name__:
    main()
