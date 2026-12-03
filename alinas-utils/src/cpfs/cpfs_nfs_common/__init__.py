#!/usr/bin/env python3
# coding=utf-8
#
# Copyright 2021-2022 Alibaba Group Holding Limited
# Copyright 2017-2018 amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#
#
# Copy this script to /sbin/mount.cpfs-nfs and make sure it is executable.
#
# You will be able to mount an cpfs-nfs file system by its short name, by adding it
# to /etc/fstab. The syntax of an fstab entry is:
#
# [Device] [Mount Point] [File System Type] [Options] [Dump] [Pass]
#
# Add an entry like this:
#
#   0123456789-abcde.cn-qingdao.cpfs.aliyuncs.com     /mount_point    cpfs-nfs     _netdev         0   0
#
# Using the 'cpfs-nfs' type will cause '/sbin/mount.cpfs-nfs' to be called by 'mount -a'
# for this file system. The '_netdev' option tells the init system that the
# 'cpfs-nfs' type is a networked file system type. This has been tested with systemd
# (aliyun Linux 17.1, CentOS 7, RHEL 7, Debian 9, and Ubuntu 16.04)
#
# Once there is an entry in fstab, the file system can be mounted with:
#
#   sudo mount /mount_point
#
# The script will add recommended mount options, if not provided in fstab.

import errno
import fcntl
import json
import logging
import os
import random
import re
import socket
import subprocess
import sys
import threading
import time
import traceback
import uuid
from collections import namedtuple
from contextlib import contextmanager
from logging.handlers import RotatingFileHandler
from signal import SIGKILL, SIGTERM

try:
    from configparser import ConfigParser, NoOptionError, NoSectionError
except ImportError:
    import ConfigParser
    from ConfigParser import NoOptionError, NoSectionError

try:
    from urllib.parse import quote_plus
except ImportError:
    from urllib import quote_plus

try:
    from urllib.request import urlopen, Request
    from urllib.error import URLError, HTTPError
    from urllib.parse import urlencode
except ImportError:
    from urllib2 import URLError, HTTPError, build_opener, urlopen, Request, HTTPHandler
    from urllib import urlencode

YELLOW = '\033[33m{}\033[0m'

DEFAULT_LOG_MSG = """
\033[33mIf you have questions about CPFS services,\033[0m
\033[33mDingTalk joins the technical support group, group number: \033[1;31;40m31045006299\033[0m,
\033[33mor DingTalk contacts expert support, DingTalk number: \033[1;31;40mifu-loafw7jyk\033[0m.
"""


def fatal_error(user_message, log_message=None, exit_code=1, exception=None):
    if log_message is None:
        log_message = user_message

    sys.stderr.write('%s\n%s' % (user_message, DEFAULT_LOG_MSG))
    logging.error(log_message)
    if exception and issubclass(exception, Exception):
        raise exception.__class__(user_message)
    sys.exit(exit_code)


def warning_info(user_message, log_message=None):
    if log_message is None:
        log_message = user_message

    sys.stdout.write('%s\n%s' % (user_message, DEFAULT_LOG_MSG))
    logging.warning(log_message)


DNS_QUERY_TIMEOUT_SEC = 10
HAPROXY_CONFIG_VALIDATION_TIMEOUT_SEC = 30
PROXY_CONNECT_TIMEOUT_SEC = 1
VERSION_QUERY_TIMEOUT_SEC = 30
COMMAND_REAP_TIMEOUT_SEC = 1


def configure_timeouts(config, config_section):
    """进程启动时加载全局超时；旧配置缺项时保留现有默认值。"""
    global DNS_QUERY_TIMEOUT_SEC
    global HAPROXY_CONFIG_VALIDATION_TIMEOUT_SEC
    global PROXY_CONNECT_TIMEOUT_SEC
    global VERSION_QUERY_TIMEOUT_SEC
    global COMMAND_REAP_TIMEOUT_SEC

    DNS_QUERY_TIMEOUT_SEC = config.getint(
        config_section, 'dns_query_timeout_sec', default=10, minvalue=1, maxvalue=300)
    HAPROXY_CONFIG_VALIDATION_TIMEOUT_SEC = config.getint(
        config_section, 'haproxy_config_validation_timeout_sec', default=30, minvalue=1, maxvalue=300)
    PROXY_CONNECT_TIMEOUT_SEC = config.getint(
        config_section, 'proxy_connect_timeout_sec', default=1, minvalue=1, maxvalue=60)
    VERSION_QUERY_TIMEOUT_SEC = config.getint(
        config_section, 'version_query_timeout_sec', default=30, minvalue=1, maxvalue=300)
    COMMAND_REAP_TIMEOUT_SEC = config.getint(
        config_section, 'command_reap_timeout_sec', default=1, minvalue=1, maxvalue=10)


class CommandTimeoutError(RuntimeError):
    pass


def _communicate_with_timeout(proc, timeout, command):
    """Python 2/3 均限制调用方等待时间；超时时终止整个命令进程组。"""
    result = {}
    completed = threading.Event()

    def communicate():
        try:
            result['output'] = proc.communicate()
        except BaseException as e:
            result['error'] = e
        finally:
            completed.set()

    worker = threading.Thread(target=communicate)
    worker.daemon = True
    worker.start()
    completed.wait(timeout)
    if not completed.is_set():
        try:
            os.killpg(proc.pid, SIGKILL)
        except OSError as e:
            if e.errno != errno.ESRCH:
                logging.warning('Failed to kill timed out command group pid=%s: %s', proc.pid, e)

        # 给 communicate 一个回收窗口；D-state 等不可中断情况下也不能把调用方永久留在锁内。
        completed.wait(COMMAND_REAP_TIMEOUT_SEC)
        if not completed.is_set():
            logging.warning('Timed out command has not been reaped: pid=%s, command=%s', proc.pid, command)
        raise CommandTimeoutError('Command timed out after {}s: {}'.format(timeout, command))

    if 'error' in result:
        raise result['error']
    return result['output']


def run_command_with_timeout(command, timeout, shell=False, env=None,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE):
    # setsid 使 shell pipeline 的所有子进程都能按进程组一起终止。
    proc = subprocess.Popen(command, shell=shell, env=env, stdout=stdout, stderr=stderr,
                            preexec_fn=os.setsid)
    stdout_data, stderr_data = _communicate_with_timeout(proc, timeout, command)
    return proc.returncode, stdout_data, stderr_data


STATE_FILE_DIR = '/var/run/cpfs'
STATE_SIGN = 'sign'
ALINAS_LOCK = 'cpfs.lock'

LOCAL_DNS_PATTERN = re.compile('^(?P<mnt_id>[-0-9a-zA-Z]+).(?P<region>[-0-9a-zA-Z]+).cpfs.aliyuncs.com(.)?$')
Mount = namedtuple('Mount', ['server', 'mountpoint', 'type', 'options', 'freq', 'passno'])


def sign_state(state):
    import hashlib

    keys = sorted(state.keys())
    md5 = hashlib.md5()

    for key in keys:
        val = state[key]
        if type(val) is list:
            for x in val:
                md5.update(str(x).encode('utf-8'))
        else:
            md5.update(str(val).encode('utf-8'))

    return md5.hexdigest()


# strong guarantee
def rewrite_state_file(state, state_file_dir, state_file):
    with lock_alinas(state_file_dir) as _:
        tmp_state_file = os.path.join(state_file_dir, '~%s' % state_file)
        try:
            with open(tmp_state_file, 'w') as f:
                signed_state = dict(state)
                signed_state[STATE_SIGN] = sign_state(state)
                json.dump(signed_state, f)

            os.rename(tmp_state_file, os.path.join(state_file_dir, state_file))
        except Exception as e:
            try:
                os.unlink(tmp_state_file)
            except OSError:
                if e.errno == errno.ENOENT:
                    pass
            except:
                # others are ignored to avoid hide the root cause
                pass

            logging.error('rewrite state file failed, {}'.format(e))

            raise e


def get_random_index(weights):
    total_weight = sum(weights)
    random.seed(str(uuid.uuid1()))
    num = random.randint(0, total_weight - 1)
    for i, weight in enumerate(weights):
        num -= weight
        if num < 0:
            return i


def get_ips(ips, weights):
    main_index = get_random_index(weights)
    main_ip = ips.pop(main_index)
    weights.pop(main_index)
    if len(weights) == 0:
        return main_ip, main_ip
    backup_index = get_random_index(weights)
    backup_ip = ips[backup_index]
    return main_ip, backup_ip


RESOLVE_DNS_RETRY = 5
RESOLVE_DNS_CMD = 'dig -t TXT +short +tcp {0}'
RESOLVE_DNS_CMD_ALTERNATIVE = 'host -t TXT {0}|grep \'^{0}\''


def _resolve_cpfs_dns(dns):
    if not dns.endswith('.'):
        dns += '.'
    cmd = RESOLVE_DNS_CMD.format(dns)
    for i in range(RESOLVE_DNS_RETRY, 0, -1):
        try:
            returncode, out, _ = run_command_with_timeout(cmd, DNS_QUERY_TIMEOUT_SEC, shell=True)
            if returncode != 0:
                raise subprocess.CalledProcessError(returncode, cmd)
            out = out.decode('utf-8')
            weight_ips = [line.split('"')[1] for line in out.strip().split('\n')]
            if len(weight_ips) < 2:
                logging.warning('Only one server ip found: \n%s', out)
            ips = []
            weights = []
            for weight_ip in weight_ips:
                outs = weight_ip.split()
                if len(outs) != 2:
                    fatal_error('Failed to decode domain: {0}'.format(weight_ip))
                ips.append(outs[0])
                weights.append(int(outs[1]))
            return ips, weights

        except Exception as e:
            if i > 2:
                logging.warning('Failed to resolve domain by dig: {0}: {1}, downgrade to host'.format(dns, e))
                cmd = RESOLVE_DNS_CMD_ALTERNATIVE.format(dns)
            if i > 1:
                time.sleep(0.1)
            else:
                fatal_error('Failed to resolve domain: {0}: {1}'.format(dns, e))


def resolve_cpfs_dns(dns):
    ips, weights = _resolve_cpfs_dns(dns)
    return get_ips(ips, weights)


DEFAULT_RESOLVE_AVAILABLE_RETRY_TIMES = 3


def resolve_available_cpfs_dns(dns, mount_port, retry_times=DEFAULT_RESOLVE_AVAILABLE_RETRY_TIMES):
    ips, weights = _resolve_cpfs_dns(dns)
    for _ in range(retry_times):
        primary_ip, backup_ip = get_ips(list(ips), list(weights))
        if is_server_ready(primary_ip, mount_port) and is_server_ready(backup_ip, mount_port):
            return primary_ip, backup_ip

    available_ips = []
    available_weights = []
    for ip, weight in zip(ips, weights):
        if is_server_ready(ip, mount_port):
            available_ips.append(ip)
            available_weights.append(weight)

    if not available_ips:
        return None, None
    if len(available_ips) > 1:
        return get_ips(available_ips, available_weights)

    primary_ip = available_ips[0]
    remaining_ips = []
    remaining_weights = []
    for ip, weight in zip(ips, weights):
        if ip != primary_ip:
            remaining_ips.append(ip)
            remaining_weights.append(weight)
    if not remaining_ips:
        return primary_ip, primary_ip
    backup_index = get_random_index(remaining_weights)
    backup_ip = remaining_ips[backup_index]
    logging.warning('Only one reachable server found for %s on port %s: primary=%s, backup=%s is currently unreachable',
                    dns, mount_port, primary_ip, backup_ip)
    return primary_ip, backup_ip


def cpfs_dns_contains_ip(dns, ip):
    ips, _ = _resolve_cpfs_dns(dns)
    return ip in ips

def get_process_cmd(pid):
    """
    根据pid获取进程完整的启动命令及所有参数
    """
    cmdline_path = '/proc/{}/cmdline'.format(pid)
    
    if not os.path.exists(cmdline_path):
        logging.warning('error pid: {} does not exist in /proc/{}/cmdline or you do not have permission to access it.'.format(pid, pid))
        return None

    try:
        with open(cmdline_path, 'rb') as f:
            content = f.read()
            
            if not content:
                logging.warning('pid: {} is a kernel thread or a zombie process.'.format(pid))
                return None
            
            command_string = content.replace(b'\x00', b' ').decode('utf-8', errors='replace')
            
            return command_string.strip()
            
    except PermissionError as e:
        logging.error('error: permission denied, cannot read PID {} information. PermissionError info: {}'.format(pid, e))
        return None
    except Exception as e:
        logging.error('error: cannot read PID {} information. Exception info: {}'.format(pid, e))
        return None
    

def is_zombie_process(pid):
    """Linux 僵尸进程仍响应 kill(pid, 0)，但已经不能继续提供服务。"""
    try:
        with open('/proc/{}/stat'.format(pid)) as f:
            content = f.read()
        fields = content[content.rindex(')') + 2:].split()
        return bool(fields) and fields[0] == 'Z'
    except Exception:
        return False


def get_process_tgid(pid):
    """读 /proc/<pid>/status 的 Tgid；非主线程的 Tgid 是其所属进程 PID，读不到返回 None。"""
    try:
        with open('/proc/{}/status'.format(pid)) as f:
            for line in f.read().splitlines():
                if line.startswith('Tgid:'):
                    return int(line.split(':', 1)[1].strip())
    except Exception:
        pass
    return None


def is_pid_running(pid):
    """只把线程组组长视为存活进程，避免非主线程 tid 撞号造成假阳性。"""
    try:
        os.kill(pid, 0)
    except OSError:
        return False

    tgid = get_process_tgid(pid)
    if tgid is not None and tgid != pid:
        return False
    # Tgid 暂时读不出时保持原探活结果，不能把身份未知当成进程已经退出。
    return not is_zombie_process(pid)


def is_hp_running(pid, suffix):
    pid_running = is_pid_running(pid)
    if pid_running:
        process_cmd = get_process_cmd(pid)
        if process_cmd and process_cmd.startswith('haproxy') and process_cmd.endswith(suffix):
            return True
    return False


def kill_proxy(pid):
    # pid 非法（如损坏 state 里的 0）时 os.getpgid(0) 按 POSIX 返回调用进程自身的
    # 进程组，killpg 会把 SIGTERM 发给自己（watchdog 自杀）；且 is_pid_running(0)
    # 是 os.kill(0, 0) 恒成功，探活拦不住。非法 pid 属数据/调用方错误，
    # 响亮失败绝不对任何进程发信号
    if not pid or pid <= 0:
        raise ValueError('Refusing to signal invalid pid: %r' % (pid,))
    try:
        process_group = os.getpgid(pid)
        if process_group != pid:
            message = 'Refusing to signal pid=%d: expected its own process group, got group ID=%d' % (
                pid, process_group)
            logging.warning(message)
            raise RuntimeError(message)
        tgid = get_process_tgid(pid)
        if tgid is None:
            # 区分“读取期间进程已退出”和“进程仍在但身份不可读”。这里只复核存在性，
            # 绝不采用本次 getpgid 的返回值发信号；ESRCH 由下方既有分支按终止达成处理。
            os.getpgid(pid)
        if tgid != pid:
            message = 'Refusing to signal pid=%d: expected thread group leader, got Tgid=%r' % (pid, tgid)
            logging.warning(message)
            raise RuntimeError(message)
        # 代理均由 setsid 拉起，合法目标必须同时是线程组和进程组组长。getpgid(tid)
        # 会返回 tid 所属进程的组，不能拿这个组发信号；直接 killpg(pid) 还能在检查后
        # 编号变成非主线程 tid 时以 ESRCH 收口，而不是殃及它所属的其它进程组。
        logging.info('Terminating running proxy - PID: %d, group ID: %s', pid, process_group)
        os.killpg(pid, SIGTERM)
    except OSError as e:
        if e.errno == errno.ESRCH:
            # 进程/进程组在校验后、发信号前已自行退出，终止目标已达成，正常返回
            logging.info('Proxy pid=%d already exited before SIGTERM', pid)
            return
        # EPERM（权限/安全模块拦截）等终止未成功：不得静默吞掉，否则调用方
        # （如 watchdog clean_up_mount_state）会按“进程已死”继续清理删掉 state，
        # 把仍在运行的代理变成无引用孤儿；上抛走既有异常路径（记日志下一轮重试终止）
        logging.warning('Terminate proxy pid=%d failed: %s', pid, str(e))
        raise


def get_process_start_time(pid):
    """
    读 /proc/<pid>/stat 第 22 字段（starttime，自开机起的时钟 tick 数），读不到返回 None
    """
    try:
        with open('/proc/{}/stat'.format(pid)) as f:
            content = f.read()
        # comm 字段（第 2 个）可能含空格/括号，从最后一个 ')' 之后再切分
        fields = content[content.rindex(')') + 2:].split()
        # 切分后 fields[0] 是第 3 字段（state），starttime 是第 22 字段 -> fields[19]
        return int(fields[19])
    except Exception:
        return None


def get_process_start_epoch(pid):
    """
    返回进程启动时间（epoch 秒）；starttime、/proc/uptime 任一读不到返回 None
    """
    starttime = get_process_start_time(pid)
    if starttime is None:
        return None
    try:
        with open('/proc/uptime') as f:
            uptime_sec = float(f.read().split()[0])
        hz = os.sysconf('SC_CLK_TCK')
        boot_time = time.time() - uptime_sec
        return boot_time + starttime / float(hz)
    except Exception:
        return None


def inspect_proxy_identity(pid, cmd, latest_allowed_start_time, tolerance_sec=2):
    """
    判定 pid 当前对应的进程是否就是 cmd/latest_allowed_start_time 描述的目标进程
    （防 pod/容器小 pid 空间下的 pid 复用），只陈述身份匹配关系，推论由调用方自己转：
      'match'    -> 确认是目标进程：cmdline 逐字相等、启动时间不晚于
                    latest_allowed_start_time + tolerance_sec 容差、pid 是自身进程组组长
                    （preexec_fn=os.setsid 拉起的特点）；
      'mismatch' -> 确认不是目标进程：pid 不存在、cmdline 可读但不等、启动时间可读但晚于上界
                    （复用 pid 的新进程必然更年轻，时间序不可倒流）、不是进程组组长、
                    或 pid/cmd 记录缺失（无可匹配的身份）；
      'unknown'  -> 进程活着但 /proc 信息读不出（cmdline/启动时间/getpgid 读失败），
                    身份无法核实，调用方应保守处置（不杀、不删唯一引用）。
    tolerance_sec：启动时间上界校验的容差（state 落盘与进程拉起之间的间隔 + 时钟抖动），
                   由配置项 proxy_start_time_tolerance_sec 透传，默认 2s。
    """
    if not pid or not cmd:
        return 'mismatch'
    if not is_pid_running(pid):
        return 'mismatch'
    process_cmd = get_process_cmd(pid)
    if not process_cmd:
        return 'unknown'
    if process_cmd != ' '.join(cmd):
        # 部分 haproxy 版本会改写进程标题，逐字相等口径可能永不成立（is_hp_running 用的是
        # 前后缀匹配，两处口径不同），杀进程与采纳会静默失效；留一条 WARNING 记录两侧
        # cmdline，日志上可区分 pid 复用（actual 是完全不同的进程）与口径漂移（actual 仍是
        # haproxy），必要时再适配匹配规则
        logging.warning('Proxy identity cmdline mismatch: pid=%s, expected [%s], actual [%s]',
                        pid, ' '.join(cmd), process_cmd)
        return 'mismatch'
    proc_start_time = get_process_start_epoch(pid)
    if proc_start_time is None:
        return 'unknown'
    if proc_start_time > latest_allowed_start_time + tolerance_sec:
        return 'mismatch'
    try:
        if os.getpgid(pid) != pid:
            return 'mismatch'
    except OSError:
        return 'unknown'
    return 'match'


def is_stale_proxy_alive(pid, cmd, latest_allowed_start_time, tolerance_sec=2):
    """
    杀进程前的二值校验：仅当 inspect_proxy_identity 确认身份匹配（'match'）才返回 True；
    'mismatch'（不是目标进程）与 'unknown'（身份核实不了）一律 False（宁可漏杀不可误杀）。
    latest_allowed_start_time：进程启动时间的上界（epoch 秒），调用方传 state 文件 mtime，
                    即要求进程在该 state 落盘之前就已启动。
    """
    return inspect_proxy_identity(pid, cmd, latest_allowed_start_time, tolerance_sec) == 'match'


def kill_proxy_gracefully(pid, wait_sec=10, cmd=None, latest_allowed_start_time=None, tolerance_sec=2):
    """
    SIGTERM 进程组并确认死亡，超时升级 SIGKILL。
    升级前复核 pid 仍是原进程：等待窗口内 pid 可能被复用（is_pid_running 只探存活不探身份），
    传入 cmd/latest_allowed_start_time 时按 is_stale_proxy_alive 同规则复核
    （进程启动时间不得晚于 latest_allowed_start_time + 2s 容差），
    未传时比对入口启动时间快照；
    复核不通过只记日志返回；通过则直接 killpg(pid) 发 SIGKILL（复核已确认 pgid == pid，
    不再经 getpgid 重新解析当前进程组，避免复核与发信号之间的窗口内 pid 被复用时
    殃及复用者所在组），绝不把 SIGKILL 打到无关进程组（宁可漏杀不可误杀）。
    """
    # 公开 API 入口自行防御非法 pid（pid=0 时 getpgid/killpg 会打到调用进程自身
    # 进程组），不依赖调用方先行校验；与 kill_proxy 入口同一口径
    if not pid or pid <= 0:
        raise ValueError('Refusing to signal invalid pid: %r' % (pid,))
    entry_start_time = get_process_start_time(pid)
    kill_proxy(pid)
    deadline = time.time() + wait_sec
    while time.time() < deadline:
        if not is_pid_running(pid):
            logging.info('Proxy pid=%d terminated by SIGTERM', pid)
            return
        time.sleep(0.2)
    if cmd is not None and latest_allowed_start_time is not None:
        if not is_stale_proxy_alive(pid, cmd, latest_allowed_start_time, tolerance_sec):
            logging.warning('Pid=%d failed identity re-check after SIGTERM wait (pid likely reused), '
                            'skipping SIGKILL', pid)
            return
    elif entry_start_time is None or get_process_start_time(pid) != entry_start_time:
        logging.warning('Pid=%d start time changed or unreadable during SIGTERM wait (pid likely reused), '
                        'skipping SIGKILL', pid)
        return
    try:
        logging.warning('Proxy pid=%d not terminated in %ds, sending SIGKILL', pid, wait_sec)
        # 不经 getpgid 解析而直接杀 pgid == pid 的组：若复核后、发信号前原进程恰好退出
        # 且 pid 被复用，getpgid 会返回复用者的进程组、把非组长的复用者整组殃及；
        # 直接 killpg(pid) 下原组仍在则行为等价（复核已确认 pgid == pid，setsid 拉起的
        # haproxy 恒满足），原组已灭而复用者非组长则 ESRCH 无殃及。窗口内复用者恰为
        # 组长（pgid == pid）的形态两种方式都防不住，属 TOCTOU 固有边界，只能收敛有害面
        os.killpg(pid, SIGKILL)
    except OSError as e:
        if e.errno == errno.ESRCH:
            # 不存在 pgid == pid 的进程组：原进程（复核确认过 pgid == pid）必已死，
            # 终止目标已达成；含“原组已灭而复用者非组长”的无殃及形态
            return
        # SIGKILL 也杀不掉（EPERM 等）：与 kill_proxy 同一口径，留 WARNING 并上抛，
        # 不让调用方把“杀不掉”当“已死”处置（如删掉唯一引用的 state/tmp）
        logging.warning('SIGKILL proxy pid=%d failed: %s', pid, str(e))
        raise


def is_proxy_ready(ip, port, timeout=None):
    if timeout is None:
        timeout = PROXY_CONNECT_TIMEOUT_SEC
    sk = socket.socket()
    sk.settimeout(timeout)
    try:
        sk.connect((ip, port))
        return True
    except:
        return False
    finally:
        sk.close()


def is_server_ready(ip, port):
    sk = socket.socket()
    sk.settimeout(1)
    try:
        sk.connect((ip, port))
        return True
    except:
        return False
    finally:
        sk.close()


CPFS_PRIMARY = 'cpfs_primary'
CPFS_BACKUP = 'cpfs_backup'


def try_update_haproxy_config_line(line, server_type, old_server, new_server):
    """
    backend bk2049
       server cpfs_primary {remote}:2049 maxconn 2048 check port 2049 inter 2s fall 8 rise 30 on-marked-up shutdown-backup-sessions
       server cpfs_backup  {backup}:2049 maxconn 2048 check port 2049 inter 2s fall 8 rise 30 backup
    """
    params = line.strip().split()
    if len(params) < 3:
        return line
    if params[0] != 'server' or params[1] != server_type:
        return line
    # Parse current address as host:port and preserve the original port.
    parts = params[2].rsplit(':', 1)
    if len(parts) != 2:
        return line
    current_host, current_port = parts
    if current_host != old_server:
        logging.warning('Update haproxy configuration: old_%s in config %s not equal to %s, still switch', server_type, current_host, old_server)
    new_addr = '{}:{}'.format(new_server, current_port)
    line = line.replace(params[2], new_addr)
    return line


def get_haproxy_config_file_path(domain, state_file_dir=STATE_FILE_DIR):
    state = load_state_file(state_file_dir, domain)
    if 'config_file' in state:
        return state['config_file']
    else:
        return os.path.join(STATE_FILE_DIR, 'haproxy-config.%s' % domain)


def parse_haproxy_server_host(line, server_type):
    """Extract the host part from 'server cpfs_primary {host}:{port} ...'."""
    params = line.strip().split()
    if len(params) < 3 or params[0] != 'server' or params[1] != server_type:
        return None
    parts = params[2].rsplit(':', 1)
    if len(parts) != 2:
        return None
    return parts[0]


def get_haproxy_backends(haproxy_config_file):
    """读取持久化的 CPFS 后端地址，config 是这些地址的唯一来源。"""
    servers = {}
    with open(haproxy_config_file, 'r') as f:
        for line in f:
            for server_type in (CPFS_PRIMARY, CPFS_BACKUP):
                host = parse_haproxy_server_host(line, server_type)
                if host is not None:
                    servers[server_type] = host

    missing = [server_type for server_type in (CPFS_PRIMARY, CPFS_BACKUP) if server_type not in servers]
    if missing:
        raise ValueError('Missing haproxy servers {} in config: {}'.format(','.join(missing), haproxy_config_file))
    return servers[CPFS_PRIMARY], servers[CPFS_BACKUP]


def get_mount_port_from_haproxy_config(haproxy_config_file):
    """Read mount port from haproxy config file."""
    try:
        with open(haproxy_config_file, 'r') as f:
            for line in f:
                if 'cpfs_primary' in line:
                    params = line.strip().split()
                    if len(params) >= 3:
                        parts = params[2].rsplit(':', 1)
                        if len(parts) == 2 and parts[1].isdigit():
                            return int(parts[1])
        fatal_error('No cpfs_primary with valid port found in: {}'.format(haproxy_config_file))
    except IOError as e:
        fatal_error('Failed to read haproxy config {}: {}'.format(haproxy_config_file, e))


def atomic_write_file(file_path, data):
    """原子替换文件；清理临时文件失败不得掩盖原始写入异常。

    前置条件：调用方必须持有 file_path 对应的写锁，锁需覆盖临时文件写入至 rename 完成。
    CPFS haproxy config 对应 <dns>.lock。函数自身不加锁，固定临时文件名不保证多写者互斥。
    """
    tmp_file_path = os.path.join(os.path.dirname(file_path), '~' + os.path.basename(file_path))
    try:
        with open(tmp_file_path, 'w') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp_file_path, file_path)
    except BaseException:
        try:
            os.unlink(tmp_file_path)
        except OSError as e:
            if e.errno != errno.ENOENT:
                logging.warning('Remove temporary file %s failed: %s', tmp_file_path, str(e))
        raise


def validate_haproxy_config(haproxy_config_file):
    """仅校验 config 内容是否符合 haproxy 要求，不读取旧配置，也不做新旧配置对比。"""
    env = {'PATH': '/usr/sbin:/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin'}
    command = ['haproxy', '-c', '-f', haproxy_config_file]
    returncode, _, stderr = run_command_with_timeout(
        command, HAPROXY_CONFIG_VALIDATION_TIMEOUT_SEC, env=env)
    if returncode != 0:
        raise RuntimeError('Invalid haproxy config {}: {}'.format(
            haproxy_config_file, stderr.decode('utf-8', errors='replace').strip()))


def _update_haproxy_config_file(local_dns, old_primary_server, old_backup_server, new_primary_server, new_backup_server,
                                state_file_dir=STATE_FILE_DIR, validate=False):
    """前置条件：调用方持有 <dns>.lock，锁覆盖读取、候选文件写入、校验和 rename。"""
    config_data = ""
    haproxy_config_file = get_haproxy_config_file_path(local_dns, state_file_dir)
    with open(haproxy_config_file, 'r') as f:
        for line in f:
            line = try_update_haproxy_config_line(line, CPFS_PRIMARY, old_primary_server, new_primary_server)
            line = try_update_haproxy_config_line(line, CPFS_BACKUP, old_backup_server, new_backup_server)
            config_data += line

    candidate_file = os.path.join(os.path.dirname(haproxy_config_file),
                                  '~' + os.path.basename(haproxy_config_file) + '.candidate')
    try:
        with open(candidate_file, 'w') as f:
            f.write(config_data)
            f.flush()
            os.fsync(f.fileno())
        if validate:
            validate_haproxy_config(candidate_file)
        os.rename(candidate_file, haproxy_config_file)
    except BaseException:
        try:
            os.unlink(candidate_file)
        except OSError as e:
            if e.errno != errno.ENOENT:
                logging.warning('Remove candidate config %s failed: %s', candidate_file, str(e))
        raise

    logging.info('Update haproxy configuration to %s: local_dns=%s, old_primary_server=%s, old_backup_server=%s, '
                 'new_primary_server=%s, new_backup_server=%s',
                 haproxy_config_file, local_dns, old_primary_server, old_backup_server, new_primary_server, new_backup_server)


@contextmanager
def lock_alinas(state_file_dir=STATE_FILE_DIR):
    path = os.path.join(state_file_dir, ALINAS_LOCK)
    fd = os.open(path, os.O_CREAT | os.O_RDWR)

    try:
        logging.debug('try lock {}'.format(ALINAS_LOCK))
        fcntl.lockf(fd, fcntl.LOCK_EX)
        logging.debug('lock acquired {}'.format(ALINAS_LOCK))
        yield
    except:
        logging.info('occurs error during lock file, {}'.format(traceback.format_exc()))
        raise
    finally:
        os.close(fd)
        logging.debug('lock released: {}'.format(ALINAS_LOCK))


def makedirs_p(path):
    """
    os.makedirs 的 exist_ok 语义（python2 无 exist_ok 参数），目录已存在时不报错
    """
    try:
        os.makedirs(path)
    except OSError:
        if not os.path.isdir(path):
            raise


@contextmanager
def lock_file(state_file, state_file_dir=STATE_FILE_DIR):
    if not os.path.exists(state_file_dir):
        makedirs_p(state_file_dir)

    state_file = state_file + '.lock'
    path = os.path.join(state_file_dir, state_file)
    fd = os.open(path, os.O_CREAT | os.O_RDWR)

    try:
        logging.debug('try lock {}'.format(state_file))
        fcntl.lockf(fd, fcntl.LOCK_EX)
        logging.debug('lock acquired {}'.format(state_file))
        yield
    except:
        logging.info('occurs error during lock file, state_file:{}, {}'.format(state_file, traceback.format_exc()))
        raise
    finally:
        os.close(fd)
        logging.debug('lock released: {}'.format(state_file))


def start_proxy(child_procs, command):
    # launch the tunnel in a process group so if it has any child processes, they can be killed easily
    logging.info('Starting proxy: "%s"', ' '.join(command))

    # Popen 成功只代表进程已创建，不代表 ready。先保存所有者，禁止用单次探活假阴性丢弃它。
    tunnel = subprocess.Popen(command, preexec_fn=os.setsid)
    child_procs.append(tunnel)
    logging.info('Started proxy, pid: %d', tunnel.pid)
    return tunnel.pid


# strong guarantee
def start_and_record_proxy(child_procs, state, state_file_dir, state_file):
    """启动新代理并将新 PID 持久化到 state，不负责终止旧实例或等待 ready。

    前置条件：调用方已确认旧实例退出；本函数不防止重复启动。
    state 写入失败时尝试终止新实例，避免产生无引用进程。
    """
    new_tunnel_pid = start_proxy(child_procs, state['cmd'])
    state['pid'] = new_tunnel_pid

    try:
        logging.debug('Rewriting %s with new pid: %d', state_file, new_tunnel_pid)
        rewrite_state_file(state, state_file_dir, state_file)
    except BaseException:
        # state 未接管前不能遗留无引用进程；child_procs 始终保留该对象，终止未确认时不得假装已回收。
        kill_proxy_gracefully(new_tunnel_pid)
        if is_pid_running(new_tunnel_pid):
            logging.error('New proxy pid=%d is still alive after state update failure; keeping its process handle',
                          new_tunnel_pid)
        raise
    return new_tunnel_pid


def wait_for_proxy_ready(state_file, state, timeout=10):
    """只等待 state 已纳管的 PID；启动 exec 窗口内的探测假阴性可重试至 ready 截止时间。"""
    deadline = time.time() + timeout
    sleep_time = 0.001
    while time.time() < deadline:
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        if is_hp_running(state['pid'], state_file) and is_proxy_ready(
                state['local_ip'], state['proxy_port'],
                timeout=min(PROXY_CONNECT_TIMEOUT_SEC, remaining)):
            return
        time.sleep(sleep_time)
        sleep_time = min(sleep_time * 2, 0.1)

    if not is_hp_running(state['pid'], state_file):
        raise RuntimeError('Proxy pid={0} exited before becoming ready for {1}'.format(state['pid'], state_file))
    raise RuntimeError('Proxy pid={0} is alive but not ready for {1}; refusing to start a duplicate'.format(
        state['pid'], state_file))


def reload_proxy(child_procs, state, state_file_dir, state_file):
    """核实旧实例身份并确认其退出后，才允许启动新实例。"""
    old_pid = state['pid']
    state_mtime = os.path.getmtime(os.path.join(state_file_dir, state_file))
    verdict = inspect_proxy_identity(old_pid, state['cmd'], state_mtime)
    if verdict == 'match':
        kill_proxy_gracefully(
            old_pid, cmd=state['cmd'], latest_allowed_start_time=state_mtime)
        if is_pid_running(old_pid):
            raise RuntimeError('Previous proxy pid={0} is still alive; refusing to start a duplicate for {1}'.format(
                old_pid, state_file))
    elif verdict == 'unknown':
        raise RuntimeError(
            'Proxy identity for pid={0} is {1}; refusing to signal it or start a duplicate for {2}'.format(
                old_pid, verdict, state_file))
    else:
        # mismatch 已确认当前 PID 不是目标代理；即使它已被无关进程复用，也不能向其发信号，
        # 但应允许启动替代代理并改写 state，否则原代理死亡后 watchdog 永远无法自愈。
        logging.warning('Proxy identity for pid=%d is mismatch; starting replacement without signaling it for %s',
                        old_pid, state_file)
    start_and_record_proxy(child_procs, state, state_file_dir, state_file)
    wait_for_proxy_ready(state_file, state)


def update_haproxy_backends_and_restart(child_procs, local_dns, new_primary_server, new_backup_server,
                                        state_file_dir=STATE_FILE_DIR):
    """原子发布配置，再重启并核实加载该配置的进程已就绪。

    本事务供独立安装的 switch_server 与 watchdog 共用，不能依赖未安装为模块的 watchdog。
    """
    with lock_file(local_dns, state_file_dir) as _:
        state = load_state_file(state_file_dir, local_dns)
        if not state:
            raise RuntimeError('State file not found for {0}'.format(local_dns))
        haproxy_config_file = get_haproxy_config_file_path(local_dns, state_file_dir)
        old_primary_server, old_backup_server = get_haproxy_backends(haproxy_config_file)
        _update_haproxy_config_file(local_dns, old_primary_server, old_backup_server,
                                    new_primary_server, new_backup_server,
                                    state_file_dir=state_file_dir, validate=True)
        reload_proxy(child_procs, state, state_file_dir, local_dns)
        return state


@contextmanager
def try_lock_file(state_file, state_file_dir=STATE_FILE_DIR):
    """
    lock_file 的非阻塞版本：拿到锁 yield True，锁被其它进程持有 yield False（调用方应跳过而非等待）。
    供 watchdog 对账扫描使用：mount 事务全程持有 <dns>.lock，试锁失败即说明有在途挂载，不可动其 state。

    注意：lockf 是 POSIX 记录锁，按 (进程, inode) 归属，仅对其它进程互斥：
      - 同进程（含另一线程）已持有同名 lock_file 时，本函数不会失败而是直接成功转换锁，
        acquired 误报 True；
      - 且 finally 的 os.close(fd) 会释放本进程在该文件上的全部锁，把外层仍在使用的锁一并静默丢掉。
    因此禁止在已持有同名 lock_file/try_lock_file 的进程或线程中调用。当前唯一调用方
    （watchdog 主循环的对账扫描）与 check_alinas_mounts 串行执行，无并发冲突；
    后续复用到并发路径前必须先解决同进程重入问题。
    """
    if not os.path.exists(state_file_dir):
        makedirs_p(state_file_dir)

    state_file = state_file + '.lock'
    path = os.path.join(state_file_dir, state_file)
    fd = os.open(path, os.O_CREAT | os.O_RDWR)

    acquired = False
    try:
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
        except IOError as e:
            if e.errno not in (errno.EAGAIN, errno.EACCES):
                raise
        yield acquired
    finally:
        os.close(fd)
        logging.debug('try lock released: {}, acquired: {}'.format(state_file, acquired))


def is_integral(state):
    saved_sign = state.pop(STATE_SIGN, '')
    computed_sign = sign_state(state)
    return saved_sign == computed_sign


class StateFileManager(object):
    def __init__(self):
        self._lock = threading.Lock()
        self._corrupted_files = {}

    def load_state_file(self, state_file_dir, state_file):
        state_file_path = os.path.join(state_file_dir, state_file)
        try:
            with open(state_file_path) as f:
                try:
                    state = json.load(f)
                    if is_integral(state):
                        result = state
                    else:
                        logging.error('State file for %s is modified by others, ignored', state_file_path)
                        result = None
                except ValueError:
                    logging.error('Unable to parse json in %s', state_file_path)
                    result = None

            if result:
                self.notify_good(state_file_path)
            else:
                self.notify_bad(state_file_path)

            return result
        except IOError as e:
            if e.errno != errno.ENOENT:
                raise

            return None

    def notify_good(self, state_file_path):
        self._lock.acquire()
        try:
            if state_file_path in self._corrupted_files:
                del self._corrupted_files[state_file_path]
        finally:
            self._lock.release()

    def notify_bad(self, state_file_path):
        self._lock.acquire()
        try:
            self._corrupted_files[state_file_path] = self._corrupted_files.get(state_file_path, 0) + 1
            if self._corrupted_files[state_file_path] <= 10:
                return

            del self._corrupted_files[state_file_path]
        finally:
            self._lock.release()

        self._dump_state_file(state_file_path)
        self._safe_remove(state_file_path)

    def purge_corrupted(self, state_file_path):
        """
        显式删除确认已损坏的 state 文件（先 dump 内容留证）。
        notify_bad 的计数删除依赖常驻进程跨轮累积（阈值 >10 次），而 mount 侧每次
        load_state_file 都新建 manager，计数永远达不到阈值；fail-loud 前用本方法
        自行清理，重挂自愈不依赖 watchdog 存活。
        """
        self._dump_state_file(state_file_path)
        return self._safe_remove(state_file_path, reason='unreadable')

    def _dump_state_file(self, state_file_path):
        _1MB = 1024 * 1024
        try:
            size = os.path.getsize(state_file_path)
            if size >= _1MB:
                logging.warning('Dump state file failed, the file is too large: size=%s', size)
                return

            with open(state_file_path) as f:
                logging.warning('Dump state file: %s', f.read())
        except Exception as e:
            logging.warning('Dump state file %s failed, ignored: %s', state_file_path, str(e))

    def _safe_remove(self, state_file_path, reason='aged'):
        logging.warning('Remove %s corrupted state file %s', reason, state_file_path)
        try:
            os.unlink(state_file_path)
            return True
        except OSError as e:
            if e.errno == errno.ENOENT:
                return True
            logging.error('Remove %s corrupted state file %s failed: %s',
                          reason, state_file_path, str(e))
            return False


def load_state_file(state_file_dir, state_file):
    state_manager = StateFileManager()
    return state_manager.load_state_file(state_file_dir, state_file)


def purge_corrupted_state_file(state_file_path):
    state_manager = StateFileManager()
    return state_manager.purge_corrupted(state_file_path)


def get_local_dns(mount):
    return mount.server.split(':')[0]


def is_alinas_mount(mount):
    return mount.server.startswith('cpfs-') and 'cpfs.aliyuncs.com' in mount.server and 'nfs' in mount.type


def get_current_local_nfs_mounts(mount_file='/proc/mounts'):
    """
    Return a dict of the current NFS mounts for servers running on localhost, keyed by the mountpoint and port as it
    appears in cpfs watchdog state files.

    Eg.
    cpfs-6e1854899b-deo54.cpfs.aliyuncs.com:/ /mnt nfs vers=3,port=30000,mountaddr=127.0.1.255,mountport=30000,addr=127.0.1.255 0 0
    """
    mounts = []

    with open(mount_file) as f:
        for mount in f:
            m = Mount._make(mount.strip().split())
            if is_alinas_mount(m):
                mounts.append(m)

    mount_dict = {}
    for m in mounts:
        mount_dict[get_local_dns(m)] = m

    return mount_dict


# strong guarantee
def mark_as_unmounted(state, state_file_dir, state_file, current_time):
    logging.debug('Marking %s as unmounted at %d', state_file, current_time)
    state['unmount_time'] = current_time

    rewrite_state_file(state, state_file_dir, state_file)

    return state


class SafeConfig(object):
    def __init__(self, config, configfile, configfile_error):
        self._config = config
        self.configfile = configfile
        self.configfile_error = configfile_error

    def get(self, section, key, default):
        try:
            return self._config.get(section, key)
        except:
            return default

    def getint(self, section, key, default, minvalue, maxvalue):
        try:
            value = self._config.getint(section, key)
            if value < minvalue:
                return minvalue
            elif value > maxvalue:
                return maxvalue
            else:
                return value
        except:
            return default

    def getboolean(self, section, key, default):
        try:
            return self._config.getboolean(section, key)
        except:
            return default

def is_state_file_name(name):
    """
    正式 state 文件名过滤规则（与 get_state_files 同一规则）：文件名即 dns 名。
    供对账扫识别 '~<dns>' 事务临时 state：排除 '~~<dns>'（mark_as_unmounted 重写 '~<dns>' 时的二级 tmp）、
    '~haproxy-config.<dns>'（config 重写 tmp）等非事务 tmp 的 '~' 前缀文件。
    """
    return name.startswith('cpfs-') and name.endswith('cpfs.aliyuncs.com')


def get_state_files(state_file_dir):
    """
    Return a dict of the absolute path of state files in state_file_dir, keyed by the mountpoint and port portion of
    the filename.

    Map: dns -> state_file_name
    eg. cpfs-6e1854899b.cn-hangzhou.cpfs.aliyuncs.com  -> cpfs-6e1854899b.cn-hangzhou.cpfs.aliyuncs.com
    """
    state_files = {}

    try:
        if os.path.isdir(state_file_dir):
            for sf in os.listdir(state_file_dir):
                if not is_state_file_name(sf):
                    continue

                state_files[sf] = sf
    except OSError as e:
        if e.errno != errno.ENOENT:
            logging.error('List state files failed: msg=%s', str(e))

    return state_files

# If the file not exists, no side effects
def read_config(config_file):
    p = ConfigParser()
    files_loaded = p.read(config_file)
    if not files_loaded:
        msg = 'Config file {0} is not found, please be attention'.format(config_file)
        sys.stderr.write('{0}\n'.format(msg))
    return SafeConfig(p, config_file, configfile_error=not files_loaded)


def bootstrap_logging(config, log_dir, log_file, config_section):
    raw_level = config.get(config_section, 'logging_level', default='info')
    levels = {
        'debug': logging.DEBUG,
        'info': logging.INFO,
        'warning': logging.WARNING,
        'error': logging.ERROR,
        'critical': logging.CRITICAL
    }
    level = levels.get(raw_level.lower())
    level_error = False

    if not level:
        # delay logging error about malformed log level until after logging is configured
        level_error = True
        level = logging.INFO

    max_bytes = config.getint(config_section, 'logging_max_bytes',
                              default=1048576, minvalue=1048576, maxvalue=1048576 * 16)
    file_count = config.getint(config_section, 'logging_file_count', default=8, minvalue=1, maxvalue=16)

    handler = RotatingFileHandler(os.path.join(log_dir, log_file), maxBytes=max_bytes, backupCount=file_count)
    handler.setFormatter(logging.Formatter(fmt='%(asctime)s - %(levelname)s - %(lineno)d - %(message)s'))

    logger = logging.getLogger()
    logger.setLevel(level)
    logger.addHandler(handler)

    if level_error:
        logging.error('Malformed logging level "%s", setting logging level to %s', raw_level, level)
    if config.configfile_error:
        logging.error('Config file %s is not found, please check', config.configfile)


def assert_root():
    if os.geteuid() != 0:
        fatal_error('only root can run mount.cpfs-nfs')


def assert_py3():
    version_info = sys.version_info
    major = version_info[0]
    if major < 3:
        fatal_error('only python3 is supported!')


def check_env():
    assert_root()
    assert_py3()
