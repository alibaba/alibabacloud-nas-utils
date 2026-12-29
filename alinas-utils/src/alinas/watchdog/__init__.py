#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
#
# Copyright 2020-2021 Alibaba Group Holding Limited
# Copyright 2017-2018 amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

# ===== ARMS bootstrap: must run before all other imports so that =====
# ===== auto instrumentation can patch libraries at import time.  =====
# Shared impl in arms_bootstrap.py; only stdlib + that module may be imported here.
import sys

sys.path.insert(0, '/opt/aliyun/alinas')
try:
    from arms_bootstrap import bootstrap_arms as _bootstrap_arms
    _ARMS_BOOTSTRAP_MSG = _bootstrap_arms()
except BaseException as _arms_e:
    # Module missing/broken must never break watchdog startup; BaseException
    # also catches SystemExit/KeyboardInterrupt raised by agent code.
    _ARMS_BOOTSTRAP_MSG = ('warning', 'ARMS bootstrap unavailable: %s' % _arms_e)

import base64
import concurrent.futures
import errno
import fcntl
import hashlib
import hmac
import itertools
import heapq
import json
import logging
import logging.handlers
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import re
import threading
import time
import uuid
import shutil
import struct
from datetime import datetime
from collections import namedtuple
from logging.handlers import RotatingFileHandler
from logging import StreamHandler
from multiprocessing.pool import ThreadPool as Pool
from signal import SIGHUP, SIGTERM
from contextlib import contextmanager

try:
    import efc_process
    import process_probe
except ImportError:
    ALINAS_PYTHON_DIR = '/opt/aliyun/alinas'
    if ALINAS_PYTHON_DIR not in sys.path:
        sys.path.insert(0, ALINAS_PYTHON_DIR)
    import efc_process
    import process_probe

try:
    from configparser import ConfigParser, NoOptionError, NoSectionError
except ImportError:
    import ConfigParser
    from ConfigParser import NoOptionError, NoSectionError

try:
    from urllib.parse import quote_plus
except ImportError:
    from urllib import quote_plus
from datetime import datetime, timedelta

VERSION = 'unknown'
SERVICE = 'aliyun-alinas'
RPM_NAME = 'alinas-utils'

CONFIG_FILE = '/etc/aliyun/alinas/alinas-utils.conf'
WATCHDOG_CONFIG_SECTION = 'mount-watchdog'
NAS_AGENT_CONFIG_SECTION = 'nas-agent'
CLIENT_INFO_SECTION = "client-info"
CLIENT_SOURCE_STR_LEN_LIMIT = 100
DEFAULT_UNKNOWN_VALUE = "unknown"
# 50ms
DEFAULT_TIMEOUT = 0.05

OS_RELEASE_PATH = '/etc/os-release'
LOG_DIR = '/var/log/aliyun/alinas'
LOG_FILE = 'mount-watchdog.log'
NAS_AGENT_LOG_DIR = os.path.join(LOG_DIR, 'nas-agent')
NAS_AGENT_LOG_FILE = 'nas-agent.log'

# used in cgroup memory size calculation, get size via gdb, not accurate but enough
UNAS_SHM_PAGE_CAPACITY_FLAG = 'unas_LocalDataCacheMemory'
UNAS_SHM_PAGE_CAPACITY_DEFAULT = 12000
UNAS_SHM_PAGE_SIZE = 4160

UNAS_SHM_JOURNAL_CAPACITY_FLAG = 'unas_ShmJournalCapacity'
UNAS_SHM_JOURNAL_CAPACITY_DEFAULT = 262144
UNAS_SHM_JOURNAL_SIZE = 1472

UNAS_SHM_VOLUME_CAPACITY_FLAG = 'unas_ShmVolumeCapacity'
UNAS_SHM_VOLUME_CAPACITY_DEFAULT = 1
UNAS_SHM_VOLUME_SIZE = 73728

UNAS_SHM_FILE_CAPACITY_FLAG = 'unas_ShmFileCapacity'
UNAS_SHM_FILE_CAPACITY_DEFAULT = 0 # 0 for sys-file-max
UNAS_SHM_FILE_SIZE = 64

UNAS_SHM_DADI_CAPACITY_FLAG = 'tier_DadiMemCacheCapacityMB'
UNAS_SHM_DADI_CAPACITY_DEFAULT = 0

CMDUTIL_BIN_NAME = 'aliyun-alinas-efc-cmd'
CMDUTIL_BIN_PATH = '/usr/bin/%s' % CMDUTIL_BIN_NAME
CMDUTIL_LOG_CONF_PATH = '/etc/aliyun/alinas/log_conf.efc-cmd.json'

OLD_CGROUP_DIR_EFC = '/sys/fs/cgroup/memory/efc'
OLD_CGROUP_DIR_EAC = '/sys/fs/cgroup/memory/eac'
SLICE_BASE_NAME = 'system-efc.slice'
CGROUP_DIR = '/sys/fs/cgroup/memory/system.slice/system-efc.slice'
CGROUP_LIMIT_FILE = 'memory.limit_in_bytes'
CGROUP_PROCS_FILE = 'cgroup.procs'
CGROUP_SWAP_CONTROL_FILE = 'memory.swappiness'
CGROUP_OOM_CONTROL_FILE = 'memory.oom_control'
CGROUP_MEM_STAT_FILE = 'memory.stat'
CGROUP_BASE_MEMORY_LIMIT_SIZE = 30 * 1024 * 1024 * 1024 # not contain share memory
URING_MEMORY_LIMIT_SIZE = 15 * 1024 * 1024 * 1024
CGROUP_MEMORY_LIMIT_RATIO = 1 # percent of total memory
PRECHECK_CONFIG_TIMEOUT = 15 # seconds

STATE_FILE_DIR = '/var/run/alinas'
EFC_WORKSPACE_DIR = '/var/run/efc'
OLD_EFC_WORKSPACE_DIR = '/var/run/eac'
STATE_SIGN = 'sign'
DNS_LOCK = 'dns.lock'
PRIVATE_KEY_FILE = '/etc/aliyun/alinas/privateKey.pem'
DATE_ONLY_FORMAT = '%Y%m%d'
SIGV4_DATETIME_FORMAT = '%Y%m%dT%H%M%SZ'
CERT_DATETIME_FORMAT = '%y%m%d%H%M%SZ'
DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN = 15
DEDFAULT_RAM_CONFIG_FILE = '/etc/aliyun/alinas/.credentials'
RAM_CONFIG_SECTION = 'NASCredentials'
CA_CONFIG_BODY = """dir = %s
RANDFILE = $dir/database/.rand

[ ca ]
default_ca = local_ca

[ local_ca ]
database = $dir/database/index.txt
serial = $dir/database/serial
private_key = %s
cert = $dir/certificate.pem
new_certs_dir = $dir/certs
default_md = sha256
preserve = no
policy = efsPolicy
x509_extensions = v3_ca

[ efsPolicy ]
CN = supplied

[ req ]
prompt = no
distinguished_name = req_distinguished_name

[ req_distinguished_name ]
CN = %s

%s

%s

%s
"""
# SigV4 Auth
ALGORITHM = 'ALIYUN4-HMAC-SHA256'
ALIYUN4_REQUEST = 'aliyun4_request'

HTTP_REQUEST_METHOD = 'GET'
CANONICAL_URI = '/'
CANONICAL_HEADERS_DICT = {"host": "%s"}
CANONICAL_HEADERS = '\n'.join(['%s:%s' % (k, v) for k, v in sorted(CANONICAL_HEADERS_DICT.items())])
SIGNED_HEADERS = ';'.join(CANONICAL_HEADERS_DICT.keys())
REQUEST_PAYLOAD = ''

NOT_BEFORE_MINS = 15
NOT_AFTER_HOURS = 3
DATE_ONLY_FORMAT = "%Y%m%d"
SIGV4_DATETIME_FORMAT = "%Y%m%dT%H%M%SZ"
CERT_DATETIME_FORMAT = "%y%m%d%H%M%SZ"

# ID token-only mode: sentinel accessKeyId + placeholder signature
TOKEN_ONLY_AK_SENTINEL = 'ALINAS_ID_TOKEN'
TOKEN_ONLY_SIGNATURE_HEX = 'f' * 64

# unas configuration
SESSMGR_LOCK = 'sessmgr.lock'
SESSMGR_LOG_CONF_TEMPLATE_PATH = '/etc/aliyun/alinas/log_conf.efc.sessmgr.json'
SESSMGR_REQUIRED = 'sessmgr_required'

SESSMGR_BIN_NAME = 'aliyun-alinas-efc-sessmgrd'
OLD_SESSMGR_BIN_NAME = 'aliyun-alinas-eac-sessmgrd'
SESSMGR_BIN_PATH = '/usr/bin/%s' % SESSMGR_BIN_NAME
OLD_SESSMGR_BIN_PATH = '/usr/bin/%s' % OLD_SESSMGR_BIN_NAME
VFUSE_UTIL_BIN_NAME = 'aliyun-alinas-efc-vsutils'
VFUSE_UTIL_BIN_PATH = '/usr/bin/%s' % VFUSE_UTIL_BIN_NAME
NONFUSE_MOUNT_PATH = '/var/run/alinas/nonfuse_mounts'
NONFUSE_MOUNT_LOCK = 'nonfuse_mounts.lock'
UNAS_LOG_DIR = '/var/log/aliyun/alinas'
UNAS_LOG_FILE_GC_IN_SEC = 2 * 24 * 3600 # default 2 days
TOTAL_UNMOUNTED_LOG_MAX_SIZE = 1 * 1024 * 1024 * 1024  # 1 GB
MONITOR_FILE_GC_IN_SEC = 3600 # default 1 hour
EAC_SOCKET_SUFFIX = 'eac.sock'
EFC_SOCKET_SUFFIX = 'efc.sock'

UNAS_LOCK_STATEFILE_TIMEOUT = 20
UNAS_MOUNT_FAIL_MAX_CHECK_TIME = 60
UNAS_UMOUNT_FAIL_TIMEOUT = 180
UNAS_UMOUNT_KILL_PROCESS_MIN_ALIVE = 60
UNAS_ZOMBIE_PROCESS_TIMEOUT = 60
UNAS_RESTART_TIMEOUT = 180
UNAS_RESTART_RETRY_INTERVAL = 5
# Logging only: do not change the retry interval or process-state decisions.
UNAS_RESTART_UNCONFIRMED_ERROR_THRESHOLD = 3
BIND_ROOT_PREFIX = 'bindroot-'
BIND_ROOT_DIR = STATE_FILE_DIR + '/bindroot'

NORMAL_UMOUNT = 0
FORCE_UMOUNT = 1
UNAS_UMOUNT_MSG_NUM = 213
BIND_TAG = 'bindtag'
MOUNTPOINTS_ENV = 'MOUNT_POINTS'
UNAS_PRECHECK_FS_FLAGS = ['unas_Accesspoint', 'unas_AKFile', 'unas_STSFile', 'unas_SignRegion']

# nas-agent configuration
LAST_MOUNTPOINT_FILE_PATH = '/etc/aliyun/alinas/last-mountpoint'
NAS_AGENT_LOCAL_COMMANDS_PATH = '/etc/aliyun/alinas/nas-agent-commands-local.json'
NAS_AGENT_REMOTE_COMMANDS_DIR = '/etc/aliyun/alinas/nas-agent-commands-remote'
NAS_AGENT_REMOTE_REPO_PATTERN = 'https://aliyun-alinas-nas-agent-remote-commands-%s.oss-%s-internal.aliyuncs.com'
NAS_AGENT_REMOTE_COMMANDS_PATTERN = 'nas-agent-commands-%s.json'
NAS_AGENT_REGION_ENV = 'NAS_AGENT_REGION'
NAS_AGENT_SUPPORT_REGIONS = [
    "cn-qingdao", "cn-beijing", "cn-zhangjiakou", "cn-huhehaote", "cn-wulanchabu", "cn-hangzhou", "cn-shanghai", "cn-shenzhen", "cn-heyuan", "cn-guangzhou", "cn-chengdu", "cn-hongkong", "cn-zhongwei", "ap-southeast-1", "ap-southeast-3", "ap-southeast-5", "ap-southeast-6", "ap-southeast-7", "ap-northeast-1", "ap-northeast-2", "us-west-1", "us-east-1", "eu-central-1", "eu-west-1", "me-east-1", "na-south-1",
]

NAS_AGENT_BIN_DIR = '/usr/local/nas-agent'
NAS_AGENT_BIN_NAME = 'nas-agent'
NAS_AGENT_ID_GEN_BIN_NAME = 'identifier-generator'
NAS_AGENT_BIN_PATH = os.path.join(NAS_AGENT_BIN_DIR, NAS_AGENT_BIN_NAME)
NAS_AGENT_ID_GEN_BIN_PATH = os.path.join(NAS_AGENT_BIN_DIR, NAS_AGENT_ID_GEN_BIN_NAME)
NAS_AGENT_SYS_CONF_DIR = '/etc/nas-agent'
NAS_AGENT_CONF_PATH = os.path.join(NAS_AGENT_SYS_CONF_DIR, 'nas-agent-config.json')
NAS_AGENT_ID_FILE_PATH = os.path.join(NAS_AGENT_SYS_CONF_DIR, 'user_defined_id')
NAS_AGENT_USER_DIR = os.path.join(NAS_AGENT_SYS_CONF_DIR, 'users')
NAS_AGENT_CLIENT_TYPE_EFC = 'efc'
NAS_AGENT_CLIENT_TYPE_NFS = 'nfs'
NAS_AGENT_CLIENT_TYPE_NFS_V3 = 'nfs3'
NAS_AGENT_CLIENT_TYPE_NFS_V4 = 'nfs4'
NAS_AGENT_CLIENT_TYPE_ALL = 'all'

Mount = namedtuple('Mount', ['server', 'mountpoint', 'type', 'options', 'freq', 'passno'])
MountEntity = namedtuple('MountEntity', ['clienttype', 'pid', 'mountuuid', 'connid', 'fsid', 'nodeid', 'fstype', 'region', 'state', 'entries'])
UnasState = namedtuple('UnasState', ['mountuuid', 'mountpoint', 'mountpath', 'mountcmd', 'mountkey', BIND_TAG, SESSMGR_REQUIRED])

POD_UID_PATTERN = re.compile('^[0-9a-z]{8}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{12}$')
NAS_AGENT_MOUNTPOINT_PATTERNS = {
    'cpfs': re.compile(r'(?P<fsid>[0-9a-z]+-[0-9a-z]+)[-0-9a-z]+\.(?P<region>[-0-9a-z]+)\.cpfs\.(?:\w+\.)?com'),
    'extreme': re.compile(r'(?P<fsid>[0-9a-z]+)[-0-9a-z]+\.(?P<region>[-0-9a-z]+)\.extreme\.nas\.aliyuncs\.com'),
    'hybrid': re.compile(r'(?P<fsid>[0-9a-z]+)[-0-9a-z]+\.(?P<region>[-0-9a-z]+)\.nas\.aliyuncs\.com'),
    'tls': re.compile(r'alinas-(?P<fsid>[-0-9a-z]+(?:\.[-0-9a-z]+)?)-[-0-9a-z]+\.(?P<region>[-0-9a-z]+)\.tls\..*'),
    # do not support acceleration or no-region endpoint
    'oss': re.compile(r'(?P<fsid>[-0-9a-z]+)\.oss-(?P<region>[-0-9a-z]+?)(-internal)?\.aliyuncs\.com'),
    # oss accelerator endpoint, refer to https://help.aliyun.com/zh/oss/overview-77/#section-9t5-dsp-cze
    'oss-acc': re.compile(r'(?P<fsid>[-0-9a-z]+)\.(?P<region>[-0-9a-z]+?)-internal\.oss-data-acc\.aliyuncs\.com'),
}
NAS_AGENT_MOUNT_PATTERNS = [
    # tls: alinas-{fsid}-{suffix}.{region}.tls.{ip}-{uuid}:/path
    re.compile(r'^(?P<mountpoint>alinas-[-0-9a-z.]+\.tls\.[0-9.]+-(?P<mount_uuid>[0-9a-zA-Z]+)):(?P<path>[^ ]+)'),
    # other: [uuid:]mountpoint:/path
    re.compile(r'^((?P<mount_uuid>[-0-9a-zA-Z]+):)?(?P<mountpoint>[^:]*):(?P<path>[^ ]+)'),
]

NAS_AGENT_OPID_PATTERN = re.compile('<opid>')
NAS_AGENT_PID_PATTERN = re.compile('<pid>')
NAS_AGENT_UUID_PATTERN = re.compile('<uuid>')
NAS_AGENT_CONNID_PATTERN = re.compile('<connid>')
NAS_AGENT_PATH_PATTERN = re.compile('<path>')
NAS_AGENT_MOUNTPOINT_PATTERN = re.compile('<mountpoint>')

NAS_AGENT_LOGGER = None

PEXPORTER_BIN_NAME = 'aliyun-alinas-efc-pexporter'
PEXPORTER_BIN_PATH = '/usr/bin/%s' % PEXPORTER_BIN_NAME
PEXPORTER_LOG_CONF_TEMPLATE_PATH = '/etc/aliyun/alinas/log_conf.efc.pexporter.json'

MAIN_LOOP_TIME = 0
MAIN_LOOP_HANG_ABORT_THRES = 600  # seconds

PROCESS_STARTTIME = 'pid_starttime'
STUNNEL_RUNNING = 'RUNNING'
STUNNEL_DEAD = 'DEAD'
STUNNEL_UNKNOWN = 'UNKNOWN'
StunnelProbeResult = namedtuple(
    'StunnelProbeResult', ['state', 'identity', 'reason'])
STUNNEL_UNKNOWN_LOG_INTERVAL_SEC = 60
# Diagnostics only: never use these records to decide whether to act.
_stunnel_unknown_reports = {}

def fatal_error(user_message, log_message=None):
    if log_message is None:
        log_message = user_message

    sys.stderr.write('%s\n' % user_message)
    logging.error(log_message)
    sys.exit(1)

def binary_path_env():
    env = os.environ.copy()
    path = os.environ.get('PATH', '')
    path = path + ':/sbin:/usr/sbin:/usr/local/sbin:/bin:/usr/bin:/usr/local/bin'
    env['PATH'] = path
    return env

def exec_cmd_in_subprocess(cmd, **kwargs):
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, shell=True, executable='/bin/bash',
                            env=binary_path_env(), **kwargs)
    stdmsg, errmsg = proc.communicate()
    stdmsg = stdmsg.decode(encoding='utf8')
    errmsg = errmsg.decode(encoding='utf8')
    if proc.returncode != 0:
        logging.error('Fail to exec cmd:%s, err:%s', cmd, errmsg.strip())
    return proc.returncode, str(stdmsg), str(errmsg).strip()


def get_system_release_id():
    system_id = 'unknown'
    system_version_id = 'unknown'
    try:
        with open(OS_RELEASE_PATH) as f:
            for line in f:
                if line.startswith('ID=') :
                    system_id = line.split('=')[1].strip().strip('"')
                if line.startswith('VERSION_ID=') :
                    system_version_id = line.split('=')[1].strip().strip('"')
    except IOError:
        logging.debug('Unable to read %s', OS_RELEASE_PATH)

    return system_id, system_version_id

def get_version():
    global VERSION

    if VERSION == 'unknown':
        cmd = ''
        system_id, _ = get_system_release_id()
        if 'ubuntu' in system_id or 'debian' in system_id:
            cmd = "dpkg-query -W -f='${Version}' aliyun-alinas-utils"
        else:
            cmd = "rpm -q --qf '%{VERSION}-%{RELEASE}' aliyun-alinas-utils"
        errcode, stdmsg, errmsg = exec_cmd_in_subprocess(cmd)

        if errcode == 0 and stdmsg:
            VERSION = stdmsg

    return VERSION

def unas_state_file_name(mount_uuid):
    return "eac-" + mount_uuid

# EFC upgrade 或 failover 期间 socket 状态不同步导致的 curl 或 cli 失败，可以短时间内降级为 info 日志
# rc = 7: CURLE_COULDNT_CONNECT, rc = 251: EFC CLI -EIO
EFC_MONITOR_SOCK_RE = re.compile(r'/var/run/efc/[^\s\'"]+\.monitor\.sock')
EFC_MONITOR_TRANSIENT_RCS = (7, 251)
EFC_MONITOR_TRANSIENT_GRACE_SECONDS = 60
_efc_monitor_first_failure_ts = {}

def _is_efc_monitor_transient_failure(command, rc):
    if rc not in EFC_MONITOR_TRANSIENT_RCS:
        return False
    if not EFC_MONITOR_SOCK_RE.search(command):
        return False
    return ('curl ' in command) or ('aliyun-alinas-efc-cli' in command)

def _log_execute_failure(command, rc):
    # 命中 EFC monitor.sock 错误模式，宽限期内降为 info，超过宽限期需恢复为 ERROR
    if _is_efc_monitor_transient_failure(command, rc):
        m = EFC_MONITOR_SOCK_RE.search(command)
        sock = m.group(0)
        now = time.time()
        first_ts = _efc_monitor_first_failure_ts.setdefault(sock, now)
        elapsed = now - first_ts
        if elapsed <= EFC_MONITOR_TRANSIENT_GRACE_SECONDS:
            logging.info('Skip logging error due to possible efc restart, command "%s", rc %d', command, rc)
            return
    logging.error('Fail to execute %s, rc %d', command, rc)

def _clear_efc_monitor_failure(command):
    m = EFC_MONITOR_SOCK_RE.search(command)
    if m:
        _efc_monitor_first_failure_ts.pop(m.group(0), None)

def execute_with_timeout(command, timeout, ignore_error=False):
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=True, executable='/bin/bash', env=binary_path_env(), start_new_session=True)
    def kill_proc_group(process):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    timer = threading.Timer(timeout, kill_proc_group, [proc])
    try:
        timer.start()
        stdout, stderr = proc.communicate()
        exe_time = datetime.now()
        stdout, stderr = stdout.decode('utf-8'), stderr.decode('utf-8')
        if proc.returncode == 0:
            _clear_efc_monitor_failure(command)
        elif not ignore_error:
            _log_execute_failure(command, proc.returncode)
        return exe_time, proc.returncode, stdout, stderr
    except Exception as e:
        if not ignore_error:
            logging.error('Fail to execute "%s", error %s', command, str(e))
        return None, None, None, None
    finally:
        timer.cancel()

def to_bool(val):
    if not isinstance(val, str):
        return False
    return val.strip().lower() == "true"

def download_file(url, path, timeout):
    command = 'wget "%s" -O "%s"' % (url, path)
    _, rc, *_ = execute_with_timeout(command, timeout, ignore_error=True)
    if rc == 0:
        return True
    try:
        if os.path.exists(path):
            os.remove(path)
    except IOError as e:
        logging.warning('Fail to remove temp file %s, error: %s', path, str(e))
    return False


@contextmanager
def lock_dns(state_file_dir=STATE_FILE_DIR):
    path = os.path.join(state_file_dir, DNS_LOCK)
    fd = os.open(path, os.O_CREAT | os.O_RDWR)

    try:
        fcntl.lockf(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def bootstrap_logging(config, log_dir=LOG_DIR):
    log_type = config.get(WATCHDOG_CONFIG_SECTION, 'logging_type', default='file')
    raw_level = config.get(WATCHDOG_CONFIG_SECTION, 'logging_level', default='info')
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

    if log_type == 'file':
        max_bytes = config.getint(WATCHDOG_CONFIG_SECTION, 'logging_max_bytes',
                                default=1048576, minvalue=1048576, maxvalue=1048576*16)
        file_count = config.getint(WATCHDOG_CONFIG_SECTION, 'logging_file_count', default=8, minvalue=1, maxvalue=16)
        handler = RotatingFileHandler(os.path.join(log_dir, LOG_FILE), maxBytes=max_bytes, backupCount=file_count)
    else:
        handler = StreamHandler()
    handler.setFormatter(logging.Formatter(fmt='%(asctime)s - %(levelname)s - %(process)d - %(lineno)d - %(message)s'))

    logger = logging.getLogger()
    logger.setLevel(level)
    logger.addHandler(handler)

    if level_error:
        logging.error('Malformed logging level "%s", setting logging level to %s', raw_level, level)
    if config.configfile_error:
        logging.error('Config file %s is not found, please check', config.configfile)

    global NAS_AGENT_LOGGER
    NAS_AGENT_LOGGER = NasAgentLogger(config)

def check_mount(config):
    return config.getboolean(WATCHDOG_CONFIG_SECTION, 'check_mount', default=True)

def check_sessmgr(config, watchdog):
    # check config
    sessmgr_required = config.getboolean(WATCHDOG_CONFIG_SECTION, 'check_sessmgr', default=None)
    if sessmgr_required is not None:
        return sessmgr_required

    # check state file
    sessmgr_required = check_sessmgr_required(watchdog)
    return sessmgr_required

def check_nas_agent(config):
    return config.getboolean(WATCHDOG_CONFIG_SECTION, 'check_nas_agent', default=True)

def check_pexporter(config):
    return config.getboolean(WATCHDOG_CONFIG_SECTION, 'check_pexporter', default=False)

def discover_dadi(config):
    return config.getboolean(WATCHDOG_CONFIG_SECTION, 'discover_dadi', default=True)

def get_local_dns(mount):
    return mount.server.split(':')[0]

def is_alinas_mount(mount):
    return mount.server.startswith('alinas-') and 'nfs' in mount.type

def is_nas_fstype(fstype):
    return fstype == 'hybrid' or fstype == 'tls'

MOUNT_TYPE_ALL='eac_efc'
MOUNT_TYPE_EFC='aliyun-alinas-efc'
MOUNT_TYPE_EAC='aliyun-alinas-eac'
def is_unas_mount(mount, mount_type):
    if mount_type == MOUNT_TYPE_ALL:
        return MOUNT_TYPE_EFC in mount.type or MOUNT_TYPE_EAC in mount.type
    else:
        return mount_type in mount.type

def get_unas_mount_type(mount_uuid, mount_file='/proc/mounts'):
    mounts = []
    try:
        get_mounts_from_file(mount_file, mounts)
        get_current_unas_mounts_from_nonfuse(MOUNT_TYPE_ALL, mounts)
        get_current_unas_mounts_from_virtfuse(MOUNT_TYPE_ALL, mounts)

        for mount in mounts:
            if mount_uuid == mount.server.split(':')[0]:
                return mount.type
        return None

    except Exception as e:
        fatal_error('Fail to get current mounts for %s, exception msg:%s' % (mount_uuid, str(e)))


def get_current_nfs_mounts(mount_file='/proc/mounts'):
    mounts = []

    with open(mount_file) as f:
        for mount in f:
            m = Mount._make(mount.strip().split())
            if 'nfs' in m.type:
                mounts.append(m)
    return mounts

def get_current_local_nfs_mounts(mount_file='/proc/mounts'):
    """
    Return a dict of the current NFS mounts for servers running on localhost, keyed by the mountpoint and port as it
    appears in alinas watchdog state files.

    Eg.
    alinas-6e1854899b-deo54.127.0.1.1:/ /mnt nfs vers=3,port=6000,mountaddr=127.0.1.1,mountport=6000,addr=127.0.1.1 0 0
    """

    mounts = get_current_nfs_mounts()
    mount_dict = {}
    for m in mounts:
        if not is_alinas_mount(m):
            continue
        mount_dict[get_local_dns(m)] = m

    return mount_dict

def get_current_unas_mounts_from_nonfuse(mount_type, mounts):
    with lock_state_file(STATE_FILE_DIR, NONFUSE_MOUNT_LOCK, UNAS_LOCK_STATEFILE_TIMEOUT):
        if not os.path.exists(NONFUSE_MOUNT_PATH):
            return
        
        get_mounts_from_file(NONFUSE_MOUNT_PATH, mounts, mount_type)

def get_current_unas_mounts_from_virtfuse(mount_type, mounts):
    if not os.path.exists(VFUSE_UTIL_BIN_PATH):
        return
    cur_uuids = [ m.mountpoint.split(':')[0] for m in mounts ]
    cmd = '%s getmounts' % VFUSE_UTIL_BIN_PATH
    res_lines = os.popen(cmd).readlines()
    for line in res_lines:
        line_split = line.strip().split()
        if len(line_split) <= 1:
            # empty line or dev name
            continue
        uuid = line_split[0].split(':')[0]
        if uuid in cur_uuids:
            # duplicated mount info
            continue

        # get mount info from rund guest bind mount
        line_split.append(None)  # freq
        line_split.append(None)  # passno
        tmp_m = Mount._make(line_split)
        if not is_unas_mount(tmp_m, mount_type):
            continue

        try:
            # get real local mountpoint from statefile
            state_file_path = os.path.join(STATE_FILE_DIR, unas_state_file_name(uuid))
            with open(state_file_path, 'r') as f:
                state = json.load(f)
                if not is_integral(state):
                    raise Exception("state file modified by others")
                line_split[1] = state['mountpoint']
                m = Mount._make(line_split)
                mounts.append(m)
                cur_uuids.append(uuid)
        except Exception as e:
            logging.info("get real local mountpoint from statefile failed, uuid:%s, err:%s" % (uuid, str(e)))
            continue

def get_mounts_from_file(mount_file, mounts, mount_type=None):
    with open(mount_file) as f:
        for mount in f.readlines():
            m = Mount._make(mount.strip().split())
            if mount_type and not is_unas_mount(m, mount_type):
                continue
            mounts.append(m)

def get_current_unas_mounts(mount_type, mount_file='/proc/mounts'):
    mounts = []
    try:
        get_mounts_from_file(mount_file, mounts, mount_type)
        get_current_unas_mounts_from_nonfuse(mount_type, mounts)
        get_current_unas_mounts_from_virtfuse(mount_type, mounts)

        # should handle the "upper" mounts first
        # which is listed under the bottom of /proc/mounts
        mounts.reverse()

        logging.debug("get_current_unas_mounts %s" % mounts)
        return mounts

    except Exception as e:
        fatal_error('Fail to get all mounts, exception msg:%s' % str(e))

def get_dirs_with_prefix(dest, prefix):
    dirs = {}
    try:
        if os.path.isdir(dest):
            for sf in os.listdir(dest):
                if not sf.startswith(prefix):
                    continue
                if not os.path.isdir(os.path.join(dest, sf)):
                    continue
                dirs[sf] = sf
    except OSError as e:
        if e.errno != errno.ENOENT:
            logging.error('List dirs failed: msg=%s', str(e))
    return dirs

def get_files_with_prefix(state_file_dir, prefix='alinas'):
    """
    Fill up a dict of the absolute path of state files in state_file_dir, keyed by the mountpoint and port portion of
    the filename.

    Map: local_dns -> state_file_name
    eg. alinas-6e1854899b-123.127.0.1.1-ygb5puyV  -> alinas-6e1854899b-123.127.0.1.1-ygb5puyV
    """

    files = {}
    try:
        if os.path.isdir(state_file_dir):
            for sf in os.listdir(state_file_dir):
                if not sf.startswith(prefix):
                    continue
                if not os.path.isfile(os.path.join(state_file_dir, sf)):
                    continue

                files[sf] = sf
    except OSError as e:
        if e.errno != errno.ENOENT:
            logging.error('List state files failed: msg=%s', str(e))
    
    return files

@contextmanager
def lock_state_file(state_file_dir=STATE_FILE_DIR, lock_type=SESSMGR_LOCK, timeout=0):
    if not os.path.exists(state_file_dir):
       os.makedirs(state_file_dir, exist_ok=True)
    path = os.path.join(state_file_dir, lock_type)
    if timeout == 0:
        try:
            fd = os.open(path, os.O_CREAT | os.O_RDWR)
            fcntl.lockf(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)
    else:
        locked = False
        start = time.time()
        while not locked:
            passed = time.time() - start
            if passed > timeout:
                raise Exception("lock_state_file timeout, path:%s", path)
            try:
                fd = os.open(path, os.O_CREAT | os.O_RDWR)
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                yield
            except OSError as e:
                if e.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                time.sleep(0.3)
            finally:
                os.close(fd)

def is_pid_running(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _stunnel_exe_paths(state):
    command = state.get('cmd', [])
    if isinstance(command, str):
        command = command.split()
    if not command:
        return ()

    executable = command[0]
    if not os.path.basename(executable).startswith('stunnel'):
        return ()
    if os.path.isabs(executable):
        return (executable,)
    resolved = shutil.which(executable)
    return (resolved,) if resolved else ()


def probe_stunnel_process(state, proc_root='/proc'):
    try:
        pid = int(state.get('pid', 0))
        if pid <= 1:
            return StunnelProbeResult(STUNNEL_DEAD, None, 'invalid pid')
        identity = process_probe.read_process_identity(pid, proc_root)
        if identity.state == 'Z':
            return StunnelProbeResult(STUNNEL_DEAD, identity, 'zombie')

        expected_starttime = state.get(PROCESS_STARTTIME)
        if (expected_starttime is not None
                and int(expected_starttime) != identity.starttime):
            return StunnelProbeResult(
                STUNNEL_DEAD, identity, 'pid starttime changed')

        accepted = process_probe.expected_exe_paths(_stunnel_exe_paths(state))
        if accepted and identity.exe in accepted:
            return StunnelProbeResult(
                STUNNEL_RUNNING, identity, 'pid and executable match')

        # Package upgrades can replace a stunnel symlink while the old inode
        # keeps running. Older state files can also lack executable identity
        # fields. In both cases, the known PID is accepted only when its live
        # executable is still a stunnel binary; starttime pins it afterwards.
        if os.path.basename(identity.exe).startswith('stunnel'):
            return StunnelProbeResult(
                STUNNEL_RUNNING, identity, 'stunnel executable basename match')
        return StunnelProbeResult(
            STUNNEL_DEAD, identity, 'pid executable is not stunnel')
    except (IOError, OSError) as error:
        if error.errno in (errno.ENOENT, errno.ESRCH):
            return StunnelProbeResult(
                STUNNEL_DEAD, None, 'process no longer exists')
        return StunnelProbeResult(
            STUNNEL_UNKNOWN, None, 'procfs read failed: %s' % error)
    except (TypeError, ValueError) as error:
        return StunnelProbeResult(
            STUNNEL_UNKNOWN, None, 'invalid process identity: %s' % error)


def _report_stunnel_unknown(state_file_dir, state_file, state, reason):
    now = time.monotonic()
    key = (state_file_dir, state_file)
    identity = (state.get('pid'), state.get(PROCESS_STARTTIME))
    report = _stunnel_unknown_reports.get(key)
    if report is None or report['identity'] != identity:
        report = {'identity': identity, 'first_seen': now,
                  'last_log': None, 'count': 0}
        _stunnel_unknown_reports[key] = report
    report['seen_this_scan'] = True
    report['count'] += 1
    if (report['last_log'] is not None
            and now - report['last_log'] < STUNNEL_UNKNOWN_LOG_INTERVAL_SEC):
        return

    duration = now - report['first_seen']
    log = (logging.error if duration >= STUNNEL_UNKNOWN_LOG_INTERVAL_SEC
           else logging.warning)
    log('Defer proxy action because process state is UNKNOWN, '
        'state_file:%s pid:%s pid_starttime:%s duration_sec:%.1f '
        'count:%d reason:%s', os.path.join(state_file_dir, state_file),
        identity[0], identity[1], duration, report['count'], reason)
    report['last_log'] = now


def get_stunnel_process_identity(state, proc_root='/proc'):
    probe = probe_stunnel_process(state, proc_root)
    return probe.identity if probe.state == STUNNEL_RUNNING else None


def signal_stunnel_process_group_if_same(
        state, sig, expected_identity=None, proc_root='/proc'):
    """Signal verified stunnel and return its process group, or ``None``."""
    try:
        identity = get_stunnel_process_identity(state, proc_root)
        if identity is None:
            return None
        if (expected_identity is not None
                and not process_probe.same_process_identity(
                    expected_identity, identity)):
            return None

        process_group = os.getpgid(identity.pid)
        confirmed = get_stunnel_process_identity(state, proc_root)
        if not process_probe.same_process_identity(identity, confirmed):
            return None
        os.killpg(process_group, sig)
        return process_group
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ESRCH):
            return None
        raise


def refresh_and_pin_stunnel_identity(
        watchdog, state_file_dir, state_file, expected_identity):
    """Reload legacy state before pinning its current stunnel identity."""
    state = watchdog.load_state_file(state_file_dir, state_file)
    if not state:
        return None, None

    probe = probe_stunnel_process(state)
    if (probe.state != STUNNEL_RUNNING
            or not process_probe.same_process_identity(
                expected_identity, probe.identity)):
        logging.info(
            'Skip pinning stunnel identity because process or state changed, '
            'state_file:%s', state_file)
        return state, probe

    if PROCESS_STARTTIME not in state:
        # Online upgrades leave state files without starttime. Preserve the
        # freshly reloaded state so this compatibility write cannot overwrite
        # fields changed since the first watchdog snapshot.
        state[PROCESS_STARTTIME] = probe.identity.starttime
        rewrite_state_file(state, state_file_dir, state_file)
    return state, probe


def set_process_starttime(state, pid, proc_root='/proc'):
    try:
        identity = process_probe.read_process_identity(pid, proc_root)
        state[PROCESS_STARTTIME] = identity.starttime
    except (IOError, OSError, ValueError):
        state.pop(PROCESS_STARTTIME, None)

def start_proxy_preexec_fn():
    os.setsid()
    signal.signal(signal.SIGTERM, signal.SIG_DFL)


def start_proxy(child_procs, state_file, command):
    # launch the tunnel in a process group so if it has any child processes, they can be killed easily
    logging.info('Starting proxy: "%s"', ' '.join(command))

    # no need to specify env
    tunnel = subprocess.Popen(command, preexec_fn=start_proxy_preexec_fn)

    if not is_pid_running(tunnel.pid):
        raise RuntimeError('Failed to start proxy for {0}: command={1}'.format(state_file, command))

    logging.info('Started proxy, pid: %d', tunnel.pid)

    child_procs.append(tunnel)
    return tunnel.pid


def dns_entry_matches(line, host, ip):
    entry = line.strip().split()
    return tuple(entry) == (ip, host)

def write_hostfile(lines, hostfile='/etc/hosts', tmpdir='/tmp', atomic_move=True):
    fd, path = tempfile.mkstemp(dir=tmpdir, text=True)
    try:
        os.write(fd, ''.join(lines).encode('utf-8'))
        os.fchmod(fd, 0o644)
        if atomic_move:
            os.rename(path, hostfile)
        else:
            shutil.move(path, hostfile)
    except:
        os.unlink(path)
        raise
    finally:
        os.close(fd)

# strong guarantee
def clean_up_local_dns(host, ip, hostfile='/etc/hosts'):
    """
    Remove the (ip, host) pair in the host file atomically
    """
    if not host or not ip:
        return

    logging.info('Cleanup dns: %s -> %s', host, ip)

    try:
        with open(hostfile, mode='r') as f:
            lines = f.readlines()
            lines2 = list(filter(lambda l: not dns_entry_matches(l, host, ip), lines))
    except IOError as e:
        if e.errno == errno.ENOENT:
            return

        raise

    # any exceptions will cause the cleanup fail
    if len(lines) != len(lines2):
        try:
            write_hostfile(lines2, hostfile, tmpdir='/tmp')
        except OSError as e:
            try:
                logging.warning('atomic rename hosts from /tmp not work, %s', str(e))
                write_hostfile(lines2, hostfile, tmpdir=os.path.dirname(hostfile))
            except OSError as e1:
                logging.warning('atomic rename hosts from current dir not work, %s', str(e1))
                write_hostfile(lines2, hostfile, tmpdir='/tmp', atomic_move=False)

def kill_proxy(pid):
    process_group = os.getpgid(pid)
    logging.info('Terminating running proxy - PID: %d, group ID: %s', pid, process_group)
    os.killpg(process_group, SIGTERM)

def is_deprecated_mount_state_dir(mount_state_dir):
    # deprecated mount state dir ends with .{tls_port}+
    pattern = r'\.(\d{4,5})\+$'
    match = re.search(pattern, mount_state_dir)
    return match is not None

# strong guarantee
def clean_up_mount_state(state_file_dir, state_file, pid, is_running,
                         mount_state_dir=None, state=None,
                         process_identity=None, state_loader=None):
    if state_loader is not None:
        current_state = state_loader(state_file_dir, state_file)
        if not current_state or current_state != state:
            logging.info(
                'Cancel proxy cleanup because state changed, state_file:%s',
                state_file)
            return False
        state = current_state
        current_probe = probe_stunnel_process(state)
        if current_probe.state == STUNNEL_UNKNOWN:
            _report_stunnel_unknown(
                state_file_dir, state_file, state,
                'cleanup check: %s' % current_probe.reason)
            return False
        process_identity = current_probe.identity
        is_running = current_probe.state == STUNNEL_RUNNING

    if is_running:
        if state is not None:
            process_group = signal_stunnel_process_group_if_same(
                state, SIGTERM, process_identity)
            if process_group is not None:
                logging.info('Terminating running proxy - PID: %d, group ID: %s',
                             pid, process_group)
        else:
            # Compatibility for callers which do not have the signed state.
            kill_proxy(pid)

    if state is not None:
        final_probe = probe_stunnel_process(state)
        if final_probe.state == STUNNEL_UNKNOWN:
            _report_stunnel_unknown(
                state_file_dir, state_file, state,
                'cleanup recheck: %s' % final_probe.reason)
            return False
        still_running = final_probe.state == STUNNEL_RUNNING
    else:
        still_running = is_pid_running(pid)
    if still_running:
        logging.info('Proxy: %d is still running, will retry termination', pid)
        return False
    else:
        logging.info('Proxy: %d is no longer running, cleaning up state', pid)
        state_file_path = os.path.join(state_file_dir, state_file)
        if state is None:
            try:
                with open(state_file_path) as f:
                    state = json.load(f)
            except IOError as e:
                if e.errno == errno.ENOENT:
                    # someone removes the state file, we can do nothing better than ignoring it
                    return

                raise

        if state_loader is not None:
            current_state = state_loader(state_file_dir, state_file)
            if not current_state or current_state != state:
                logging.info(
                    'Cancel proxy cleanup because state changed after signal, '
                    'state_file:%s', state_file)
                return False

        for f in state.get('files', list()):
            logging.debug('Deleting %s', f)
            try:
                os.remove(f)
            except OSError as e:
                if e.errno != errno.ENOENT:
                    raise

        with lock_dns(state_file_dir):
            clean_up_local_dns(state.get('local_dns', None), state.get('local_ip', None))

        try:
            os.remove(state_file_path)
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise
        
        if mount_state_dir is not None and not is_deprecated_mount_state_dir(mount_state_dir):
            mount_state_dir_abs_path = os.path.join(state_file_dir, mount_state_dir)
            if os.path.isdir(mount_state_dir_abs_path):
                shutil.rmtree(mount_state_dir_abs_path)
            else:
                logging.debug(
                    "Attempt to remove mount state directory %s failed. Directory is not present.",
                    mount_state_dir_abs_path,
                )
        return True

# strong guarantee
def rewrite_state_file(state, state_file_dir, state_file):
    tmp_state_file = os.path.join(state_file_dir, '~%s' % state_file)
    try:
        with open(tmp_state_file, 'w') as f:
            signed_state = dict(state)
            signed_state[STATE_SIGN] = sign_state(state)
            json.dump(signed_state, f)

        os.rename(tmp_state_file, os.path.join(state_file_dir, state_file))
    except Exception as e:
        logging.error('Fail to rewrite state file, err msg:%s', str(e))
        try:
            os.unlink(tmp_state_file)
        except Exception as e1:
            logging.error('Fail to clear tmp state file in rewrite, err msg:%s', str(e1))

        raise


# strong guarantee
def mark_as_unmounted(state, state_file_dir, state_file, current_time):
    logging.debug('Marking %s as unmounted at %d', state_file, current_time)
    state['unmount_time'] = current_time

    rewrite_state_file(state, state_file_dir, state_file)

    return state


# strong guarantee
def restart_proxy(child_procs, state, state_file_dir, state_file):
    # A failed/transient first probe must not create a duplicate proxy.
    current_probe = probe_stunnel_process(state)
    if current_probe.state != STUNNEL_DEAD:
        if current_probe.state == STUNNEL_UNKNOWN:
            _report_stunnel_unknown(
                state_file_dir, state_file, state,
                'restart recheck: %s' % current_probe.reason)
        else:
            logging.info(
                'Cancel proxy restart because stunnel is not confirmed dead, '
                'state_file:%s state:%s reason:%s', state_file,
                current_probe.state, current_probe.reason)
        return False

    new_tunnel_pid = start_proxy(child_procs, state_file, state['cmd'])
    state['pid'] = new_tunnel_pid
    set_process_starttime(state, new_tunnel_pid)

    try:
        logging.debug('Rewriting %s with new pid: %d', state_file, new_tunnel_pid)
        rewrite_state_file(state, state_file_dir, state_file)
    except:
        try:
            kill_proxy(new_tunnel_pid)
        except:
            # kill failed, we can do nothing better than ignoring it
            fatal_error('Failed to cleanup unused pid {0}'.format(new_tunnel_pid))

        raise

    return True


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


def is_integral(state):
    saved_sign = state.pop(STATE_SIGN, '')
    computed_sign = sign_state(state)
    return saved_sign == computed_sign

def try_umount_unas(mount_uuid, mount_point, umount_flag, timeout=60):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    mount_type = get_unas_mount_type(mount_uuid)
    if mount_type is None:
        logging.error('get mount type by uuid %s failed' % (mount_uuid))
        return False
    elif MOUNT_TYPE_EAC in mount_type:
        conn = '%s/%s.%s' % (OLD_EFC_WORKSPACE_DIR, mount_uuid, EAC_SOCKET_SUFFIX)
    elif MOUNT_TYPE_EFC in mount_type:
        conn = '%s/%s.%s' % (EFC_WORKSPACE_DIR, mount_uuid, EFC_SOCKET_SUFFIX)
    else:
        logging.error('get mount type by uuid %s failed' % (mount_uuid))
        return False

    logging.info('Try to conn unas to umount, uuid:%s mount_point:%s conn:%s' % (mount_uuid, mount_point, conn))
    sock.connect(conn)
    send_bytes = struct.pack('ii', UNAS_UMOUNT_MSG_NUM, umount_flag)

    try:
        sock.send(send_bytes)
        rec = sock.recv(1024)
        if not rec:
            logging.error('Fail to umount %s, process is closed' % (mount_point))
            return False

        rec_data = bytes.decode(rec)

        err = 0
        for r in rec_data:
            if r == '\0':
                break
            err = err*10 + int(r)

        if err == 0:
            logging.info('Unas umount return ok, uuid:%s mount_point:%s conn:%s' % (mount_uuid, mount_point, conn))
            return True
        else:
            logging.error('Unas umount return error %d, uuid:%s mount_point:%s conn:%s' % (err, mount_uuid, mount_point, conn))
            return False

    except socket.timeout: # fail after timeout second of no activity
        logging.error('Unas umount timeout, uuid:%s mount_point:%s conn:%s' % (mount_uuid, mount_point, conn))
        return False
    except Exception as e:
        logging.error('Unas umount fail %s, uuid:%s mount_point:%s conn:%s' % (str(e), mount_uuid, mount_point, conn))
        return False
    finally:
        sock.close()

def compare_unas_mountpoint(mp1, mp2):
    if mp1 == mp2:
        return True
    if mp1.startswith(BIND_ROOT_DIR) or mp2.startswith(BIND_ROOT_DIR):
        if mp1.find('run') > 0 and mp2.find('run') > 0:
            return mp1[mp1.find('run'):] == mp2[mp2.find('run'):]
    return False

def sync_umount_unas(mount_point, umount_flag):
    proc_mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
    mounted = False
    mount_uuid = None
    for mount in proc_mounts:
        if compare_unas_mountpoint(mount.mountpoint, mount_point):
            mounted = True
            mount_uuid = mount.server.split(':')[0]
            break
    if not mounted:
        return True
    try:
        return try_umount_unas(mount_uuid, mount_point, umount_flag)
    except Exception as e:
        logging.error('Fail to umount %s, exception msg:%s' % (mount_point, str(e)))
        return False

def clean_bindroot(mount_uuid, mount_point, state):
    try:
        if not mount_point.startswith(BIND_ROOT_DIR):
            logging.error('Fail to clean unas bindroot, mountpoint error, uuid:%s mount_point:%s' % (mount_uuid, mount_point))
            return False
        if sync_umount_unas(mount_point, NORMAL_UMOUNT):
            # double-check bindroot mount not alive
            unas_proc_mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
            if is_unas_bindroot_mount_exist(mount_uuid, unas_proc_mounts):
                logging.error('Fail to clean unas bindroot, uuid exists in mounts still, uuid:%s mount_point:%s' % (mount_uuid, mount_point))
                return False
            if os.path.exists(mount_point):
                logging.warning('Cleanup unas bindroot, uuid:%s mount_point:%s' % (mount_uuid, mount_point))
                os.rmdir(mount_point)
            return True
        else:
            logging.error('Fail to clean unas bindroot, umount failed, uuid:%s mount_point:%s' % (mount_uuid, mount_point))
            return False
    except IOError as e:
        if e.errno != errno.ENOENT:
            raise
    except Exception as e:
        logging.error('Fail to clean unas bindroot uuid:%s mount_point:%s, exception msg:%s' % (mount_uuid, mount_point, str(e)))
        raise

def clean_up_unas_state(state_file_dir, state_file, state): 
    try:
        # clean state file
        state_file_path = os.path.join(state_file_dir, state_file)
        os.remove(state_file_path)
        # clean lock file
        uuid_lock_name = state['mountkey']
        lock_file_path = os.path.join(STATE_FILE_DIR, uuid_lock_name)
        os.remove(lock_file_path)
    except IOError as e:
        if e.errno != errno.ENOENT:
            raise

def parse_val_from_kvstr(kvstr, key, default_val):
    if key in kvstr:
        idx = kvstr.index(key)
        return default_val if idx == len(kvstr) - 1 else kvstr[idx + 1]

    return default_val

def get_unas_mem_limit(mount_options):
    server = parse_val_from_kvstr(mount_options, 'server', '').split(':')[0]
    if server.endswith('.cpfs.aliyuncs.com') or server.endswith('.cpfs.com') or '.oss-' in server:
        limit_size = sys.maxsize
    else:
        limit_size = CGROUP_BASE_MEMORY_LIMIT_SIZE
        limit_size += 256 * UNAS_SHM_PAGE_SIZE * int(parse_val_from_kvstr(mount_options, UNAS_SHM_PAGE_CAPACITY_FLAG, UNAS_SHM_PAGE_CAPACITY_DEFAULT))
        limit_size += UNAS_SHM_VOLUME_SIZE * int(parse_val_from_kvstr(mount_options, UNAS_SHM_VOLUME_CAPACITY_FLAG, UNAS_SHM_VOLUME_CAPACITY_DEFAULT))
        limit_size += UNAS_SHM_JOURNAL_SIZE * int(parse_val_from_kvstr(mount_options, UNAS_SHM_JOURNAL_CAPACITY_FLAG, UNAS_SHM_JOURNAL_CAPACITY_DEFAULT))
        limit_size += get_unas_file_open_max_size(mount_options)
        limit_size += int(parse_val_from_kvstr(mount_options, UNAS_SHM_DADI_CAPACITY_FLAG, UNAS_SHM_DADI_CAPACITY_DEFAULT)) << 20
    return limit_size


def get_unas_file_open_max_size(mount_options):
    file_max = int(parse_val_from_kvstr(mount_options, UNAS_SHM_FILE_CAPACITY_FLAG, UNAS_SHM_FILE_CAPACITY_DEFAULT))
    if file_max == 0:
        f = open('/proc/sys/fs/file-max')
        file_max = int(f.read().strip())
        f.close()
    return file_max * UNAS_SHM_FILE_SIZE

def add_cgroup_limit(mount_cmd, mount_uuid, cgroup_dir=CGROUP_DIR, efc_pid=None):
    try:
        res = os.popen("cat /proc/mounts | grep cgroup | grep memory | tr ',' ' ' | awk '{print $4}'").read().strip()
        if res == 'ro':
            logging.info("/sys/fs/cgroup/memory mounts as read-only filesystem, skip add %s into cgroup limit" % mount_uuid)
            return

        # Try to find scope cgroup path with pattern matching
        # Pattern: efc-daemon-{uuid}-*.scope
        dir_path = None
        try:
            if os.path.exists(cgroup_dir):
                matching_dirs = []
                for entry in os.listdir(cgroup_dir):
                    if entry.startswith(f'efc-daemon-{mount_uuid}-') and entry.endswith('.scope'):
                        full_path = os.path.join(cgroup_dir, entry)
                        if os.path.isdir(full_path):
                            matching_dirs.append(full_path)
                
                if matching_dirs:
                    # Use the most recent one (sorted by name, timestamp is in the name)
                    matching_dirs.sort()
                    dir_path = matching_dirs[-1]
                    logging.info("Found scope cgroup path: %s" % dir_path)
        except Exception as e:
            logging.warning("Failed to find scope cgroup path: %s" % str(e))
        
        # Fallback to OLD_CGROUP_DIR_EFC if scope path not found
        if not dir_path:
            logging.warning("Scope cgroup path not found for uuid %s, fallback to legacy path" % mount_uuid)
            if not os.path.exists(OLD_CGROUP_DIR_EFC):
                os.makedirs(OLD_CGROUP_DIR_EFC, exist_ok=True)
            dir_path = os.path.join(OLD_CGROUP_DIR_EFC, mount_uuid)
        
        if not os.path.exists(dir_path):
            os.makedirs(dir_path, exist_ok=True)

        procs_path = os.path.join(dir_path, CGROUP_PROCS_FILE)
        limit_path = os.path.join(dir_path, CGROUP_LIMIT_FILE)
        swap_ctrl_path = os.path.join(dir_path, CGROUP_SWAP_CONTROL_FILE)
        oom_ctrl_path = os.path.join(dir_path, CGROUP_OOM_CONTROL_FILE)


        mount_options = re.split(' -o | --|=| |,', mount_cmd)
        # set limit size
        size = get_unas_mem_limit(mount_options)
        with open(limit_path, 'w') as f:
            f.write(str(size))

        # disable swap out when oom
        with open(swap_ctrl_path, 'w') as f:
            f.write('0')

        # enable kill process when oom, set oom_kill_disable flag to 0 in this file
        with open(oom_ctrl_path, 'w') as f:
            f.write('0')

        if efc_pid is None:
            probe = efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)
            if probe.state == efc_process.EFC_RUNNING:
                efc_pid = probe.owner_pid

        if not efc_pid or efc_pid <= 1:
            logging.warning(
                'get EFC pid from lock owner failed, uuid %s, '
                'skip adding pid to cgroup procs' % mount_uuid)
            return

        with open(procs_path, 'a') as f:
            f.write(str(efc_pid))

    except Exception as e:
        logging.warning('add cgroup memory limit failed, uuid %s, %s, failure ignored' % (mount_uuid, str(e)))

def get_init_system_by_comm(comm_file='/proc/1/comm'):
    init_system = 'unknown'

    try:
        with open(comm_file) as f:
            init_system = f.read().strip()
    except IOError:
        logging.warning('Unable to read %s', comm_file)

    return init_system


def get_init_system(comm_file='/proc/1/comm'):
    if os.path.exists(comm_file):
        init_system = get_init_system_by_comm(comm_file)
    else:
        # for low version kernels
        init_system = 'init'

    logging.debug('Identified init system: %s', init_system)
    return init_system
        
def add_slice(mount_cmd, uuid):
    init_system = get_init_system()
    if init_system != 'systemd':
        return mount_cmd

    # If mount_cmd already starts with systemd-run, return directly, for upgrade
    if mount_cmd.startswith('systemd-run'):
        return mount_cmd
    
    # Use system-efc.slice directly with timestamped unit name
    timestamp = int(time.time())
    mount_cmd = f'systemd-run --unit=efc-daemon-{uuid}-{timestamp} --scope --slice={SLICE_BASE_NAME} {mount_cmd}'

    return mount_cmd

# Record the first time a specific UUID/PID/starttime/inode combination was
# observed as a zombie lock owner.
zombie_detection_times = {}
# Completion time of restart attempts not yet confirmed RUNNING. This is only
# a retry guard; each scan must still probe the current owner and mount state.
restart_attempt_times = {}
# Diagnostic context for pending attempts, never evidence of process liveness.
_restart_log_contexts = {}
restart_in_progress = set()
restart_guard = threading.Lock()


def _clear_unas_restart(mount_uuid):
    restart_attempt_times.pop(mount_uuid, None)
    return _restart_log_contexts.pop(mount_uuid, {})


def _clear_zombie_detection(mount_uuid, keep_key=None):
    for key in list(zombie_detection_times):
        if key[0] == mount_uuid and key != keep_key:
            del zombie_detection_times[key]


def try_remove_efc_lock_when_zombie(mount_uuid, probe=None, now=None):
    """Detach a persistently zombie-owned EFC lock after strict revalidation."""
    try:
        probe = probe or efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)
        if probe.state == efc_process.EFC_DEAD:
            _clear_zombie_detection(mount_uuid)
            return efc_process.DETACH_RELEASED
        if probe.state != efc_process.EFC_ZOMBIE_LOCKED:
            _clear_zombie_detection(mount_uuid)
            return efc_process.DETACH_ABORTED

        key = (
            mount_uuid,
            probe.owner_pid,
            probe.proc_starttime,
            probe.lock_dev,
            probe.lock_inode,
        )
        _clear_zombie_detection(mount_uuid, keep_key=key)
        current_time = time.monotonic() if now is None else now
        first_seen = zombie_detection_times.get(key)
        if first_seen is None:
            zombie_detection_times[key] = current_time
            logging.warning(
                'uuid:%s pid:%s zombie:True first zombie, inode:%s',
                mount_uuid, probe.owner_pid, probe.lock_inode)
            return efc_process.DETACH_WAIT

        zombie_duration = current_time - first_seen
        if zombie_duration < UNAS_ZOMBIE_PROCESS_TIMEOUT:
            logging.warning(
                'uuid:%s pid:%s zombie time: %.1fs, inode:%s',
                mount_uuid, probe.owner_pid, zombie_duration, probe.lock_inode)
            return efc_process.DETACH_WAIT

        logging.warning(
            'uuid:%s pid:%s zombie time: %.1fs try remove lock, inode:%s',
            mount_uuid, probe.owner_pid, zombie_duration, probe.lock_inode)
        result, current, detail = efc_process.detach_zombie_lock(
            mount_uuid, probe, EFC_WORKSPACE_DIR)
        if result in (efc_process.DETACH_DETACHED, efc_process.DETACH_RELEASED):
            _clear_zombie_detection(mount_uuid)
            logging.warning(
                'uuid:%s pid:%s zombie lock result:%s detail:%s',
                mount_uuid, probe.owner_pid, result, detail)
        else:
            logging.error(
                'uuid:%s zombie lock detach aborted, result:%s state:%s detail:%s',
                mount_uuid, result, current.state, detail)
        return result
    except Exception as error:
        logging.error('try_remove_efc_lock_when_zombie error:%s', error,
                      exc_info=True)
        return efc_process.DETACH_ERROR


def _run_restart_command(command, timeout=UNAS_RESTART_TIMEOUT,
                         temp_dir='/var/run'):
    """Run the mount command without PIPEs that descendants can keep open."""
    with tempfile.TemporaryFile(dir=temp_dir) as stdout_file, \
            tempfile.TemporaryFile(dir=temp_dir) as stderr_file:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=stdout_file,
            stderr=stderr_file,
            shell=True,
            executable='/bin/bash',
            env=binary_path_env(),
            start_new_session=True,
        )
        timed_out = False
        try:
            return_code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            return_code = -errno.ETIMEDOUT
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError as error:
                if error.errno != errno.ESRCH:
                    logging.warning('kill timed out restart group failed: %s', error)
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                logging.error('restart command remains uninterruptible, pid:%s', proc.pid)

        stdout_file.seek(0)
        stderr_file.seek(0)
        stdout = stdout_file.read(64 * 1024).decode('utf-8', errors='replace')
        stderr = stderr_file.read(64 * 1024).decode('utf-8', errors='replace')
        if timed_out:
            stderr = ('restart command timed out after %ss; %s' % (timeout, stderr)).strip()
        return return_code, stdout, stderr


def _complete_unas_restart(unas_state, probe, mount_cmd=None):
    """Finish either an immediately ready or a later-observed EFC restart."""
    log_context = _clear_unas_restart(unas_state.mountuuid)
    add_cgroup_limit(
        mount_cmd or unas_state.mountcmd, unas_state.mountuuid,
        efc_pid=probe.owner_pid)
    # Case, prefix and command field are consumed by existing log alarms.
    logging.info(
        'Remount %s at %s, uuid:%s Successfully, %s',
        unas_state.mountpath, unas_state.mountpoint,
        unas_state.mountuuid,
        log_context.get('command', mount_cmd or unas_state.mountcmd))


def restart_unas_process(unas_state, state_file_dir=STATE_FILE_DIR,
                         expected_probe=None, runner=None, now=None):
    """Attempt recovery without waiting; return whether RUNNING was confirmed."""
    logging.debug("try restart eac, (mount_uuid:%s, mount_point:%s)" % (unas_state.mountuuid, unas_state.mountpoint))

    mount_uuid = unas_state.mountuuid
    current_time = time.monotonic() if now is None else now
    with restart_guard:
        if mount_uuid in restart_in_progress:
            logging.info('Skip duplicate EFC restart, mount_uuid:%s', mount_uuid)
            return False
        last_attempt = restart_attempt_times.get(mount_uuid)
        if last_attempt is not None and current_time - last_attempt < UNAS_RESTART_RETRY_INTERVAL:
            logging.info('Skip EFC restart during retry interval, mount_uuid:%s', mount_uuid)
            return False
        restart_in_progress.add(mount_uuid)

    try:
        if expected_probe is not None and expected_probe.state not in (
                efc_process.EFC_DEAD, efc_process.EFC_ZOMBIE_LOCKED):
            logging.warning(
                'Reject EFC restart with unexpected prior state, '
                'mount_uuid:%s state:%s', mount_uuid, expected_probe.state)
            return False

        # The caller normally holds the per-UUID state lock, but the mount can
        # still disappear asynchronously after an older snapshot was taken.
        # Never recreate an EFC for a mount that is no longer present.
        current_mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
        state = unas_state._asdict()
        if not is_unas_process_mount_present(state, current_mounts):
            _clear_unas_restart(mount_uuid)
            logging.info(
                'Cancel EFC restart because mount is no longer present, '
                'mount_uuid:%s', mount_uuid)
            return False

        current_probe = efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)
        if current_probe.state != efc_process.EFC_DEAD:
            logging.info(
                'Cancel EFC restart after recheck, mount_uuid:%s state:%s reason:%s',
                mount_uuid, current_probe.state, current_probe.reason)
            return False

        mount_cmd_with_slice = add_slice(unas_state.mountcmd, mount_uuid)
        mount_point = unas_state.mountpoint
        command_runner = runner or _run_restart_command
        previous_log = (_restart_log_contexts.get(mount_uuid, {})
                        if mount_uuid in restart_attempt_times else {})
        unconfirmed_attempts = previous_log.get('unconfirmed_attempts', 0) + 1
        _restart_log_contexts[mount_uuid] = {
            'command': mount_cmd_with_slice,
            'unconfirmed_attempts': unconfirmed_attempts,
        }
        errcode, _, errmsg = command_runner(mount_cmd_with_slice, UNAS_RESTART_TIMEOUT)
        logging.info('EFC restart command completed, uuid:%s returncode=%d',
                     mount_uuid, errcode)
        # The daemon may not own its lock yet when the launcher returns.
        # Give this UUID the existing retry interval, without blocking all
        # other mounts. A later scan will confirm RUNNING and finish recovery.
        restart_attempt_times[mount_uuid] = (
            time.monotonic() if now is None else now)
        post_probe = efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)

        if post_probe.state == efc_process.EFC_RUNNING:
            _complete_unas_restart(unas_state, post_probe)
            return True
        else:
            # Keep legacy ERROR keywords/fields for existing log alarms. A
            # first rc=0 result can still be starting; only repeated attempts
            # without a confirmed RUNNING owner escalate that case to ERROR.
            if (errcode != 0 or unconfirmed_attempts >=
                    UNAS_RESTART_UNCONFIRMED_ERROR_THRESHOLD):
                logging.error(
                    'Failed to remount %s at %s, uuid:%s returncode=%d, stderr="%s", '
                    'restart not confirmed, post_state=%s reason:%s, '
                    'unconfirmed_attempts=%d, retry_interval=%ss',
                    unas_state.mountpath, mount_point, mount_uuid, errcode, errmsg,
                    post_probe.state, post_probe.reason, unconfirmed_attempts,
                    UNAS_RESTART_RETRY_INTERVAL)
            else:
                logging.info(
                    'EFC restart not yet confirmed, %s at %s, uuid:%s returncode=%d, '
                    'post_state=%s, retry_interval=%ss, stderr="%s"',
                    unas_state.mountpath, mount_point, mount_uuid, errcode,
                    post_probe.state, UNAS_RESTART_RETRY_INTERVAL, errmsg)
            return False

    except Exception as e:
        restart_attempt_times[mount_uuid] = (
            time.monotonic() if now is None else now)
        logging.error('restart eac process failed: msg=%s', str(e))
        logging.error('Failed to remount %s at %s, uuid:%s, exception msg:%s',
                      unas_state.mountpath, unas_state.mountpoint, mount_uuid, str(e))
        return False
    finally:
        with restart_guard:
            restart_in_progress.discard(mount_uuid)

# fallback value used when the page size can not be fetched from system
DEFAULT_PAGE_SIZE = 4096

def get_page_size():
    """Get memory page size from system, fallback to DEFAULT_PAGE_SIZE if unavailable."""
    try:
        page_size = os.sysconf('SC_PAGE_SIZE')
        if page_size and page_size > 0:
            return page_size
    except (ValueError, OSError, AttributeError):
        pass
    return DEFAULT_PAGE_SIZE

PAGE_SIZE = get_page_size()

# print some internal info of efc to help debug
def get_unas_internal_info(mountpoint):
    cli_cmd = '{} -m {} -r '.format('/usr/bin/aliyun-alinas-efc-cli', mountpoint)
    # shmem
    fh_shm = os.popen(cli_cmd + 'peek/shm/fh').read().strip()
    volume_shm = os.popen(cli_cmd + 'peek/shm/volume').read().strip()
    page_shm = os.popen(cli_cmd + 'peek/shm/page').read().strip()
    journal_shm = os.popen(cli_cmd + 'peek/shm/journal').read().strip()
    file_shm = os.popen(cli_cmd + 'peek/shm/file').read().strip()
    eos_shm = os.popen(cli_cmd + 'peek/shm/eos').read().strip()

    # inode
    inode = os.popen(cli_cmd + 'peek/inode').read().strip()

    # page cache
    pagecache = os.popen(cli_cmd + 'peek/pagecache').read().strip()

    # journal
    journal = os.popen(cli_cmd + 'peek/journal').read().strip()

    # tcmalloc
    tcmalloc = os.popen(cli_cmd + 'peek/tcmalloc').read().strip()

    # readdir cache
    readdircache = os.popen(cli_cmd + 'peek/readdircache').read().strip()

    # generate result string
    res = 'EFC internal debug infos: inode:{}, page cache:{}, journal:{}, readdir cache:{}, tcmalloc:{}, volume shm:{}, file shm:{}, fh shm:{}, page shm:{}, journal shm:{}, eos shm:{}'.format(inode, pagecache, journal, readdircache, tcmalloc, volume_shm, file_shm, fh_shm, page_shm, journal_shm, eos_shm)
    return res

def check_unas_process_mem(unas_state, probe=None):
    logging.debug("checking eac process mem_usage, (mount_uuid:%s, mount_point:%s)" % (unas_state.mountuuid, unas_state.mountpoint))
    try:
        mount_uuid = unas_state.mountuuid
        probe = probe or efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)
        if probe.state != efc_process.EFC_RUNNING:
            logging.debug("checking eac process mem_usage not exist, (mount_uuid:%s, mount_point:%s)" % (unas_state.mountuuid, unas_state.mountpoint))
            return
        with open("/proc/%s/statm" % probe.owner_pid, 'r') as f:
            stm = f.read().strip()
            resident = int(stm.split()[1]) * PAGE_SIZE
            share = int(stm.split()[2]) * PAGE_SIZE
            mount_cmd = unas_state.mountcmd
            mount_options = re.split(' -o | --|=| |,', mount_cmd)
            is_uring = parse_val_from_kvstr(mount_options, "efc_EnableIOUring", "false") == "true"
            is_hybrid_uring = parse_val_from_kvstr(mount_options, "efc_UseHybridIOUring", "true") == "true"
            memory_thres = CGROUP_BASE_MEMORY_LIMIT_SIZE + (URING_MEMORY_LIMIT_SIZE if is_uring and not is_hybrid_uring else 0)
            if resident - share > memory_thres:
                logging.error("checking eac process mem_usage oom, (mount_uuid:%s, mount_point:%s), statm:%s" % (unas_state.mountuuid, unas_state.mountpoint, stm))
                if read_config().getboolean(WATCHDOG_CONFIG_SECTION, 'oom_kill', default=True):
                    logging.error("kill eac process, (mount_uuid:%s, mount_point:%s, debuginfo:%s)" % (unas_state.mountuuid, unas_state.mountpoint, get_unas_internal_info(unas_state.mountpoint)))
                    kill_process_uuid(mount_uuid, 0, probe)
    except Exception as e:
        logging.error('check eac process mem_usage failed: msg=%s', str(e))

def create_sessmgr_log_file(global_log_dir=UNAS_LOG_DIR):
    '''
        sessmgr log/conf file path like this:
        eg.
            /var/log/aliyun/alinas/ (global_dir_path)
            |-- log_conf.sessmgr.json (log_conf_path)
            |-- sessmgrlog (log_dir_path)
                |-- sessmgr.LOG (log_path)     
    '''

    try:
        log_dir_path = os.path.join(global_log_dir, "sessmgrlog")
        if not os.path.exists(log_dir_path):
            os.makedirs(log_dir_path, exist_ok=True)

        log_conf_path = os.path.join(global_log_dir, "log_conf.sessmgr.json")
        if not os.path.exists(log_conf_path) and os.path.exists(SESSMGR_LOG_CONF_TEMPLATE_PATH):
            shutil.copy(SESSMGR_LOG_CONF_TEMPLATE_PATH, log_conf_path)

        return log_conf_path
    
    except IOError as e:
        logging.exception('Create sessmgr log file failed: msg=%s', str(e))
        if e.errno != errno.ENOENT and e.errno != errno.EEXIST:
            raise

sessmgr_restart_time = 0
SESSMGR_RESTART_ALARM_TIME = 600

def check_unas_sessmgr(state_file_dir = STATE_FILE_DIR):
    global sessmgr_restart_time
    try:
        with lock_state_file(state_file_dir, SESSMGR_LOCK, UNAS_LOCK_STATEFILE_TIMEOUT) as _:
            # sessmgr still alive
            if process_probe.find_processes_by_exe((SESSMGR_BIN_PATH,)):
                return
             
            sessmgr_conf_path = create_sessmgr_log_file() 
            sessmgr_log_path = " --apsara_log_conf_path=%s" % sessmgr_conf_path
            bootstrap_cmd = "nohup %s %s > %s/sessmgrd-efc.out 2>&1 &" % (SESSMGR_BIN_PATH, sessmgr_log_path, LOG_DIR)
            errcode, _, errmsg = exec_cmd_in_subprocess(bootstrap_cmd)

            if errcode == 0:
                logging.info('Successfully restart sessmgrd')
            else:
                message = 'Failed to init sessmgrd, stderr="%s"' % (errmsg)
                logging.error(message)

            now = time.time()
            if now < sessmgr_restart_time + SESSMGR_RESTART_ALARM_TIME:
                logging.error('ALARM:sessmgrd restart too frequently, last restart time:{0}'.format(time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(sessmgr_restart_time))))
            sessmgr_restart_time = now

    except IOError as e:
        logging.exception('Check eac sessmgr failed: msg=%s', str(e))
        if e.errno != errno.ENOENT and e.errno != errno.EEXIST:
            raise


def get_nas_agent_pids():
    try:
        return [identity.pid for identity in get_nas_agent_processes()]
    except Exception as e:
        logging.error('Failed to get nas agent pids, error: %s', str(e))
        return []


def get_nas_agent_processes():
    return process_probe.find_processes_by_exe((NAS_AGENT_BIN_PATH,))


def stop_nas_agent(processes=None):
    try:
        processes = processes if processes is not None else get_nas_agent_processes()
        for identity in processes:
            process_probe.signal_process_if_same(identity, signal.SIGKILL)
    except Exception as e:
        logging.error('Failed to stop nas agent, error: %s', str(e))


def check_nas_agent_state():
    try:
        # wait until nas agent config exists
        if not os.path.exists(NAS_AGENT_CONF_PATH):
            return
        processes = get_nas_agent_processes()
        if len(processes) < 2:
            NAS_AGENT_LOGGER.rollover()
            # Re-scan immediately before signalling. nas-agent can fork after
            # the health check, so killing only the old snapshot may leave a
            # child behind and create duplicate collectors on restart.
            stop_nas_agent()
            cmd = "%s --logtail_sys_conf_dir=%s --ilogtail_config=%s" % (
                NAS_AGENT_BIN_PATH, NAS_AGENT_SYS_CONF_DIR, NAS_AGENT_CONF_PATH)
            _, rc, _, stderr = execute_with_timeout(cmd, timeout=2)
            if rc == 0:
                logging.info('Successfully restart nas agent')
            else:
                logging.error('Failed to start nas agent, stderr: %s', str(stderr))
    except Exception as e:
        logging.error('Failed to start nas agent, error: %s', str(e))

def create_pexporter_log_file(global_log_dir=UNAS_LOG_DIR):
    try:
        log_dir_path = os.path.join(global_log_dir, "exporter")
        if not os.path.exists(log_dir_path):
            os.makedirs(log_dir_path, exist_ok=True)
        log_conf_path = os.path.join(global_log_dir, "log_conf.pexporter.json")
        if not os.path.exists(log_conf_path) and os.path.exists(PEXPORTER_LOG_CONF_TEMPLATE_PATH):
            shutil.copy(PEXPORTER_LOG_CONF_TEMPLATE_PATH, log_conf_path)
        return log_conf_path
    except IOError as e:
        logging.exception('Create pexporter log file failed: msg=%s', str(e))
        if e.errno != errno.ENOENT and e.errno != errno.EEXIST:
            raise

def _get_numa_node_from_state_files(state_file_dir=STATE_FILE_DIR):
    """Extract numa_node from existing mount state files' mountcmd field."""
    state_files = get_files_with_prefix(state_file_dir, 'eac-')
    state_files.update(get_files_with_prefix(state_file_dir, 'efc-'))
    for _, state_file in state_files.items():
        try:
            state_file_path = os.path.join(state_file_dir, state_file)
            with open(state_file_path) as f:
                state = json.load(f)
            mountcmd = state.get('mountcmd', '')
            match = re.search(r'numactl\s+--cpunodebind=(\S+)\s+--membind=\S+', mountcmd)
            if match:
                return match.group(1)
        except Exception:
            continue
    return None


def check_pexporter_state():
    # start exporter for Prometheus
    try:
        # still alive
        if process_probe.find_processes_by_exe((PEXPORTER_BIN_PATH,)):
            return
         
        pexporter_conf_path = create_pexporter_log_file() 
        pexporter_log_path = " --apsara_log_conf_path=%s" % pexporter_conf_path

        # NUMA binding: bind pexporter to the same numa node as the mount process
        pexporter_cmd = PEXPORTER_BIN_PATH
        numactl_path = shutil.which('numactl')
        if numactl_path:
            numa_node = _get_numa_node_from_state_files()
            if numa_node is not None:
                pexporter_cmd = 'numactl --cpunodebind=%s --membind=%s %s' % (numa_node, numa_node, PEXPORTER_BIN_PATH)
                logging.info('pexporter: numactl found at %s, binding to numa node %s', numactl_path, numa_node)
            else:
                logging.info('pexporter: no numa node found in state files, starting pexporter without numactl')
        else:
            logging.info('pexporter: numactl not found, proceeding without numactl prefix')

        bootstrap_cmd = "nohup %s %s > %s/pexporter.out 2>&1 &" % (pexporter_cmd, pexporter_log_path, LOG_DIR)
        errcode, _, errmsg = exec_cmd_in_subprocess(bootstrap_cmd)

        if errcode == 0:
            logging.info('Successfully restart pexporter')
        else:
            message = 'Failed to init pexporter, stderr="%s"' % (errmsg)
            logging.error(message)

    except IOError as e:
        logging.exception('Check eac pexporter failed: msg=%s', str(e))
        if e.errno != errno.ENOENT and e.errno != errno.EEXIST:
            raise

def try_clean_up_logs(clean_path, log_dir_name, log_file_name):
    try:
        cur_time = int(time.time())
        log_dir = os.path.join(clean_path, log_dir_name)
        if not os.path.exists(log_dir):
            return
        for d in os.listdir(log_dir):
            log_child_dir = os.path.join(log_dir, d)
            latest_log_path = os.path.join(log_child_dir, log_file_name) # /var/log/aliyun/alinas/efc-xxx/efclog/[time]/efc.LOG
            if not os.path.exists(latest_log_path):
                logging.warning("not found latest log file, clean up log dir:%s", log_child_dir)
                shutil.rmtree(log_child_dir)
                continue
            # get log file last modify time
            last_modify_time = int(os.path.getmtime(latest_log_path))
            if (cur_time - last_modify_time) > UNAS_LOG_FILE_GC_IN_SEC:
                logging.warning("exceed cleanup time, clean up log dir:%s", log_child_dir)
                shutil.rmtree(log_child_dir)
    except IOError as e:
        logging.exception('try_clean_up_logs failed: msg=%s', str(e))
        return

def _collect_all_unmounted_log_files(unmounted_dirs):
    all_files = []
    for log_dir in unmounted_dirs:
        for root, _, filenames in os.walk(log_dir): # os.walk will process all files in unmounted_dirs recursively
            for filename in filenames:
                file_path = os.path.join(root, filename)
                try:
                    if not os.path.islink(file_path):
                        stat = os.stat(file_path)
                        all_files.append({
                            'path': file_path,
                            'size': stat.st_size,
                            'mtime': stat.st_mtime
                        })
                except OSError:
                    continue
    return all_files

def _cleanup_empty_dirs(unmounted_dirs):
    for log_dir in unmounted_dirs:
        try:
            for root, dirs, _ in os.walk(log_dir, topdown=False):
                for d_name in dirs:
                    dir_path = os.path.join(root, d_name)
                    try:
                        if not os.listdir(dir_path):
                            logging.info(f"Cleanup: Removing empty log directory: {dir_path}")
                            os.rmdir(dir_path)
                    except OSError:
                        continue
                
                if not os.listdir(root):
                    logging.info(f"Cleanup: Removing empty top-level log directory: {root}")
                    os.rmdir(root)
        except OSError:
            continue

def _cleanup_unmounted_logs_by_size(log_file_dir=LOG_DIR, state_file_dir=STATE_FILE_DIR):
    try:
        unmounted_log_dirs = []
        all_log_dirs = get_dirs_with_prefix(log_file_dir, "eac-")
        all_log_dirs.update(get_dirs_with_prefix(log_file_dir, "efc-"))

        for mount_name in all_log_dirs:
            state_file_name = mount_name.replace('efc', 'eac')
            state_file_path = os.path.join(state_file_dir, state_file_name)
            if not os.path.exists(state_file_path):
                unmounted_log_dirs.append(os.path.join(log_file_dir, mount_name))
        #unmounted_log_dirs: ['/var/log/alinas/efc-abcd123', '/var/log/alinas/efc-efz123']
        if not unmounted_log_dirs:
            return

        all_files = _collect_all_unmounted_log_files(unmounted_log_dirs)

        total_size = sum(f['size'] for f in all_files)

        if total_size > TOTAL_UNMOUNTED_LOG_MAX_SIZE:
            logging.warning(
                "Total size of unmounted logs (%d bytes) exceeds limit (%d bytes). Starting cleanup by file age.",
                total_size, TOTAL_UNMOUNTED_LOG_MAX_SIZE
            )

            all_files.sort(key=lambda x: x['mtime'])

            for f in all_files:
                if total_size <= TOTAL_UNMOUNTED_LOG_MAX_SIZE:
                    break
                
                try:
                    logging.debug(
                        "Cleaning up oldest log file by size policy: %s (mtime: %d, size: %d)",
                        f['path'], f['mtime'], f['size']
                    )
                    os.remove(f['path'])
                    total_size -= f['size']
                except OSError as e:
                    logging.warning(f"Failed to remove {f['path']}: {e}")
                    total_size -= f['size']

            _cleanup_empty_dirs(unmounted_log_dirs)
                            
    except Exception as e:
        logging.exception('Global log cleanup by size failed: msg=%s', str(e))


def schedule_clean_up_mount_files(log_file_dir=LOG_DIR, state_file_dir=STATE_FILE_DIR):
    # clean up log files when log time expired
    cur_time = int(time.time())
    log_dirs = get_dirs_with_prefix(log_file_dir, "eac-")
    log_dirs.update(get_dirs_with_prefix(log_file_dir, "efc-"))
    for mount_name in log_dirs:
        try:
            state_file_name = mount_name.replace('efc', 'eac')
            state_file_path = os.path.join(state_file_dir, state_file_name)
            if os.path.exists(state_file_path):
                continue

            is_new_name = mount_name.startswith("efc-")
            mount_file_dir = os.path.join(log_file_dir, mount_name) # /var/log/aliyun/alinas/efc-xxx/
            try_clean_up_logs(mount_file_dir, 'efclog' if is_new_name else 'eaclog', 'efc.LOG' if is_new_name else 'eac.LOG')
            try_clean_up_logs(mount_file_dir, 'vsclog', 'vsc.LOG')
            try_clean_up_logs(mount_file_dir, 'cachelog', 'cache_access.LOG')
            eac_log_dir = os.path.join(mount_file_dir, 'efclog' if is_new_name else 'eaclog')
            vsc_log_dir = os.path.join(mount_file_dir, 'vsclog')
            cache_access_log_dir = os.path.join(mount_file_dir, 'cachelog')
            eac_dir_empty = not os.path.exists(eac_log_dir) or not os.listdir(eac_log_dir)
            vsc_dir_empty = not os.path.exists(vsc_log_dir) or not os.listdir(vsc_log_dir)
            cache_access_dir_empty = not os.path.exists(cache_access_log_dir) or not os.listdir(cache_access_log_dir)
            if eac_dir_empty and vsc_dir_empty and cache_access_dir_empty:
                logging.warning("cleanup efc log dir:%s", mount_file_dir)
                shutil.rmtree(mount_file_dir)
        except IOError as e:
            logging.exception('clean up eac mount files failed: msg=%s', str(e))
            continue
    # clean up log files when all logs large than 1GB
    _cleanup_unmounted_logs_by_size(log_file_dir, state_file_dir)

    for eac_file in os.listdir(EFC_WORKSPACE_DIR):
        try:
            m = POD_UID_PATTERN.match(eac_file)
            if m is None:
                continue
            pod_dir = os.path.join(EFC_WORKSPACE_DIR, eac_file) # /var/run/efc/{pod_uid}
            if not os.path.isdir(pod_dir):
                continue
            mps = os.listdir(pod_dir)
            for mp_name in mps:
                if mp_name == 'pod_info':
                    continue
                mp_path = pod_dir + '/' + mp_name
                if not os.path.exists(mp_path):
                    continue
                metric_path = mp_path + '/capacity_counter' # /var/run/efc/{pod_uid}/{mountpoint}/capacity_counter
                if os.path.exists(metric_path):
                    last_modify_time = int(os.path.getmtime(metric_path))
                    if (cur_time - last_modify_time) > MONITOR_FILE_GC_IN_SEC:
                        logging.warning('not updated for too long, clean metrics path %s' % mp_path)
                        shutil.rmtree(mp_path)
            mps = os.listdir(pod_dir)
            if len(mps) == 1 and mps[0] == 'pod_info' or len(mps) == 0:
                logging.warning('no metrics left, clean pod metrics path %s' % pod_dir)
                shutil.rmtree(pod_dir)
        except IOError as e:
            logging.exception('clean up eac monitor files failed: msg=%s', str(e))
            continue


def _dadi_option_enabled(arg):
    if arg.lower() == 'true':
        return True
    for char in arg:
        if '1' <= char <= '9':
            return True
        if char != '0':
            break
    return False


def is_dadi_enabled(state_file_dir=STATE_FILE_DIR):
    try:
        state_files = get_files_with_prefix(state_file_dir, 'eac-')
        state_files.update(get_files_with_prefix(state_file_dir, 'efc-'))
        for state_file in state_files.values():
            try:
                with open(os.path.join(state_file_dir, state_file)) as state_stream:
                    state = json.load(state_stream)
                mount_cmd = state.get('mountcmd', '')
                for arg in re.findall(r'tier_EnableClusterCache=([^,\s]+)', mount_cmd):
                    if _dadi_option_enabled(arg):
                        return True
            except (IOError, OSError, TypeError, ValueError):
                logging.warning('Skip invalid DADI state file: %s', state_file)
        return False
    except Exception:
        logging.warning('Failed to check if dadi is enabled', exc_info=True)
        return False

last_dadi_discover_time = 0

def schedule_discover_dadi():
    global last_dadi_discover_time
    DADI_DISCOVER_INTERVAL = 60 # default 1min
    cur = int(time.time())
    if last_dadi_discover_time != 0 and (cur - last_dadi_discover_time < DADI_DISCOVER_INTERVAL):
        return

    last_dadi_discover_time = cur
    if not is_dadi_enabled():
        return

    discover_bash_path = '/usr/bin/aliyun-alinas-efc-dadi-kubediscover'
    try:
        cmd = 'sh %s' % discover_bash_path
        errcode, _, errmsg = exec_cmd_in_subprocess(cmd)

        if errcode == 0:
            logging.info('Successfully to discover dadi')
        else:
            logging.error('Failed to discover dadi, returncode=%d, stderr="%s"' % (errcode, errmsg))

    except Exception as e:
        logging.error('Failed to discover dadi, msg=%s', str(e))

def get_alinas_security_credentials(credentials_source):
    if credentials_source == 'default':
        config_file = DEDFAULT_RAM_CONFIG_FILE
    elif credentials_source.startswith('selfconfig'):
        config_file = credentials_source.split(':', 1)[1]
    else:
        logging.error('credentials_source not supported, %s', credentials_source)
        return None

    credentials = {}
    try:
        ram_config = read_config(config_file)
        credentials['AccessKeyId'] = ram_config.get(RAM_CONFIG_SECTION, 'accessKeyID', None)
        credentials['AccessKeySecret'] = ram_config.get(RAM_CONFIG_SECTION, 'accessKeySecret', None)
        credentials['SecurityToken'] = ram_config.get(RAM_CONFIG_SECTION, 'securityToken', None)
    except Exception as e:
        logging.error('Failed to read credentials from %s, msg=%s', config_file, str(e))
        return None

    # AK + SK (legacy SigV4) or SecurityToken alone (ID token-only mode)
    has_ak = bool(credentials.get('AccessKeyId', None))
    has_sk = bool(credentials.get('AccessKeySecret', None))
    has_token = bool(credentials.get('SecurityToken', None))
    if not (has_ak and has_sk) and not (not has_ak and not has_sk and has_token):
        logging.error("credentials invalid: require access_key_id + access_key_secret, "
                      "or security_token alone (ID token-only mode)")
        return None

    return credentials

def try_fix_credentials_source_for_old_version(mount_name, base_path=STATE_FILE_DIR):
    tls_paths = tls_paths_dictionary(mount_name, base_path)
    certificate_config = os.path.join(tls_paths["mount_dir"], "config.conf")
    try:
        with open(certificate_config, 'r') as file:
            content = file.read()
        if '[ alinas_client_auth ]' in content:
            return 'default'
    except Exception as e:
        logging.error('Failed to read certificate config from %s, msg=%s', certificate_config, str(e))
        return None

def commit_certificate_update(state, state_file_dir, state_file, creation_time):
    state["certificateCreationTime"] = creation_time
    rewrite_state_file(state, state_file_dir, state_file)

    # send SIGHUP to force a reload of the configuration file to trigger the stunnel process to notice the new certificate
    pid = state.get("pid")
    identity = get_stunnel_process_identity(state)
    process_group = (
        signal_stunnel_process_group_if_same(state, SIGHUP, identity)
        if identity is not None else None)
    if process_group is not None:
        logging.info(
            "SIGHUP signal to stunnel. PID: %d, group ID: %s", pid, process_group
        )
    else:
        logging.warning("TLS tunnel is not running for %s", state_file)

def check_certificate_override(state, state_file_dir, state_file):
    """If an externally-signed override certificate has been staged next to
    the current certificate.pem, atomically rename it onto certificate.pem,
    refresh certificateCreationTime, persist state and SIGHUP stunnel.

    Returns True when an override was applied (caller must skip the normal
    refresh path this tick), False otherwise.

    Override contract:
        <certificate.pem>.override  -- a fresh, valid X.509 client cert,
    written by an external tool (see /sbin/alinas-tls-cert-refresh).
    """
    cert_final = state.get("certificate")
    if not cert_final:
        return False
    override = cert_final + ".override"
    if not os.path.isfile(override):
        return False

    # Refuse to install a broken cert; stunnel would then fail to reload.
    result = subprocess_call(
        "openssl x509 -in %s -noout -subject" % override,
        "Override certificate at %s is not a valid X.509 file" % override,
    )
    if result is None:
        bad = override + ".bad-" + get_utc_now().strftime("%Y%m%dT%H%M%SZ")
        try:
            os.rename(override, bad)
            logging.error(
                "Discarded invalid override certificate (moved to %s)", bad
            )
        except OSError as e:
            logging.error(
                "Failed to quarantine invalid override %s: %s", override, e
            )
        return False

    try:
        os.rename(override, cert_final)  # same-directory POSIX-atomic rename
    except OSError as e:
        logging.error(
            "Failed to apply override %s -> %s: %s", override, cert_final, e
        )
        return False

    logging.info(
        "Applied external override certificate at %s", cert_final
    )
    commit_certificate_update(
        state, state_file_dir, state_file,
        get_utc_now().strftime(CERT_DATETIME_FORMAT),
    )
    return True


def check_certificate(config, state, state_file_dir, state_file, base_path=STATE_FILE_DIR):
    if check_certificate_override(state, state_file_dir, state_file):
        return

    certificate_creation_time = datetime.strptime(
        state["certificateCreationTime"], CERT_DATETIME_FORMAT
    )
    certificate_exists = os.path.isfile(state["certificate"])
    certificate_renewal_interval_secs = (
        get_certificate_renewal_interval_mins(config) * 60
    )
    # creation instead of NOT_BEFORE datetime is used for refresh of cert because NOT_BEFORE derives from creation datetime
    should_refresh_cert = (
        get_utc_now() - certificate_creation_time
    ).total_seconds() > certificate_renewal_interval_secs

    if certificate_exists and not should_refresh_cert:
        return

    ap_state = state.get("accessPoint", None)
    if not certificate_exists:
        logging.debug(
            "Certificate (at %s) is missing. Recreating self-signed certificate"
            % state["certificate"]
        )
    else:
        logging.debug(
            "Refreshing self-signed certificate (at %s)" % state["certificate"]
        )

    credentials_source = state.get("credentialsMethod", None)
    if not credentials_source:
        credentials_source = try_fix_credentials_source_for_old_version(state["mountStateDir"], base_path=base_path)

    updated_certificate_creation_time = recreate_certificate(
        config,
        state["mountStateDir"],
        state["commonName"],
        state["fsId"],
        credentials_source,
        ap_state,
        state["region"],
        base_path=base_path,
    )
    if updated_certificate_creation_time:
        commit_certificate_update(
            state, state_file_dir, state_file, updated_certificate_creation_time
        )

def create_required_directory(config, directory):
    mode = 0o750
    try:
        mode_str = config.get(WATCHDOG_CONFIG_SECTION, "state_file_dir_mode", default='750')
        try:
            mode = int(mode_str, 8)
        except ValueError:
            logging.warning(
                'Bad state_file_dir_mode "%s" in config file "%s"',
                mode_str,
                CONFIG_FILE,
            )
    except NoOptionError:
        pass

    try:
        os.makedirs(directory, mode, exist_ok=True)
        logging.debug("Expected %s not found, recreating asset", directory)
    except OSError as e:
        if errno.EEXIST != e.errno or not os.path.isdir(directory):
            raise

def get_client_info(config):
    client_info = {}

    # source key/value pair in config file
    if config.has_option(CLIENT_INFO_SECTION, "source"):
        client_source = config.get(CLIENT_INFO_SECTION, "source", None)
        if 0 < len(client_source) <= CLIENT_SOURCE_STR_LEN_LIMIT:
            client_info["source"] = client_source
    if not client_info.get("source"):
        client_info["source"] = DEFAULT_UNKNOWN_VALUE

    client_info["alinas_utils_version"] = '%s-%s' % (RPM_NAME, get_version())

    return client_info

def recreate_certificate(
    config,
    mount_name,
    common_name,
    fs_id,
    credentials_source,
    ap_id,
    region,
    base_path=STATE_FILE_DIR,
):
    current_time = get_utc_now()
    tls_paths = tls_paths_dictionary(mount_name, base_path)

    certificate_config = os.path.join(tls_paths["mount_dir"], "config.conf")
    certificate_signing_request = os.path.join(tls_paths["mount_dir"], "request.csr")
    certificate = os.path.join(tls_paths["mount_dir"], "certificate.pem")

    ca_dirs_check(config, tls_paths["database_dir"], tls_paths["certs_dir"])
    ca_supporting_files_check(
        tls_paths["index"],
        tls_paths["index_attr"],
        tls_paths["serial"],
        tls_paths["rand"],
    )

    private_key = check_and_create_private_key(base_path)

    if credentials_source:
        public_key = os.path.join(tls_paths["mount_dir"], "publicKey.pem")
        create_public_key(private_key, public_key)

    client_info = get_client_info(config)
    config_body = create_ca_conf(
        config,
        certificate_config,
        common_name,
        tls_paths["mount_dir"],
        private_key,
        current_time,
        region,
        fs_id,
        credentials_source,
        ap_id=ap_id,
        client_info=client_info,
    )

    if not config_body:
        logging.error("Cannot recreate self-signed certificate")
        return None

    create_certificate_signing_request(
        certificate_config, private_key, certificate_signing_request
    )

    not_before = get_certificate_timestamp(current_time, minutes=-NOT_BEFORE_MINS)
    not_after = get_certificate_timestamp(current_time, hours=NOT_AFTER_HOURS)

    cmd = "openssl ca -startdate %s -enddate %s -selfsign -batch -notext -config %s -in %s -out %s" % (
        not_before,
        not_after,
        certificate_config,
        certificate_signing_request,
        certificate,
    )
    subprocess_call(cmd, "Failed to create self-signed client-side certificate")
    return current_time.strftime(CERT_DATETIME_FORMAT)

def get_private_key_path():
    """Wrapped for mocking purposes in unit tests"""
    return PRIVATE_KEY_FILE

def check_and_remove_lock_file(path, file):
    """
    There is a possibility of having a race condition as the lock file is getting deleted in both mount_efs and watchdog,
    so creating a function in order to check whether the path exist or not before removing the lock file.
    """
    try:
        os.close(file)
        os.remove(path)
        logging.debug("Removed %s successfully", path)
    except OSError as e:
        if not (e.errno == errno.ENOENT or e.errno == errno.EBADF):
            raise Exception("Could not remove %s. Unexpected exception: %s", path, e)
        else:
            logging.debug(
                "%s does not exist, The file is already removed nothing to do", path
            )

def check_and_create_private_key(base_path=STATE_FILE_DIR):
    # Creating RSA private keys is slow, so we will create one private key and allow mounts to share it.
    # This means, however, that we have to include a locking mechanism to ensure that the private key is
    # atomically created, as mounts occurring in parallel may try to create the key simultaneously.
    # The key should have been created during mounting, but the watchdog will recreate the private key if
    # it is missing.
    key = get_private_key_path()

    @contextmanager
    def open_lock_file():
        lock_file = os.path.join(base_path, "private-key-lock")
        f = os.open(lock_file, os.O_CREAT | os.O_DSYNC | os.O_EXCL | os.O_RDWR)
        try:
            lock_file_contents = "PID: %s" % os.getpid()
            os.write(f, lock_file_contents.encode("utf-8"))
            yield f
        finally:
            check_and_remove_lock_file(lock_file, f)

    def do_with_lock(function):
        while True:
            try:
                with open_lock_file():
                    return function()
            except OSError as e:
                if e.errno == errno.EEXIST:
                    logging.info(
                        "Failed to take out private key creation lock, sleeping %s (s)",
                        DEFAULT_TIMEOUT,
                    )
                    time.sleep(DEFAULT_TIMEOUT)
                else:
                    # errno.ENOENT: No such file or directory, errno.EBADF: Bad file descriptor
                    if e.errno == errno.ENOENT or e.errno == errno.EBADF:
                        logging.debug(
                            "lock file does not exist or Bad file descriptor, The file is already removed nothing to do."
                        )
                    else:
                        raise Exception(
                            "Could not remove lock file unexpected exception: %s", e
                        )

    def generate_key():
        if os.path.isfile(key):
            return

        cmd = (
            "openssl genpkey -algorithm RSA -out %s -pkeyopt rsa_keygen_bits:3072" % key
        )
        subprocess_call(cmd, "Failed to create private key")
        read_only_mode = 0o400
        os.chmod(key, read_only_mode)

    do_with_lock(generate_key)
    return key

def create_certificate_signing_request(config_path, private_key, csr_path):
    cmd = "openssl req -new -config %s -key %s -out %s" % (
        config_path,
        private_key,
        csr_path,
    )
    subprocess_call(cmd, "Failed to create certificate signing request (csr)")

def create_ca_conf(
    config,
    config_path,
    common_name,
    directory,
    private_key,
    date,
    region,
    fs_id,
    credentials_source,
    ap_id=None,
    client_info=None,
):
    """Populate ca/req configuration file with fresh configurations at every mount since SigV4 signature can change"""
    public_key_path = os.path.join(directory, "publicKey.pem")
    security_credentials = (
        get_alinas_security_credentials(credentials_source)
        if credentials_source
        else ""
    )

    if credentials_source and security_credentials is None:
        logging.error(
            "Failed to retrieve aliyun security credentials using lookup method: %s",
            credentials_source,
        )
        return None

    ca_extension_body = ca_extension_builder(
        ap_id, security_credentials, fs_id, client_info
    )
    alinas_client_auth_body = (
        alinas_client_auth_builder(
            public_key_path,
            security_credentials.get("AccessKeyId", None),
            security_credentials.get("AccessKeySecret", None),
            date,
            region,
            fs_id,
            security_credentials.get("SecurityToken", None),
        )
        if credentials_source
        else ""
    )
    if credentials_source and not alinas_client_auth_body:
        logging.error(
            "Failed to create SigV4 signature section for OpenSSL config. Public Key path: %s",
            public_key_path,
        )
        return None

    alinas_client_info_body = alinas_client_info_builder(client_info, region) if client_info else ""
    full_config_body = CA_CONFIG_BODY % (
        directory,
        private_key,
        common_name,
        ca_extension_body,
        alinas_client_auth_body,
        alinas_client_info_body,
    )

    with open(config_path, "w") as f:
        f.write(full_config_body)

    return full_config_body

def ca_extension_builder(ap_id, security_credentials, fs_id, client_info):
    ca_extension_str = "[ v3_ca ]\nsubjectKeyIdentifier = hash"
    if ap_id:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.1 = ASN1:UTF8String:" + ap_id
    if security_credentials:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.2 = ASN1:SEQUENCE:alinas_client_auth"

    ca_extension_str += "\n1.3.6.1.4.1.4843.7.3 = ASN1:UTF8String:" + fs_id

    if client_info:
        ca_extension_str += "\n1.3.6.1.4.1.4843.7.4 = ASN1:SEQUENCE:alinas_client_info"

    return ca_extension_str

def alinas_client_auth_builder(
    public_key_path,
    access_key_id,
    secret_access_key,
    date,
    region,
    fs_id,
    session_token=None,
):
    if not access_key_id and not secret_access_key and session_token:
        # ID token-only mode
        access_key_id = TOKEN_ONLY_AK_SENTINEL
        signature = TOKEN_ONLY_SIGNATURE_HEX
    else:
        public_key_hash = get_public_key_sha1(public_key_path)

        if not public_key_path:
            return None

        canonical_request = create_canonical_request(
            public_key_hash, date, access_key_id, region, fs_id, session_token
        )
        string_to_sign = create_string_to_sign(canonical_request, date, region)
        signature = calculate_signature(string_to_sign, date, secret_access_key, region)

    alinas_client_auth_str = "[ alinas_client_auth ]"
    alinas_client_auth_str += "\naccessKeyId = UTF8String:" + access_key_id
    alinas_client_auth_str += "\nsignature = OCTETSTRING:" + signature
    alinas_client_auth_str += "\nsigv4DateTime = UTCTIME:" + date.strftime(
        CERT_DATETIME_FORMAT
    )
    if session_token:
        alinas_client_auth_str += "\nsessionToken = EXPLICIT:0,UTF8String:" + session_token

    return alinas_client_auth_str

def alinas_client_info_builder(client_info, region):
    alinas_client_info_str = "[ alinas_client_info ]"
    for key, value in client_info.items():
        alinas_client_info_str += "\n%s = UTF8String:%s" % (key, value)
    alinas_client_info_str += "\nregion = EXPLICIT:0,UTF8String:%s" % (region)
    return alinas_client_info_str

def create_public_key(private_key, public_key):
    cmd = "openssl rsa -in %s -outform PEM -pubout -out %s" % (private_key, public_key)
    subprocess_call(cmd, "Failed to create public key")

def subprocess_call(cmd, error_message):
    """Helper method to run shell openssl command and to handle response error messages"""
    process = subprocess.Popen(
        cmd.split(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True
    )
    (output, err) = process.communicate()
    rc = process.poll()
    if rc != 0:
        logging.debug(
            '%s. Command %s failed, rc=%s, stdout="%s", stderr="%s"',
            error_message,
            cmd,
            rc,
            output,
            err,
        )
    else:
        return output, err

def ca_dirs_check(config, database_dir, certs_dir):
    """Check if mount's database and certs directories exist and if not, create directories (also create all intermediate
    directories if they don't exist)."""
    if not os.path.exists(database_dir):
        create_required_directory(config, database_dir)
    if not os.path.exists(certs_dir):
        create_required_directory(config, certs_dir)


def ca_supporting_files_check(index_path, index_attr_path, serial_path, rand_path):
    """Create all supporting openssl ca and req files if they're not present in their respective directories"""

    def _recreate_file_warning(path):
        logging.warning("Expected %s not found, recreating file", path)

    if not os.path.isfile(index_path):
        open(index_path, "w").close()
        _recreate_file_warning(index_path)
    if not os.path.isfile(index_attr_path):
        with open(index_attr_path, "w+") as f:
            f.write("unique_subject = no")
        _recreate_file_warning(index_attr_path)
    if not os.path.isfile(serial_path):
        with open(serial_path, "w+") as f:
            f.write("00")
        _recreate_file_warning(serial_path)
    if not os.path.isfile(rand_path):
        open(rand_path, "w").close()
        _recreate_file_warning(rand_path)

def tls_paths_dictionary(mount_name, base_path=STATE_FILE_DIR):
    tls_dict = {
        "mount_dir": os.path.join(base_path, mount_name),
        "database_dir": os.path.join(base_path, mount_name, "database"),
        "certs_dir": os.path.join(base_path, mount_name, "certs"),
        "index": os.path.join(base_path, mount_name, "database/index.txt"),
        "index_attr": os.path.join(base_path, mount_name, "database/index.txt.attr"),
        "serial": os.path.join(base_path, mount_name, "database/serial"),
        "rand": os.path.join(base_path, mount_name, "database/.rand"),
    }

    return tls_dict

def get_public_key_sha1(public_key):
    # truncating public key to remove the header and footer '-----(BEGIN|END) PUBLIC KEY-----'
    with open(public_key, "r") as f:
        lines = f.readlines()
        lines = lines[1:-1]

    key = "".join(lines)
    key = bytearray(base64.b64decode(key))

    # Parse the public key to pull out the actual key material by looking for the key BIT STRING
    # Example:
    #     0:d=0  hl=4 l= 418 cons: SEQUENCE
    #     4:d=1  hl=2 l=  13 cons: SEQUENCE
    #     6:d=2  hl=2 l=   9 prim: OBJECT            :rsaEncryption
    #    17:d=2  hl=2 l=   0 prim: NULL
    #    19:d=1  hl=4 l= 399 prim: BIT STRING
    cmd = "openssl asn1parse -inform PEM -in %s" % public_key
    output, err = subprocess_call(
        cmd, "Unable to ASN1 parse public key file, %s, correctly" % public_key
    )

    key_line = ""
    for line in output.splitlines():
        if "BIT STRING" in line.decode("utf-8"):
            key_line = line.decode("utf-8")

    if not key_line:
        logging.error("Public key file, %s, is incorrectly formatted" % public_key)
        return None

    key_line = key_line.replace(" ", "")

    # DER encoding TLV (Tag, Length, Value)
    # - the first octet (byte) is the tag (type)
    # - the next octets are the length - "definite form"
    #   - the first octet always has the high order bit (8) set to 1
    #   - the remaining 127 bits are used to encode the number of octets that follow
    #   - the following octets encode, as big-endian, the length (which may be 0) as a number of octets
    # - the remaining octets are the "value" aka content
    #
    # For a BIT STRING, the first octet of the value is used to signify the number of unused bits that exist in the last
    # content byte. Note that this is explicitly excluded from the SubjectKeyIdentifier hash, per
    # https://tools.ietf.org/html/rfc5280#section-4.2.1.2
    #
    # Example:
    #   0382018f00...<subjectPublicKey>
    #   - 03 - BIT STRING tag
    #   - 82 - 2 length octets to follow (ignore high order bit)
    #   - 018f - length of 399
    #   - 00 - no unused bits in the last content byte
    offset = int(key_line.split(":")[0])
    key = key[offset:]

    num_length_octets = key[1] & 0b01111111

    # Exclude the tag (1), length (1 + num_length_octets), and number of unused bits (1)
    offset = 1 + 1 + num_length_octets + 1
    key = key[offset:]

    sha1 = hashlib.sha1()
    sha1.update(key)

    return sha1.hexdigest()

def create_canonical_request(
    public_key_hash, date, access_key, region, fs_id, session_token=None
):
    """
    Create a Canonical Request
    """
    formatted_datetime = date.strftime(SIGV4_DATETIME_FORMAT)
    credential = quote_plus(access_key + "/" + get_credential_scope(date, region))

    request = HTTP_REQUEST_METHOD + "\n"
    request += CANONICAL_URI + "\n"
    request += (
        create_canonical_query_string(
            public_key_hash, credential, formatted_datetime, session_token
        )
        + "\n"
    )
    request += CANONICAL_HEADERS % fs_id + "\n"
    request += SIGNED_HEADERS + "\n"

    sha256 = hashlib.sha256()
    sha256.update(REQUEST_PAYLOAD.encode())
    request += sha256.hexdigest()

    return request

def create_canonical_query_string(
    public_key_hash, credential, formatted_datetime, session_token=None
):
    canonical_query_params = {
        "Action": "Connect",
        # Public key hash is included in canonical request to tie the signature to a specific key pair to avoid replay attacks
        "PublicKeyHash": quote_plus(public_key_hash),
        "X-Alinas-Algorithm": ALGORITHM,
        "X-Alinas-Credential": credential,
        "X-Alinas-Date": quote_plus(formatted_datetime),
        "X-Alinas-Expires": 86400,
        "X-Alinas-SignedHeaders": SIGNED_HEADERS,
    }

    if session_token:
        canonical_query_params["X-Alinas-Security-Token"] = quote_plus(session_token)

    # Cannot use urllib.urlencode because it replaces the %s's
    return "&".join(
        ["%s=%s" % (k, v) for k, v in sorted(canonical_query_params.items())]
    )

def create_string_to_sign(canonical_request, date, region):
    string_to_sign = ALGORITHM + "\n"
    string_to_sign += date.strftime(SIGV4_DATETIME_FORMAT) + "\n"
    string_to_sign += get_credential_scope(date, region) + "\n"

    sha256 = hashlib.sha256()
    sha256.update(canonical_request.encode())
    string_to_sign += sha256.hexdigest()

    return string_to_sign

def calculate_signature(string_to_sign, date, secret_access_key, region):
    def _sign(key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256)

    key_date = _sign(
        ("aliyun_v4" + secret_access_key).encode("utf-8"), date.strftime(DATE_ONLY_FORMAT)
    ).digest()
    add_region = _sign(key_date, region).digest()
    add_service = _sign(add_region, 'nas').digest()
    signing_key = _sign(add_service, "aliyun_v4_request").digest()

    return _sign(signing_key, string_to_sign).hexdigest()

def get_certificate_renewal_interval_mins(config):
    interval = DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN
    try:
        mins_from_config = config.get(WATCHDOG_CONFIG_SECTION, "tls_cert_renewal_interval_min", default=DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN)
        try:
            if int(mins_from_config) > 0:
                interval = int(mins_from_config)
            else:
                logging.warning(
                    'tls_cert_renewal_interval_min value in config file "%s" is lower than 1 minute. Defaulting '
                    "to %d minutes.",
                    CONFIG_FILE,
                    DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN,
                )
        except ValueError:
            logging.warning(
                'Bad tls_cert_renewal_interval_min value, "%s", in config file "%s". Defaulting to %d minutes.',
                mins_from_config,
                CONFIG_FILE,
                DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN,
            )
    except NoOptionError:
        logging.warning(
            'No tls_cert_renewal_interval_min value in config file "%s". Defaulting to %d minutes.',
            CONFIG_FILE,
            DEFAULT_REFRESH_SELF_SIGNED_CERT_INTERVAL_MIN,
        )

    return interval

def get_credential_scope(date, region):
    return "/".join([date.strftime(DATE_ONLY_FORMAT), region, SERVICE, ALIYUN4_REQUEST])

def get_certificate_timestamp(current_time, **kwargs):
    updated_time = current_time + timedelta(**kwargs)
    return updated_time.strftime(CERT_DATETIME_FORMAT)

def get_utc_now():
    """
    Wrapped for patching purposes in unit tests
    """
    return datetime.utcnow()

def check_nfs_mounts(config, watchdog, unmount_grace_period_sec, state_file_dir=STATE_FILE_DIR):
    nfs_mounts = get_current_local_nfs_mounts()
    state_files = get_files_with_prefix(state_file_dir, 'alinas-')
    logging.debug('Current state files in "%s": %s', state_file_dir, list(state_files.values()))
    active_files = set(state_files.values())
    for key in list(_stunnel_unknown_reports):
        if key[0] == state_file_dir and key[1] not in active_files:
            del _stunnel_unknown_reports[key]

    for local_dns, state_file in state_files.items():
        key = (state_file_dir, state_file)
        report = _stunnel_unknown_reports.get(key)
        if report is not None:
            report['seen_this_scan'] = False
        stunnel_probe = None
        try:
            state = watchdog.load_state_file(state_file_dir, state_file)
            if not state:
                _stunnel_unknown_reports.pop(key, None)
                continue

            probed_identity = (state.get('pid'), state.get(PROCESS_STARTTIME))
            stunnel_probe = probe_stunnel_process(state)
            if stunnel_probe.state == STUNNEL_UNKNOWN:
                _report_stunnel_unknown(
                    state_file_dir, state_file, state, stunnel_probe.reason)
                continue
            process_identity = stunnel_probe.identity
            is_running = stunnel_probe.state == STUNNEL_RUNNING
            if is_running and PROCESS_STARTTIME not in state:
                state, stunnel_probe = refresh_and_pin_stunnel_identity(
                    watchdog, state_file_dir, state_file, process_identity)
                if not state:
                    _stunnel_unknown_reports.pop(key, None)
                    continue
                if stunnel_probe.state == STUNNEL_UNKNOWN:
                    _report_stunnel_unknown(
                        state_file_dir, state_file, state,
                        'identity recheck: %s' % stunnel_probe.reason)
                    continue
                process_identity = stunnel_probe.identity
                is_running = stunnel_probe.state == STUNNEL_RUNNING

            current_time = time.time()
            if 'unmount_time' in state:
                if state['unmount_time'] + unmount_grace_period_sec < current_time:
                    # The mount may have returned while an older missing-mount
                    # snapshot was in its grace period. Never terminate its
                    # proxy from that stale state.
                    nfs_mounts = get_current_local_nfs_mounts()
                    if local_dns in nfs_mounts:
                        logging.info(
                            'Cancel proxy cleanup because mount is present '
                            'again, state_file:%s', state_file)
                        del state['unmount_time']
                        rewrite_state_file(state, state_file_dir, state_file)
                    else:
                        logging.info(
                            'Unmount grace period expired for %s', state_file)
                        clean_up_mount_state(
                            state_file_dir, state_file, state['pid'], is_running,
                            state.get('mountStateDir'), state=state,
                            process_identity=process_identity,
                            state_loader=watchdog.load_state_file)
            elif local_dns not in nfs_mounts:
                logging.info('recheck mount for "%s"', state_file)
                nfs_mounts = get_current_local_nfs_mounts()
                if local_dns not in nfs_mounts:
                    logging.info('No mount found for "%s"', state_file)
                    mark_as_unmounted(state, state_file_dir, state_file, current_time)
            else:
                if "certificate" in state:
                    check_certificate(config, state, state_file_dir, state_file)
                if is_running:
                    logging.debug('Proxy for %s is running', state_file)
                else:
                    # A mount can disappear after the loop snapshot. Refresh
                    # immediately before restart so unmount never creates a
                    # replacement proxy.
                    nfs_mounts = get_current_local_nfs_mounts()
                    if local_dns not in nfs_mounts:
                        logging.info(
                            'Cancel proxy restart because mount disappeared, '
                            'state_file:%s', state_file)
                        mark_as_unmounted(
                            state, state_file_dir, state_file, current_time)
                    else:
                        logging.warning(
                            'Proxy for %s is not running', state_file)
                        restart_proxy(
                            watchdog.child_procs, state,
                            state_file_dir, state_file)
        except MemoryError:
            raise
        except Exception as e:
            logging.exception('OS errors, just retry later: local_dns=%s, error=%s', local_dns, str(e))
            time.sleep(30)
        finally:
            # Do not clear on an intermediate RUNNING/DEAD if a later check
            # deferred the action as UNKNOWN in this same scan.
            report = _stunnel_unknown_reports.get(key)
            if (report is not None and stunnel_probe is not None
                    and not report['seen_this_scan']):
                del _stunnel_unknown_reports[key]
                if report['identity'] == probed_identity:
                    logging.info(
                        'Proxy process probe recovered from UNKNOWN, '
                        'state_file:%s pid:%s duration_sec:%.1f count:%d',
                        os.path.join(state_file_dir, state_file), report['identity'][0],
                        time.monotonic() - report['first_seen'], report['count'])

    return nfs_mounts

def clean_shm_files(mount_uuid, mount_point, watchdog, shm_dir='/dev/shm', state_file_dir=STATE_FILE_DIR):
    shm_key = mount_uuid

    # guarantee nobody uses these shmfiles
    # for different mounts, shm file will not be shared (except upgrade and failover)
    shm_files = [
                'volume_%s' % shm_key,
                 'journal_%s' % shm_key,
                 'page_%s' % shm_key,
                 'file_%s' % shm_key,
                 'bar_%s' % shm_key,
                 'fh_%s' % shm_key,
                 'eos_%s' % shm_key
                ]

    for fi in shm_files:
        file_path = os.path.join(shm_dir, fi)
        if os.path.exists(file_path):
            os.remove(file_path)
    
def check_unas_bindroot_ref_zero(mount_uuid, bind_mountpoint, unas_proc_mounts):
    try:
        ref = 0
        for m in unas_proc_mounts:
            split_dns = m.server.split(':')
            uuid = split_dns[0]
            if mount_uuid == uuid:
                if not compare_unas_mountpoint(bind_mountpoint, m.mountpoint):
                    ref += 1
        return ref == 0
    except Exception as e:
        logging.error('Fail check unas umount bindroot ref fail, uuid %s, bindroot:%s' % (mount_uuid, bind_mountpoint))
        raise

def is_unas_mounted(state, local_mount_dns, unas_proc_mounts):
    mount_uuid = state['mountuuid']
    # for bind mount, check ref count of bindroot
    if mount_uuid.startswith(BIND_ROOT_PREFIX):
        bind_mountpoint = state['mountpoint']
        if not check_unas_bindroot_ref_zero(mount_uuid, bind_mountpoint, unas_proc_mounts):
            return True
    else:
        for m in unas_proc_mounts:
            if m.server == local_mount_dns:
                return True
    return False

def is_unas_bindroot_mounted(state, unas_proc_mounts):
    mount_uuid = state['mountuuid']
    bind_mountpoint = state['mountpoint']
    if mount_uuid.startswith(BIND_ROOT_PREFIX):
        for m in unas_proc_mounts:
            split_dns = m.server.split(':')
            uuid = split_dns[0]
            if mount_uuid == uuid:
                if compare_unas_mountpoint(bind_mountpoint, m.mountpoint):
                    return True
    return False


def is_unas_process_mount_present(state, unas_proc_mounts):
    """Return whether this state still has a mount that requires its EFC."""
    local_mount_dns = state['mountuuid'] + ':' + state['mountpath']
    return bool(
        is_unas_mounted(state, local_mount_dns, unas_proc_mounts)
        or is_unas_bindroot_mounted(state, unas_proc_mounts)
    )

def is_unas_bindroot_mount_exist(mount_uuid, unas_proc_mounts):
    for m in unas_proc_mounts:
        split_dns = m.server.split(':')
        uuid = split_dns[0]
        if mount_uuid == uuid:
            return True
    return False

def get_efc_options(mountcmd):
    return dict(re.findall('--(?P<name>[^=]*)=(?P<value>\S*)', mountcmd))

def remove_files_with_pattern(parent, pattern):
    if not os.path.exists(parent) or not os.path.isdir(parent):
        return

    for entry in os.listdir(parent):
        if pattern not in entry:
            continue
        cache_path = os.path.join(parent, entry)
        os.remove(cache_path)
        logging.warning('Removed dadi cache %s' % cache_path)

def clean_up_dadi_caches(mount_uuid, state):
    options = get_efc_options(state['mountcmd'])
    index_path = options.get('tier_DadiIndexPath', '/dev/shm')
    shmem_path = '/dev/shm'
    disk_paths = options.get('tier_DadiDiskCachePath', '')
    pattern = 'dadi.{}'.format(mount_uuid)
    remove_files_with_pattern(index_path, pattern)
    remove_files_with_pattern(shmem_path, pattern)
    for path in disk_paths.split(':'):
        if not path:
            continue
        remove_files_with_pattern(path.strip(), pattern)

# efc之前的版本仍直接直接创建cgroup，需要清理。等以后全部更新到通过slice管理的版本，就不需要这个函数了。slice没有进程后会被systemd自主清理
def clean_up_cgroup_workspace(mount_uuid):
    workspace = os.path.join(OLD_CGROUP_DIR_EFC, mount_uuid)
    if os.path.exists(workspace):
        logging.warning('Cleanup unas cgroup workspace, dir:%s mount_uuid:%s' % (workspace, mount_uuid))
        os.rmdir(workspace)
    workspace = os.path.join(OLD_CGROUP_DIR_EAC, mount_uuid)
    if os.path.exists(workspace):
        logging.warning('Cleanup unas cgroup workspace, dir:%s mount_uuid:%s' % (workspace, mount_uuid))
        os.rmdir(workspace)

def clean_up_unas_workspace(mount_uuid):
    patterns = ['%s.efc.lock', '%s.efc.sock', '%s.monitor.sock']
    for p in patterns:
        file = os.path.join(EFC_WORKSPACE_DIR, p % mount_uuid)
        if os.path.exists(file):
            os.remove(file)
    logging.warning('Cleanup unas workspace with mountuuid:%s', mount_uuid)

def get_connection_id(mount_uuid, mount_dir=None):
    conn_id = 0
    if mount_uuid:
        cmd = "cat /proc/self/mountinfo | grep %s | head -n 1 | awk -F'[ :]' '{ print $4 }'" % mount_uuid
    else:
        cmd = "cat /proc/self/mountinfo | awk -F '[ :]' '$6 == \"%s\" {print $4; exit }'" % mount_dir
    try:
        ret = os.popen(cmd).read().strip()
        if ret.isdigit():
            conn_id = int(ret)
    except:
        logging.exception('get connection id value error: mount_uuid:%s, mount_dir:%s', mount_uuid or '', mount_dir or '')
    return conn_id

def kill_process_uuid(mount_uuid, min_alive_sec=0, expected_probe=None):
    probe = efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)
    if probe.state != efc_process.EFC_RUNNING:
        logging.info('Skip kill EFC uuid:%s state:%s', mount_uuid, probe.state)
        return False
    if expected_probe is not None and not efc_process.same_lock_identity(expected_probe, probe):
        logging.warning('Skip kill EFC uuid:%s because lock owner changed', mount_uuid)
        return False

    alive_sec = efc_process.process_alive_seconds(probe)
    if alive_sec < min_alive_sec:
        return False

    # Narrow the PID-reuse/owner-change window before sending a destructive
    # signal. Python 3.6 has no pidfd, so revalidate the lock identity as close
    # to os.kill() as practical.
    confirmed = efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)
    if (confirmed.state != efc_process.EFC_RUNNING
            or not efc_process.same_lock_identity(probe, confirmed)):
        logging.warning('Skip kill EFC uuid:%s because lock owner changed',
                        mount_uuid)
        return False
    try:
        os.kill(confirmed.owner_pid, signal.SIGKILL)
        logging.error('eac process killed uuid:%s pid: %d',
                      mount_uuid, confirmed.owner_pid)
        return True
    except OSError as error:
        if error.errno == errno.ESRCH:
            return False
        raise RuntimeError(
            'Fail to kill eac process when drop eac mount, uuid:%s, error:%s' %
            (mount_uuid, error))

def drop_unas_mount(state, watchdog, state_file_dir, state_file):
    mount_uuid = state['mountuuid']
    mount_point = state['mountpoint']
   
    try: 
        # Refresh under the caller's UUID lock. The snapshot which started the
        # grace period may predate a remount or a completed state transition.
        unas_proc_mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
        if mount_uuid.startswith(BIND_ROOT_PREFIX):
            if not check_unas_bindroot_ref_zero(
                    mount_uuid, mount_point, unas_proc_mounts):
                logging.info(
                    'Cancel cleanup because bindroot has active references, '
                    'mount_uuid:%s', mount_uuid)
                if 'fail_check_time' in state:
                    del state['fail_check_time']
                    rewrite_state_file(state, state_file_dir, state_file)
                return False
            if not clean_bindroot(mount_uuid, mount_point, state):
                # If umount has failed for a long time, killing EFC is an
                # intentional last resort. Recheck that no bind reference was
                # added while clean_bindroot was running before doing so.
                current_time = time.time()
                unas_proc_mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
                if (state['fail_check_time'] + UNAS_UMOUNT_FAIL_TIMEOUT < current_time
                        and check_unas_bindroot_ref_zero(
                            mount_uuid, mount_point, unas_proc_mounts)):
                    kill_process_uuid(
                        mount_uuid, UNAS_UMOUNT_KILL_PROCESS_MIN_ALIVE)
                return False
        elif is_unas_mounted(
                state, mount_uuid + ':' + state['mountpath'], unas_proc_mounts):
            logging.info(
                'Cancel cleanup because mount is present again, mount_uuid:%s',
                mount_uuid)
            if 'fail_check_time' in state:
                del state['fail_check_time']
                rewrite_state_file(state, state_file_dir, state_file)
            return False

        # Recheck immediately before killing. This is deliberately separate
        # from the check above because bindroot cleanup can change mount state.
        unas_proc_mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
        if is_unas_process_mount_present(state, unas_proc_mounts):
            logging.info(
                'Cancel cleanup before kill because mount is present, '
                'mount_uuid:%s', mount_uuid)
            if 'fail_check_time' in state:
                del state['fail_check_time']
                rewrite_state_file(state, state_file_dir, state_file)
            return False

        # try kill eac process for safety
        kill_process_uuid(mount_uuid)
      
        # double check /proc/mounts after kill process
        unas_proc_mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
        local_mount_dns = state['mountuuid'] + ':' + state['mountpath']
        drop = True
        if is_unas_mounted(state, local_mount_dns, unas_proc_mounts):
            drop = False
        if is_unas_bindroot_mounted(state, unas_proc_mounts):
            drop = False

        # cleanup files
        if drop:
            logging.info('start clean eac mount files, %s', mount_uuid)
            clean_shm_files(mount_uuid, mount_point, watchdog)
            clean_up_dadi_caches(mount_uuid, state)
            clean_up_cgroup_workspace(mount_uuid)
            clean_up_unas_workspace(mount_uuid)
            clean_up_unas_state(state_file_dir, state_file, state)
            logging.info('success clean eac mount files, %s', mount_uuid)
            return True
        else:
            logging.error('fail clean eac mount files, mount_point still exists, %s', mount_uuid)
        return False

    except Exception as e:
        logging.exception('drop eac mount failed: uuid:%s, msg=%s', mount_uuid, str(e))
        raise

def valid_mountpoint_for_prometheus(mountpoint):
    # /var/lib/kubelet/pods/${pod_uid}/volumes/kubernetes.io~csi/${sub_remotepath}/...
    sp = mountpoint.split('/')
    return len(sp) >= 9 and sp[4] == 'pods' and sp[6] == 'volumes' and (sp[7] == 'kubernetes.io~csi' or sp[7] == 'alicloud~nas')

def leach_metrics_keys(state):
    mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
    keys_from_mounts = set()
    valid_keys = set()
    invalid_keys = set()
    mount_uuid = state['mountuuid']

    for mp in mounts:
        # 跳过不属于该root的mount point
        if not mount_uuid == mp.server.split(':')[0]:
            continue
        # 跳过不符合pod挂载路径的mount point
        if not valid_mountpoint_for_prometheus(mp.mountpoint):
            continue

        mp_elements = mp.mountpoint.split('/')
        if mp_elements[6] == 'volumes':
            remote_path = mp_elements[8]
        else:
            remote_path = mp_elements[7]
        # 从mount point中筛选出有效的pod挂载
        keys_from_mounts.add(mp_elements[5] + '/' + remote_path)

    keys_from_state = state.get('monitor_metrics_paths')
    for mkey in keys_from_state.keys():
        if mkey not in keys_from_mounts:
            invalid_keys.add(mkey)
        else:
            valid_keys.add(mkey)

    return valid_keys, invalid_keys

def larger_command(command_a, command_b):
    if command_a['version'].split('.') >= command_b['version'].split('.'):
        return command_a
    return command_b

def merge_command_contents(*configs):
    merged = {}
    for conf in configs:
        if conf is None or 'commands' not in conf:
            continue
        for key, command in conf['commands'].items():
            if 'version' not in command:
                continue
            if key not in merged:
                merged[key] = command
            else:
                merged[key] = larger_command(merged[key], command)
    return merged

# METRICS_FILENAME 与 daemon /metrics（unas src/http_server/metrics.c
# metrics_service_process）的输出按行序一一位置映射。daemon（unas）与
# watchdog（alinas-utils）可能跨版本部署，/metrics 输出行数可能多于或少于
# 本列表，写文件循环必须容忍行数不一致（见 update_monitor_metrics）。
# 约定：新增指标文件只能在此追加，不得调整既有顺序；对应地，daemon 侧
# /metrics 也只允许在末尾追加新行，不得改动既有行的顺序和内容。
METRICS_FILENAME = [
    'capacity_counter',
    'inodes_counter',
    'throughput_counter',
    'iops_counter',
    'latency_counter',
    'posix_counter',
    'posix_latency_counter',
    'tier_counter',
    'ioc_counter',
    'backend_throughput_counter',
    'backend_iops_counter',
    'backend_latency_counter',
    # 历史拼写错误（qps_ounter），下游按文件名读取，保持不变以兼容
    'backend_meta_qps_ounter',
    'backend_meta_latency_counter',
    # 以下两项对应 unas d5aad6131 起 /metrics 末尾新增的两行
    # （backend commit 耗时/次数、tiering 读写流量）
    'backend_commit_counter',
    'backend_tiering_throughput_counter'
]

def update_monitor_metrics(state):
    if 'monitor_metrics_paths' in state:
        socket_path = '%s/%s.monitor.sock' % (EFC_WORKSPACE_DIR, state['mountuuid'])
        curl_cmd = 'curl --unix-socket %s 1/metrics' % socket_path
        try:
            metrics = os.popen(curl_cmd).read().strip().split('\n')
            metrics_types = len(METRICS_FILENAME)
            if len(metrics) <= 0:
                return

            valid_keys, invalid_keys = leach_metrics_keys(state)
            for k in valid_keys:
                dirname = '%s/%s' % (EFC_WORKSPACE_DIR, k)
                if not os.path.exists(dirname):
                    os.makedirs(dirname, exist_ok=True)

                # daemon 与 watchdog 可能跨版本：/metrics 行数可能多于
                # （新 daemon 追加指标行）或少于（老 daemon）METRICS_FILENAME
                # 项数，按两者较小值截断，避免索引越界，同时保证
                # monitor_metrics_paths 里所有 pod 目录都能被更新
                for i in range(min(len(metrics), metrics_types)):
                    filename = '%s/%s' % (dirname, METRICS_FILENAME[i])
                    with open(filename, 'w') as f:
                        f.write(metrics[i])

            # 清理掉残留的挂载点统计数据
            for key in invalid_keys:
                invalid_dir_path = '%s/%s' % (EFC_WORKSPACE_DIR, key)
                if os.path.exists(invalid_dir_path):
                    logging.warning('found invalid key after leach, cleaning metrics path %s' % invalid_dir_path)
                    shutil.rmtree(invalid_dir_path)

        except Exception as e:
            logging.exception('update monitor metrics fail: msg=%s', str(e))


def skip_check_unas_mounts():
    # when hot upgrade in multi-tenancy, watchdog with wrong version don't need to check mounts
    # 1. new version watchdog don't need to check mounts before sidecar_version updated
    # 2. old version watchdog don't need to check mounts after sidecar_version updated
    try:
        local_version = os.environ.get('SIDECARSET_VERSION')
        if local_version is None:
            return False
        with open('/var/run/efc/sidecar_version') as f:
            cur_version = f.read().strip()
            if int(cur_version) != int(local_version):
                return True
            else:
                return False
    except Exception as e:
        logging.warning('check sidecarSet version fail:%s', str(e))
        return False

def check_unas_mounts(watchdog, state_file_dir=STATE_FILE_DIR):
    if skip_check_unas_mounts():
        return {}
    unas_proc_mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
    state_files = get_files_with_prefix(state_file_dir, 'eac-')
    state_files.update(get_files_with_prefix(state_file_dir, 'efc-'))

    unas_mounts = {}
    try:
        for _, state_file in state_files.items():
            try:
                state = watchdog.load_state_file(state_file_dir, state_file)
                if not state:
                   continue

                mount_uuid = state['mountuuid']
                uuid_lock_name = state['mountkey']
                with lock_state_file(state_file_dir, uuid_lock_name, UNAS_LOCK_STATEFILE_TIMEOUT):
                    if skip_check_unas_mounts():
                        return unas_mounts
                    # get state again with uuid lock held
                    state = watchdog.load_state_file(state_file_dir, state_file)
                    if not state:
                        continue
                    if (state.get('mountuuid') != mount_uuid
                            or state.get('mountkey') != uuid_lock_name):
                        logging.warning(
                            'Skip EFC check because state identity changed while '
                            'waiting for UUID lock, state_file:%s', state_file)
                        continue

                    local_mount_dns = (
                        state['mountuuid'] + ':' + state['mountpath'])
                    bind_tag = state.get(BIND_TAG, '')
                    sessmgr_required = state.get(SESSMGR_REQUIRED, True)
                    unas_state = UnasState(
                        state['mountuuid'], state['mountpoint'],
                        state['mountpath'], state['mountcmd'],
                        state['mountkey'], bind_tag, sessmgr_required)

                    probe = efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)
                    is_running = probe.state == efc_process.EFC_RUNNING
                    # Keep the single loop snapshot for healthy mounts. Before
                    # any missing-mount or non-running action, refresh under
                    # the UUID lock so mount and process state describe the
                    # same serialized workflow point.
                    if (not is_running
                            or not is_unas_mounted(
                                state, local_mount_dns, unas_proc_mounts)):
                        unas_proc_mounts = get_current_unas_mounts(
                            MOUNT_TYPE_ALL)
                    if is_unas_bindroot_mounted(state, unas_proc_mounts) and not is_running:
                        pass
                    elif not is_unas_mounted(state, local_mount_dns, unas_proc_mounts):
                        _clear_unas_restart(mount_uuid)
                        current_time = time.time()
                        if 'fail_check_time' in state:
                            if state['fail_check_time'] + UNAS_MOUNT_FAIL_MAX_CHECK_TIME < current_time:
                                logging.info('Unmount grace period expired for eac mount: %s', state_file)
                                drop_unas_mount(state, watchdog, state_file_dir, state_file)
                        else:
                            logging.info('No eac mount found for "%s"', state_file)
                            state['fail_check_time'] =  current_time
                            rewrite_state_file(state, state_file_dir, state_file)
                        continue
     
                    if 'fail_check_time' in state:
                        del state['fail_check_time']
                        rewrite_state_file(state, state_file_dir, state_file)

                    if probe.state == efc_process.EFC_RUNNING:
                        _clear_zombie_detection(mount_uuid)
                        if mount_uuid in restart_attempt_times:
                            _complete_unas_restart(unas_state, probe)
                        check_unas_process_mem(unas_state, probe)
                    elif probe.state == efc_process.EFC_DEAD:
                        _clear_zombie_detection(mount_uuid)
                        if (os.path.exists('%s/%s' % (EFC_WORKSPACE_DIR, "sidecar_exit"))
                                and not os.path.exists(probe.lock_path)):
                            # happens in vfuse environment
                            # when efc exited safely after cleaning up its workspace while leaving a mount record in vfuse
                            # in this case, we ignore it
                            logging.info(
                                'Check eac status failed, mount_uuid:%s, '
                                'no restart because efc lock not exist', mount_uuid)
                        else:
                            confirmed = efc_process.probe_efc(
                                mount_uuid, EFC_WORKSPACE_DIR)
                            if confirmed.state == efc_process.EFC_DEAD:
                                logging.info(
                                    'Check eac status failed, mount_uuid:%s, try restart',
                                    mount_uuid)
                                restart_unas_process(
                                    unas_state, expected_probe=confirmed)
                            else:
                                logging.info(
                                    'Cancel EFC restart because state changed, '
                                    'mount_uuid:%s state:%s reason:%s',
                                    mount_uuid, confirmed.state, confirmed.reason)
                    elif probe.state == efc_process.EFC_ZOMBIE_LOCKED:
                        detach_result = try_remove_efc_lock_when_zombie(
                            mount_uuid, probe)
                        if detach_result in (
                                efc_process.DETACH_DETACHED,
                                efc_process.DETACH_RELEASED):
                            logging.info(
                                'Check eac status failed, mount_uuid:%s, try restart, '
                                'zombie lock detached or released',
                                mount_uuid)
                            restart_unas_process(
                                unas_state, expected_probe=probe)
                    else:
                        _clear_zombie_detection(mount_uuid)
                        logging.error(
                            'Skip EFC restart, mount_uuid:%s state:%s '
                            'owner_pid:%s reason:%s',
                            mount_uuid, probe.state, probe.owner_pid, probe.reason)

                    update_monitor_metrics(state)

            except MemoryError:
                raise
            except Exception as e:
                logging.exception('Check eac mounts failed: msg=%s', str(e))
                time.sleep(5)

        # clean up discard mount log files
        schedule_clean_up_mount_files(LOG_DIR, state_file_dir)

    except MemoryError:
        raise
    except Exception as e:
        logging.exception('Check eac mounts failed: msg=%s', str(e))
        time.sleep(5)
    
    return unas_mounts

def check_sessmgr_required(watchdog, state_file_dir=STATE_FILE_DIR):
    sessmgr_required = False
    state_files = get_files_with_prefix(state_file_dir, 'eac-')
    state_files.update(get_files_with_prefix(state_file_dir, 'efc-'))

    for _, state_file in state_files.items():
        try:
            state = watchdog.load_state_file(state_file_dir, state_file)
            if not state:
                continue
            # upgrade from old version
            if SESSMGR_REQUIRED not in state or state[SESSMGR_REQUIRED]:
                sessmgr_required = True
                break
        except Exception as e:
            logging.exception('Check eac mounts failed: msg=%s', str(e))
            return True

    return sessmgr_required

def check_child_procs(child_procs):
    for proc in child_procs:
        proc.poll()
        if proc.returncode is not None:
            logging.warning('Child proxy process %d has exited, returncode=%d', proc.pid, proc.returncode)
            child_procs.remove(proc)


def parse_arguments(args=None):
    if args is None:
        args = sys.argv

    if '-h' in args[1:] or '--help' in args[1:]:
        sys.stdout.write('Usage: %s [--version] [-h|--help]\n' % args[0])
        sys.exit(0)

    if '--version' in args[1:]:
        sys.stdout.write('%s Version: %s\n' % (args[0], get_version()))
        sys.exit(0)


def assert_root():
    if os.geteuid() != 0:
        sys.stderr.write('only root can run aliyun-alinas-mount-watchdog\n')
        sys.exit(1)


def assert_py3():
    version_info = sys.version_info
    major = version_info[0]
    if major < 3:
        fatal_error('only python3 is supported!')

def delete_preload_env():
    try:
        del os.environ["LD_PRELOAD"]
    except Exception as e:
        pass

def check_env():
    assert_root()
    assert_py3()
    delete_preload_env()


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

    def getfloat(self, section, key, default, minvalue, maxvalue):
        try:
            value = self._config.getfloat(section, key)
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

    def has_option(self, section, key):
        return self._config.has_option(section, key)

# If the file not exists, no side effects
def read_config(config_file=CONFIG_FILE):
    p = ConfigParser()
    files_loaded = p.read(config_file)
    return SafeConfig(p, config_file, configfile_error=not files_loaded)


def resolve_dns(dns):
    return socket.gethostbyname(dns)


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


class EventItem(object):
    def __init__(self, data, callback):
        self.data = data
        self.callback = callback

    def __lt__(self, other):
        return other


class EventWaiter(object):
    def __init__(self):
        self._interrupted = threading.Condition()
        self._has_pending_interruption = False
        self._events = []

    def clear(self):
        self._events.clear()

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
            expired_at, item = heapq.heappop(self._events)
            tasks.append((expired_at, item.data, item.callback))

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
        heapq.heappush(self._events, (expired_at, EventItem(data, callback)))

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

    def __init__(self, config, watchdog, state_file_dir=STATE_FILE_DIR):
        self._state_file_dir = state_file_dir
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

        logging.warning('Ping timeout: local_dns=%s, mountpoint=%s, timeout=%s',
                        pingtask.local_dns,
                        pingtask.mountpoint,
                        pingtask.timeout)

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

            #timeout = state.get('timeo', 30) / 2
            timeout = 1800
            mountpoint = state.get('mountpoint', None)
            if not mountpoint:
                logging.error('Mountpath is not specified: local_dns=%s', local_dns)
                mountpoint = '/'

            # for unas and nfs mounts, just ping dns to keepalive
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

    def _safe_remove(self, state_file_path):
        logging.warning('Remove aged corrupted state file %s', state_file_path)
        try:
            os.unlink(state_file_path)
        except Exception:
            pass


class NasAgentLogger(object):
    def __init__(self, config):
        self._max_bytes = config.getint(NAS_AGENT_CONFIG_SECTION, 'logging_max_bytes',
                                        default=1048576, minvalue=1048576, maxvalue=1048576 * 16)
        self._file_count = config.getint(NAS_AGENT_CONFIG_SECTION, 'logging_file_count', default=8, minvalue=1, maxvalue=16)
        self._lock = threading.Lock()
        self._loggers = {}

    def _has_obsolete(self, log_file):
        return os.path.exists(log_file) and os.stat(log_file).st_size > 0

    def _create_logger(self, region):
        region_dir = os.path.join(NAS_AGENT_LOG_DIR, region)
        os.makedirs(region_dir, exist_ok=True)
        region_file = os.path.join(region_dir, NAS_AGENT_LOG_FILE)
        handler = RotatingFileHandler(region_file, maxBytes=self._max_bytes, backupCount=self._file_count)
        if self._has_obsolete(region_file):
            handler.doRollover()
        handler.setFormatter(logging.Formatter(fmt='%(message)s'))

        logger = logging.getLogger(region)
        logger.setLevel(logging.WARNING)
        logger.addHandler(handler)
        logger.propagate = False

        self._loggers[region] = logger

    def rollover(self):
        self._lock.acquire()
        try:
            for logger in self._loggers.values():
                handler = logger.handlers[0]
                if self._has_obsolete(handler.baseFilename):
                    handler.doRollover()
        except Exception as e:
            logging.error('Fail to rollover, error: %s', str(e))
        finally:
            self._lock.release()

    def submit(self, region, record):
        self._lock.acquire()
        try:
            if region not in self._loggers:
                self._create_logger(region)
            self._loggers[region].warning(json.dumps(record))
        except Exception as e:
            logging.error('Fail to dispatch log to %s, error: %s', region, str(e))
        finally:
            self._lock.release()


def get_node_id(state_file_dir, mount_uuid):
    """Get nodeid from state file's mountcmd field for given mount_uuid"""
    state_file_name = unas_state_file_name(mount_uuid)
    state_file_path = os.path.join(state_file_dir, state_file_name)
    try:
        with open(state_file_path) as f:
            state = json.load(f)
            mountcmd = state.get('mountcmd', '')
            # nodeid is in -o options, comma-separated: ...,node_id=xxx,...
            match = re.search(r'(?:^|,)node_id=([^,\s]+)', mountcmd)
            if match:
                return match.group(1)
    except (IOError, ValueError, KeyError) as e:
        logging.debug('Failed to get nodeid from state file %s: %s', state_file_path, str(e))
    return ""


def parse_mountpoint(mountpoint):
    for fs_cat, mp_pat in NAS_AGENT_MOUNTPOINT_PATTERNS.items():
        mp_match = mp_pat.match(mountpoint)
        if mp_match is None:
            continue
        fsid, region = map(mp_match.group, ['fsid', 'region'])
        fstype = fs_cat
        if fs_cat == 'cpfs':
            fstype = fsid.split('-')[0]
        elif fs_cat == 'extreme':
            fsid = 'extreme-' + fsid
        elif fs_cat == 'oss-acc':
            fstype = 'oss'
            if region.startswith('cn-'):
                region_parts = region.split('-')
                if len(region_parts) > 2:
                    region = '-'.join(region_parts[:-1])
            else:
                while region and (region[-1] < '0' or region[-1] > '9'):
                    region = region[:-1]
        return fsid, fstype, region
    return None, None, None


class Command(object):
    EVENT_ADD_MOUNT = "ADD_MOUNT"
    EVENT_DEL_MOUNT = "DEL_MOUNT"
    EVENT_PID_CHANGED = "PID_CHANGED"

    def __init__(self, hostaddr, name, content):
        self._hostaddr = hostaddr
        self._name = name
        self._target = content.get('target', name)
        self._version = content.get('version')
        self._task = content.get('task', 'echo "missing task"')
        self._interval = content.get('interval', sys.maxsize)
        self._event = content.get('event')
        self._rules = content.get('rules', None)
        self._client_type = content.get('client_type', NAS_AGENT_CLIENT_TYPE_ALL)
        self._precondition = content.get('precondition', None)
        self._ignore_error = content.get('ignore_error', None)
        self._format = content.get('format', None)
        self._key = content.get('key', None)

    @property
    def name(self):
        return self._name

    @property
    def target(self):
        return self._target

    @property
    def version(self):
        return self._version

    @property
    def is_periodic(self):
        return self.event is None

    @property
    def interval(self):
        return self._interval

    @property
    def event(self):
        return self._event

    @property
    def client_type(self):
        return self._client_type

    @property
    def is_independent(self):
        return (not NAS_AGENT_OPID_PATTERN.search(self._task) and
                not NAS_AGENT_PID_PATTERN.search(self._task) and
                not NAS_AGENT_UUID_PATTERN.search(self._task) and
                not NAS_AGENT_CONNID_PATTERN.search(self._task) and
                not NAS_AGENT_PATH_PATTERN.search(self._task) and
                not NAS_AGENT_MOUNTPOINT_PATTERN.search(self._task))
    
    @property
    def format(self):
        return self._format

    @property
    def key(self):
        return self._key
    
    def match_client_type(self, client_type):
        if self.client_type == NAS_AGENT_CLIENT_TYPE_ALL:
            return True
        if self.client_type == NAS_AGENT_CLIENT_TYPE_NFS:
            return client_type in [NAS_AGENT_CLIENT_TYPE_NFS_V3, NAS_AGENT_CLIENT_TYPE_NFS_V4]
        return self.client_type == client_type

    def tasks(self, mount_entities, args=None):
        if self.is_independent:
            regions = set(e.region for e in mount_entities)
            return [("", "", "", regions, self._precondition, self._task, self._ignore_error)]
        elif self.is_periodic:
            tasks = []
            for client_type, pid, uuid, connid, fsid, nodeid, _, region, _, entries in mount_entities:
                if not self.match_client_type(client_type):
                    continue
                task = self._task
                task = re.sub(NAS_AGENT_PID_PATTERN, str(pid), task)
                task = re.sub(NAS_AGENT_UUID_PATTERN, uuid, task)
                task = re.sub(NAS_AGENT_CONNID_PATTERN, str(connid), task)
                # choose first mountpoint for efc bindmount or same nfs device
                mountpoint = entries[0][1]
                task = re.sub(NAS_AGENT_MOUNTPOINT_PATTERN, mountpoint, task)
                precondition = self._precondition
                if precondition:
                    precondition = re.sub(NAS_AGENT_UUID_PATTERN, uuid, precondition)
                tasks.append((uuid, fsid, nodeid, [region], precondition, task, self._ignore_error))
            return tasks
        elif self.event == self.EVENT_ADD_MOUNT or self.event == self.EVENT_DEL_MOUNT:
            path, mountpoint, (client_type, pid, uuid, connid, fsid, nodeid, _, region, _, _) = args
            if not self.match_client_type(client_type):
                return tasks
            task = self._task
            task = re.sub(NAS_AGENT_PID_PATTERN, str(pid), task)
            task = re.sub(NAS_AGENT_UUID_PATTERN, uuid, task)
            task = re.sub(NAS_AGENT_CONNID_PATTERN, str(connid), task)
            task = re.sub(NAS_AGENT_PATH_PATTERN, path, task)
            task = re.sub(NAS_AGENT_MOUNTPOINT_PATTERN, mountpoint, task)
            precondition = self._precondition
            if precondition:
                precondition = re.sub(NAS_AGENT_UUID_PATTERN, uuid, precondition)
            return [(uuid, fsid, nodeid, [region], precondition, task, self._ignore_error)]
        else:
            opid, (client_type, pid, uuid, connid, fsid, nodeid, _, region, _, _) = args
            if not self.match_client_type(client_type):
                return tasks
            task = self._task
            task = re.sub(NAS_AGENT_OPID_PATTERN, str(opid), task)
            task = re.sub(NAS_AGENT_PID_PATTERN, str(pid), task)
            task = re.sub(NAS_AGENT_UUID_PATTERN, uuid, task)
            task = re.sub(NAS_AGENT_CONNID_PATTERN, str(connid), task)
            precondition = self._precondition
            if precondition:
                precondition = re.sub(NAS_AGENT_UUID_PATTERN, uuid, precondition)
            return [(uuid, fsid, nodeid, [region], precondition, task, self._ignore_error)]

    def _parse_json_format(self, last_result, exe_time, output):
        try:
            output = json.loads(output)
        except Exception as e:
            logging.error('Cannot parse json output %s: %s', output, str(e))
            return None

        fields = {}
        inner = output.get(self._key)
        if inner is None:
            return None
        for rule in self._rules:
            name, target, rtype = rule.get('name'), rule.get('target'), rule.get('type')
            subkey = rule.get('subkey')
            if target is None:
                target = name

            if subkey:
                sub_obj = inner.get(subkey)
                sub_inner = sub_obj if isinstance(sub_obj, dict) else inner
            else:
                sub_inner = inner

            value = sub_inner.get(name)
            if value is None:
                continue

            if rtype == 'raw':
                fields[target] = value
                continue

            if last_result is None:
                continue
            last_exe_time, last_output = last_result
            try:
                last_output = json.loads(last_output)
            except Exception:
                continue
            last_inner = last_output.get(self._key) if isinstance(last_output, dict) else None
            if not isinstance(last_inner, dict):
                continue

            if subkey:
                last_sub_obj = last_inner.get(subkey)
                last_sub_inner = last_sub_obj if isinstance(last_sub_obj, dict) else last_inner
            else:
                last_sub_inner = last_inner

            duration = (exe_time - last_exe_time).total_seconds()
            if duration <= 0:
                continue

            last_value = last_sub_inner.get(name)
            if last_value is None:
                continue

            if rtype == 'complex':
                expr = rule.get('expr')
                if not (expr and expr.get('type') == 'div'):
                    continue
                divisor = expr.get('divisor')
                divisor_value = sub_inner.get(divisor)
                last_divisor_value = last_sub_inner.get(divisor)
                if divisor_value is None or last_divisor_value is None:
                    continue
                num = value - last_value
                divisor_diff = divisor_value - last_divisor_value
                if num < 0 or divisor_diff <= 0:
                    continue
                fields[target] = num / divisor_diff
            elif rtype == 'compute':
                num = value - last_value
                if num < 0:
                    continue
                fields[target] = num / duration
        return fields

    def _parse_json_io_stat(self, last_result, result):
        """
        Parse efc io/stat JSON output and compute average latency for each metric.
        
        This method handles the JSON format returned by:
        curl -sS --unix-socket /var/run/efc/<uuid>.monitor.sock 'http://host/v1/io/stat'
        
        JSON structure:
        {
            "metric_name": ["kqueue", "uqueue", ...],  # metric names
            "io_stat": [
                {
                    "io_name": "getattr",              # operation name
                    "io_count": [n1, n2, ...],         # call counts per metric
                    "io_latency": [t1, t2, ...]        # total latency per metric
                },
                ...
            ]
        }
        
        Output fields are dynamically generated as: {io_name}_{metric}_time
        Value = (latency_diff) / (count_diff), representing average latency per call.
        """
        exe_time, output = result
        if last_result is None:
            return None
        last_exe_time, last_output = last_result
        
        try:
            data = json.loads(output)
            last_data = json.loads(last_output)
            
            metric_names = data.get('metric_name', [])
            io_stat_list = data.get('io_stat', [])
            last_io_stat_list = last_data.get('io_stat', [])
            
            # Build dict for last data lookup by io_name
            last_io_stat_dict = {item['io_name']: item for item in last_io_stat_list}
            
            fields = {}
            for io_item in io_stat_list:
                io_name = io_item.get('io_name')
                if not io_name or io_name not in last_io_stat_dict:
                    continue
                    
                last_io_item = last_io_stat_dict[io_name]
                io_latency = io_item.get('io_latency', [])
                io_count = io_item.get('io_count', [])
                last_io_latency = last_io_item.get('io_latency', [])
                last_io_count = last_io_item.get('io_count', [])
                
                # Calculate average latency for each metric
                for i, metric in enumerate(metric_names):
                    if i >= len(io_latency) or i >= len(io_count):
                        continue
                    if i >= len(last_io_latency) or i >= len(last_io_count):
                        continue
                    
                    lat_diff = io_latency[i] - last_io_latency[i]
                    count_diff = io_count[i] - last_io_count[i]
                    
                    # Only output if there are new calls (count_diff > 0)
                    if lat_diff >= 0 and count_diff > 0:
                        field_name = f"{io_name}_{metric}_time"
                        fields[field_name] = lat_diff / count_diff
            
            return fields
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            logging.error('Failed to parse json_io_stat output: %s', str(e))
            return None

    def _parse_json_op_rate(self, last_result, result, metric, suffix='', only_ops=None):
        """
        Compute per-op QPS from efc io/stat JSON output.

        For each operation, QPS = (io_count[metric]_diff) / duration, where the
        metric column is located by name in metric_name (version-independent).
        Output field is "{io_name}{suffix}".
        """
        exe_time, output = result
        if last_result is None:
            return None
        last_exe_time, last_output = last_result

        try:
            data = json.loads(output)
            last_data = json.loads(last_output)

            metric_names = data.get('metric_name', [])
            if metric not in metric_names:
                logging.warning('%s metric "%s" not in io/stat output', self.name, metric)
                return None
            idx = metric_names.index(metric)

            duration = (exe_time - last_exe_time).total_seconds()
            if duration <= 0:
                return None

            last_io_stat_dict = {item['io_name']: item for item in last_data.get('io_stat', [])}

            fields = {}
            for io_item in data.get('io_stat', []):
                io_name = io_item.get('io_name')
                if not io_name or io_name not in last_io_stat_dict:
                    continue
                if only_ops is not None and io_name not in only_ops:
                    continue

                io_count = io_item.get('io_count', [])
                last_io_count = last_io_stat_dict[io_name].get('io_count', [])
                if idx >= len(io_count) or idx >= len(last_io_count):
                    continue

                count_diff = io_count[idx] - last_io_count[idx]
                if count_diff < 0:
                    continue
                fields[f"{io_name}{suffix}"] = count_diff / duration

            return fields
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            logging.error('Failed to parse json_op_rate output: %s', str(e))
            return None

    def _parse_json_io_stat_long_tail(self, result):
        """
        Parse efc io/percentile JSON output (p90 and p99 latency)
        
        This method handles the JSON format returned by:
        curl -sS --unix-socket /var/run/efc/<uuid>.monitor.sock 'http://host/v1/io/percentile/rotate?type=snapshot'
        
        JSON structure:
        {
            "metric_name": ["kqueue", "uqueue", ...],  # metric names
            "io_stat": [
                {
                    "percentile": "precentile 99",
                    "op_type": [
                        {
                            "op_name": "getattr",
                            "io_latency": [l1, l2, ...] # latency of each <metrics_name> of <op_name> at <precentile>
                        }
                    ]
                },
                {
                    "percentile": "precentile 90",
                    "op_type": [
                        {
                            "op_name": "getattr",
                            "io_latency": [l1, l2, ...] # latency of each <metrics_name> of <op_name> at <precentile>
                        }
                    ]
                }
            ]
        }
        Only output non-zero record
        """
        _, output = result
        try:
            data = json.loads(output)
            
            metrics_names = data.get('metric_name', [])
            io_stat_list = data.get('io_stat', [])
            
            fields = {}
            for percentile_item in io_stat_list:
                percentile = percentile_item.get("percentile", None)
                op_type = percentile_item.get("op_type", [])
                if percentile is None or not op_type:
                    continue
                percentile = percentile.split(" ")[-1]
                for op_item in op_type:
                    op_name = op_item.get("op_name", None)
                    io_latency = op_item.get("io_latency", [])
                    if op_name is None or not io_latency:
                        continue
                    for i, metric in enumerate(metrics_names):
                        if i >= len(io_latency):
                            continue
                        latency = float(io_latency[i])
                        if latency <= 0:
                            continue
                        field_name = f"{op_name}_{metric}_p{percentile}"
                        fields[field_name] = latency
            return fields
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            logging.error('Failed to parse json_io_stat_long_tail output: %s', str(e))
            return None
        
    def _parse_json_io_burst(self, result):
        """
        Parse efc io/burst JSON output (burst of each op)
        
        This method handles the JSON format returned by:
        curl -sS --unix-socket /var/run/efc/<uuid>.monitor.sock 'http://host/v1/io/burst'
        
        JSON structure:
        {
            "resolution" : "1.0000", # interval of each record, 1s default, can't change dynamically
            "window_name": ["window1", "window2", ...], # for human view, we can ignore here
            "io_stat" : [
                {
                    "op_name": "getattr",
                    "qps": [q1, q2, ...]
                }
                ...
            ]
        }
        Only output non-zero record
        """
        _, output = result
        try:
            data = json.loads(output)
            
            resolution = data.get('resolution', [])
            io_burst_list = data.get('io_stat', [])
            
            fields = {}
            for io_burst_item in io_burst_list:
                op_name = io_burst_item.get("op_name", None)
                qps = io_burst_item.get("qps", [])
                if op_name is None or not qps:
                    continue
                for i, v in enumerate(qps):
                    value = float(v)
                    if value <= 0:
                        continue
                    if "throughput" in op_name:
                        field_name = f"{op_name}_now-{str(i+1)}s"
                    else:
                        field_name = f"{op_name}_qps_now-{str(i+1)}s"
                    fields[field_name] = value
            return fields
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            logging.error('Failed to parse json_io_burst output: %s', str(e))
            return None
    
    def _parse_fuse_io_stat(self, last_result, result):
        """
        Parse fuse io stat, output total reqs of each op, and compute
        qps / avg latency from the delta between the current result and
        the last result.

        format is (words are all lower case and sorted):

        FUSE_LOOKUP: total reqs: 13593, tot_time_avg: 58
        FUSE_MKNOD: total reqs: 3, tot_time_avg: 31507
        FUSE_MKDIR: total reqs: 5535, tot_time_avg: 32
        FUSE_OPEN: total reqs: 3863537, tot_time_avg: 10
        FUSE_CREATE: total reqs: 7903, tot_time_avg: 40
        FUSE_WRITE: total reqs: 3848217, tot_time_avg: 50
        FUSE_GETATTR: total reqs: 3874757, tot_time_avg: 15
        FUSE_SETATTR: total reqs: 1195666, tot_time_avg: 109

        For each op:
            <op> = count  (total reqs)
            fuse_xxx_qps = (count - last_count) / interval
            fuse_xxx_avg_lat = (count * tot_time_avg - last_count * last_tot_time_avg)
                               / (count - last_count)
        """
        exe_time, output = result
        if not output:
            return None
        try:
            # The upstream shell pipeline lowercases the content and joins all
            # lines with spaces, so records look like:
            #   "fuse_lookup: total reqs: 13593, tot_time_avg: 58 "
            pattern = re.compile(
                r'fuse_(\w+):\s*total\s+reqs:\s*(\d+),\s*tot_time_avg:\s*(\d+)')
            fields = {}
            stats = {}
            for match in pattern.finditer(output):
                op = match.group(1)
                # Keep values as int (arbitrary precision) to prevent overflow
                count = int(match.group(2))
                tot_time_avg = int(match.group(3))
                stats[op] = (count, tot_time_avg)
                if count > 0:
                    fields[op] = count
            if last_result is None:
                return fields
            last_exe_time, last_output = last_result
            if not last_output:
                return fields
            last_stats = {}
            for match in pattern.finditer(last_output):
                last_stats[match.group(1)] = (int(match.group(2)), int(match.group(3)))
            interval = (exe_time - last_exe_time).total_seconds()
            if interval <= 0:
                logging.error('Invalid interval %s for fuse_io_stat', interval)
                return fields
            for op, (count, tot_time_avg) in stats.items():
                if op not in last_stats:
                    continue
                last_count, last_tot_time_avg = last_stats[op]
                delta_count = count - last_count
                if delta_count <= 0:
                    # Counter was reset or no new request, skip this op
                    continue
                fields[f"fuse_{op}_qps"] = delta_count / interval
                # Compute the delta of accumulated time in int space first,
                # since count * tot_time_avg may exceed float precision
                delta_total_time = count * tot_time_avg - last_count * last_tot_time_avg
                if delta_total_time <= 0:
                    continue
                fields[f"fuse_{op}_avg_lat"] = delta_total_time / delta_count
            return fields
        except (ValueError, TypeError) as e:
            logging.error('Failed to parse fuse_io_stat output: %s', str(e))
            return None


    def _match_rules(self, last_result, result):
        exe_time, output = result
        if not output:
            return None

        if self._format == 'json':
            return self._parse_json_format(last_result, exe_time, output)

        # efc_process_op_latency uses JSON format from curl, parse it directly
        # without predefined rules - fields are generated dynamically from JSON
        if self._name == 'efc_process_op_latency':
            return self._parse_json_io_stat(last_result, result)
        elif self._name == 'efc_process_op_qps':
            return self._parse_json_op_rate(last_result, result, 'uprocess')
        elif self._name == 'efc_process_op_qps_tiering':
            return self._parse_json_op_rate(
                last_result, result, 'tiering_rtotal', suffix='_tiering',
                only_ops={'setattr', 'read', 'write', 'remove', 'rename'})
        elif self._name == 'efc_p90_p99_io_latency':
            return self._parse_json_io_stat_long_tail(result)
        elif self._name == 'efc_burst_info':
            return self._parse_json_io_burst(result)
        elif self._name == 'efc_fuse_total_reqs':
            return self._parse_fuse_io_stat(last_result, result)

        # Other commands use predefined rules to extract fields from text output
        rows = output.split('\n')
        units = [[row, *row.split()] for row in rows]

        fields = {}
        for rule in self._rules:
            name, index, rtype, compute_type = rule.get('name'), rule.get('index'), rule.get('type'), rule.get("compute_type", None)
            if not name or index is None or not rtype:
                logging.error('Cannot parse rule %s in command %s', str(rule), self.name)
                return None
            if index < 0 or index >= len(units[0]):
                logging.warning('%s metric "%s" index %d is illegal for output "%s"', self.name, name, index, output)
                return None

            if rtype == 'compute':
                if last_result is None:
                    return None
                last_exe_time, last_output = last_result
                last_rows = last_output.split('\n')
                last_units = [[last_row, *last_row.split()] for last_row in last_rows]
                if len(last_units) != len(units) or len(last_units[0]) != len(units[0]):
                    logging.error('%s metric "%s" can not compute "%s" with "%s"', self.name, name, last_output, output)
                    return None
                num = (float(units[0][index]) - float(last_units[0][index]))
                den = 0
                if len(units) == 1:
                    den = (exe_time - last_exe_time).total_seconds()
                elif len(units) == 2:
                    den = float(units[1][index]) - float(last_units[1][index])
                if num < 0 or den <= 0:
                    continue
                else:
                    fields[name] = num / den
            elif rtype == 'raw':
                fields[name] = units[0][index]
            elif rtype == 'raw-nonzero':
                if float(units[0][index]) <= 0.0:
                    continue
                else:
                    fields[name] = units[0][index]
            elif rtype == 'json':
                try:
                    state = json.loads(units[0][index])
                except ValueError:
                    logging.error('%s metric "%s" unable to parse json from result of task "%s"', self.name, name, self._task)
                    return None
                fields.update(state)
            # 仅支持平铺的json结构
            elif rtype == 'json-compute':
                present_result = json.loads(units[0][index])
                if last_result is None:
                    continue
                last_exe_time, last_output_str = last_result
                try:
                    last_output = json.loads(last_output_str)
                except (ValueError, TypeError):
                    logging.error('%s metric "%s" failed to parse last JSON output for json-compute', self.name, name)
                    continue
                for key, curr_val in present_result.items():
                    try:
                        curr_num = float(curr_val)
                    except (TypeError, ValueError):
                        continue
                    # 获取上次的值，若不存在则默认为 0.0
                    last_val = last_output.get(key, 0.0)
                    try:
                        last_num = float(last_val)
                    except (TypeError, ValueError):
                        last_num = 0.0
                    if compute_type == "diff_time_avg":
                        diff = float(curr_num) - float(last_num)
                        den = (exe_time - last_exe_time).total_seconds()
                        compute_result = diff / den
                    else:
                        # 默认是diff，或者None，计算差值
                        compute_result = float(curr_num) - float(last_num)
                    if compute_result < 0:
                        # 计数器回绕，跳过该字段
                        continue
                    fields[key] = compute_result
            else:
                logging.error('%s metric "%s" unknown rule type %s', self.name, name, rtype)
        return fields

    def parse(self, uuid, fsid, nodeid, last_result, result):
        exe_time, output = result
        record = {
            'type': self.target,
            '__topic__': self.target,
            'hostaddr': self._hostaddr,
            'microtime': exe_time.strftime('%Y-%m-%d %H:%M:%S.%f'),
            'version': self.version,
        }
        if uuid:
            record.update({'mountuuid': uuid, 'fsid': fsid, 'nodeid': nodeid})

        # Commands without rules output raw content directly, except efc_process_op_latency
        # which parses JSON dynamically without predefined rules
        if self._rules is None:
            record.update({self.target: output})
        else:
            fields = self._match_rules(last_result, result)
            if fields is None or len(fields) == 0:
                return None
            record.update(fields)

        return record


class CommandTask(object):
    def __init__(self, epoch, env_monitor, command_name, command_args):
        self._epoch = epoch
        self._env_monitor = env_monitor
        self._command_name = command_name
        self._command_args = command_args

    @property
    def epoch(self):
        return self._epoch

    @property
    def command_name(self):
        return self._command_name

    def _execute(self, command_content, ignore_error=False):
        logging.debug('Run command %s at %s', self.command_name, time.time())
        exe_time, rc, stdout, _ = execute_with_timeout(command_content, 2, ignore_error)
        if rc != 0:
            return rc, None, None
        else:
            return rc, exe_time, stdout.strip()

    def run(self):
        try:
            command = self._env_monitor.get_command(self.epoch, self.command_name)
            if command is None:
                logging.info('Command %s with epoch %d is expired, skipped')
                return {}
            mount_entities = self._env_monitor.get_mount_entities()
            if command.is_periodic:
                tasks = command.tasks(mount_entities)
            else:
                tasks = command.tasks(mount_entities, self._command_args)
            results = {}
            for uuid, fsid, nodeid, regions, precondition, task, _ignore_error in tasks:
                if precondition:
                    rc, exe_time, output = self._execute(precondition, ignore_error=True)
                    if rc != 0:
                        continue
                ignore_error = False
                if _ignore_error and to_bool(_ignore_error):
                    ignore_error = True
                rc, exe_time, output = self._execute(task, ignore_error=ignore_error)
                if not output:
                    continue
                if self._command_args is None or not command.is_periodic:
                    last_result = None
                else:
                    last_result = self._command_args.get(uuid)
                record = command.parse(uuid, fsid, nodeid, last_result, (exe_time, output))
                if record is not None:
                    if not regions and self._env_monitor.default_region:
                        regions.add(self._env_monitor.default_region)
                    for region in regions:
                        NAS_AGENT_LOGGER.submit(region, record)
                results[uuid] = exe_time, output
            return results
        except Exception as e:
            logging.error('Run command %s failed: %s', self.command_name, str(e))
            return {}

    def done(self, results):
        try:
            command = self._env_monitor.get_command(self.epoch, self.command_name)
            if command is not None and command.is_periodic:
                task = CommandTask(self.epoch, self._env_monitor, self.command_name, results)
                self._env_monitor.push_task(command.interval, task)
        except Exception as e:
            logging.error('Fail to run callback for %s, error %s', self.command_name, str(e))


class NasAgentConfigTask(object):
    def __init__(self, config, env_monitor):
        self._fsid = None
        self._fstype = None
        self._region = None
        self._config = config
        self._env_monitor = env_monitor
        # endpoint_type: 'intranet' (default) or 'internet'
        # Priority: env NAS_AGENT_ENDPOINT_TYPE > config file > default 'intranet'
        self._endpoint_type = os.environ.get('NAS_AGENT_ENDPOINT_TYPE') or config.get(
            NAS_AGENT_CONFIG_SECTION, 'endpoint_type', default='intranet')

    @property
    def command_name(self):
        return '__check_nas_agent_config__'

    def _server_name(self, region):
        if region == 'cn-shanghai-finance':
            return 'cn-shanghai-finance-1'
        if region == 'cn-beijing-finance':
            return 'cn-beijing-finance-1'
        if region == 'cn-shenzhen-finance-1':
            return 'cn-shenzhen-finance'
        if region == 'cn-wulanchabu-oxs':
            return 'cn-wulanchabu'
        return region

    def _get_possible_mounts_from_last_mountpoint(self):
        mounts = []
        try:
            with open(LAST_MOUNTPOINT_FILE_PATH) as f:
                mountpoint = f.read()
                fsid, fstype, region = parse_mountpoint(mountpoint)
                if fsid is not None:
                    mounts.append((False, fsid, fstype, region))
        except Exception as e:
            if e.errno != errno.ENOENT:
                logging.error('Failed to read last mountpoint, error %s', str(e))
        return mounts

    def _get_possible_mounts_from_mountpoints_env(self):
        mounts = []
        try:
            if not os.environ.get(MOUNTPOINTS_ENV):
                return mounts
            j = json.loads(os.environ[MOUNTPOINTS_ENV])
            for mp in j["mountPoints"]:
                fsid, fstype, region = parse_mountpoint(mp["mountPointID"].strip())
                if fsid is not None:
                    mounts.append((True, fsid, fstype, region))
        except Exception as e:
            logging.error('Failed to _get_region_and_fsid from env, %s' % str(e))
        return mounts

    def _get_possible_mounts(self):
        mounts = []
        mounts.extend(self._get_possible_mounts_from_last_mountpoint())
        logging.info(f'mounts from last mountpoint: {mounts}')
        mounts.extend(self._get_possible_mounts_from_mountpoints_env())
        return mounts

    def _config_server(self, server_name):
        suffix = '-intranet' if self._endpoint_type == 'intranet' else ''
        return 'http://logtail.%s%s.log.aliyuncs.com' % (server_name, suffix)

    def _endpoint(self, server_name):
        suffix = '-intranet' if self._endpoint_type == 'intranet' else ''
        return '%s%s.log.aliyuncs.com' % (server_name, suffix)

    def _check_network(self, endpoint):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            sock.connect((endpoint, 80))
            return True
        except Exception as e:
            return False
        finally:
            sock.close()

    def _check_region(self, region, verbose):
        endpoint = self._endpoint(self._server_name(region))
        reachable = self._check_network(endpoint)
        if verbose and not reachable:
            logging.warning(f'endpoint {endpoint} of {region} is unreachable')
        return reachable

    def _nas_agent_config(self, server_name):
        config =  {
            'config_server_address': self._config_server(server_name),
            'data_server_list': [{
                'cluster': server_name,
                'endpoint': self._endpoint(server_name),
            }],
            "cpu_usage_limit": 0.4,
            "mem_usage_limit": 384,
            "max_bytes_per_sec": 20971520,
            "bytes_per_sec": 1048576,
            "buffer_file_num": 25,
            "buffer_file_size": 20971520,
            "buffer_map_num": 5,
            "streamlog_open": False,
            "streamlog_pool_size_in_mb": 50,
            "streamlog_rcv_size_each_call": 1024,
            "streamlog_formats": [],
            "streamlog_tcp_port": 11111,
        }
        working_hostname = os.environ.get('SLS_WORKING_HOSTNAME')
        if working_hostname is not None:
            config['working_hostname'] = working_hostname
        return config

    def _region_in_config(self):
        try:
            with open(NAS_AGENT_CONF_PATH) as f:
                conf = json.load(f)
                addr = conf['config_server_address']
                # Accept both intranet and internet domain forms
                return re.findall(r'http://logtail\.(.*?)(?:-intranet)?\.log\.aliyuncs\.com', addr)[0]
        except Exception as e:
            logging.error('Fail to read nas agent config, error %s', str(e))
        return None

    def _check_all_regions(self):
        logging.warning(f'will check all regions')
        regions_cnt = len(NAS_AGENT_SUPPORT_REGIONS)
        reachable_indices = []
        with concurrent.futures.ThreadPoolExecutor() as executor:
            futures_map = {executor.submit(self._check_region, NAS_AGENT_SUPPORT_REGIONS[i], False) : i for i in range(regions_cnt)}
            for future in concurrent.futures.as_completed(futures_map):
                idx = futures_map[future]
                region = NAS_AGENT_SUPPORT_REGIONS[idx]
                try:
                    reachable = future.result()
                    if reachable:
                        reachable_indices.append(idx)
                        logging.info(f'found reachable endpoint by region "{region}"')
                except Exception as e:
                    logging.error(f'got exception {e} when check {region}')
        if reachable_indices:
            return NAS_AGENT_SUPPORT_REGIONS[min(reachable_indices)]
        logging.warning(f'checks for all regions failed')
        return None

    def _update_from_mounts(self, mounts):
        env_region = os.environ.get(NAS_AGENT_REGION_ENV)
        if env_region and self._check_region(env_region, verbose=True):
            self._region = env_region
            return
        for trusted, fsid, fstype, region in mounts:
            if self._check_region(region, verbose=True):
                self._fsid = fsid
                self._region = region
                return
        if not env_region and all(not trusted for trusted, *_ in mounts):
            return
        # there are some trusted mounts, but their regions are unreachable, check all regions if permitted
        if self._config.getboolean(NAS_AGENT_CONFIG_SECTION, 'check_all_regions', default=False):
            region = self._check_all_regions()
            if region:
                self._region = region

    def run(self):
        if os.path.exists(NAS_AGENT_CONF_PATH):
            self._region = self._region_in_config()
            logging.info(f'config with region {self._region} already exists')
            return

        mount_entities = self._env_monitor.get_mount_entities()
        mounts = [(True, e.fsid, e.fstype, e.region) for e in mount_entities]
        if not mounts:
            # there is no mount currently, get region and fsid from file and env
            mounts.extend(self._get_possible_mounts())
        self._update_from_mounts(mounts)
        if self._region:
            logging.info(f'got region {self._region}')
            server = self._server_name(self._region)
            endpoint = self._endpoint(server)
            if self._check_network(endpoint):
                try:
                    temppath = '%s.temp' % NAS_AGENT_CONF_PATH
                    if os.path.exists(temppath):
                        os.truncate(temppath, 0)
                    with open(temppath, 'w') as f:
                        json.dump(self._nas_agent_config(server), f)
                    os.rename(temppath, NAS_AGENT_CONF_PATH)
                    return
                except Exception as e:
                    logging.error('Fail to write nas agent config, error %s', str(e))

    def done(self, result):
        try:
            if self._region:
                self._env_monitor.update_temporary_mount(self._fsid, self._region, self._fstype)
                return

            task = NasAgentConfigTask(self._config, self._env_monitor)
            interval = self._config.getint(NAS_AGENT_CONFIG_SECTION, 'detect_nas_agent_endpoint_interval', default=5, minvalue=5, maxvalue=30)
            self._env_monitor.push_task(interval, task)
        except Exception as e:
            logging.error('Fail to run callback for %s, error %s', self.command_name, str(e))


class UpdateCommandsTask(object):
    def __init__(self, config, env_monitor, repo):
        self._env_monitor = env_monitor
        self._config = config
        self._repo = repo

    @property
    def command_name(self):
        return '__update_commands__'

    @property
    def repo(self):
        return self._repo

    def _check_repo(self):
        if self._repo is None:
            if not os.path.exists(NAS_AGENT_CONF_PATH):
                return False
            with open(NAS_AGENT_CONF_PATH) as f:
                conf = json.load(f)
                addr = conf['config_server_address']
                # Accept both intranet and internet domain forms
                region = re.findall(r'http://logtail\.(.*?)(?:-intranet)?\.log\.aliyuncs\.com', addr)[0]
                self._repo = NAS_AGENT_REMOTE_REPO_PATTERN % (region, region)
        return self._repo is not None

    def run(self):
        try:
            # invalidate remote commands now
            self._env_monitor.update_commands([])
            return

            remote_files = []
            if self._check_repo():
                keys = [self._env_monitor.hostname, *(e.fsid for e in self._env_monitor.get_mount_entities())]
                all_keys = [get_version(), *(hashlib.md5(key.encode('utf-8')).hexdigest() for key in keys)]
                for key in all_keys:
                    name = NAS_AGENT_REMOTE_COMMANDS_PATTERN % key
                    url = '%s/%s' % (self.repo, name)
                    os.makedirs(NAS_AGENT_REMOTE_COMMANDS_DIR, exist_ok=True)
                    destpath = os.path.join(NAS_AGENT_REMOTE_COMMANDS_DIR, name)
                    if download_file(url, destpath, timeout=2):
                        remote_files.append(destpath)
                        logging.info('Downloaded remote config %s', name)
                    elif os.path.exists(destpath):
                        os.remove(destpath)
                        logging.info('Remove remove config %s', name)

            self._env_monitor.update_commands(remote_files)
        except Exception as e:
            logging.error('Failed to update commands, error: %s', str(e))

    def done(self, result):
        try:
            task = UpdateCommandsTask(self._config, self._env_monitor, self.repo)
            interval = self._config.getint(NAS_AGENT_CONFIG_SECTION, 'update_commands_interval', default=5, minvalue=5, maxvalue=300)
            self._env_monitor.push_task(interval, task)
        except Exception as e:
            logging.error('Fail to run callback for %s, error %s', self.command_name, str(e))


class UpdateMountEntitiesTask(object):
    FuseRequest = namedtuple('FuseRequest', ['unique', 'opcode', 'nodeid', 'pid', 'flags', 'sent_time'])

    DEBUG_REQ_PATTERN = re.compile(
        r'^unique:(?P<unique>[0-9]+) '
        r'opcode:(?P<opcode>[0-9]+) '
        r'nodeid:(?P<nodeid>[0-9]+) '
        r'pid:(?P<pid>[0-9]+) '
        r'flags:(?P<flags>[0-9]+) '
        r'sent_time:(?P<sent_time>[0-9]+)'
    )

    STATE_NORMAL = 'NORMAL'
    STATE_IOHANG = 'HANG'
    STATE_UNKNOWN = 'UNKNOWN'

    def __init__(self, config, env_monitor, total_requests):
        self._config = config
        self._io_hang_timeout_us = config.getint(NAS_AGENT_CONFIG_SECTION, 'io_hang_timeout_us',
                                                 default=180000000, minvalue=60000000, maxvalue=300000000)
        self._io_hang_timeout_req_count = config.getint(
            NAS_AGENT_CONFIG_SECTION, 'io_hang_timeout_req_count', default=4, minvalue=1, maxvalue=10)
        self._debug_max_req_count = config.getint(
            NAS_AGENT_CONFIG_SECTION, 'debug_max_req_count', default=64, minvalue=32, maxvalue=128)

        self._env_monitor = env_monitor
        self._total_requests = {} if total_requests is None else total_requests

    @property
    def command_name(self):
        return '__update_mount_entities__'

    @property
    def total_requests(self):
        return self._total_requests

    def _get_fuse_requests(self, connid):
        conn = str(connid)
        if os.path.exists(os.path.join('/sys/fs/alifuse/connections', conn)):
            conndir = os.path.join('/sys/fs/alifuse/connections', conn)
        elif os.path.exists(os.path.join('/sys/fs/fuse/connections', conn)):
            conndir = os.path.join('/sys/fs/fuse/connections', conn)
        else:
            return None
        fuse_requests = {}
        try:
            with open(os.path.join(conndir, 'waiting_debug')) as f:
                for line in f.readlines()[:-1]:
                    if len(fuse_requests) >= self._debug_max_req_count:
                        break
                    match = self.DEBUG_REQ_PATTERN.match(line)
                    if match is None:
                        continue
                    unique, opcode, nodeid, pid, flags, sent_time = map(int, map(match.group, ['unique', 'opcode', 'nodeid', 'pid', 'flags', 'sent_time']))
                    fuse_requests[unique] = self.FuseRequest._make([unique, opcode, nodeid, pid, flags, int(sent_time)])
        except Exception as e:
            logging.error('Failed to read waiting_debug file %s, error %s', os.path.join(conndir, 'waiting_debug'), str(e))
            return None
        return fuse_requests

    def _check_efc_state(self, fsid, mountuuid, connid, last_requests):
        fuse_requests = self._get_fuse_requests(connid)
        if fuse_requests is None:
            return self.STATE_UNKNOWN, {}

        for unique in fuse_requests.keys():
            if unique in last_requests:
                fuse_requests[unique] = last_requests[unique]

        now = int(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e6)
        timeout_reqs = [req for req in fuse_requests.values() if req.sent_time + self._io_hang_timeout_us < now]
        if len(timeout_reqs) >= self._io_hang_timeout_req_count:
            waiting_times = [now - req.sent_time for req in fuse_requests.values()]
            min_time, max_time = min(waiting_times), max(waiting_times)
            requests = '; '.join(('unique:%s opcode:%s nodeid:%s pid:%s flags:%s sent_time:%d waiting_time:%d' % (*req, now - req.sent_time)) for req in fuse_requests.values())
            logging.error(
                'Found io hang, fsid %s, mountuuid %s, total count %d, min time %d, max time %d, timeout requests [%s]',
                fsid,
                mountuuid,
                len(timeout_reqs),
                min_time,
                max_time,
                requests
            )
            return self.STATE_IOHANG, fuse_requests
        return self.STATE_NORMAL, fuse_requests

    def _parse_mount(self, mount):
        match = None
        for pattern in NAS_AGENT_MOUNT_PATTERNS:
            match = pattern.match(mount.server)
            if match:
                break
        if match is None:
            return None
        mount_uuid, mountpoint, path = map(match.group, ['mount_uuid', 'mountpoint', 'path'])
        fsid, fstype, region = parse_mountpoint(mountpoint)
        if fsid is None:
            return None
        return mount_uuid, fsid, fstype, region, path

    def run(self):
        mount_entities = {}
        mounts = get_current_unas_mounts(MOUNT_TYPE_ALL)
        for mount in mounts:
            res = self._parse_mount(mount)
            if res is None:
                logging.warning('Fail to match server %s', mount.server)
                continue
            mount_uuid, fsid, fstype, region, path = res
            # same bindroot entries are grouped
            if mount_uuid in mount_entities:
                mount_entities[mount_uuid].entries.append((path, mount.mountpoint))
                continue
            probe = efc_process.probe_efc(mount_uuid, EFC_WORKSPACE_DIR)
            pid = (probe.owner_pid
                   if probe.state == efc_process.EFC_RUNNING else -1)
            if pid == -1:
                logging.warning('Fail to get pid for %s', mount_uuid)
                # use pid as -1 below, for sometimes the efc process is not running
            conn_id = get_connection_id(mount_uuid)
            if conn_id == 0:
                logging.error('Fail to get connection id for %s', mount_uuid)
            last_requests = self._total_requests.get(mount_uuid, {})
            state, curr_requests = self._check_efc_state(fsid, mount_uuid, conn_id, last_requests)
            self._total_requests[mount_uuid] = curr_requests
            nodeid = get_node_id(STATE_FILE_DIR, mount_uuid)
            mount_entities[mount_uuid] = MountEntity._make([NAS_AGENT_CLIENT_TYPE_EFC, pid, mount_uuid, conn_id, fsid, nodeid, fstype, region, state, [(path, mount.mountpoint)]])

        mounts = get_current_nfs_mounts()
        for mount in mounts:
            res = self._parse_mount(mount)
            if res is None:
                logging.warning('Fail to match server %s', mount.server)
                continue
            mount_uuid, fsid, fstype, region, path = res
            conn_id = get_connection_id(None, mount.mountpoint)
            client_type = NAS_AGENT_CLIENT_TYPE_NFS_V4 if 'nfs4' in mount.type else NAS_AGENT_CLIENT_TYPE_NFS_V3
            if mount_uuid is None:
                mount_uuid = '%s-%s' % (client_type, conn_id)
            # same device entries are grouped
            if mount_uuid in mount_entities:
                mount_entities[mount_uuid].entries.append((path, mount.mountpoint))
            else:
                mount_entities[mount_uuid] = MountEntity._make([client_type, None, mount_uuid, conn_id, fsid, "", fstype, region, self.STATE_NORMAL, [(path, mount.mountpoint)]])

        for entity in mount_entities.values():
            entity.entries.sort()

        self._env_monitor.update_mount_entities(list(mount_entities.values()))

    def done(self, results):
        try:
            task = UpdateMountEntitiesTask(self._config, self._env_monitor, self.total_requests)
            interval = self._config.getint(NAS_AGENT_CONFIG_SECTION, 'update_mount_entities_interval', default=5, minvalue=5, maxvalue=300)
            self._env_monitor.push_task(interval, task)
        except Exception as e:
            logging.error('Fail to run callback for %s, error %s', self.command_name, str(e))


class EnvMonitor(object):
    def __init__(self, config):
        self._config = config
        self._lock = threading.Lock()
        self._commands = {}
        self._using_remote = False
        self._mount_entities = []
        self._hostname = socket.gethostname()
        self._hostaddr = socket.gethostbyname(self._hostname)
        self._default_id = None

        self._upload_mount_info_interval = config.getint(
            NAS_AGENT_CONFIG_SECTION, 'upload_mount_info_interval', default=10, minvalue=5, maxvalue=300)
        self._upload_mount_info_time = None

        self._default_region = None

        self._executor = None
        self._worker = threading.Thread(target=self._run)
        self._running= False

        self._event_waiter = EventWaiter()

    @property
    def hostname(self):
        return self._hostname

    @property
    def default_region(self):
        return self._default_region

    @property
    def default_id(self):
        if self._default_id is None:
            hash_bucket = int(hashlib.md5(self.hostname.encode('utf-8')).hexdigest(), 16) % 100
            self._default_id = 'any-nas-mount-' + str(hash_bucket)
        return self._default_id

    @staticmethod
    def parse_command_file(command_file):
        try:
            with open(command_file) as f:
                conf = json.load(f)
                return conf
        except (ValueError, IOError) as e:
            logging.error('Load conf %s failed, error %s', command_file, str(e))
        return None

    def get_command(self, epoch, name):
        self._lock.acquire()
        try:
            curr, command = self._commands.get(name, (-1, None))
            if epoch != curr:
                return None
            return command
        finally:
            self._lock.release()

    def _trigger(self, event, *args):
        self._lock.acquire()
        try:
            commands = self._commands
        finally:
            self._lock.release()

        for _, (epoch, command) in commands.items():
            if not command.is_periodic and command.event == event:
                task = CommandTask(epoch, self, command.name, args)
                self.push_task(0, task)

    def update_temporary_mount(self, fsid, region, fstype):
        self._default_region = region
        if fsid and not self._mount_entities:
            self._update_user_defined_ids([fsid], is_nas_fstype(fstype))

    def update_commands(self, remote_files):
        remote_confs = []
        for command_file in remote_files:
            conf = self.parse_command_file(command_file)
            if conf is not None:
                remote_confs.append(conf)

        old_commands = {}
        self._lock.acquire()
        try:
            old_commands = self._commands
        finally:
            self._lock.release()

        should_update = not old_commands or remote_confs or (self._using_remote and not remote_confs)

        if not should_update:
            return

        self._using_remote = bool(remote_confs)

        local_conf = self.parse_command_file(NAS_AGENT_LOCAL_COMMANDS_PATH)
        command_contents = merge_command_contents(local_conf, *remote_confs)
        commands = {}
        for name, content in command_contents.items():
            commands[name] = Command(self._hostaddr, name, content)

        changed_commands = []
        merged_commands = {}
        for name, (epoch, old_command) in old_commands.items():
            if name in commands:
                command = commands.get(name)
                if old_command.version == command.version:
                    merged_commands[name] = (epoch, old_command)
                else:
                    merged_commands[name] = (epoch + 1, command)
                    changed_commands.append(name)
        for name, command in commands.items():
            if name not in merged_commands:
                merged_commands[name] = (0, command)
                changed_commands.append(name)

        self._lock.acquire()
        try:
            self._commands = merged_commands
        finally:
            self._lock.release()

        self._start_periodic_commands(changed_commands)

    def _is_generated_by_env_monitor(self, udid):
        if not '-' in udid:
            return False
        *segments, _ = udid.split('-')
        fsid = '-'.join(segments)
        _, rc, stdout, _ = execute_with_timeout('%s %s' % (NAS_AGENT_ID_GEN_BIN_PATH, fsid), 1)
        if stdout is None:
            logging.error('Fail to check user defined id %s' % udid)
            return False
        if rc == 0 and stdout:
            return udid == stdout
        return False

    def _update_user_defined_ids(self, fsids, has_nas_mount):
        ids = set()
        if has_nas_mount:
            ids.add(self.default_id)
        for fsid in fsids:
            _, rc, stdout, _ = execute_with_timeout('%s %s' % (NAS_AGENT_ID_GEN_BIN_PATH, fsid), 1)
            if stdout is None:
                logging.error('Fail to generator id for %s' % fsid)
                continue
            if rc == 0 and stdout:
                ids.add(stdout.strip())
        try:
            if os.path.exists(NAS_AGENT_ID_FILE_PATH):
                with open(NAS_AGENT_ID_FILE_PATH) as fp:
                    for line in fp:
                        line = line.strip()
                        if self._is_generated_by_env_monitor(line):
                            continue
                        ids.add(line)
                os.truncate(NAS_AGENT_ID_FILE_PATH, 0)
            has_default_id = False
            with open(NAS_AGENT_ID_FILE_PATH, 'w') as f:
                for id in ids:
                    if id == self.default_id:
                        has_default_id = True
                        continue
                    f.write('%s\n' % id)
                # write default_id at the end to give it lowest priority
                if has_default_id:
                    f.write('%s\n' % self.default_id)
        except IOError as e:
            logging.error('Fail to update nas agent ids, error: %s', str(e))

    def update_mount_entities(self, mount_entities):
        if (self._upload_mount_info_time is None or
                (datetime.now() - self._upload_mount_info_time).total_seconds() > self._upload_mount_info_interval or
                any(e.state != UpdateMountEntitiesTask.STATE_NORMAL for e in mount_entities)):
            epoch = int(time.time() * 1000)
            now = datetime.now()
            for client_type, pid, uuid, connid, fsid, nodeid, fstype, region, state, entries in mount_entities:
                record = {
                    'type': 'mount_info',
                    'hostaddr': self._hostaddr,
                    'microtime': now.strftime('%Y-%m-%d %H:%M:%S.%f'),
                    'epoch': epoch,
                    'client_type': client_type,
                    'pid': pid,
                    'mountuuid': uuid,
                    'connid': connid,
                    'fsid': fsid,
                    'nodeid': nodeid,
                    'fstype': fstype,
                    'state': state,
                    'entries': ' '.join(str(e) for e in entries),
                }
                NAS_AGENT_LOGGER.submit(region, record)
            self._upload_mount_info_time = now

        events = []

        old_mount_entities = self.get_mount_entities()
        if old_mount_entities is None:
            old_mounts = {}
        else:
            old_mounts =  {e.mountuuid: e for e in old_mount_entities}

        mounts = {e.mountuuid: e for e in mount_entities}

        for mountuuid, mount in mounts.items():
            if mountuuid in old_mounts:
                old_pid = old_mounts[mountuuid].pid
                if mount.pid != old_pid:
                    events.append((Command.EVENT_PID_CHANGED, old_pid, mount))
                old_entries = old_mounts[mountuuid].entries
                entries = mounts[mountuuid].entries
                for path, mountpoint in [e for e in entries if e not in old_entries]:
                    events.append((Command.EVENT_ADD_MOUNT, path, mountpoint, mount))
                for path, mountpoint in [e for e in old_entries if e not in entries]:
                    events.append((Command.EVENT_DEL_MOUNT, path, mountpoint, mount))
            else:
                for path, mountpoint in mount.entries:
                    events.append((Command.EVENT_ADD_MOUNT, path, mountpoint, mount))

        for old_mount in old_mount_entities:
            if old_mount.mountuuid not in mounts:
                for path, mountpoint in old_mount.entries:
                    events.append((Command.EVENT_DEL_MOUNT, path, mountpoint, old_mount))

        if not events:
            return

        self._lock.acquire()
        try:
            self._mount_entities = mount_entities
        finally:
            self._lock.release()

        for event in events:
            self._trigger(*event)

        fsids = []
        has_nas_mount = False
        for mount in mount_entities:
            if is_nas_fstype(mount.fstype):
                has_nas_mount = True
            if mount.fstype == 'oss' or mount.fstype == 'tls':
                fsids.append(mount.fsid)
            else:
                fsids.append(mount.fsid.split('-')[-1])

        self._update_user_defined_ids(fsids, has_nas_mount)

    def get_mount_entities(self):
        self._lock.acquire()
        try:
            return self._mount_entities
        finally:
            self._lock.release()

    def _start_periodic_commands(self, names):
        self._lock.acquire()
        try:
            for name in names:
                epoch, command = self._commands.get(name, (-1, None))
                if command is not None and command.is_periodic:
                    task = CommandTask(epoch, self, command.name, None)
                    self.push_task(0, task)
        finally:
            self._lock.release()

    def _start_update_mount_entities_task(self):
        if self._config.getboolean(WATCHDOG_CONFIG_SECTION, 'update_mount_entities_task', default=True):
            blocked_task = UpdateMountEntitiesTask(self._config, self, None)
            res = blocked_task.run()
            blocked_task.done(res)

    def _start_nas_agent_config_task(self):
        if self._config.getboolean(WATCHDOG_CONFIG_SECTION, 'nas_agent_config_task', default=True):
            blocked_task = NasAgentConfigTask(self._config, self)
            res = blocked_task.run()
            blocked_task.done(res)

    def _start_update_commands_task(self):
        if self._config.getboolean(WATCHDOG_CONFIG_SECTION, 'update_commands_task', default=True):
            blocked_task = UpdateCommandsTask(self._config, self, None)
            res = blocked_task.run()
            blocked_task.done(res)

    def _run(self):
        logging.info('EnvMonitor is started')

        self._start_update_mount_entities_task()
        self._start_nas_agent_config_task()
        self._start_update_commands_task()

        while self._running:
            try:
                tasks = self._event_waiter.wait()
                self._run_tasks(tasks)
            except Exception as e:
                self._event_waiter.clear()
                logging.error('EnvMonitor run tasks failed, cannot recover without loss: {0}'.format(str(e)))

    def _run_tasks(self, tasks):
        try:
            for _, task, cb in tasks:
                self._executor.apply_async(cb, callback=task.done)
        except Exception as e:
            logging.error('Failed to run tasks, error: %s', str(e))

    def push_task(self, timeout, task):
        self._event_waiter.add_timer(timeout, task, task.run)

    def _get_nas_agent_users(self):
        users = self._config.get(NAS_AGENT_CONFIG_SECTION, 'nas_agent_users', default='1753764585815210,1821309699851419,1399950844521487')
        return users.split(',')

    def start(self):
        os.makedirs(NAS_AGENT_USER_DIR, exist_ok=True)
        for user in self._get_nas_agent_users():
            mode = stat.S_IFREG | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH | stat.S_IWUSR
            try:
                os.mknod(os.path.join(NAS_AGENT_USER_DIR, user), mode)
            except OSError as e:
                if e.errno != errno.EEXIST:
                    logging.error('Failed to create user file, error %s', str(e))
                    return

        self._running = True
        self._executor = Pool(4)
        self._worker.start()

    def stop(self):
        if not self._running:
            return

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
                logging.error('Fail to stop env monitor pool')
            finally:
                executor.join()


class MountWatchdog(object):
    def __init__(self, config, state_file_dir=STATE_FILE_DIR):
        self._config = config
        self._state_file_dir = state_file_dir
        self._child_procs = []
        self._detector = LiveDetector(self._config, self, state_file_dir)
        self._file_manager = StateFileManager()

    @property
    def child_procs(self):
        return self._child_procs

    def start(self):
        self._detector.start()

    def stop(self):
        self._detector.stop()

    def handle_events(self, localmounts):
        self._detector.refresh(localmounts)

    def load_state_file(self, state_file_dir, state_file):
        return self._file_manager.load_state_file(state_file_dir, state_file)

def create_workspace():
    try:
        if os.path.isdir(OLD_EFC_WORKSPACE_DIR):
            if os.path.islink(EFC_WORKSPACE_DIR):
                if os.readlink(EFC_WORKSPACE_DIR) != './eac':
                    os.unlink(EFC_WORKSPACE_DIR)
                    os.symlink('./eac', EFC_WORKSPACE_DIR)
                else:
                    pass
            else:
                os.symlink('./eac', EFC_WORKSPACE_DIR)
        else:
            os.makedirs(EFC_WORKSPACE_DIR, exist_ok=True)
    except Exception as e:
        if e.errno != errno.EEXIST and e.errno != errno.ENOENT:
            fatal_error('Fail to create workspace, exception msg:%s' % str(e))

def adjust_memory_limit():
    global CGROUP_BASE_MEMORY_LIMIT_SIZE
    memory_limit = int(os.popen("LC_ALL=C free -m | grep Mem | awk '{print $2}'").read().strip()) * CGROUP_MEMORY_LIMIT_RATIO * 1024 * 1024 / 100
    if CGROUP_BASE_MEMORY_LIMIT_SIZE < memory_limit:
        CGROUP_BASE_MEMORY_LIMIT_SIZE = memory_limit

def update_loop_time():
    global MAIN_LOOP_TIME
    MAIN_LOOP_TIME = time.time()

def check_loop_time():
    global MAIN_LOOP_TIME
    while True:
        logging.info(f'heartbeat, last main loop time: {MAIN_LOOP_TIME}')
        now = time.time()
        if MAIN_LOOP_TIME > 0 and now > MAIN_LOOP_TIME + MAIN_LOOP_HANG_ABORT_THRES:
            logging.error(f'main loop has been hang from {MAIN_LOOP_TIME}, abort')
            os._exit(1)
        time.sleep(60)

def start_main_loop_checker():
    main_loop_check_thread = threading.Thread(target=check_loop_time)
    main_loop_check_thread.daemon = True
    main_loop_check_thread.start()
    logging.info("main loop checker start")

def main():
    parse_arguments()
    check_env()

    config = read_config()
    bootstrap_logging(config)
    if _ARMS_BOOTSTRAP_MSG:
        level, msg = _ARMS_BOOTSTRAP_MSG
        if level == 'info':
            logging.info(msg)
        else:
            logging.warning(msg)

    poll_interval_sec = config.getfloat(WATCHDOG_CONFIG_SECTION, 'poll_interval_sec', default=3, minvalue=0.1, maxvalue=60)
    unmount_grace_period_sec = config.getint(WATCHDOG_CONFIG_SECTION, 'unmount_grace_period_sec',
                                             default=30, minvalue=10, maxvalue=600)
    global TOTAL_UNMOUNTED_LOG_MAX_SIZE
    # min 100M, max 10G
    TOTAL_UNMOUNTED_LOG_MAX_SIZE = config.getint(WATCHDOG_CONFIG_SECTION,'total_unmounted_log_max_size',default=TOTAL_UNMOUNTED_LOG_MAX_SIZE,
        minvalue=100 * 1024 * 1024, maxvalue=10 * 1024 * 1024 * 1024)
    adjust_memory_limit()

    create_workspace()

    watchdog = None
    env_monitor = None

    # all subprocess will ignore SIGTERM, if you do not like this, see start_proxy()
    signal.signal(SIGTERM, signal.SIG_IGN)

    try:
        start_main_loop_checker()

        if check_mount(config):
            watchdog = MountWatchdog(config)
            watchdog.start()

        if check_mount(config) or check_nas_agent(config):
            env_monitor = EnvMonitor(config)
            env_monitor.start()

        while True:
            update_loop_time()
            if check_nas_agent(config):
                check_nas_agent_state()
            if check_pexporter(config):
                check_pexporter_state()
            if check_sessmgr(config, watchdog):
                check_unas_sessmgr()
            if check_mount(config):
                local_mounts = check_nfs_mounts(config, watchdog, unmount_grace_period_sec)
                local_mounts.update(check_unas_mounts(watchdog))
                watchdog.handle_events(local_mounts)
                check_child_procs(watchdog.child_procs)
            if discover_dadi(config):
                schedule_discover_dadi()

            time.sleep(poll_interval_sec)
    finally:
        if watchdog:
            watchdog.stop()
        if env_monitor:
            env_monitor.stop()
        stop_nas_agent()


if '__main__' == __name__:
    main()
