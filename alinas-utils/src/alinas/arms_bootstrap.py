#
# Copyright 2020-2021 Alibaba Group Holding Limited
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

"""ARMS bootstrap invoked at watchdog process start.

Must run before all other imports so auto instrumentation can patch libraries at
import time. Stdlib only. Never raises: returns a (level, message) tuple (or None
when disabled) for the caller to log after logging is initialized.
"""

# Agent import upper bound -- bootstrap runs before the watchdog enters its main
# loop, so a blocked import must never hang watchdog startup.
_ARMS_IMPORT_TIMEOUT = 30


class _ArmsImportTimeout(Exception):
    pass


def bootstrap_arms():
    """Set ARMS env vars and import sitecustomize as early as possible.

    Returns a (level, message) tuple, or None when disabled by config. Never raises.
    """
    try:
        import os
        import sys
        import platform
        import socket
        import configparser
        parser = configparser.ConfigParser()
        parser.read('/etc/aliyun/alinas/alinas-utils.conf')
        # enabled：先看环境变量 ALINAS_ARMS_ENABLED，未设置再回落配置文件 [arms]
        # enabled；空串按未设置处理，真值集合同 getboolean(1/true/yes/on，不分大小写)。
        _env_enabled = (os.environ.get('ALINAS_ARMS_ENABLED') or '').strip()
        if _env_enabled:
            enabled = _env_enabled.lower() in ('1', 'true', 'yes', 'on')
        else:
            try:
                enabled = parser.getboolean('arms', 'enabled')
            except Exception:
                enabled = False
        if not enabled:
            return None

        # 仅支持特定 Python 版本
        _supported_versions = ((3, 6), (3, 9), (3, 10), (3, 11), (3, 12))
        _ver = (sys.version_info[0], sys.version_info[1])
        if _ver not in _supported_versions:
            return ('warning', 'ARMS instrumentation skipped: Python %d.%d not supported (requires 3.6/3.9/3.10/3.11/3.12)' % _ver)
        # 仅支持 x86_64
        _arch = platform.machine()
        if _arch != 'x86_64':
            return ('warning', 'ARMS instrumentation skipped: architecture %s not supported (requires x86_64)' % _arch)

        def _conf(key):
            try:
                return parser.get('arms', key).strip()
            except Exception:
                return ''

        def _region_from_last_mountpoint():
            """Try to extract region from /etc/aliyun/alinas/last-mountpoint."""
            import re
            try:
                with open('/etc/aliyun/alinas/last-mountpoint') as f:
                    mp = f.read().strip()
                # Patterns matching NAS/CPFS/OSS mountpoint DNS formats
                for pat in (
                    r'[-0-9a-z]+\.(?P<region>[-0-9a-z]+)\.cpfs\.(?:\w+\.)?com',
                    r'[-0-9a-z]+\.(?P<region>[-0-9a-z]+)\.extreme\.nas\.aliyuncs\.com',
                    r'[-0-9a-z]+\.(?P<region>[-0-9a-z]+)\.nas\.aliyuncs\.com',
                    r'alinas-[-0-9a-z.]+\.(?P<region>[-0-9a-z]+)\.tls\.',
                    r'[-0-9a-z]+\.oss-(?P<region>[-0-9a-z]+?)(?:-internal)?\.aliyuncs\.com',
                ):
                    m = re.match(pat, mp)
                    if m:
                        return m.group('region')
            except Exception:
                pass
            return ''

        app_name = os.environ.get('ALINAS_ARMS_APP_NAME') or _conf('app_name') or socket.gethostname()
        region = os.environ.get('ALINAS_ARMS_REGION_ID') or _conf('region_id') or _region_from_last_mountpoint() or 'cn-wulanchabu'
        license_key = os.environ.get('ALINAS_ARMS_LICENSE_KEY') or _conf('license_key')
        if not license_key:
            return ('warning', 'ARMS instrumentation skipped: license_key not configured')
        workspace = os.environ.get('ALINAS_ARMS_WORKSPACE') or _conf('workspace')
        strategy = os.environ.get('ALINAS_ARMS_NETWORK_STRATEGY') or _conf('network_strategy') or 'internal'

        os.environ['ARMS_APP_NAME'] = app_name
        os.environ['ARMS_REGION_ID'] = region
        os.environ['ARMS_LICENSE_KEY'] = license_key
        if workspace:
            os.environ['ARMS_WORKSPACE'] = workspace
        os.environ['PROFILER_NETWORK_STRATEGY'] = strategy
        os.environ.setdefault('APSARA_APM_COLLECTOR_FORCE_USE_ONE_ENDPOINT', 'true')
        os.environ.setdefault('APSARA_APM_AGENT_WORKSPACE_DIR', '/var/log/aliyun/alinas/arms')
        # arms log limit
        os.environ.setdefault('LOG_MAX_BYTES', '10')
        os.environ.setdefault('LOG_BACKUP_COUNT', '1')
        # The agent writes into APSARA_APM_AGENT_WORKSPACE_DIR, but neither %install nor
        # %files nor %post creates that directory. Create it here best-effort so a missing
        # workspace can't make the agent's import-time file writes fail; any error is
        # swallowed (the agent may still self-create it, and bootstrap must never raise).
        try:
            os.makedirs(os.environ['APSARA_APM_AGENT_WORKSPACE_DIR'], exist_ok=True)
        except Exception:
            pass

        # Guard the import with SIGALRM (main thread, Linux only): on timeout the
        # handler raises inside the import and the outer except disables ARMS instead
        # of hanging. Always cancelled in finally, so it never leaks into business code.
        import signal

        def _on_arms_alarm(signum, frame):
            raise _ArmsImportTimeout('agent import timed out after %ds' % _ARMS_IMPORT_TIMEOUT)

        _old_handler = signal.signal(signal.SIGALRM, _on_arms_alarm)
        _prev_alarm = signal.alarm(_ARMS_IMPORT_TIMEOUT)
        _devnull = None
        _saved_stdout, _saved_stderr = sys.stdout, sys.stderr
        try:
            # Suppress ARMS agent stdout prints during import
            _devnull = open(os.devnull, 'w')
            sys.stdout, sys.stderr = _devnull, _devnull
            # Bundled ARMS packages live in a private dir (RPM %post pip --target),
            # leaving the user's global site-packages untouched. Insert at front so our
            # tested version wins over any user namesake; affects only our own process.
            sys.path.insert(0, '/opt/aliyun/alinas/arms-agent/lib')
            from aliyun.opentelemetry.instrumentation.auto_instrumentation import sitecustomize  # noqa: F401
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, _old_handler)
            if _prev_alarm > 0:
                signal.alarm(_prev_alarm)
            sys.stdout, sys.stderr = _saved_stdout, _saved_stderr
        return ('info', 'ARMS instrumentation enabled, app_name=%s region=%s strategy=%s'
                % (app_name, region, strategy))
    except _ArmsImportTimeout as e:
        return ('warning', 'ARMS instrumentation skipped: %s' % e)
    except ImportError:
        return ('warning', 'aliyun.opentelemetry package not installed, ARMS instrumentation disabled')
    except BaseException as e:
        # BaseException: agent code may raise SystemExit etc.; bootstrap must
        # never break watchdog startup (the stub guards the same boundary).
        return ('warning', 'Failed to set up ARMS instrumentation: %s' % e)
