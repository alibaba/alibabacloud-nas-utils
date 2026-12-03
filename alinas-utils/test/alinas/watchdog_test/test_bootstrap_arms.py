#
# Copyright 2020-2022 Alibaba Group Holding Limited
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

"""Regression tests for arms_bootstrap.bootstrap_arms().

bootstrap_arms() is imported and called at watchdog process start. Its contract:
never raise, never hang, and always return either None (disabled) or a
(level, message) tuple the caller logs after logging is initialised. These tests
pin that contract and the version/arch gates, using only pytest's built-in
monkeypatch plus stdlib -- no mocker fixture, no network, no writes outside tmp.
"""

import collections
import os
import platform
import re
import socket
import sys
import time

import pytest

import arms_bootstrap


# arms_bootstrap reads sys.version_info[0]/[1]; a named tuple behaves like the
# real thing (also supports .major/.minor) and is safely restorable.
_VI = collections.namedtuple('version_info', 'major minor micro releaselevel serial')

# The exact set bootstrap_arms() must accept. Kept in sync with the %post case
# whitelist in dist/aliyun-alinas-utils.spec (guarded by test_spec_whitelist_*).
SUPPORTED = ((3, 6), (3, 9), (3, 10), (3, 11), (3, 12))


class _BlockArmsImport(object):
    """meta_path finder that forces ImportError for the ARMS agent package.

    Makes the "deps not installed" path deterministic regardless of whether a
    global aliyun.opentelemetry happens to shadow the private lib dir.
    """

    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'aliyun.opentelemetry' or fullname.startswith('aliyun.opentelemetry.'):
            raise ImportError('blocked for test')
        return None


class _SlowArmsImport(object):
    """meta_path finder that blocks long enough for the SIGALRM guard to fire."""

    def __init__(self, seconds):
        self._seconds = seconds

    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'aliyun.opentelemetry' or fullname.startswith('aliyun.opentelemetry.'):
            time.sleep(self._seconds)
        return None


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    """Make every test hermetic and undo bootstrap_arms()'s global mutations.

    bootstrap_arms() writes directly into os.environ and sys.path (not via
    monkeypatch), reads a real config file, and may os.makedirs the agent
    workspace. Snapshot/restore env+path, neutralise the config read, and point
    the workspace at tmp so nothing outside the test dir is touched.
    """
    env_backup = dict(os.environ)
    path_backup = list(sys.path)

    import configparser
    monkeypatch.setattr(configparser.ConfigParser, 'read', lambda self, *a, **k: [])

    # setdefault() in bootstrap_arms() keeps this, so makedirs stays inside tmp.
    monkeypatch.setenv('APSARA_APM_AGENT_WORKSPACE_DIR', str(tmp_path / 'arms_ws'))
    monkeypatch.setenv('APSARA_APM_COLLECTOR_FORCE_USE_ONE_ENDPOINT', 'true')

    for key in ('ALINAS_ARMS_ENABLED', 'ALINAS_ARMS_APP_NAME', 'ALINAS_ARMS_REGION_ID',
                'ALINAS_ARMS_LICENSE_KEY', 'ALINAS_ARMS_WORKSPACE', 'ALINAS_ARMS_NETWORK_STRATEGY'):
        monkeypatch.delenv(key, raising=False)

    yield

    os.environ.clear()
    os.environ.update(env_backup)
    sys.path[:] = path_backup


def _arm(monkeypatch, version=(3, 12), arch='x86_64', license_key='lk-test', enabled='1'):
    """Drive bootstrap_arms() up to the agent import with a controlled setup."""
    if enabled is not None:
        monkeypatch.setenv('ALINAS_ARMS_ENABLED', enabled)
    monkeypatch.setattr(sys, 'version_info', _VI(version[0], version[1], 0, 'final', 0))
    monkeypatch.setattr(platform, 'machine', lambda: arch)
    if license_key is not None:
        monkeypatch.setenv('ALINAS_ARMS_LICENSE_KEY', license_key)


def _block_import(monkeypatch):
    monkeypatch.setattr(sys, 'meta_path', [_BlockArmsImport()] + list(sys.meta_path))


# --- activation gate -------------------------------------------------------

def test_disabled_by_default_returns_none(monkeypatch):
    # No ALINAS_ARMS_ENABLED and empty config -> disabled -> None (not a tuple).
    assert arms_bootstrap.bootstrap_arms() is None


def test_disabled_by_env_false_returns_none(monkeypatch):
    _arm(monkeypatch, enabled='0')
    assert arms_bootstrap.bootstrap_arms() is None


@pytest.mark.parametrize('truthy', ['1', 'true', 'TRUE', 'yes', 'on'])
def test_enabled_env_truthy_variants_activate(monkeypatch, truthy):
    # Any truthy spelling passes the gate; blocked import then yields the
    # "not installed" warning, proving we got past `enabled`.
    _arm(monkeypatch, enabled=truthy)
    _block_import(monkeypatch)
    level, msg = arms_bootstrap.bootstrap_arms()
    assert level == 'warning'
    assert 'not installed' in msg


# --- version / arch gates --------------------------------------------------

def test_unsupported_python_version_warns(monkeypatch):
    _arm(monkeypatch, version=(3, 7))
    level, msg = arms_bootstrap.bootstrap_arms()
    assert level == 'warning'
    assert 'Python 3.7 not supported' in msg


@pytest.mark.parametrize('version', SUPPORTED)
def test_supported_versions_pass_version_gate(monkeypatch, version):
    # Each whitelisted version must clear the version gate and reach the import
    # (blocked here), i.e. NOT return the "Python x.y not supported" warning.
    _arm(monkeypatch, version=version)
    _block_import(monkeypatch)
    level, msg = arms_bootstrap.bootstrap_arms()
    assert level == 'warning'
    assert 'not supported' not in msg
    assert 'not installed' in msg


def test_non_x86_64_arch_warns(monkeypatch):
    _arm(monkeypatch, version=(3, 12), arch='aarch64')
    level, msg = arms_bootstrap.bootstrap_arms()
    assert level == 'warning'
    assert 'architecture aarch64 not supported' in msg


def test_missing_license_key_warns(monkeypatch):
    _arm(monkeypatch, version=(3, 12), license_key=None)
    level, msg = arms_bootstrap.bootstrap_arms()
    assert level == 'warning'
    assert 'license_key not configured' in msg


# --- runtime safety: never hang, never raise, degrade gracefully -----------

def test_import_error_degrades_gracefully(monkeypatch):
    # This is the runtime consequence when %post could not install deps (e.g.
    # py3.12 fell back to the incompatible bundled pip): import fails -> ARMS is
    # disabled with a warning, business unaffected.
    _arm(monkeypatch, version=(3, 12))
    _block_import(monkeypatch)
    level, msg = arms_bootstrap.bootstrap_arms()
    assert (level, msg) == (
        'warning', 'aliyun.opentelemetry package not installed, ARMS instrumentation disabled')


def test_sigalrm_guard_fires_on_blocking_import(monkeypatch):
    # A blocked import must never hang watchdog startup: the SIGALRM guard fires
    # and bootstrap_arms() returns a warning instead of blocking forever.
    _arm(monkeypatch, version=(3, 12))
    monkeypatch.setattr(arms_bootstrap, '_ARMS_IMPORT_TIMEOUT', 1)
    monkeypatch.setattr(sys, 'meta_path', [_SlowArmsImport(5)] + list(sys.meta_path))
    start = time.time()
    level, msg = arms_bootstrap.bootstrap_arms()
    elapsed = time.time() - start
    assert level == 'warning'
    assert 'timed out' in msg
    assert elapsed < 4  # returned via the alarm, well before the 5s sleep ended


def test_base_exception_is_swallowed(monkeypatch):
    # The "never raises" contract: even a SystemExit from inside the flow is
    # converted into a warning tuple rather than propagating to the watchdog.
    _arm(monkeypatch, version=(3, 12))
    monkeypatch.delenv('ALINAS_ARMS_APP_NAME', raising=False)
    monkeypatch.setattr(socket, 'gethostname', lambda: (_ for _ in ()).throw(SystemExit('boom')))
    level, msg = arms_bootstrap.bootstrap_arms()
    assert level == 'warning'
    assert 'Failed to set up ARMS instrumentation' in msg


# --- config -> env plumbing ------------------------------------------------

def test_env_vars_set_before_import(monkeypatch):
    # Even though the import fails, the ARMS_* env vars must already be exported
    # (the agent reads them at import time), sourced from ALINAS_ARMS_* / config.
    _arm(monkeypatch, version=(3, 12))
    monkeypatch.setenv('ALINAS_ARMS_APP_NAME', 'my-app')
    monkeypatch.setenv('ALINAS_ARMS_REGION_ID', 'cn-hangzhou')
    monkeypatch.setenv('ALINAS_ARMS_NETWORK_STRATEGY', 'internal')
    _block_import(monkeypatch)
    arms_bootstrap.bootstrap_arms()
    assert os.environ['ARMS_APP_NAME'] == 'my-app'
    assert os.environ['ARMS_REGION_ID'] == 'cn-hangzhou'
    assert os.environ['ARMS_LICENSE_KEY'] == 'lk-test'
    assert os.environ['PROFILER_NETWORK_STRATEGY'] == 'internal'


def test_region_defaults_when_unresolved(monkeypatch):
    # No env region, empty config, no last-mountpoint file -> documented default.
    _arm(monkeypatch, version=(3, 12))
    monkeypatch.delenv('ALINAS_ARMS_REGION_ID', raising=False)
    _block_import(monkeypatch)
    arms_bootstrap.bootstrap_arms()
    assert os.environ['ARMS_REGION_ID'] == 'cn-wulanchabu'


# --- cross-artifact invariant ----------------------------------------------

def test_spec_whitelist_matches_bootstrap():
    # The %post case whitelist and bootstrap_arms()'s gate must list the same
    # versions, or %post would install deps bootstrap refuses to load (or skip
    # installing for a version bootstrap would accept).
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
    spec = os.path.join(repo_root, 'dist', 'aliyun-alinas-utils.spec')
    if not os.path.exists(spec):
        pytest.skip('spec not found at %s' % spec)
    with open(spec) as f:
        text = f.read()
    m = re.search(r'case "\$_pyver" in\s*\n\s*([0-9.|]+)\)\s*_arms_supported=1', text)
    assert m, 'could not locate the %post python version whitelist in the spec'
    spec_versions = tuple(tuple(int(x) for x in v.split('.')) for v in m.group(1).split('|'))
    assert spec_versions == SUPPORTED
