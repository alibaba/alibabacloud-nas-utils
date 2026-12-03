#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import mount_cpfs

import pytest

from contextlib import contextmanager
from mock import MagicMock

DNS_NAME = '123456ab00-abc00.cn-beijing.nas.aliyuncs.com'
DEFAULT_OPTIONS = {'vers': 4.1,
                   'rsize': 1048576, 'wsize': 1048576,
                   'hard': None,
                   'timeo': 600, 'retrans': 2}

# indices of different arguments to the NFS call
NFS_BIN_ARG_IDX = 0
NFS_MOUNT_PATH_IDX = 1
NFS_MOUNT_POINT_IDX = 2
NFS_OPTION_FLAG_IDX = 3
NFS_OPTIONS_IDX = 4


def _mock_popen(mocker, returncode=0):
    popen_mock = MagicMock()
    popen_mock.communicate.return_value = ('stdout', 'stderr', )
    popen_mock.returncode = returncode

    return mocker.patch('subprocess.Popen', return_value=popen_mock)


def test_mount_default(mocker):
    mock = _mock_popen(mocker)

    options = {}
    mount_cpfs.mount_nfs_directly(DNS_NAME, '/', '/mnt', options)

    args, _ = mock.call_args
    args = args[0]

    assert '/sbin/mount.nfs' == args[NFS_BIN_ARG_IDX]
    assert DNS_NAME in args[NFS_MOUNT_PATH_IDX]
    assert '/mnt' == args[NFS_MOUNT_POINT_IDX]



def test_mount_nfs_v3(mocker):
    mock = _mock_popen(mocker)

    options = dict(DEFAULT_OPTIONS)
    options['vers'] = 3
    mount_cpfs.mount_nfs_directly(DNS_NAME, '/', '/mnt', options)

    args, _ = mock.call_args
    args = args[0]

    assert '/sbin/mount.nfs' == args[NFS_BIN_ARG_IDX]
    assert DNS_NAME in args[NFS_MOUNT_PATH_IDX]
    assert '/mnt' == args[NFS_MOUNT_POINT_IDX]


def test_mount_nfs_v4(mocker):
    mock = _mock_popen(mocker)

    options = dict(DEFAULT_OPTIONS)
    options['vers'] = 4.1
    mount_cpfs.mount_nfs_directly(DNS_NAME, '/', '/mnt', options)

    args, _ = mock.call_args
    args = args[0]

    assert '/sbin/mount.nfs4' == args[NFS_BIN_ARG_IDX]
    assert DNS_NAME in args[NFS_MOUNT_PATH_IDX]
    assert '/mnt' == args[NFS_MOUNT_POINT_IDX]


def test_mount_nfs_failure(mocker):
    _mock_popen(mocker, returncode=1)

    with pytest.raises(SystemExit) as ex:
        mount_cpfs.mount_nfs_directly(DNS_NAME, '/', '/mnt', DEFAULT_OPTIONS)

    assert 0 != ex.value.code


def test_mount_reuse_reads_primary_ip_from_haproxy_config(mocker):
    state = {
        'pid': 1234,
        'config_file': '/tmp/haproxy-config.test-domain',
        'local_ip': '127.0.0.1',
        'proxy_port': 30000,
    }
    mocker.patch('cpfs_nfs_common.load_state_file', return_value=state)
    mocker.patch('cpfs_nfs_common.is_hp_running', return_value=True)
    mocker.patch('mount_cpfs.start_watchdog')
    mocker.patch('cpfs_nfs_common.get_haproxy_backends', return_value=('10.0.0.1', '10.0.0.2'))
    clientaddr_mock = mocker.patch('mount_cpfs.get_clientaddr', return_value='192.168.0.1')
    mount_mock = mocker.patch('mount_cpfs.mount_nfs_directly')
    ctx = mount_cpfs.MountContext('config', 'init', DNS_NAME, 'fs-id', '/', '/mnt', {})

    mount_cpfs.mount_nfs_reuse_proxy(ctx, is_ssl=False)

    clientaddr_mock.assert_called_once_with(DNS_NAME, '10.0.0.1', 2049)
    mount_mock.assert_called_once()


@pytest.mark.parametrize('error', [IOError('config not found'), ValueError('missing cpfs_primary')])
def test_mount_reuse_reports_haproxy_config_errors(mocker, capsys, error):
    state = {
        'pid': 1234,
        'config_file': '/tmp/haproxy-config.test-domain',
        'local_ip': '127.0.0.1',
        'proxy_port': 30000,
    }
    mocker.patch('cpfs_nfs_common.load_state_file', return_value=state)
    mocker.patch('cpfs_nfs_common.is_hp_running', return_value=True)
    mocker.patch('mount_cpfs.start_watchdog')
    mocker.patch('cpfs_nfs_common.get_haproxy_backends', side_effect=error)
    mount_mock = mocker.patch('mount_cpfs.mount_nfs_directly')
    ctx = mount_cpfs.MountContext('config', 'init', DNS_NAME, 'fs-id', '/', '/mnt', {})

    with pytest.raises(SystemExit) as exc_info:
        mount_cpfs.mount_nfs_reuse_proxy(ctx, is_ssl=False)

    assert exc_info.value.code == 1
    stderr = capsys.readouterr().err
    assert 'Failed to read haproxy config {}'.format(state['config_file']) in stderr
    assert str(error) in stderr
    assert 'Traceback' not in stderr
    mount_mock.assert_not_called()


@contextmanager
def dummy_lock(*args, **kwargs):
    yield


def test_mount_proxy_fails_before_bootstrap_when_no_server_is_reachable(mocker, capsys):
    mocker.patch('mount_cpfs.start_watchdog')
    mocker.patch('os.path.exists', return_value=True)
    mocker.patch('cpfs_nfs_common.lock_alinas', side_effect=dummy_lock)
    mocker.patch('mount_cpfs.choose_cpfs_proxy_addr', return_value=('127.0.0.1', 30000))
    resolve_mock = mocker.patch('cpfs_nfs_common.resolve_available_cpfs_dns', return_value=(None, None))
    bootstrap_mock = mocker.patch('mount_cpfs.bootstrap_proxy')
    write_state_mock = mocker.patch('mount_cpfs.write_state_file')
    ctx = mount_cpfs.MountContext('config', 'init', DNS_NAME, 'fs-id', '/', '/mnt', {})

    with pytest.raises(SystemExit) as exc_info:
        mount_cpfs.mount_nfs_proxy(ctx)

    assert exc_info.value.code == 1
    assert 'No reachable server found' in capsys.readouterr().err
    resolve_mock.assert_called_once_with(DNS_NAME, 2049, 3)
    bootstrap_mock.assert_not_called()
    write_state_mock.assert_not_called()
