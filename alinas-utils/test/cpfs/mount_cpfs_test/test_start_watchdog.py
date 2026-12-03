#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import mount_cpfs
import cpfs_nfs_common
import pytest

FS_ID = 'fs-deadbeef'


def test_upstart_system(mocker):
    run_mock = mocker.patch(
        'cpfs_nfs_common.run_command_with_timeout', return_value=(0, 'stop', ''))
    popen_mock = mocker.patch('subprocess.Popen')

    mount_cpfs.start_watchdog(mocker.Mock(init_system='init', options={}))

    run_mock.assert_called_once_with(
        ['/sbin/status', mount_cpfs.WATCHDOG_SERVICE],
        mount_cpfs.SERVICE_MANAGER_QUERY_TIMEOUT_SEC)
    popen_mock.assert_called_once()
    assert '/sbin/start' in popen_mock.call_args[0][0]


def test_systemd_system(mocker):
    call_mock = mocker.patch(
        'cpfs_nfs_common.run_command_with_timeout', return_value=(1, None, None))
    popen_mock = mocker.patch('subprocess.Popen')

    mount_cpfs.start_watchdog(mocker.Mock(init_system='systemd', options={}))

    call_mock.assert_called_once_with(
        ['systemctl', 'is-active', '--quiet', mount_cpfs.WATCHDOG_SERVICE],
        mount_cpfs.SERVICE_MANAGER_QUERY_TIMEOUT_SEC)
    assert 'systemctl' in call_mock.call_args[0][0]
    assert 'is-active' in call_mock.call_args[0][0]
    popen_mock.assert_called_once()
    assert 'systemctl' in popen_mock.call_args[0][0]
    assert 'start' in popen_mock.call_args[0][0]


def test_unknown_system(mocker, capsys):
    with pytest.raises(SystemExit) as ex:
        mount_cpfs.start_watchdog(mocker.Mock(init_system='unknown', options={}))

    out, err = capsys.readouterr()
    assert ex.value.code != 0
    assert 'unrecognized' in err


@pytest.mark.parametrize('init_system', ['init', 'systemd'])
def test_service_status_timeout_does_not_abort_mount(mocker, caplog, init_system):
    error = cpfs_nfs_common.CommandTimeoutError('status query timed out')
    mocker.patch('cpfs_nfs_common.run_command_with_timeout', side_effect=error)
    popen_mock = mocker.patch('subprocess.Popen')

    mount_cpfs.start_watchdog(mocker.Mock(init_system=init_system, options={}))

    popen_mock.assert_not_called()
    assert 'Failed to query {} status'.format(mount_cpfs.WATCHDOG_SERVICE) in caplog.text
    assert str(error) in caplog.text
