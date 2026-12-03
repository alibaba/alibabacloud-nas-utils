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

from mock import MagicMock

FS_ID = 'fs-deadbeef'


def _mock_subprocess_call(mocker, returncode=0):
    call_mock = MagicMock(return_value=(returncode, None, None))
    return mocker.patch('cpfs_nfs_common.run_command_with_timeout', side_effect=call_mock)


def test_non_systemd(mocker):
    call_mock = _mock_subprocess_call(mocker)

    mount_cpfs.check_network_status(FS_ID, 'init', {})

    call_mock.assert_not_called()


def test_systemd_network_up(mocker):
    call_mock = _mock_subprocess_call(mocker)

    mount_cpfs.check_network_status(FS_ID, 'systemd', {})

    call_mock.assert_called_once()


def test_systemd_network_down(mocker):
    call_mock = _mock_subprocess_call(mocker, returncode=1)

    with pytest.raises(SystemExit) as ex:
        mount_cpfs.check_network_status(FS_ID, 'systemd', {})

    call_mock.assert_called_once()
    assert 0 == ex.value.code


def test_systemd_network_check_timeout(mocker, capsys, caplog):
    error = cpfs_nfs_common.CommandTimeoutError('network status query timed out')
    mocker.patch('cpfs_nfs_common.run_command_with_timeout', side_effect=error)

    with pytest.raises(SystemExit) as ex:
        mount_cpfs.check_network_status(FS_ID, 'systemd', {})

    assert ex.value.code == 0
    stderr = capsys.readouterr().err
    assert 'Failed to mount {} because the network was not yet available'.format(FS_ID) in stderr
    assert 'Traceback' not in stderr
    assert 'Failed to query network.target status' in caplog.text
    assert str(error) in caplog.text
