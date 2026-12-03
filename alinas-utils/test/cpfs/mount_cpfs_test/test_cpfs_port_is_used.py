#
# Copyright 2020-2021 Alibaba Group Holding Limited
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import mount_cpfs
import cpfs_nfs_common

EXPECTED_CMD = (
    'ss -ntapH src 127.0.1.1:30000 or dst 127.0.1.1:30000'
    '| grep -w 127.0.1.1:30000'
)


def _patch_devnull(mocker):
    # open() is used as a context manager; mock_open makes the value bound by
    # `with open(...) as devnull` be the mock's return_value.
    open_mock = mocker.patch('builtins.open', mocker.mock_open())
    return open_mock.return_value


def test_configure_mount_timeouts(mocker, tmpdir):
    config_file = tmpdir.join('cpfs-utils.conf')
    config_file.write('[mount]\nport_check_timeout_sec = 6\nservice_manager_query_timeout_sec = 12\n')
    config = cpfs_nfs_common.read_config(str(config_file))
    mocker.patch.object(mount_cpfs, 'PORT_CHECK_TIMEOUT_SEC', 5)
    mocker.patch.object(mount_cpfs, 'SERVICE_MANAGER_QUERY_TIMEOUT_SEC', 10)

    mount_cpfs.configure_mount_timeouts(config)

    assert mount_cpfs.PORT_CHECK_TIMEOUT_SEC == 6
    assert mount_cpfs.SERVICE_MANAGER_QUERY_TIMEOUT_SEC == 12


def test_configure_mount_timeouts_preserves_defaults_for_old_config(mocker, tmpdir):
    config_file = tmpdir.join('cpfs-utils.conf')
    config_file.write('[mount]\n')
    config = cpfs_nfs_common.read_config(str(config_file))
    mocker.patch.object(mount_cpfs, 'PORT_CHECK_TIMEOUT_SEC', 5)
    mocker.patch.object(mount_cpfs, 'SERVICE_MANAGER_QUERY_TIMEOUT_SEC', 10)

    mount_cpfs.configure_mount_timeouts(config)

    assert mount_cpfs.PORT_CHECK_TIMEOUT_SEC == 5
    assert mount_cpfs.SERVICE_MANAGER_QUERY_TIMEOUT_SEC == 10


def test_port_is_used_true(mocker):
    devnull = _patch_devnull(mocker)
    call_mock = mocker.patch('cpfs_nfs_common.run_command_with_timeout', return_value=(0, None, None))

    assert mount_cpfs.cpfs_port_is_used('127.0.1.1', 30000) is True

    call_mock.assert_called_once_with(
        EXPECTED_CMD,
        mount_cpfs.PORT_CHECK_TIMEOUT_SEC,
        shell=True,
        stdout=devnull,
        stderr=devnull,
    )


def test_port_is_used_false(mocker):
    devnull = _patch_devnull(mocker)
    call_mock = mocker.patch('cpfs_nfs_common.run_command_with_timeout', return_value=(1, None, None))

    assert mount_cpfs.cpfs_port_is_used('127.0.1.1', 30000) is False

    call_mock.assert_called_once_with(
        EXPECTED_CMD,
        mount_cpfs.PORT_CHECK_TIMEOUT_SEC,
        shell=True,
        stdout=devnull,
        stderr=devnull,
    )


def test_port_is_used_grep_no_match(mocker):
    # grep returns 1 when no line matches, so the port is reported as free.
    _patch_devnull(mocker)
    mocker.patch('cpfs_nfs_common.run_command_with_timeout', return_value=(1, None, None))

    assert mount_cpfs.cpfs_port_is_used('127.0.1.1', 30000) is False
