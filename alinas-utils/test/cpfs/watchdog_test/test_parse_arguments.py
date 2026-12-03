#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import watchdog

import pytest


def _test_parse_arguments_help(capsys, help):
    with pytest.raises(SystemExit) as ex:
        watchdog.parse_arguments(['watchdog', 'foo', 'bar', help])

    assert 0 == ex.value.code

    out, err = capsys.readouterr()
    assert 'Usage:' in out


def test_parse_arguments_help_long(capsys):
    _test_parse_arguments_help(capsys, '--help')


def test_parse_arguments_help_short(capsys):
    _test_parse_arguments_help(capsys, '-h')


def test_parse_arguments_version(mocker, capsys):
    get_version_mock = mocker.patch('watchdog.get_version', return_value='1.2.3')

    with pytest.raises(SystemExit) as ex:
        watchdog.parse_arguments(['watchdog', 'foo', 'bar', '--version'])

    assert 0 == ex.value.code

    out, err = capsys.readouterr()
    assert 'Version: 1.2.3' in out
    get_version_mock.assert_called_once_with()


def test_get_version_uses_timeout(mocker):
    mocker.patch.object(watchdog, 'VERSION', 'unknown')
    run_mock = mocker.patch(
        'cpfs_nfs_common.run_command_with_timeout', return_value=(0, b'1.2.3\n', b''))

    assert watchdog.get_version() == '1.2.3'
    run_mock.assert_called_once_with(
        "yum list --installed aliyun-alinas-utils | grep aliyun-alinas | awk '{ print $2 }'",
        watchdog.cpfs_nfs_common.VERSION_QUERY_TIMEOUT_SEC, shell=True)


def test_get_version_timeout_keeps_unknown(mocker):
    mocker.patch.object(watchdog, 'VERSION', 'unknown')
    mocker.patch(
        'cpfs_nfs_common.run_command_with_timeout',
        side_effect=watchdog.cpfs_nfs_common.CommandTimeoutError('timed out'))

    assert watchdog.get_version() == 'unknown'