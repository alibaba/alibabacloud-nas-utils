#
# Copyright 2020-2021 Alibaba Group Holding Limited
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import os
import tempfile
import threading

import cpfs_nfs_common
import pytest
from mock import MagicMock


PRIMARY_2049 = '   server cpfs_primary 10.10.2.233:2049 maxconn 2048 check port 2049 inter 2s fall 8 rise 30 on-marked-up shutdown-backup-sessions'
BACKUP_2049 = '   server cpfs_backup  10.10.2.12:2049 maxconn 2048 check port 2049 inter 2s fall 8 rise 30 backup'
PRIMARY_60000 = '   server cpfs_primary 10.10.2.233:60000 maxconn 2048 check port 60000 inter 2s fall 8 rise 30 on-marked-up shutdown-backup-sessions'
BACKUP_60000 = '   server cpfs_backup  10.10.2.12:60000 maxconn 2048 check port 60000 inter 2s fall 8 rise 30 backup'


def test_parse_haproxy_server_host():
    assert cpfs_nfs_common.parse_haproxy_server_host(PRIMARY_2049, 'cpfs_primary') == '10.10.2.233'
    assert cpfs_nfs_common.parse_haproxy_server_host(BACKUP_2049, 'cpfs_backup') == '10.10.2.12'
    assert cpfs_nfs_common.parse_haproxy_server_host(PRIMARY_60000, 'cpfs_primary') == '10.10.2.233'
    assert cpfs_nfs_common.parse_haproxy_server_host(BACKUP_60000, 'cpfs_backup') == '10.10.2.12'
    assert cpfs_nfs_common.parse_haproxy_server_host(PRIMARY_2049, 'cpfs_backup') is None
    assert cpfs_nfs_common.parse_haproxy_server_host('backend bk2049', 'cpfs_primary') is None


def test_get_mount_port_from_haproxy_config():
    tmpdir = tempfile.mkdtemp()
    config_path = os.path.join(tmpdir, 'haproxy-config.test-domain')
    try:
        with open(config_path, 'w') as f:
            f.write('backend bk2049\n')
            f.write(PRIMARY_60000 + '\n')
            f.write(BACKUP_60000 + '\n')
        assert cpfs_nfs_common.get_mount_port_from_haproxy_config(config_path) == 60000

        with open(config_path, 'w') as f:
            f.write('backend bk2049\n')
            f.write(PRIMARY_2049 + '\n')
            f.write(BACKUP_2049 + '\n')
        assert cpfs_nfs_common.get_mount_port_from_haproxy_config(config_path) == 2049
    finally:
        os.unlink(config_path)
        os.rmdir(tmpdir)


def test_get_mount_port_reports_config_read_error(mocker, capsys):
    mocker.patch('builtins.open', side_effect=IOError('permission denied'))

    with pytest.raises(SystemExit) as exc_info:
        cpfs_nfs_common.get_mount_port_from_haproxy_config('/tmp/haproxy-config.test-domain')

    assert exc_info.value.code == 1
    stderr = capsys.readouterr().err
    assert 'Failed to read haproxy config /tmp/haproxy-config.test-domain' in stderr
    assert 'permission denied' in stderr


def test_get_mount_port_reports_missing_valid_port(tmpdir, capsys):
    config = tmpdir.join('haproxy-config.test-domain')
    config.write('backend bk2049\nserver cpfs_primary invalid\n')

    with pytest.raises(SystemExit) as exc_info:
        cpfs_nfs_common.get_mount_port_from_haproxy_config(str(config))

    assert exc_info.value.code == 1
    assert 'No cpfs_primary with valid port found in: {}'.format(config) in capsys.readouterr().err


def test_get_haproxy_backends(tmpdir):
    config = tmpdir.join('haproxy-config.test-domain')
    config.write(PRIMARY_2049 + '\n' + BACKUP_2049 + '\n')

    assert cpfs_nfs_common.get_haproxy_backends(str(config)) == ('10.10.2.233', '10.10.2.12')


def test_get_haproxy_backends_rejects_missing_server(tmpdir):
    config = tmpdir.join('haproxy-config.test-domain')
    config.write(PRIMARY_2049 + '\n')

    with pytest.raises(ValueError):
        cpfs_nfs_common.get_haproxy_backends(str(config))


def test_configure_timeouts_from_config(mocker, tmpdir):
    config_file = tmpdir.join('cpfs-utils.conf')
    config_file.write('''[client-tool]\ndns_query_timeout_sec = 11\nhaproxy_config_validation_timeout_sec = 12\nproxy_connect_timeout_sec = 2\nversion_query_timeout_sec = 13\ncommand_reap_timeout_sec = 3\n''')
    config = cpfs_nfs_common.read_config(str(config_file))
    names = [
        'DNS_QUERY_TIMEOUT_SEC',
        'HAPROXY_CONFIG_VALIDATION_TIMEOUT_SEC',
        'PROXY_CONNECT_TIMEOUT_SEC',
        'VERSION_QUERY_TIMEOUT_SEC',
        'COMMAND_REAP_TIMEOUT_SEC',
    ]
    for name in names:
        mocker.patch.object(cpfs_nfs_common, name, getattr(cpfs_nfs_common, name))

    cpfs_nfs_common.configure_timeouts(config, 'client-tool')

    assert cpfs_nfs_common.DNS_QUERY_TIMEOUT_SEC == 11
    assert cpfs_nfs_common.HAPROXY_CONFIG_VALIDATION_TIMEOUT_SEC == 12
    assert cpfs_nfs_common.PROXY_CONNECT_TIMEOUT_SEC == 2
    assert cpfs_nfs_common.VERSION_QUERY_TIMEOUT_SEC == 13
    assert cpfs_nfs_common.COMMAND_REAP_TIMEOUT_SEC == 3


def test_configure_timeouts_preserves_defaults_for_old_config(mocker, tmpdir):
    config_file = tmpdir.join('cpfs-utils.conf')
    config_file.write('[client-tool]\n')
    config = cpfs_nfs_common.read_config(str(config_file))
    defaults = {
        'DNS_QUERY_TIMEOUT_SEC': 10,
        'HAPROXY_CONFIG_VALIDATION_TIMEOUT_SEC': 30,
        'PROXY_CONNECT_TIMEOUT_SEC': 1,
        'VERSION_QUERY_TIMEOUT_SEC': 30,
        'COMMAND_REAP_TIMEOUT_SEC': 1,
    }
    for name, value in defaults.items():
        mocker.patch.object(cpfs_nfs_common, name, value)

    cpfs_nfs_common.configure_timeouts(config, 'client-tool')

    for name, value in defaults.items():
        assert getattr(cpfs_nfs_common, name) == value


def test_shipped_config_preserves_timeout_defaults():
    config_path = os.path.abspath(os.path.join(
        os.path.dirname(__file__), '../../../dist/cpfs/cpfs-utils.conf'))
    config = cpfs_nfs_common.read_config(config_path)

    assert config.getint('client-tool', 'dns_query_timeout_sec', 0, 1, 300) == 10
    assert config.getint('mount-watchdog', 'haproxy_config_validation_timeout_sec', 0, 1, 300) == 30
    assert config.getint('mount', 'proxy_connect_timeout_sec', 0, 1, 60) == 1
    assert config.getint('client-tool', 'version_query_timeout_sec', 0, 1, 300) == 30
    assert config.getint('mount-watchdog', 'command_reap_timeout_sec', 0, 1, 10) == 1
    assert config.getint('mount-watchdog', 'resolve_available_retry_times', 0, 1, 10) == 3
    assert config.getint('mount', 'port_check_timeout_sec', 0, 1, 60) == 5
    assert config.getint('mount', 'service_manager_query_timeout_sec', 0, 1, 300) == 10


def test_validate_haproxy_config_uses_timeout(mocker):
    run_mock = mocker.patch(
        'cpfs_nfs_common.run_command_with_timeout', return_value=(0, b'', b''))

    cpfs_nfs_common.validate_haproxy_config('/tmp/haproxy-config.test-domain')

    run_mock.assert_called_once_with(
        ['haproxy', '-c', '-f', '/tmp/haproxy-config.test-domain'],
        cpfs_nfs_common.HAPROXY_CONFIG_VALIDATION_TIMEOUT_SEC,
        env={'PATH': '/usr/sbin:/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin'})


def test_validate_haproxy_config_timeout_propagates(mocker):
    mocker.patch(
        'cpfs_nfs_common.run_command_with_timeout',
        side_effect=cpfs_nfs_common.CommandTimeoutError('validation timed out'))

    with pytest.raises(cpfs_nfs_common.CommandTimeoutError, match='validation timed out'):
        cpfs_nfs_common.validate_haproxy_config('/tmp/haproxy-config.test-domain')


def test_run_command_starts_dedicated_process_group(mocker):
    proc = MagicMock()
    proc.returncode = 0
    proc.communicate.return_value = (b'output', b'error')
    popen_mock = mocker.patch('cpfs_nfs_common.subprocess.Popen', return_value=proc)

    result = cpfs_nfs_common.run_command_with_timeout(['haproxy', '-v'], 30)

    assert result == (0, b'output', b'error')
    assert popen_mock.call_args[1]['preexec_fn'] == os.setsid


def test_communicate_timeout_kills_command_process_group(mocker):
    release = threading.Event()
    proc = MagicMock()
    proc.pid = 1234

    def communicate():
        release.wait(2)
        return b'', b''

    proc.communicate.side_effect = communicate
    killpg_mock = mocker.patch(
        'cpfs_nfs_common.os.killpg', side_effect=lambda *args: release.set())

    with pytest.raises(cpfs_nfs_common.CommandTimeoutError, match='after 0.01s'):
        cpfs_nfs_common._communicate_with_timeout(proc, 0.01, ['haproxy', '-c'])

    killpg_mock.assert_called_once_with(1234, cpfs_nfs_common.SIGKILL)


def test_update_config_validation_failure_preserves_active_config(mocker, tmpdir):
    config = tmpdir.join('haproxy-config.test-domain')
    original = PRIMARY_2049 + '\n' + BACKUP_2049 + '\n'
    config.write(original)
    mocker.patch('cpfs_nfs_common.get_haproxy_config_file_path', return_value=str(config))
    mocker.patch('cpfs_nfs_common.validate_haproxy_config', side_effect=RuntimeError('invalid config'))

    with pytest.raises(RuntimeError):
        cpfs_nfs_common._update_haproxy_config_file(
            'test-domain', '10.10.2.233', '10.10.2.12', '10.10.2.234', '10.10.2.123', validate=True)

    assert config.read() == original
    assert not os.path.exists(str(config) + '.candidate')
    assert not os.path.exists(os.path.join(str(tmpdir), '~' + config.basename + '.candidate'))
