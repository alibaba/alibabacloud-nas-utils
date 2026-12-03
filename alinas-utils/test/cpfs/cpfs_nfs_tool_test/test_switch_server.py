#
# Copyright 2020-2021 Alibaba Group Holding Limited
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

import cpfs_nfs_common
import cpfs_nfs_tool.ping as ping_tool
import cpfs_nfs_tool.switch_server as switch_server


PRIMARY_2049 = '   server cpfs_primary 10.10.2.233:2049 maxconn 2048 check port 2049 inter 2s fall 8 rise 30 on-marked-up shutdown-backup-sessions'
BACKUP_2049 = '   server cpfs_backup  10.10.2.12:2049 maxconn 2048 check port 2049 inter 2s fall 8 rise 30 backup'
PRIMARY_60000 = '   server cpfs_primary 10.10.2.233:60000 maxconn 2048 check port 60000 inter 2s fall 8 rise 30 on-marked-up shutdown-backup-sessions'
BACKUP_60000 = '   server cpfs_backup  10.10.2.12:60000 maxconn 2048 check port 60000 inter 2s fall 8 rise 30 backup'


def test_get_haproxy_server():
    tmpdir = tempfile.mkdtemp()
    config_path = os.path.join(tmpdir, 'haproxy-config.test-domain')
    try:
        with open(config_path, 'w') as f:
            f.write('backend bk2049\n')
            f.write(PRIMARY_60000 + '\n')
            f.write(BACKUP_60000 + '\n')

        orig = switch_server.cpfs_nfs_common.get_haproxy_config_file_path
        switch_server.cpfs_nfs_common.get_haproxy_config_file_path = lambda *args, **kwargs: config_path
        try:
            primary, backup = switch_server.get_haproxy_server('test-domain')
            assert primary == '10.10.2.233'
            assert backup == '10.10.2.12'
        finally:
            switch_server.cpfs_nfs_common.get_haproxy_config_file_path = orig
    finally:
        os.unlink(config_path)
        os.rmdir(tmpdir)


def test_update_uses_state_managed_restart(mocker):
    mocker.patch('cpfs_nfs_common.get_current_local_nfs_mounts', return_value={'test-domain': object()})
    restart_mock = mocker.patch('cpfs_nfs_common.update_haproxy_backends_and_restart')

    switch_server.update_alicpfs_server('test-domain', '10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4')

    restart_mock.assert_called_once_with([], 'test-domain', '10.0.0.3', '10.0.0.4', '/var/run/cpfs')


@pytest.mark.parametrize('poll_result, expected_returncode', [(None, 0), (1, 1)])
def test_update_detaches_proxy_process_handle(mocker, poll_result, expected_returncode):
    process = mocker.Mock()
    process.returncode = poll_result
    process.poll.return_value = poll_result

    def restart(child_procs, *args):
        child_procs.append(process)

    mocker.patch('cpfs_nfs_common.get_current_local_nfs_mounts', return_value={'test-domain': object()})
    mocker.patch('cpfs_nfs_common.update_haproxy_backends_and_restart', side_effect=restart)

    switch_server.update_alicpfs_server('test-domain', '10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4')

    process.poll.assert_called_once_with()
    assert process.returncode == expected_returncode


@pytest.mark.parametrize('error', [
    RuntimeError('proxy identity is unknown'),
    ValueError('invalid haproxy config'),
    OSError('permission denied'),
    IOError('config unavailable'),
])
def test_update_restart_failure_uses_fatal_error(mocker, capsys, error):
    mocker.patch('cpfs_nfs_common.get_current_local_nfs_mounts', return_value={'test-domain': object()})
    mocker.patch('cpfs_nfs_common.update_haproxy_backends_and_restart', side_effect=error)

    with pytest.raises(SystemExit) as exc_info:
        switch_server.update_alicpfs_server(
            'test-domain', '10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4')

    assert exc_info.value.code == 1
    stderr = capsys.readouterr().err
    assert 'Failed to update haproxy backends and restart for test-domain: {}'.format(error) in stderr
    assert 'Traceback' not in stderr


def test_packaged_tool_does_not_import_watchdog(tmpdir):
    package_dir = tmpdir.mkdir('installed')
    tools_dir = tmpdir.mkdir('tools')
    site_packages_dir = tmpdir.mkdir('site-packages')
    source_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../src/cpfs'))
    shutil.copyfile(os.path.join(source_root, 'cpfs_nfs_common/__init__.py'),
                    str(package_dir.join('cpfs_nfs_common.py')))

    with open(os.path.join(source_root, 'cpfs_nfs_tool/switch_server.py')) as f:
        switch_source = f.read()
    switch_source = switch_source.replace(
        'PACKAGE_PATH = "/opt/aliyun/cpfs/"', 'PACKAGE_PATH = {!r}'.format(str(package_dir) + os.sep))
    switch_script = tools_dir.join('switch_server')
    switch_script.write(switch_source)

    # 模拟站点包中存在同名第三方 watchdog；打包工具即使能找到它也不允许导入。
    site_packages_dir.join('watchdog.py').write("raise ImportError('watchdog must not be imported')")
    env = os.environ.copy()
    env['PYTHONPATH'] = str(site_packages_dir)
    code = "import runpy; runpy.run_path({!r}, run_name='packaged_switch_server')".format(str(switch_script))

    subprocess.check_call([sys.executable, '-c', code], cwd=str(tools_dir), env=env)


def test_switch_server_main_loads_timeout_config(mocker):
    config = mocker.MagicMock()
    mocker.patch('cpfs_nfs_common.check_env')
    mocker.patch('cpfs_nfs_common.read_config', return_value=config)
    configure_mock = mocker.patch('cpfs_nfs_common.configure_timeouts')
    bootstrap_mock = mocker.patch('cpfs_nfs_common.bootstrap_logging')
    mocker.patch(
        'cpfs_nfs_tool.switch_server.argparse.ArgumentParser.parse_args',
        return_value=mocker.Mock(action='auto', domain='test-domain'))
    check_domain_mock = mocker.patch('cpfs_nfs_tool.switch_server.check_domain')
    change_mock = mocker.patch('cpfs_nfs_tool.switch_server.change_alicpfs_server')

    switch_server.main()

    configure_mock.assert_called_once_with(config, switch_server.CONFIG_SECTION)
    bootstrap_mock.assert_called_once_with(
        config, switch_server.LOG_DIR, switch_server.LOG_FILE, switch_server.CONFIG_SECTION)
    check_domain_mock.assert_called_once_with('test-domain')
    change_mock.assert_called_once_with('test-domain')


def test_ping_main_loads_timeout_config(mocker):
    config = mocker.MagicMock()
    mocker.patch('cpfs_nfs_common.read_config', return_value=config)
    configure_mock = mocker.patch('cpfs_nfs_common.configure_timeouts')
    mocker.patch(
        'cpfs_nfs_tool.ping.argparse.ArgumentParser.parse_args',
        return_value=mocker.Mock(domain='test-domain'))
    ping_mock = mocker.patch('cpfs_nfs_tool.ping.ping')

    ping_tool.main()

    configure_mock.assert_called_once_with(config, ping_tool.CONFIG_SECTION)
    ping_mock.assert_called_once_with('test-domain')


def test_ping_reads_primary_ip_from_config(mocker, tmpdir):
    dns = 'test-domain'
    state = {'config_file': str(tmpdir.join('haproxy-config.test-domain'))}
    tmpdir.join(dns).write(json.dumps(state))
    mocker.patch('cpfs_nfs_common.STATE_FILE_DIR', str(tmpdir))
    backends_mock = mocker.patch('cpfs_nfs_common.get_haproxy_backends', return_value=('10.0.0.1', '10.0.0.2'))

    assert ping_tool.get_main_ip(dns) == '10.0.0.1'
    backends_mock.assert_called_once_with(state['config_file'])


@pytest.mark.parametrize('error', [IOError('config not found'), ValueError('missing cpfs_primary')])
def test_ping_reports_haproxy_config_errors(mocker, tmpdir, capsys, error):
    dns = 'test-domain'
    config_file = str(tmpdir.join('haproxy-config.test-domain'))
    tmpdir.join(dns).write(json.dumps({'config_file': config_file}))
    mocker.patch('cpfs_nfs_common.STATE_FILE_DIR', str(tmpdir))
    mocker.patch('cpfs_nfs_common.get_haproxy_backends', side_effect=error)

    with pytest.raises(SystemExit) as exc_info:
        ping_tool.get_main_ip(dns)

    assert exc_info.value.code == 1
    stderr = capsys.readouterr().err
    assert 'Failed to read haproxy config {}'.format(config_file) in stderr
    assert str(error) in stderr


def test_check_arguments_uses_mount_port_from_config(mocker):
    tmpdir = tempfile.mkdtemp()
    config_path = os.path.join(tmpdir, 'haproxy-config.test-domain')
    try:
        with open(config_path, 'w') as f:
            f.write('backend bk2049\n')
            f.write(PRIMARY_60000 + '\n')
            f.write(BACKUP_60000 + '\n')

        orig = cpfs_nfs_common.get_haproxy_config_file_path
        cpfs_nfs_common.get_haproxy_config_file_path = lambda *args, **kwargs: config_path
        is_server_ready_mock = mocker.patch('cpfs_nfs_common.is_server_ready', return_value=True)
        try:
            class Args(object):
                domain = '105364000-123ab.cn-beijing.cpfs.aliyuncs.com'
                old_primary_server = '10.10.2.233'
                old_backup_server = '10.10.2.12'
                new_primary_server = '10.10.2.234'
                new_backup_server = '10.10.2.123'
            switch_server.check_arguments(Args())
            is_server_ready_mock.assert_any_call('10.10.2.234', 60000)
            is_server_ready_mock.assert_any_call('10.10.2.123', 60000)
        finally:
            cpfs_nfs_common.get_haproxy_config_file_path = orig
    finally:
        os.unlink(config_path)
        os.rmdir(tmpdir)
