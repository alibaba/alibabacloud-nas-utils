#
# Copyright 2017-2018 Amazon.com, Inc. and its affiliates. All Rights Reserved.
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import cpfs_nfs_common
import watchdog
import json
import tempfile
import pytest

PID = 1234


def test_restart_tls_tunnel(mocker, tmpdir):
    mocker.patch('cpfs_nfs_common.start_proxy', return_value=PID)

    state = {
        'pid': 9999,
        'cmd': ''
    }

    state_file = tmpdir.join(tempfile.mktemp())
    state_file.write(json.dumps(state), ensure=True)

    cpfs_nfs_common.start_and_record_proxy([], state, state_file.dirname, state_file.basename)

    assert PID == state['pid']

    with state_file.open() as f:
        new_state = json.load(f)

    assert PID == new_state['pid']


def test_reload_refuses_duplicate_when_previous_pid_is_alive(mocker):
    mocker.patch('os.path.getmtime', return_value=100)
    mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value='match')
    mocker.patch('cpfs_nfs_common.kill_proxy_gracefully')
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=True)
    restart_mock = mocker.patch('cpfs_nfs_common.start_and_record_proxy')
    state = {'pid': 9999, 'cmd': ['haproxy']}

    with pytest.raises(RuntimeError):
        cpfs_nfs_common.reload_proxy([], state, '/tmp', 'test-domain')

    restart_mock.assert_not_called()


def test_reload_does_not_signal_or_restart_unknown_live_pid(mocker):
    mocker.patch('os.path.getmtime', return_value=100)
    mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value='unknown')
    kill_mock = mocker.patch('cpfs_nfs_common.kill_proxy_gracefully')
    restart_mock = mocker.patch('cpfs_nfs_common.start_and_record_proxy')
    state = {'pid': 9999, 'cmd': ['haproxy']}

    with pytest.raises(RuntimeError):
        cpfs_nfs_common.reload_proxy([], state, '/tmp', 'test-domain')

    kill_mock.assert_not_called()
    restart_mock.assert_not_called()


def test_reload_restarts_when_mismatched_pid_is_alive(mocker):
    mocker.patch('os.path.getmtime', return_value=100)
    mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value='mismatch')
    kill_mock = mocker.patch('cpfs_nfs_common.kill_proxy_gracefully')
    running_mock = mocker.patch('cpfs_nfs_common.is_pid_running', return_value=True)
    restart_mock = mocker.patch('cpfs_nfs_common.start_and_record_proxy')
    mocker.patch('cpfs_nfs_common.wait_for_proxy_ready')
    state = {'pid': 9999, 'cmd': ['haproxy']}

    cpfs_nfs_common.reload_proxy([], state, '/tmp', 'test-domain')

    kill_mock.assert_not_called()
    running_mock.assert_not_called()
    restart_mock.assert_called_once_with([], state, '/tmp', 'test-domain')


def test_reload_restarts_after_previous_pid_disappears(mocker):
    mocker.patch('os.path.getmtime', return_value=100)
    mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value='mismatch')
    kill_mock = mocker.patch('cpfs_nfs_common.kill_proxy_gracefully')
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=False)
    restart_mock = mocker.patch('cpfs_nfs_common.start_and_record_proxy')
    mocker.patch('cpfs_nfs_common.wait_for_proxy_ready')
    state = {'pid': 9999, 'cmd': ['haproxy']}

    cpfs_nfs_common.reload_proxy([], state, '/tmp', 'test-domain')

    kill_mock.assert_not_called()
    restart_mock.assert_called_once_with([], state, '/tmp', 'test-domain')


def test_ready_timeout_does_not_treat_live_pid_as_dead(mocker):
    mocker.patch('cpfs_nfs_common.is_hp_running', return_value=True)
    state = {'pid': PID, 'local_ip': '127.0.0.1', 'proxy_port': 30000}

    with pytest.raises(RuntimeError, match='refusing to start a duplicate'):
        cpfs_nfs_common.wait_for_proxy_ready('test-domain', state, timeout=0)


def test_ready_retries_liveness_probe_before_exec_completes(mocker):
    mocker.patch('cpfs_nfs_common.time.time', side_effect=[0, 0, 0, 0.1, 0.1])
    running_mock = mocker.patch('cpfs_nfs_common.is_hp_running', side_effect=[False, True])
    ready_mock = mocker.patch('cpfs_nfs_common.is_proxy_ready', return_value=True)
    sleep_mock = mocker.patch('cpfs_nfs_common.time.sleep')
    state = {'pid': PID, 'local_ip': '127.0.0.1', 'proxy_port': 30000}

    cpfs_nfs_common.wait_for_proxy_ready('test-domain', state, timeout=10)

    assert running_mock.call_count == 2
    ready_mock.assert_called_once()
    sleep_mock.assert_called_once_with(0.001)


def test_proxy_ready_sets_socket_timeout(mocker):
    configured_timeout = 7
    mocker.patch.object(cpfs_nfs_common, 'PROXY_CONNECT_TIMEOUT_SEC', configured_timeout)
    socket_mock = mocker.patch('cpfs_nfs_common.socket.socket')

    assert cpfs_nfs_common.is_proxy_ready('127.0.0.1', 30000)

    socket_mock.return_value.settimeout.assert_called_once_with(configured_timeout)
    socket_mock.return_value.connect.assert_called_once_with(('127.0.0.1', 30000))


def test_ready_connect_timeout_does_not_exceed_remaining_budget(mocker):
    mocker.patch('cpfs_nfs_common.time.time', side_effect=[0, 9.5, 9.5])
    mocker.patch('cpfs_nfs_common.is_hp_running', return_value=True)
    ready_mock = mocker.patch('cpfs_nfs_common.is_proxy_ready', return_value=True)
    state = {'pid': PID, 'local_ip': '127.0.0.1', 'proxy_port': 30000}

    cpfs_nfs_common.wait_for_proxy_ready('test-domain', state, timeout=10)

    ready_mock.assert_called_once_with('127.0.0.1', 30000, timeout=0.5)


def test_config_newer_than_process_requires_reload(mocker, tmpdir):
    config = tmpdir.join('haproxy-config.test-domain')
    config.write('config')
    state_file = tmpdir.join('test-domain')
    state_file.write('state')
    config_mtime = 200
    import os
    os.utime(str(config), (config_mtime, config_mtime))
    mocker.patch('cpfs_nfs_common.get_process_start_epoch', return_value=100)
    identity_mock = mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value='match')
    state = {'pid': PID, 'cmd': ['haproxy', '-f', str(config)], 'config_file': str(config)}

    assert watchdog.is_proxy_config_changed_after_start(state, str(tmpdir), state_file.basename)
    identity_mock.assert_called_once()


def test_config_changed_within_identity_tolerance_requires_reload(mocker):
    mocker.patch('os.path.getmtime', side_effect=[101, 100])
    mocker.patch('cpfs_nfs_common.get_process_start_epoch', return_value=100)
    identity_mock = mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value='match')
    state = {'pid': PID, 'cmd': ['haproxy'], 'config_file': '/tmp/haproxy-config.test-domain'}

    assert watchdog.is_proxy_config_changed_after_start(state, '/tmp', 'test-domain')
    identity_mock.assert_called_once()


def test_config_older_than_process_does_not_reload(mocker, tmpdir):
    config = tmpdir.join('haproxy-config.test-domain')
    config.write('config')
    mocker.patch('cpfs_nfs_common.get_process_start_epoch', return_value=100)
    identity_mock = mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value='match')
    state = {'pid': PID, 'cmd': ['haproxy', '-f', str(config)], 'config_file': str(config)}

    assert not watchdog.is_proxy_config_changed_after_start(state, str(tmpdir), 'test-domain')
    identity_mock.assert_not_called()


def test_backend_update_validates_before_managed_reload(mocker, tmpdir):
    state = {'pid': 9999, 'cmd': ['haproxy'], 'config_file': '/tmp/haproxy-config.test-domain'}
    mocker.patch('cpfs_nfs_common.load_state_file', return_value=state)
    mocker.patch('cpfs_nfs_common.get_haproxy_backends', return_value=('10.0.0.1', '10.0.0.2'))
    update_mock = mocker.patch('cpfs_nfs_common._update_haproxy_config_file')
    reload_mock = mocker.patch('cpfs_nfs_common.reload_proxy')

    result = cpfs_nfs_common.update_haproxy_backends_and_restart([], 'test-domain', '10.0.0.3', '10.0.0.4', str(tmpdir))

    assert result is state
    assert update_mock.call_args[1]['validate'] is True
    reload_mock.assert_called_once_with([], state, str(tmpdir), 'test-domain')


def test_backend_update_supports_legacy_state_without_config_file(mocker, tmpdir):
    state = {'pid': 9999, 'cmd': ['haproxy']}
    mocker.patch.object(cpfs_nfs_common, 'STATE_FILE_DIR', str(tmpdir))
    mocker.patch('cpfs_nfs_common.load_state_file', return_value=state)
    backends_mock = mocker.patch('cpfs_nfs_common.get_haproxy_backends', return_value=('10.0.0.1', '10.0.0.2'))
    mocker.patch('cpfs_nfs_common._update_haproxy_config_file')
    mocker.patch('cpfs_nfs_common.reload_proxy')

    cpfs_nfs_common.update_haproxy_backends_and_restart(
        [], 'test-domain', '10.0.0.3', '10.0.0.4', str(tmpdir))

    expected_config_file = str(tmpdir.join('haproxy-config.test-domain'))
    backends_mock.assert_called_once_with(expected_config_file)


def test_state_write_failure_terminates_candidate(mocker):
    mocker.patch('cpfs_nfs_common.start_proxy', return_value=PID)
    mocker.patch('cpfs_nfs_common.rewrite_state_file', side_effect=OSError('read-only filesystem'))
    kill_mock = mocker.patch('cpfs_nfs_common.kill_proxy_gracefully')
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=False)
    state = {'pid': 9999, 'cmd': ['haproxy']}

    with pytest.raises(OSError):
        cpfs_nfs_common.start_and_record_proxy([], state, '/tmp', 'test-domain')

    kill_mock.assert_called_once_with(PID)


@pytest.mark.parametrize('verdict', ['match', 'unknown'])
def test_identity_false_negative_does_not_restart_live_pid(mocker, tmpdir, verdict):
    state = {'pid': 9999, 'cmd': ['haproxy']}
    watchdog_mock = mocker.MagicMock()
    watchdog_mock.load_state_file.return_value = state
    mocker.patch('cpfs_nfs_common.get_current_local_nfs_mounts', return_value={'test-domain': object()})
    mocker.patch('cpfs_nfs_common.get_state_files', return_value={'test-domain': 'test-domain'})
    mocker.patch('cpfs_nfs_common.lock_file')
    mocker.patch('cpfs_nfs_common.is_hp_running', return_value=False)
    mocker.patch('os.path.getmtime', return_value=100)
    mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value=verdict)
    restart_mock = mocker.patch('cpfs_nfs_common.start_and_record_proxy')

    watchdog.check_alinas_mounts(watchdog_mock, 30, str(tmpdir))

    restart_mock.assert_not_called()


def test_identity_mismatch_restarts_reused_pid(mocker, tmpdir):
    state = {'pid': 9999, 'cmd': ['haproxy']}
    watchdog_mock = mocker.MagicMock()
    watchdog_mock.load_state_file.return_value = state
    mocker.patch('cpfs_nfs_common.get_current_local_nfs_mounts', return_value={'test-domain': object()})
    mocker.patch('cpfs_nfs_common.get_state_files', return_value={'test-domain': 'test-domain'})
    mocker.patch('cpfs_nfs_common.lock_file')
    mocker.patch('cpfs_nfs_common.is_hp_running', return_value=False)
    mocker.patch('os.path.getmtime', return_value=100)
    mocker.patch('cpfs_nfs_common.inspect_proxy_identity', return_value='mismatch')
    restart_mock = mocker.patch('cpfs_nfs_common.start_and_record_proxy')
    ready_mock = mocker.patch('cpfs_nfs_common.wait_for_proxy_ready', side_effect=RuntimeError('not ready'))
    sleep_mock = mocker.patch('watchdog.time.sleep')

    watchdog.check_alinas_mounts(watchdog_mock, 30, str(tmpdir))

    restart_mock.assert_called_once_with(watchdog_mock.child_procs, state, str(tmpdir), 'test-domain')
    ready_mock.assert_called_once_with('test-domain', state)
    sleep_mock.assert_called_once_with(30)


def test_missing_state_timestamp_skips_identity_check_without_backoff(mocker, tmpdir, caplog):
    state = {'pid': 9999, 'cmd': ['haproxy']}
    watchdog_mock = mocker.MagicMock()
    watchdog_mock.load_state_file.return_value = state
    mocker.patch('cpfs_nfs_common.get_current_local_nfs_mounts', return_value={'test-domain': object()})
    mocker.patch('cpfs_nfs_common.get_state_files', return_value={'test-domain': 'test-domain'})
    mocker.patch('cpfs_nfs_common.lock_file')
    mocker.patch('cpfs_nfs_common.is_hp_running', return_value=False)
    mocker.patch('os.path.getmtime', side_effect=OSError('state file vanished'))
    restart_mock = mocker.patch('cpfs_nfs_common.start_and_record_proxy')
    sleep_mock = mocker.patch('watchdog.time.sleep')

    watchdog.check_alinas_mounts(watchdog_mock, 30, str(tmpdir))

    restart_mock.assert_not_called()
    sleep_mock.assert_not_called()
    watchdog_mock.handle_events.assert_called_once()
    assert 'Read state timestamp failed for test-domain; skip proxy identity check' in caplog.text
    assert 'state file vanished' in caplog.text


def test_refresh_dns_uses_config_backends_without_state_ip_fields(mocker):
    state = {'nas_dns': 'test-domain', 'config_file': '/tmp/haproxy-config.test-domain'}
    watchdog_mock = mocker.MagicMock()
    watchdog_mock.load_state_file.return_value = state
    mocker.patch('cpfs_nfs_common.get_haproxy_backends', return_value=('10.0.0.1', '10.0.0.2'))
    mocker.patch('cpfs_nfs_common.get_mount_port_from_haproxy_config', return_value=2049)
    mocker.patch('cpfs_nfs_common.cpfs_dns_contains_ip', return_value=False)
    resolve_mock = mocker.patch('cpfs_nfs_common.resolve_available_cpfs_dns', return_value=('10.0.0.3', '10.0.0.4'))
    mocker.patch('cpfs_nfs_common.is_server_ready', return_value=True)
    restart_mock = mocker.patch('cpfs_nfs_common.update_haproxy_backends_and_restart')

    command = watchdog.RefreshDnsCommand('test-domain', '/tmp', resolve_available_retry_times=7)
    command.run({'test-domain': object()}, watchdog_mock)

    restart_mock.assert_called_once_with(watchdog_mock.child_procs, 'test-domain', '10.0.0.3', '10.0.0.4', '/tmp')
    resolve_mock.assert_called_once_with('test-domain', 2049, 7)
    assert 'nas_ip' not in state
    assert 'backup_ip' not in state


def test_refresh_dns_keeps_running_configuration_when_no_server_is_reachable(mocker, caplog):
    state = {'nas_dns': 'test-domain', 'config_file': '/tmp/haproxy-config.test-domain'}
    watchdog_mock = mocker.MagicMock()
    watchdog_mock.load_state_file.return_value = state
    mocker.patch('cpfs_nfs_common.get_haproxy_backends', return_value=('10.0.0.1', '10.0.0.2'))
    mocker.patch('cpfs_nfs_common.get_mount_port_from_haproxy_config', return_value=2049)
    mocker.patch('cpfs_nfs_common.cpfs_dns_contains_ip', return_value=False)
    mocker.patch('cpfs_nfs_common.resolve_available_cpfs_dns', return_value=(None, None))
    restart_mock = mocker.patch('cpfs_nfs_common.update_haproxy_backends_and_restart')

    command = watchdog.RefreshDnsCommand('test-domain', '/tmp')
    command.run({'test-domain': object()}, watchdog_mock)

    restart_mock.assert_not_called()
    assert 'no reachable server found' in caplog.text
    assert 'keeping the current configuration' in caplog.text


@pytest.mark.parametrize('primary_ready, backup_ready, expect_refresh', [
    (True, False, False),
    (False, True, False),
    (False, False, True),
])
def test_dns_refresher_preserves_failover_boundaries(mocker, primary_ready, backup_ready, expect_refresh):
    state = {'nas_dns': 'test-domain', 'config_file': '/tmp/haproxy-config.test-domain'}
    watchdog_mock = mocker.MagicMock()
    watchdog_mock.load_state_file.return_value = state
    eventbus_mock = mocker.MagicMock()
    mocker.patch('cpfs_nfs_common.get_haproxy_backends', return_value=('10.0.0.1', '10.0.0.2'))
    mocker.patch('cpfs_nfs_common.get_mount_port_from_haproxy_config', return_value=2049)
    mocker.patch('cpfs_nfs_common.cpfs_dns_contains_ip', return_value=True)
    mocker.patch(
        'cpfs_nfs_common.is_server_ready',
        side_effect=lambda ip, port: primary_ready if ip == '10.0.0.1' else backup_ready)
    refresher = watchdog.DnsRefresher(mocker.MagicMock(), eventbus_mock, watchdog_mock, '/tmp')

    refresher._check_dns('test-domain')

    assert eventbus_mock.append.call_count == int(expect_refresh)


def test_dns_refresher_reads_resolve_retry_times_from_config(mocker):
    config = mocker.MagicMock()
    config.getint.side_effect = lambda section, key, default, minvalue, maxvalue: 7 if key == 'resolve_available_retry_times' else default

    refresher = watchdog.DnsRefresher(config, mocker.MagicMock(), mocker.MagicMock(), '/tmp')

    assert refresher._resolve_available_retry_times == 7
    config.getint.assert_any_call(
        watchdog.CONFIG_SECTION, 'resolve_available_retry_times', default=3, minvalue=1, maxvalue=10)


def test_dns_refresher_refreshes_when_primary_leaves_dns(mocker):
    state = {'nas_dns': 'test-domain', 'config_file': '/tmp/haproxy-config.test-domain'}
    watchdog_mock = mocker.MagicMock()
    watchdog_mock.load_state_file.return_value = state
    eventbus_mock = mocker.MagicMock()
    mocker.patch('cpfs_nfs_common.get_haproxy_backends', return_value=('10.0.0.1', '10.0.0.2'))
    mocker.patch('cpfs_nfs_common.get_mount_port_from_haproxy_config', return_value=2049)
    mocker.patch('cpfs_nfs_common.cpfs_dns_contains_ip', return_value=False)
    mocker.patch('cpfs_nfs_common.is_server_ready', return_value=True)
    refresher = watchdog.DnsRefresher(mocker.MagicMock(), eventbus_mock, watchdog_mock, '/tmp')
    refresher._resolve_available_retry_times = 7

    refresher._check_dns('test-domain')

    eventbus_mock.append.assert_called_once()
    refresh_command = eventbus_mock.append.call_args[0][0]
    assert refresh_command._resolve_available_retry_times == 7