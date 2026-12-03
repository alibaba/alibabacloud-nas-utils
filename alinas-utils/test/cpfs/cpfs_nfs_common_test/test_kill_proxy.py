#
# Copyright 2020-2021 Alibaba Group Holding Limited
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import errno
import logging

import cpfs_nfs_common

import pytest

PID = 123


def test_is_pid_running_treats_zombie_as_exited(mocker):
    mocker.patch('os.kill')
    mocker.patch('builtins.open', mocker.mock_open(read_data='123 (haproxy) Z 1'))

    assert not cpfs_nfs_common.is_pid_running(PID)


def test_get_process_tgid_reads_thread_group_id(mocker):
    status = 'Name:\tpython3\nState:\tS (sleeping)\nTgid:\t22\nPid:\t42\nPPid:\t7\n'
    mocker.patch('builtins.open', mocker.mock_open(read_data=status))

    assert cpfs_nfs_common.get_process_tgid(42) == 22


def test_is_pid_running_treats_non_leader_tid_as_exited(mocker):
    mocker.patch('os.kill')
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=PID + 1)
    zombie_mock = mocker.patch('cpfs_nfs_common.is_zombie_process')

    assert not cpfs_nfs_common.is_pid_running(PID)
    zombie_mock.assert_not_called()


def test_is_pid_running_accepts_thread_group_leader(mocker):
    mocker.patch('os.kill')
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=PID)
    mocker.patch('cpfs_nfs_common.is_zombie_process', return_value=False)

    assert cpfs_nfs_common.is_pid_running(PID)


def test_is_pid_running_does_not_treat_unknown_tgid_as_exited(mocker):
    mocker.patch('os.kill')
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=None)
    mocker.patch('cpfs_nfs_common.is_zombie_process', return_value=False)

    assert cpfs_nfs_common.is_pid_running(PID)


def test_is_hp_running_rejects_tid_even_when_cmdline_matches(mocker):
    mocker.patch('os.kill')
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=PID + 1)
    cmd_mock = mocker.patch('cpfs_nfs_common.get_process_cmd', return_value='haproxy -f haproxy-config.test-dns')

    assert not cpfs_nfs_common.is_hp_running(PID, 'test-dns')
    cmd_mock.assert_not_called()


def test_sigterm_wait_ends_when_pid_is_recycled_as_tid(mocker):
    mocker.patch('cpfs_nfs_common.get_process_start_time', return_value=100)
    mocker.patch('cpfs_nfs_common.kill_proxy')
    mocker.patch('os.kill')
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=PID + 1)
    sleep_mock = mocker.patch('time.sleep')
    killpg_mock = mocker.patch('os.killpg')

    cpfs_nfs_common.kill_proxy_gracefully(PID)

    sleep_mock.assert_not_called()
    killpg_mock.assert_not_called()


@pytest.mark.parametrize('bad_pid', [0, -1, None])
def test_kill_proxy_invalid_pid_raises_without_signaling(mocker, bad_pid):
    # pid=0 时 os.getpgid(0) 返回调用进程自身进程组，killpg 会把 SIGTERM 发给
    # watchdog 自己（自杀）；入口守卫必须响亮失败且绝不对任何进程发信号
    killpg_mock = mocker.patch('os.killpg')
    getpgid_mock = mocker.patch('os.getpgid')

    with pytest.raises(ValueError):
        cpfs_nfs_common.kill_proxy(bad_pid)

    killpg_mock.assert_not_called()
    getpgid_mock.assert_not_called()


@pytest.mark.parametrize('bad_pid', [0, -1, None])
def test_kill_proxy_gracefully_invalid_pid_raises_without_signaling(mocker, bad_pid):
    # 公开 API 入口自行防御，不依赖调用方先行校验（与 kill_proxy 同一口径）
    kill_proxy_mock = mocker.patch('cpfs_nfs_common.kill_proxy')
    killpg_mock = mocker.patch('os.killpg')

    with pytest.raises(ValueError):
        cpfs_nfs_common.kill_proxy_gracefully(bad_pid)

    kill_proxy_mock.assert_not_called()
    killpg_mock.assert_not_called()


def test_kill_proxy_rejects_non_process_group_leader(mocker):
    mocker.patch('os.getpgid', return_value=PID + 1)
    killpg_mock = mocker.patch('os.killpg')

    with pytest.raises(RuntimeError, match='expected its own process group'):
        cpfs_nfs_common.kill_proxy(PID)

    killpg_mock.assert_not_called()


def test_kill_proxy_rejects_tid_after_process_group_check(mocker):
    # getpgid 已返回原代理的组，随后编号变成非主线程 tid：Tgid 复核必须拦住信号
    mocker.patch('os.getpgid', return_value=PID)
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=PID + 1)
    killpg_mock = mocker.patch('os.killpg')

    with pytest.raises(RuntimeError, match='expected thread group leader'):
        cpfs_nfs_common.kill_proxy(PID)

    killpg_mock.assert_not_called()


def test_kill_proxy_rejects_unreadable_tgid(mocker):
    mocker.patch('os.getpgid', return_value=PID)
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=None)
    killpg_mock = mocker.patch('os.killpg')

    with pytest.raises(RuntimeError, match='got Tgid=None'):
        cpfs_nfs_common.kill_proxy(PID)

    killpg_mock.assert_not_called()


def test_kill_proxy_tgid_read_race_with_process_exit_returns_normally(mocker):
    mocker.patch('os.getpgid', side_effect=[PID, OSError(errno.ESRCH, 'No such process')])
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=None)
    killpg_mock = mocker.patch('os.killpg')

    cpfs_nfs_common.kill_proxy(PID)

    killpg_mock.assert_not_called()


def test_kill_proxy_signals_only_its_own_process_group(mocker):
    mocker.patch('os.getpgid', return_value=PID)
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=PID)
    killpg_mock = mocker.patch('os.killpg')

    cpfs_nfs_common.kill_proxy(PID)

    killpg_mock.assert_called_once_with(PID, cpfs_nfs_common.SIGTERM)


def test_kill_proxy_esrch_returns_silently(mocker, caplog):
    # 进程在发信号前已自行退出（ESRCH）：终止目标已达成，不抛异常、不算失败
    mocker.patch('os.getpgid', side_effect=OSError(errno.ESRCH, 'No such process'))

    with caplog.at_level(logging.INFO):
        cpfs_nfs_common.kill_proxy(PID)

    assert 'already exited before SIGTERM' in caplog.text
    assert 'Terminate proxy' not in caplog.text


def test_kill_proxy_eperm_warns_and_raises(mocker, caplog):
    # EPERM（权限/安全模块拦截）不是"进程已消失"：静默吞掉会让调用方按已死继续
    # 清理删掉 state，把仍在运行的代理变成无引用孤儿；必须 WARNING 带上抛
    mocker.patch('os.getpgid', return_value=PID)
    mocker.patch('cpfs_nfs_common.get_process_tgid', return_value=PID)
    mocker.patch('os.killpg', side_effect=OSError(errno.EPERM, 'Operation not permitted'))

    with caplog.at_level(logging.WARNING):
        with pytest.raises(OSError):
            cpfs_nfs_common.kill_proxy(PID)

    assert 'Terminate proxy pid=%d failed' % PID in caplog.text
    assert 'Operation not permitted' in caplog.text


def test_sigkill_path_esrch_returns_silently(mocker, caplog):
    # kill_proxy_gracefully 末尾 SIGKILL 路径：目标在 SIGKILL 前消失，目标达成不抛
    mocker.patch('cpfs_nfs_common.get_process_start_time', return_value=100)
    mocker.patch('cpfs_nfs_common.kill_proxy')
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=True)  # SIGTERM 等待后仍活
    mocker.patch('time.sleep')
    getpgid_mock = mocker.patch('os.getpgid')
    mocker.patch('os.killpg', side_effect=OSError(errno.ESRCH, 'No such process'))

    with caplog.at_level(logging.WARNING):
        cpfs_nfs_common.kill_proxy_gracefully(PID, wait_sec=0)

    assert 'SIGKILL proxy' not in caplog.text
    # 不再经 getpgid 解析当前进程组（复核已确认 pgid == pid，避免窗口内殃及 pid 复用者所在组）
    getpgid_mock.assert_not_called()


def test_sigkill_path_eperm_warns_and_raises(mocker, caplog):
    # SIGKILL 也杀不掉（EPERM 等）：与 kill_proxy 同一口径，WARNING + 上抛，
    # 不让调用方把"杀不掉"当"已死"处置
    mocker.patch('cpfs_nfs_common.get_process_start_time', return_value=100)
    mocker.patch('cpfs_nfs_common.kill_proxy')
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=True)
    mocker.patch('time.sleep')
    getpgid_mock = mocker.patch('os.getpgid')
    killpg_mock = mocker.patch('os.killpg', side_effect=OSError(errno.EPERM, 'Operation not permitted'))

    with caplog.at_level(logging.WARNING):
        with pytest.raises(OSError):
            cpfs_nfs_common.kill_proxy_gracefully(PID, wait_sec=0)

    assert 'SIGKILL proxy pid=%d failed' % PID in caplog.text
    # SIGKILL 直接发给 pgid == pid 的组，不经 getpgid 解析
    killpg_mock.assert_called_once_with(PID, cpfs_nfs_common.SIGKILL)
    getpgid_mock.assert_not_called()
