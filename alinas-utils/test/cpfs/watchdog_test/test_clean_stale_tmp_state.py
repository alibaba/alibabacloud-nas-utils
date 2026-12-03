#
# Copyright 2020-2021 Alibaba Group Holding Limited
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import cpfs_nfs_common
import errno
import json
import os

import watchdog

DNS = 'cpfs-test0.cn-beijing.cpfs.aliyuncs.com'
CMD = ['haproxy-f', '/var/run/cpfs/haproxy-config.' + DNS]


def write_signed_state(state_file_dir, name, state):
    signed = dict(state)
    signed[cpfs_nfs_common.STATE_SIGN] = cpfs_nfs_common.sign_state(state)
    path = os.path.join(str(state_file_dir), name)
    with open(path, 'w') as f:
        json.dump(signed, f)
    return path


def make_state(pid, dns=DNS):
    return {'pid': pid, 'cmd': CMD, 'nas_dns': dns}


def setup_mocks(mocker, verdict='match', formal_verdict='mismatch', formal_pid_running=False):
    # inspect_proxy_identity 会被调两次（tmp 侧 pid=111，formal 侧 pid=222），按 pid 区分返回；
    # formal_verdict 默认 'mismatch'（正式代理已死/被复用），is_pid_running 仅供 kill 后确认死亡使用
    def inspect_side_effect(pid, cmd, latest_allowed_start_time=None, tolerance_sec=2):
        return formal_verdict if pid == 222 else verdict

    mocker.patch('cpfs_nfs_common.inspect_proxy_identity', side_effect=inspect_side_effect)
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=formal_pid_running)
    return mocker.patch('cpfs_nfs_common.kill_proxy_gracefully')


def test_unparsable_tmp_removed_without_kill(tmpdir, mocker):
    kill_mock = setup_mocks(mocker)
    tmp_path = tmpdir.join('~' + DNS)
    tmp_path.write('not a json state')

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert not tmp_path.check()
    kill_mock.assert_not_called()


def test_same_pid_as_formal_only_removes_tmp(tmpdir, mocker):
    kill_mock = setup_mocks(mocker)
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))
    formal_path = write_signed_state(tmpdir, DNS, make_state(111))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert not os.path.exists(tmp_path)
    assert os.path.exists(formal_path)
    kill_mock.assert_not_called()


def test_nas_dns_mismatch_only_removes_tmp(tmpdir, mocker):
    kill_mock = setup_mocks(mocker, verdict='match')
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111, dns='cpfs-other.cn-beijing.cpfs.aliyuncs.com'))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert not os.path.exists(tmp_path)
    kill_mock.assert_not_called()


def test_adopt_when_formal_missing(tmpdir, mocker):
    # 正式 state 缺失 + tmp 代理活着 -> rename 补完 commit，不杀进程
    kill_mock = setup_mocks(mocker, verdict='match')
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert not os.path.exists(tmp_path)
    formal = cpfs_nfs_common.load_state_file(str(tmpdir), DNS)
    assert formal and formal['pid'] == 111
    kill_mock.assert_not_called()


def test_adopt_when_formal_pid_dead(tmpdir, mocker):
    # 正式 state 存在但记录的 pid 已死（start_and_record_proxy 改写被中断的典型形态）
    # -> 端口绑定互斥下 tmp 里的活代理是唯一存活者，采纳而非杀掉
    kill_mock = setup_mocks(mocker, verdict='match', formal_verdict='mismatch')
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))
    write_signed_state(tmpdir, DNS, make_state(222))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert not os.path.exists(tmp_path)
    formal = cpfs_nfs_common.load_state_file(str(tmpdir), DNS)
    assert formal and formal['pid'] == 111
    kill_mock.assert_not_called()


def test_adopt_when_formal_pid_reused(tmpdir, mocker):
    # review 场景：正式代理已死且 pid 被无关进程复用——裸探活 is_pid_running(222)=True，
    # 但身份判定 'mismatch'（启动时间过新/cmdline 不符）-> 采纳 tmp 真身而非误杀
    kill_mock = setup_mocks(mocker, verdict='match', formal_verdict='mismatch', formal_pid_running=True)
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))
    write_signed_state(tmpdir, DNS, make_state(222))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert not os.path.exists(tmp_path)
    formal = cpfs_nfs_common.load_state_file(str(tmpdir), DNS)
    assert formal and formal['pid'] == 111
    kill_mock.assert_not_called()


def test_formal_identity_unknown_keeps_tmp(tmpdir, mocker):
    # 正式代理活着但身份核实不了（'unknown'）：既不得杀 tmp（正式可能已死，tmp 才是真身），
    # 也不得采纳（正式若真活着，覆盖其 state 会使其脱管），保留 tmp 下轮重试
    kill_mock = setup_mocks(mocker, verdict='match', formal_verdict='unknown', formal_pid_running=True)
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))
    write_signed_state(tmpdir, DNS, make_state(222))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert os.path.exists(tmp_path)
    formal = cpfs_nfs_common.load_state_file(str(tmpdir), DNS)
    assert formal and formal['pid'] == 222
    kill_mock.assert_not_called()


def test_kill_when_formal_pid_alive_and_different(tmpdir, mocker):
    # 双 'match'：正式 state 指向另一个身份确认的活进程 -> tmp 代理是多余孤儿，杀掉；确认已死才删文件
    kill_mock = setup_mocks(mocker, verdict='match', formal_verdict='match')
    # kill 后复核：孤儿 111 已死，正式 222 仍活
    mocker.patch('cpfs_nfs_common.is_pid_running', side_effect=lambda p: p == 222)
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))
    write_signed_state(tmpdir, DNS, make_state(222))
    mtime = os.path.getmtime(tmp_path)

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    kill_mock.assert_called_once_with(111, cmd=CMD, latest_allowed_start_time=mtime, tolerance_sec=2)
    assert not os.path.exists(tmp_path)
    formal = cpfs_nfs_common.load_state_file(str(tmpdir), DNS)
    assert formal and formal['pid'] == 222


def test_kill_not_confirmed_dead_keeps_tmp(tmpdir, mocker):
    # kill_proxy_gracefully 不保证死亡（SIGTERM 超时后身份复核非 match 跳过 SIGKILL）：
    # 杀后孤儿仍活 -> 未确认死亡不删 tmp（它可能仍是活代理的唯一引用），保留交下轮重试
    kill_mock = setup_mocks(mocker, verdict='match', formal_verdict='match', formal_pid_running=True)
    # is_pid_running 恒 True：孤儿 111 杀后仍活（保留 tmp）
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))
    write_signed_state(tmpdir, DNS, make_state(222))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    kill_mock.assert_called_once()
    assert os.path.exists(tmp_path)
    formal = cpfs_nfs_common.load_state_file(str(tmpdir), DNS)
    assert formal and formal['pid'] == 222


def test_dead_proxy_only_removes_tmp(tmpdir, mocker):
    kill_mock = setup_mocks(mocker, verdict='mismatch')
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert not os.path.exists(tmp_path)
    assert not os.path.exists(os.path.join(str(tmpdir), DNS))
    kill_mock.assert_not_called()


def test_clean_returns_when_tmp_vanished(tmpdir, mocker):
    # 锁内重判与入口 getmtime 之间文件被写者 rename/删除：
    # 不抛异常（ENOENT 不得冒泡成误导性的 logging.exception），不杀不删直接返回
    kill_mock = setup_mocks(mocker, verdict='match')

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    kill_mock.assert_not_called()


def test_unknown_identity_keeps_tmp_when_formal_missing(tmpdir, mocker):
    # 进程活着但 /proc 信息读不出（'unknown'）：若正式 state 缺失，tmp 是该代理的唯一引用，
    # 它可能正在服务已生效的内核挂载 -> 保留 tmp 下轮重试，不删不杀不采纳
    kill_mock = setup_mocks(mocker, verdict='unknown')
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert os.path.exists(tmp_path)
    assert not os.path.exists(os.path.join(str(tmpdir), DNS))
    kill_mock.assert_not_called()


def test_unknown_identity_keeps_tmp_when_formal_pid_dead(tmpdir, mocker):
    # tmp 侧 'unknown' 不走采纳：身份未核实前不得覆盖正式 state
    kill_mock = setup_mocks(mocker, verdict='unknown', formal_verdict='mismatch')
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))
    write_signed_state(tmpdir, DNS, make_state(222))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert os.path.exists(tmp_path)
    formal = cpfs_nfs_common.load_state_file(str(tmpdir), DNS)
    assert formal and formal['pid'] == 222
    kill_mock.assert_not_called()


def test_adopt_rename_failure_keeps_tmp(tmpdir, mocker):
    # rename 失败不杀进程不回退删除，留下 tmp 等下一轮扫描重试
    kill_mock = setup_mocks(mocker, verdict='match')
    tmp_path = write_signed_state(tmpdir, '~' + DNS, make_state(111))
    mocker.patch('os.rename', side_effect=OSError(errno.EIO, 'Input/output error'))

    watchdog.clean_stale_tmp_state(str(tmpdir), '~' + DNS, DNS)

    assert os.path.exists(tmp_path)
    assert not os.path.exists(os.path.join(str(tmpdir), DNS))
    kill_mock.assert_not_called()
