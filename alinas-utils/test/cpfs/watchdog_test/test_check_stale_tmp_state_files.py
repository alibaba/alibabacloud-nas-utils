#
# Copyright 2020-2021 Alibaba Group Holding Limited
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import cpfs_nfs_common
import errno
import logging
import os
import time

from contextlib import contextmanager

import pytest

import watchdog

DNS = 'cpfs-test0.cn-beijing.cpfs.aliyuncs.com'


def age_file(path, age_sec=120):
    if not os.path.exists(path):
        with open(path, 'w') as f:
            f.write('x')
    old = time.time() - age_sec
    os.utime(path, (old, old))
    return path


def test_throttle_returns_last_scan_time(tmpdir):
    last = time.time()
    ret = watchdog.check_stale_tmp_state_files(last, str(tmpdir))
    assert ret == last


def test_scan_only_handles_state_named_tmp(tmpdir, mocker):
    # 只处理 '~<dns>'（dns 符合 is_state_file_name 规则）；
    # '~~<dns>'（二级 tmp）、'~haproxy-config.<dns>'（config 重写 tmp）、正式 state、无关文件一律跳过，
    # 否则 dns 解析错位使 try_lock 探向错误锁文件、在途保护失效
    clean_mock = mocker.patch('watchdog.clean_stale_tmp_state')
    real_tmp = age_file(str(tmpdir.join('~' + DNS)))
    age_file(str(tmpdir.join('~~' + DNS)))
    age_file(str(tmpdir.join('~haproxy-config.' + DNS)))
    age_file(str(tmpdir.join(DNS)))
    age_file(str(tmpdir.join('~random-file')))

    watchdog.check_stale_tmp_state_files(0, str(tmpdir))

    clean_mock.assert_called_once_with(str(tmpdir), os.path.basename(real_tmp), DNS, 2)


def test_scan_skips_fresh_tmp(tmpdir, mocker):
    # 未超龄的 tmp 可能属于在途写者，不做处置
    clean_mock = mocker.patch('watchdog.clean_stale_tmp_state')
    tmpdir.join('~' + DNS).write('x')

    watchdog.check_stale_tmp_state_files(0, str(tmpdir))

    clean_mock.assert_not_called()


def test_scan_reraises_memory_error(tmpdir, mocker):
    # 与 check_alinas_mounts 同一约定：内存耗尽不得静默降级，MemoryError 显式上抛
    age_file(str(tmpdir.join('~' + DNS)))
    mocker.patch('watchdog.clean_stale_tmp_state', side_effect=MemoryError())

    with pytest.raises(MemoryError):
        watchdog.check_stale_tmp_state_files(0, str(tmpdir))


def test_scan_swallows_other_clean_errors(tmpdir, mocker, caplog):
    # 单文件清理失败只记日志（logging.exception 自带 traceback，不再冗余拼 str(e)），
    # 不上抛不影响整轮扫描
    mocker.patch('watchdog.clean_stale_tmp_state', side_effect=RuntimeError('boom'))
    age_file(str(tmpdir.join('~' + DNS)))

    with caplog.at_level(logging.ERROR):
        watchdog.check_stale_tmp_state_files(0, str(tmpdir))

    assert 'Clean stale tmp state' in caplog.text
    assert 'failed' in caplog.text


def test_scan_skips_when_lock_held(tmpdir, mocker):
    # 试锁失败 -> 有持锁写者在途，跳过
    clean_mock = mocker.patch('watchdog.clean_stale_tmp_state')
    age_file(str(tmpdir.join('~' + DNS)))

    @contextmanager
    def lock_denied(state_file, state_file_dir=None):
        yield False

    mocker.patch('cpfs_nfs_common.try_lock_file', lock_denied)
    watchdog.check_stale_tmp_state_files(0, str(tmpdir))

    clean_mock.assert_not_called()


def test_scan_skips_tmp_rewritten_before_lock(tmpdir, mocker):
    # TOCTOU：锁外年龄判定后，不持 dns 锁的写者（如本进程 ZombieSessionDetector 线程，
    # lockf 对同进程不互斥）把 '~<dns>' 重写成全新文件刷新 mtime
    # -> 锁内重取 mtime 重判，未超龄说明是在途新文件，跳过不处置
    clean_mock = mocker.patch('watchdog.clean_stale_tmp_state')
    tmp_path = age_file(str(tmpdir.join('~' + DNS)))

    @contextmanager
    def lock_granted_then_rewritten(state_file, state_file_dir=None):
        os.utime(tmp_path, None)  # 模拟加锁成功后被不持锁写者重写，mtime 刷新为当前时间
        yield True

    mocker.patch('cpfs_nfs_common.try_lock_file', lock_granted_then_rewritten)
    watchdog.check_stale_tmp_state_files(0, str(tmpdir))

    clean_mock.assert_not_called()


def test_scan_skips_when_tmp_vanished_after_lock(tmpdir, mocker):
    # 拿锁后复查 tmp 已消失（写者刚完成 rename）-> 跳过
    clean_mock = mocker.patch('watchdog.clean_stale_tmp_state')
    tmp_file = age_file(str(tmpdir.join('~' + DNS)))

    @contextmanager
    def lock_and_vanish(state_file, state_file_dir=None):
        os.remove(tmp_file)
        yield True

    mocker.patch('cpfs_nfs_common.try_lock_file', lock_and_vanish)
    watchdog.check_stale_tmp_state_files(0, str(tmpdir))

    clean_mock.assert_not_called()


def test_scan_listdir_enoent_silent(tmpdir, caplog):
    # 目录尚不存在属正常，不记日志
    ret = watchdog.check_stale_tmp_state_files(0, str(tmpdir.join('not-exist')))
    assert ret > 0
    assert 'stale tmp scan skipped' not in caplog.text


def test_scan_listdir_other_error_logs_warning(tmpdir, mocker, caplog):
    # EACCES/ENOTDIR 等持久性错误必须留线索，否则对账扫长期静默失效无从发现
    mocker.patch('os.listdir', side_effect=OSError(errno.EACCES, 'Permission denied'))

    watchdog.check_stale_tmp_state_files(0, str(tmpdir))

    assert 'stale tmp scan skipped' in caplog.text
