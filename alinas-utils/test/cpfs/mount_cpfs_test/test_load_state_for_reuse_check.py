# -*- coding: utf-8 -*-
"""
mount_cpfs.load_state_for_reuse_check 的 fail-loud 路径单测：
坏 state 必须在 fatal 前被 dump 留证并删除（mount 每次读都新建 manager，
notify_bad 的计数删除永远达不到阈值，自愈不能依赖 watchdog 存活）；
非 ENOENT 的 IOError（EACCES/EIO 等，StateFileManager 直接 raise）同样计入重试，
耗尽后同样 purge + fatal，不得绕过成裸 traceback；
可读/不存在两种形态正常返回且不删文件。
"""

import errno
import json
import logging
import os

import pytest

import cpfs_nfs_common
import mount_cpfs

DNS = 'cpfs-test0.cn-beijing.cpfs.aliyuncs.com'


def test_corrupted_state_purged_before_fatal(tmpdir, mocker, caplog):
    state_path = os.path.join(str(tmpdir), DNS)
    with open(state_path, 'w') as f:
        f.write('not-a-json{{{')
    sleep_mock = mocker.patch('time.sleep')

    with caplog.at_level(logging.WARNING):
        with pytest.raises(SystemExit):
            mount_cpfs.load_state_for_reuse_check(DNS, str(tmpdir), retry_times=3, retry_interval_sec=0)

    # 坏文件已删（重挂自愈的前提），删前 dump 内容留证，fatal 文案不再依赖 watchdog
    assert not os.path.exists(state_path)
    assert 'Dump state file' in caplog.text
    assert 'not-a-json{{{' in caplog.text
    assert 'Remove unreadable corrupted state file' in caplog.text
    assert 'has been removed' in caplog.text
    # 最后一次尝试失败后直接 purge + fatal 不再 sleep（此处持 lock_file(dns)，
    # 无后续重试的等待只会白白延长其它进程的锁阻塞）：3 次尝试只 sleep 2 次
    assert sleep_mock.call_count == 2


def test_remove_failure_is_reported_without_success_claim(tmpdir, mocker, caplog, capsys):
    state_path = os.path.join(str(tmpdir), DNS)
    with open(state_path, 'w') as f:
        f.write('not-a-json{{{')
    mocker.patch('os.unlink', side_effect=OSError(errno.EACCES, 'Permission denied'))

    with caplog.at_level(logging.ERROR):
        with pytest.raises(SystemExit):
            mount_cpfs.load_state_for_reuse_check(DNS, str(tmpdir), retry_times=1, retry_interval_sec=0)

    assert os.path.exists(state_path)
    assert 'Permission denied' in caplog.text
    err = capsys.readouterr().err
    assert 'could not be removed' in err
    assert 'has been removed' not in err
    assert 'dumped to log' not in err


def test_readable_state_returned_without_purge(tmpdir):
    state = {'pid': 111, 'cmd': ['haproxy-f', '/var/run/cpfs/haproxy-config.' + DNS], 'nas_dns': DNS}
    signed = dict(state)
    signed[cpfs_nfs_common.STATE_SIGN] = cpfs_nfs_common.sign_state(state)
    state_path = os.path.join(str(tmpdir), DNS)
    with open(state_path, 'w') as f:
        json.dump(signed, f)

    result = mount_cpfs.load_state_for_reuse_check(DNS, str(tmpdir))

    assert result and result['pid'] == 111
    assert os.path.exists(state_path)


def test_ioerror_counted_into_retry_then_fatal(tmpdir, mocker, caplog):
    # 非 ENOENT 的 IOError（EACCES/EIO 等）被 StateFileManager 直接 raise：
    # 须与坏读同样计入重试，耗尽后同样 purge + fatal_error，不得绕过成裸 traceback
    state_path = os.path.join(str(tmpdir), DNS)
    with open(state_path, 'w') as f:
        f.write('x')
    mocker.patch('cpfs_nfs_common.load_state_file',
                 side_effect=IOError(errno.EACCES, 'Permission denied'))
    sleep_mock = mocker.patch('time.sleep')

    with caplog.at_level(logging.WARNING):
        with pytest.raises(SystemExit):
            mount_cpfs.load_state_for_reuse_check(DNS, str(tmpdir), retry_times=3, retry_interval_sec=0)

    # 日志显式写明失败原因（errno 描述），重试/purge/fatal 链路与坏读完全一致
    assert 'read failed' in caplog.text
    assert 'Permission denied' in caplog.text
    assert sleep_mock.call_count == 2
    assert not os.path.exists(state_path)
    assert 'has been removed' in caplog.text


def test_transient_ioerror_then_readable_returns_state(tmpdir, mocker):
    # 瞬态 IOError 恢复：第二次读成功 -> 返回 state，不走 purge/fatal，不删文件
    state = {'pid': 111, 'cmd': ['haproxy-f', '/var/run/cpfs/haproxy-config.' + DNS], 'nas_dns': DNS}
    signed = dict(state)
    signed[cpfs_nfs_common.STATE_SIGN] = cpfs_nfs_common.sign_state(state)
    state_path = os.path.join(str(tmpdir), DNS)
    with open(state_path, 'w') as f:
        json.dump(signed, f)
    mocker.patch('cpfs_nfs_common.load_state_file',
                 side_effect=[IOError(errno.EIO, 'Input/output error'), signed])
    mocker.patch('time.sleep')

    result = mount_cpfs.load_state_for_reuse_check(DNS, str(tmpdir))

    assert result and result['pid'] == 111
    assert os.path.exists(state_path)


def test_missing_state_returns_none(tmpdir):
    assert mount_cpfs.load_state_for_reuse_check(DNS, str(tmpdir)) is None


def test_check_unsupported_operations_ioerror_is_clear_fatal(mocker, capsys):
    mocker.patch('cpfs_nfs_common.load_state_file',
                 side_effect=IOError(errno.EACCES, 'Permission denied'))

    with pytest.raises(SystemExit) as exc_info:
        mount_cpfs.check_unsupported_operations(DNS, {})

    assert exc_info.value.code != 0
    err = capsys.readouterr().err
    assert 'Permission denied' in err
    assert 'The file is preserved' in err
    assert 'Traceback' not in err
