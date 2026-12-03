# -*- coding: utf-8 -*-
"""
cpfs_nfs_common.inspect_proxy_identity 的三态判定单测：
重点覆盖 cmdline 不匹配必须留 WARNING（haproxy 改写进程标题会让逐字相等口径
永不成立，杀进程与采纳静默失效，日志是唯一的发现渠道）。
"""

import logging

import cpfs_nfs_common

PID = 4242
CMD = ['haproxy-f', '/var/run/cpfs/haproxy-config.cpfs-test0.cn-beijing.cpfs.aliyuncs.com']
MAX_START_TIME = 1700000000.0


def test_cmdline_mismatch_returns_mismatch_with_warning(mocker, caplog):
    # pid 活着但 cmdline 不是记录的目标：判 mismatch，且必须打 WARNING 带上两侧 cmdline
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=True)
    mocker.patch('cpfs_nfs_common.get_process_cmd', return_value='haproxy -Ws -f /etc/other.conf')

    with caplog.at_level(logging.WARNING):
        verdict = cpfs_nfs_common.inspect_proxy_identity(PID, CMD, MAX_START_TIME)

    assert verdict == 'mismatch'
    assert 'cmdline mismatch' in caplog.text
    assert 'haproxy -Ws -f /etc/other.conf' in caplog.text
    assert ' '.join(CMD) in caplog.text


def test_all_evidence_pass_returns_match(mocker, caplog):
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=True)
    mocker.patch('cpfs_nfs_common.get_process_cmd', return_value=' '.join(CMD))
    mocker.patch('cpfs_nfs_common.get_process_start_epoch', return_value=MAX_START_TIME - 1)
    mocker.patch('os.getpgid', return_value=PID)

    with caplog.at_level(logging.WARNING):
        verdict = cpfs_nfs_common.inspect_proxy_identity(PID, CMD, MAX_START_TIME)

    assert verdict == 'match'
    assert 'cmdline mismatch' not in caplog.text


def test_start_time_after_upper_bound_returns_mismatch(mocker):
    # 启动时间可读但晚于上界+容差：复用 pid 的新进程必然更年轻，判 mismatch
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=True)
    mocker.patch('cpfs_nfs_common.get_process_cmd', return_value=' '.join(CMD))
    mocker.patch('cpfs_nfs_common.get_process_start_epoch', return_value=MAX_START_TIME + 100)

    verdict = cpfs_nfs_common.inspect_proxy_identity(PID, CMD, MAX_START_TIME, tolerance_sec=2)

    assert verdict == 'mismatch'


def test_cmdline_unreadable_returns_unknown(mocker):
    # 进程活着但 /proc 信息读不出：身份核实不了，判 unknown（调用方保守处置）
    mocker.patch('cpfs_nfs_common.is_pid_running', return_value=True)
    mocker.patch('cpfs_nfs_common.get_process_cmd', return_value=None)

    verdict = cpfs_nfs_common.inspect_proxy_identity(PID, CMD, MAX_START_TIME)

    assert verdict == 'unknown'
