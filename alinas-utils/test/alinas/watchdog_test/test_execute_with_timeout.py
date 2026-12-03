#
# Copyright 2020-2022 Alibaba Group Holding Limited
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#
# 针对 execute_with_timeout 中 EFC monitor.sock 瞬态错误降级逻辑的单元测试：
#   - 普通命令失败仍然打 ERROR
#   - curl/aliyun-alinas-efc-cli 访问 /var/run/efc/<uuid>.monitor.sock 遇到 rc=7/251
#     在宽限期内降级为 INFO
#   - 超过 EFC_MONITOR_TRANSIENT_GRACE_SECONDS 恢复为 ERROR
#   - 命令成功会清理对应 sock 的首次失败计时

import logging

import pytest
from mock import MagicMock

import watchdog


EFC_CURL_CMD = "curl -sS --unix-socket /var/run/efc/r6QL3UaQ.monitor.sock 'http://host/v1/io/stat'"
EFC_CLI_CMD = "aliyun-alinas-efc-cli -s /var/run/efc/Jxa2Szug.monitor.sock -r fuse/inflight"
EFC_CURL_CMD_ANOTHER_UUID = "curl -sS --unix-socket /var/run/efc/NzvvTcjg.monitor.sock 'http://host/v1/io/burst'"
NORMAL_CMD = "ls /tmp/not-exist"

# 与 watchdog._log_execute_failure 中的实际日志文案保持一致
INFO_MSG_KEY = 'Skip logging error due to possible efc restart'
ERROR_MSG_KEY = 'Fail to execute'


def _mock_popen(mocker, returncode):
    """mock subprocess.Popen 使 execute_with_timeout 立即返回指定 rc"""
    popen_mock = MagicMock()
    popen_mock.communicate.return_value = (b'stdout', b'stderr')
    popen_mock.returncode = returncode
    return mocker.patch('subprocess.Popen', return_value=popen_mock)


@pytest.fixture(autouse=True)
def _reset_transient_state():
    """每个用例跑完都清空模块级 sock 首次失败时间戳表，保证用例之间互相独立"""
    watchdog._efc_monitor_first_failure_ts.clear()
    yield
    watchdog._efc_monitor_first_failure_ts.clear()


def test_normal_command_failure_logs_error(mocker, caplog):
    """非 efc monitor.sock 类命令失败仍然打 ERROR"""
    _mock_popen(mocker, returncode=2)
    caplog.set_level(logging.DEBUG)

    _, rc, *_ = watchdog.execute_with_timeout(NORMAL_CMD, timeout=1)

    assert rc == 2
    assert any(r.levelno == logging.ERROR and ERROR_MSG_KEY in r.message for r in caplog.records), \
        "普通命令失败应打 ERROR 日志"
    assert not any(r.levelno == logging.INFO and INFO_MSG_KEY in r.message for r in caplog.records)


def test_curl_monitor_sock_rc7_downgrade_to_info(mocker, caplog):
    """curl 访问 monitor.sock 返回 rc=7，应降级为 INFO"""
    _mock_popen(mocker, returncode=7)
    caplog.set_level(logging.DEBUG)

    _, rc, *_ = watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)

    assert rc == 7
    info_records = [r for r in caplog.records
                    if r.levelno == logging.INFO and INFO_MSG_KEY in r.message]
    assert len(info_records) == 1, "应恰好降级为一条 INFO 日志"
    assert not any(r.levelno == logging.ERROR for r in caplog.records), \
        "宽限期内不应出现 ERROR 日志"


def test_efc_cli_monitor_sock_rc251_downgrade_to_info(mocker, caplog):
    """aliyun-alinas-efc-cli 访问 monitor.sock 返回 rc=251，应降级为 INFO"""
    _mock_popen(mocker, returncode=251)
    caplog.set_level(logging.DEBUG)

    _, rc, *_ = watchdog.execute_with_timeout(EFC_CLI_CMD, timeout=1)

    assert rc == 251
    assert any(r.levelno == logging.INFO and INFO_MSG_KEY in r.message for r in caplog.records)
    assert not any(r.levelno == logging.ERROR for r in caplog.records)


def test_curl_monitor_sock_non_transient_rc_logs_error(mocker, caplog):
    """curl 访问 monitor.sock 但 rc 不是 7/251（如 28 超时），仍应 ERROR"""
    _mock_popen(mocker, returncode=28)
    caplog.set_level(logging.DEBUG)

    _, rc, *_ = watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)

    assert rc == 28
    assert any(r.levelno == logging.ERROR and ERROR_MSG_KEY in r.message for r in caplog.records)
    assert not any(INFO_MSG_KEY in r.message for r in caplog.records)


def test_curl_non_monitor_sock_rc7_logs_error(mocker, caplog):
    """curl 但不是 monitor.sock 路径，rc=7 也应 ERROR（避免误伤其他 curl 调用）"""
    _mock_popen(mocker, returncode=7)
    caplog.set_level(logging.DEBUG)

    cmd = "curl http://example.com/"
    _, rc, *_ = watchdog.execute_with_timeout(cmd, timeout=1)

    assert rc == 7
    assert any(r.levelno == logging.ERROR for r in caplog.records)
    assert not any(INFO_MSG_KEY in r.message for r in caplog.records)


def test_persist_failure_beyond_grace_seconds_logs_error(mocker, caplog):
    """同一 sock 瞬态失败持续超过 EFC_MONITOR_TRANSIENT_GRACE_SECONDS，应恢复为 ERROR"""
    _mock_popen(mocker, returncode=7)
    caplog.set_level(logging.DEBUG)

    grace = watchdog.EFC_MONITOR_TRANSIENT_GRACE_SECONDS  # 默认 60
    fake_time = [1000.0]
    mocker.patch('watchdog.time.time', side_effect=lambda: fake_time[0])

    # 第 1 次：首次失败 → 写入时间戳，elapsed=0 → INFO
    watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)
    # 第 2 次：仍在宽限期 → INFO
    fake_time[0] += grace / 2.0
    watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)
    # 第 3 次：超过宽限期 → ERROR
    fake_time[0] += grace  # 累计已超过 grace
    watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)

    info_records = [r for r in caplog.records
                    if r.levelno == logging.INFO and INFO_MSG_KEY in r.message]
    # 超过宽限期后走的是和普通失败同一条 ERROR 文案
    error_records = [r for r in caplog.records
                     if r.levelno == logging.ERROR and ERROR_MSG_KEY in r.message]

    assert len(info_records) == 2, "前两次应降级为 INFO"
    assert len(error_records) == 1, "超过宽限期后应恢复为 ERROR"


def test_success_clears_failure_timestamp(mocker, caplog):
    """命令成功(rc=0)应清理该 sock 的首次失败计时，后续再失败从头计宽限期"""
    caplog.set_level(logging.DEBUG)
    grace = watchdog.EFC_MONITOR_TRANSIENT_GRACE_SECONDS
    fake_time = [2000.0]
    mocker.patch('watchdog.time.time', side_effect=lambda: fake_time[0])

    # 第 1 次失败：记录时间戳
    _mock_popen(mocker, returncode=7)
    watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)
    assert '/var/run/efc/r6QL3UaQ.monitor.sock' in watchdog._efc_monitor_first_failure_ts

    # 第 2 次成功：应清理
    _mock_popen(mocker, returncode=0)
    watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)
    assert '/var/run/efc/r6QL3UaQ.monitor.sock' not in watchdog._efc_monitor_first_failure_ts

    # 第 3 次：远超原先的宽限期再失败，因为计时已清空，应重新降级为 INFO 而非 ERROR
    fake_time[0] += grace * 10
    caplog.clear()
    _mock_popen(mocker, returncode=7)
    watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)

    assert any(r.levelno == logging.INFO and INFO_MSG_KEY in r.message for r in caplog.records)
    assert not any(r.levelno == logging.ERROR for r in caplog.records)


def test_different_sock_uuids_track_independently(mocker, caplog):
    """不同 uuid 的 sock 独立计时，一个已超宽限不应影响另一个"""
    caplog.set_level(logging.DEBUG)
    grace = watchdog.EFC_MONITOR_TRANSIENT_GRACE_SECONDS
    fake_time = [3000.0]
    mocker.patch('watchdog.time.time', side_effect=lambda: fake_time[0])
    _mock_popen(mocker, returncode=7)

    # sock A 首次失败
    watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1)
    # 等到 A 超过宽限期，此时 B 才首次失败
    fake_time[0] += grace * 2
    caplog.clear()
    watchdog.execute_with_timeout(EFC_CURL_CMD_ANOTHER_UUID, timeout=1)

    # B 的那次应仍是 INFO，因为 B 的首次失败时间戳就是现在
    info_records = [r for r in caplog.records
                    if r.levelno == logging.INFO and 'NzvvTcjg' in r.message]
    error_records = [r for r in caplog.records
                     if r.levelno == logging.ERROR and 'NzvvTcjg' in r.message]
    assert len(info_records) == 1
    assert len(error_records) == 0


def test_ignore_error_true_suppresses_all_logs(mocker, caplog):
    """ignore_error=True 时即使瞬态也不走降级路径，没有任何日志"""
    _mock_popen(mocker, returncode=7)
    caplog.set_level(logging.DEBUG)

    watchdog.execute_with_timeout(EFC_CURL_CMD, timeout=1, ignore_error=True)

    assert not any(r.levelno >= logging.INFO and (INFO_MSG_KEY in r.message or ERROR_MSG_KEY in r.message)
                   for r in caplog.records)
