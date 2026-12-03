#
# Copyright 2020-2021 Alibaba Group Holding Limited
#
# Licensed under the MIT License. See the LICENSE accompanying this file
# for the specific language governing permissions and limitations under
# the License.
#

import io
import os

from mock import patch

import watchdog
from watchdog import METRICS_FILENAME, update_monitor_metrics


def fake_metrics_lines(count):
    return ['line-%d' % i for i in range(count)]


def run_update(tmpdir, lines):
    state = {
        'mountuuid': 'test-uuid',
        'monitor_metrics_paths': {
            'pod-a/vol-1': 1,
            'pod-b/vol-2': 1,
        },
    }
    popen_result = io.StringIO('\n'.join(lines) + '\n')
    with patch('watchdog.os.popen', return_value=popen_result), \
            patch('watchdog.leach_metrics_keys',
                  return_value=(set(state['monitor_metrics_paths'].keys()),
                                set())), \
            patch.object(watchdog, 'EFC_WORKSPACE_DIR', str(tmpdir)):
        update_monitor_metrics(state)
    return state


def list_metric_files(tmpdir, key):
    dirpath = os.path.join(str(tmpdir), *key.split('/'))
    return sorted(os.listdir(dirpath))


def test_daemon_lines_match_filenames(tmpdir):
    # 现网 daemon（unas d5aad6131 起）输出 16 行，与 16 个文件名一一对应，
    # 不允许再抛 IndexError（回归缺陷 #86331262）
    lines = fake_metrics_lines(len(METRICS_FILENAME))
    run_update(tmpdir, lines)
    for key in ('pod-a/vol-1', 'pod-b/vol-2'):
        dirpath = os.path.join(str(tmpdir), *key.split('/'))
        assert len(os.listdir(dirpath)) == len(METRICS_FILENAME)
        for i, name in enumerate(METRICS_FILENAME):
            with open(os.path.join(dirpath, name)) as f:
                assert f.read() == lines[i]


def test_old_daemon_fourteen_lines(tmpdir):
    # 跨版本场景：老 daemon 只输出 14 行，不应越界，写满前 14 个文件
    lines = fake_metrics_lines(14)
    run_update(tmpdir, lines)
    for key in ('pod-a/vol-1', 'pod-b/vol-2'):
        files = list_metric_files(tmpdir, key)
        assert files == sorted(METRICS_FILENAME[:14])


def test_future_daemon_more_lines(tmpdir):
    # 跨版本场景：更新的 daemon 追加了更多行，按文件名个数截断，不越界
    lines = fake_metrics_lines(len(METRICS_FILENAME) + 3)
    run_update(tmpdir, lines)
    for key in ('pod-a/vol-1', 'pod-b/vol-2'):
        assert list_metric_files(tmpdir, key) == sorted(METRICS_FILENAME)


def test_all_pod_paths_updated(tmpdir):
    # 越界异常曾导致只有第一个 pod 目录被写入，其余目录永远不更新；
    # 修复后所有 pod 目录都必须拿到全部指标文件
    lines = fake_metrics_lines(len(METRICS_FILENAME))
    state = run_update(tmpdir, lines)
    for key in state['monitor_metrics_paths']:
        dirpath = os.path.join(str(tmpdir), *key.split('/'))
        assert len(os.listdir(dirpath)) == len(METRICS_FILENAME)
