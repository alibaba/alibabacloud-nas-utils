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
from datetime import datetime

from watchdog import Command


def load_warmup_metrics_content():
    repo_root = os.path.normpath(
        os.path.join(os.path.dirname(__file__), '..', '..', '..'))
    path = os.path.join(
        repo_root, 'dist', 'nas_agent', 'nas-agent-commands-local.json')
    with open(path) as f:
        conf = json.load(f)
    return conf['commands']['warmup_metrics']


def make_warmup_metrics_command():
    return Command('10.0.0.1', 'warmup_metrics',
                   load_warmup_metrics_content())


def metrics_sample(**overrides):
    sample = {
        'warmup_metrics': {
            'data_warmup_task_total': 100,
            'data_warmup_bytes_total': 100000,
            'data_warmup_fill_bytes_total': 80000,
            'data_warmup_read_success_count_total': 40,
            'data_warmup_read_fail_count_total': 2,
            'data_warmup_task_time_us_total': 5000000,
            'data_warmup_e2e_time_us_total': 6000000,
            'data_warmup_wait_time_us_total': 700000,
            'data_warmup_attr_count_total': 120,
            'data_warmup_attr_time_us_total': 300000,
            'data_warmup_enum_count_total': 10,
            'data_warmup_enum_time_us_total': 900000,
            'meta_warmup_task_total': 50,
            'meta_warmup_entries_total': 20000,
            'meta_warmup_time_us_total': 2000000,
            'meta_warmup_e2e_time_us_total': 2500000,
            'meta_warmup_wait_time_us_total': 100000,
            'task_status_data_waiting': 2,
            'task_status_data_running': 3,
            'task_status_meta_waiting': 1,
            'task_status_meta_running': 1,
            'throttle_enabled': False,
            'throttle_wait_count': 0,
            'throttle_wait_us_total': 0,
            'concurrency_max_concurrent_data_tasks': 4,
            'concurrency_max_concurrent_meta_tasks': 4,
            'concurrency_current_running_data': 3,
            'concurrency_current_running_meta': 1,
            'concurrency_current_waiting_data': 2,
            'concurrency_current_waiting_meta': 1,
            'concurrency_dadi_concurrency_token_capacity': 256,
            'concurrency_dadi_concurrency_token_used': 5,
            'errors_eagain_total': 1,
            'errors_eio_total': 2,
            'errors_etimedout_total': 3,
            'errors_other_total': 4,
            'errors_enoent_total': 5,
            'errors_einval_total': 6,
            'errors_edquot_total': 7,
        },
    }
    sample.update(overrides)
    return sample


T0 = datetime(2026, 10, 21, 10, 0, 0)
T1 = datetime(2026, 10, 21, 10, 0, 10)


def test_parse_json_first_sample_raw_only():
    command = make_warmup_metrics_command()
    fields = command._match_rules(None, (T0, json.dumps(metrics_sample())))
    # raw 快照字段首次采样即可输出
    assert fields['data_warmup_waiting'] == 2
    assert fields['data_warmup_running'] == 3
    assert fields['meta_warmup_waiting'] == 1
    assert fields['meta_warmup_running'] == 1
    assert fields['warmup_throttle_enabled'] is False
    assert fields['warmup_max_concurrent_data_tasks'] == 4
    assert fields['warmup_current_running_meta'] == 1
    assert fields['warmup_dadi_concurrency_token_capacity'] == 256
    assert fields['warmup_dadi_concurrency_token_used'] == 5
    # 累计类字段首次采样不输出
    assert 'data_warmup_task_qps' not in fields
    assert 'warmup_eagain_qps' not in fields


def test_parse_json_compute_and_div():
    command = make_warmup_metrics_command()
    first = metrics_sample()
    second = metrics_sample()
    m = second['warmup_metrics']
    m['data_warmup_task_total'] = 120
    m['data_warmup_read_success_count_total'] = 50
    m['data_warmup_wait_time_us_total'] = 800000
    m['data_warmup_task_time_us_total'] = 6000000
    m['meta_warmup_task_total'] = 60
    m['meta_warmup_wait_time_us_total'] = 200000
    for k in ('eagain_total', 'eio_total', 'etimedout_total', 'other_total',
              'enoent_total', 'einval_total', 'edquot_total'):
        m['errors_' + k] = first['warmup_metrics']['errors_' + k] + 7
    fields = command._match_rules((T0, json.dumps(first)),
                                  (T1, json.dumps(second)))
    # compute：速率 = 增量 / 采集间隔
    assert fields['data_warmup_task_qps'] == 2.0
    assert fields['data_warmup_read_success_qps'] == 1.0
    # complex/div：平均耗时 = 耗时增量 / 次数增量
    assert fields['data_warmup_task_avg_latency_us'] == 50000.0
    assert fields['data_warmup_wait_avg_us'] == 5000.0
    assert fields['meta_warmup_wait_avg_us'] == 10000.0
    # errors 七桶全部输出
    for target in ('warmup_eagain_qps', 'warmup_eio_qps',
                   'warmup_etimedout_qps', 'warmup_other_error_qps',
                   'warmup_enoent_qps', 'warmup_einval_qps',
                   'warmup_edquot_qps'):
        assert fields[target] == 0.7


def test_parse_json_counter_rollback():
    command = make_warmup_metrics_command()
    first = metrics_sample()
    second = metrics_sample()
    second['warmup_metrics']['data_warmup_task_total'] = 90
    second['warmup_metrics']['errors_eagain_total'] = 0
    fields = command._match_rules((T0, json.dumps(first)),
                                  (T1, json.dumps(second)))
    assert 'data_warmup_task_qps' not in fields
    assert 'warmup_eagain_qps' not in fields
    # 未回退的字段不受影响
    assert 'data_warmup_read_fail_qps' in fields


def test_parse_json_zero_divisor():
    command = make_warmup_metrics_command()
    first = metrics_sample()
    second = metrics_sample()
    second['warmup_metrics']['data_warmup_task_time_us_total'] = 6000000
    # task_total 增量 0：分母增量不大于零，跳过该 rule
    fields = command._match_rules((T0, json.dumps(first)),
                                  (T1, json.dumps(second)))
    assert 'data_warmup_task_avg_latency_us' not in fields


def test_parse_json_non_positive_duration():
    command = make_warmup_metrics_command()
    first = metrics_sample()
    second = metrics_sample()
    second['warmup_metrics']['data_warmup_task_total'] = 120
    # 采集间隔非正：compute 字段跳过
    fields = command._match_rules((T0, json.dumps(first)),
                                  (T0, json.dumps(second)))
    assert 'data_warmup_task_qps' not in fields


def test_parse_json_optional_controller_missing():
    command = make_warmup_metrics_command()
    fields = command._match_rules(None, (T0, json.dumps(metrics_sample())))
    # controller 可选对象缺失：其 rule 被独立跳过，不影响其他字段
    for target in ('warmup_throttle_state', 'warmup_throttle_rate_limit_mb',
                   'warmup_throttle_signal_qps', 'warmup_throttle_drop_qps',
                   'warmup_throttle_throughput_mb',
                   'warmup_throttle_ssthresh_mb',
                   'warmup_throttle_slow_start_qps',
                   'warmup_throttle_severe_qps'):
        assert target not in fields
    assert fields['warmup_throttle_enabled'] is False
    assert fields['data_warmup_running'] == 3


def test_parse_json_last_sample_missing_object():
    command = make_warmup_metrics_command()
    first = metrics_sample()
    for key in ('errors_eagain_total', 'errors_eio_total',
                'errors_etimedout_total', 'errors_other_total',
                'errors_enoent_total', 'errors_einval_total',
                'errors_edquot_total'):
        first['warmup_metrics'].pop(key)
    first['warmup_metrics'].pop('data_warmup_read_success_count_total')
    second = metrics_sample()
    fields = command._match_rules((T0, json.dumps(first)),
                                  (T1, json.dumps(second)))
    # 上一样本缺少字段：仅跳过对应 rule，其余正常
    assert 'warmup_eagain_qps' not in fields
    assert 'data_warmup_read_success_qps' not in fields
    assert 'data_warmup_task_qps' in fields


def test_parse_json_key_subkey_compat():
    content = {
        'version': '0.0.1',
        'task': 'echo',
        'format': 'json',
        'key': 'metadata_cache_stat',
        'rules': [
            {
                'name': 'metadata_cache_count',
                'subkey': 'local_cache_info',
                'target': 'metadata_cache_count',
                'type': 'raw'
            },
            {
                'name': 'getattr_hit_count',
                'subkey': 'local_cache_operation',
                'target': 'getattr_hit_qps',
                'type': 'compute'
            },
        ],
    }
    command = Command('10.0.0.1', 'meta_cache', content)
    first = {
        'metadata_cache_stat': {
            'local_cache_info': {'metadata_cache_count': 10},
            'local_cache_operation': {'getattr_hit_count': 100},
        }
    }
    second = {
        'metadata_cache_stat': {
            'local_cache_info': {'metadata_cache_count': 42},
            'local_cache_operation': {'getattr_hit_count': 120},
        }
    }
    fields = command._parse_json_format(None, T0, json.dumps(first))
    assert fields['metadata_cache_count'] == 10
    assert 'getattr_hit_qps' not in fields
    fields = command._parse_json_format((T0, json.dumps(first)), T1,
                                        json.dumps(second))
    assert fields['metadata_cache_count'] == 42
    assert fields['getattr_hit_qps'] == 2.0


def test_parse_record_common_fields():
    command = make_warmup_metrics_command()
    record = command.parse('mount-uuid-1', 'fsid-1', 'nodeid-1', None,
                           (T0, json.dumps(metrics_sample())))
    assert record['type'] == 'warmup_metrics'
    assert record['__topic__'] == 'warmup_metrics'
    assert record['hostaddr'] == '10.0.0.1'
    assert record['fsid'] == 'fsid-1'
    assert record['mountuuid'] == 'mount-uuid-1'
    assert record['nodeid'] == 'nodeid-1'
    # 指标字段与公共字段共存
    assert record['data_warmup_waiting'] == 2
    assert record['warmup_throttle_enabled'] is False


def test_parse_record_independent_command():
    content = {
        'version': '0.0.1',
        'task': 'echo test',
        'interval': 10,
    }
    command = Command('10.0.0.1', 'independent', content)
    record = command.parse('', '', '', None, (T0, 'test'))
    assert record['type'] == 'independent'
    assert record['__topic__'] == 'independent'
    assert record['independent'] == 'test'
    # 独立命令不按挂载展开，无 fsid/mountuuid
    assert 'fsid' not in record
    assert 'mountuuid' not in record


def load_cache_pool_content():
    repo_root = os.path.normpath(
        os.path.join(os.path.dirname(__file__), '..', '..', '..'))
    path = os.path.join(
        repo_root, 'dist', 'nas_agent', 'nas-agent-commands-local.json')
    with open(path) as f:
        conf = json.load(f)
    # 重复的 cache_pool_metrics 命令已合并入 cache_pool
    assert 'cache_pool_metrics' not in conf['commands']
    return conf['commands']['cache_pool']


def make_cache_pool_command():
    return Command('10.0.0.1', 'cache_pool', load_cache_pool_content())


def cache_pool_sample(**overrides):
    sample = {
        'cache_pool': {
            'enabled': True,
            'compute_pool_quota_mb': 1024,
            'backend_pool_quota_mb': 'unlimited',
            'compute_pool_read_bytes_total': 1000000,
            'compute_pool_read_ops_total': 100,
            'compute_pool_read_latency_us_total': 5000000,
            'compute_pool_read_10s_avg_us': 50000,
            'compute_pool_read_10s_p90_us': 80000,
            'compute_pool_read_10s_p99_us': 100000,
            'backend_pool_read_bytes_total': 2000000,
            'backend_pool_read_ops_total': 200,
            'backend_pool_read_latency_us_total': 8000000,
            'backend_pool_read_10s_avg_us': 40000,
            'backend_pool_read_10s_p90_us': 60000,
            'backend_pool_read_10s_p99_us': 90000,
            'backend_direct_read_bytes_total': 500000,
            'backend_direct_read_ops_total': 50,
            'backend_direct_read_latency_us_total': 1000000,
            'backend_direct_read_10s_avg_us': 20000,
            'backend_direct_read_10s_p90_us': 30000,
            'backend_direct_read_10s_p99_us': 40000,
        },
    }
    sample.update(overrides)
    return sample


def test_cache_pool_first_sample_raw_only():
    command = make_cache_pool_command()
    fields = command._match_rules(None, (T0, json.dumps(cache_pool_sample())))
    assert fields['enabled'] is True
    assert fields['compute_pool_quota_mb'] == 1024
    # unlimited 哨兵以字符串原样透传
    assert fields['backend_pool_quota_mb'] == 'unlimited'
    assert fields['compute_pool_read_10s_p99_us'] == 100000
    assert fields['backend_pool_read_10s_p99_us'] == 90000
    # 累计类字段首次采样不输出
    assert 'compute_pool_read_qps' not in fields
    assert 'compute_pool_read_throughput' not in fields
    assert 'compute_pool_read_avg_latency_us' not in fields


def test_cache_pool_compute_and_div():
    command = make_cache_pool_command()
    first = cache_pool_sample()
    second = cache_pool_sample()
    m = second['cache_pool']
    m['compute_pool_read_bytes_total'] = 2000000
    m['compute_pool_read_ops_total'] = 200
    m['compute_pool_read_latency_us_total'] = 10000000
    m['backend_pool_read_bytes_total'] = 4000000
    m['backend_pool_read_ops_total'] = 400
    m['backend_pool_read_latency_us_total'] = 16000000
    fields = command._match_rules((T0, json.dumps(first)),
                                  (T1, json.dumps(second)))
    # compute：吞吐 = 字节增量 / 间隔
    assert fields['compute_pool_read_throughput'] == 100000.0
    assert fields['compute_pool_read_qps'] == 10.0
    assert fields['backend_pool_read_throughput'] == 200000.0
    assert fields['backend_pool_read_qps'] == 20.0
    # complex/div：平均时延 = 时延增量 / 次数增量
    assert fields['compute_pool_read_avg_latency_us'] == 50000.0
    assert fields['backend_pool_read_avg_latency_us'] == 40000.0


def test_cache_pool_unlimited_quota_both_sides():
    command = make_cache_pool_command()
    sample = cache_pool_sample()
    sample['cache_pool']['compute_pool_quota_mb'] = 'unlimited'
    fields = command._match_rules(None, (T0, json.dumps(sample)))
    assert fields['compute_pool_quota_mb'] == 'unlimited'
    assert fields['backend_pool_quota_mb'] == 'unlimited'


def test_cache_pool_counter_rollback():
    command = make_cache_pool_command()
    first = cache_pool_sample()
    second = cache_pool_sample()
    second['cache_pool']['compute_pool_read_bytes_total'] = 500000
    fields = command._match_rules((T0, json.dumps(first)),
                                  (T1, json.dumps(second)))
    assert 'compute_pool_read_throughput' not in fields
    # 未回退的侧不受影响
    assert 'backend_pool_read_throughput' in fields


def test_cache_pool_zero_divisor():
    command = make_cache_pool_command()
    first = cache_pool_sample()
    second = cache_pool_sample()
    second['cache_pool']['compute_pool_read_latency_us_total'] = 6000000
    # ops_total 增量 0：分母增量不大于零，跳过平均时延
    fields = command._match_rules((T0, json.dumps(first)),
                                  (T1, json.dumps(second)))
    assert 'compute_pool_read_avg_latency_us' not in fields
