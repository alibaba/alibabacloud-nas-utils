import copy
import json
import os
import unittest
from datetime import datetime

import watchdog


class CpuProbeCommandTest(unittest.TestCase):
    def setUp(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../..'))
        with open(os.path.join(root, 'dist/nas_agent/nas-agent-commands-local.json')) as stream:
            self.configs = json.load(stream)['commands']
        self.config = self.configs['efc_cpu_probe']
        histogram = dict.fromkeys([
            'lt_500us', '500us_to_1ms', '1ms_to_4ms', '4ms_to_8ms',
            '8ms_to_16ms', '16ms_to_32ms', '32ms_to_64ms', '64ms_to_128ms',
            '128ms_to_256ms', '256ms_to_512ms', '512ms_to_1024ms', 'ge_1024ms'], 0)
        histogram.update(lt_500us=95)
        histogram['500us_to_1ms'] = 3
        histogram['1ms_to_4ms'] = 2
        self.snapshot = {'schema_version': 1, 'enabled': True, 'ready': True,
                         'window_ms': 30000, 'sample_count': 100,
                         'delay_histogram': histogram,
                         'max_delay_us': 1234, 'last_probe_age_us': 1000,
                         'snapshot_age_us': 10000}

    def parse(self, output, config=None, name='efc_cpu_probe'):
        command = watchdog.Command('test-host', name, config or self.config)
        return command.parse('uuid', 'fsid', 'nodeid', None, (datetime(2026, 9, 22), output))

    def test_current_protocol_and_zero_values(self):
        record = self.parse(json.dumps({'cpu_probe': self.snapshot}))
        probe = record['cpu_probe']
        self.assertEqual(self.snapshot, probe)
        self.assertEqual(0, probe['delay_histogram']['ge_1024ms'])
        self.assertEqual(100, probe['sample_count'])
        self.assertEqual(probe['sample_count'], sum(probe['delay_histogram'].values()))
        self.assertEqual('uuid', record['mountuuid'])
        self.assertEqual('efc_cpu_probe', record['type'])
        self.assertEqual('0.0.3', record['version'])

    def test_new_utils_with_earlier_probe_without_histogram(self):
        earlier = dict(self.snapshot)
        del earlier['delay_histogram']
        earlier.update(delay_ge_20ms_count=0, delay_ge_100ms_count=0)
        record = self.parse(json.dumps({'cpu_probe': earlier}))['cpu_probe']
        self.assertNotIn('delay_histogram', record)  # Missing is not an empty/zero histogram.
        self.assertEqual(1234, record['max_delay_us'])
        self.assertEqual(100, record['sample_count'])

    def test_earlier_utils_config_with_new_probe(self):
        for version in ('0.0.1', '0.0.2'):
            earlier = copy.deepcopy(self.config)
            earlier.update(version=version, format='json', key='cpu_probe')
            names = list(self.snapshot)
            if version == '0.0.1':
                names.remove('delay_histogram')
                names += ['delay_ge_20ms_count', 'delay_ge_100ms_count']
            earlier['rules'] = [{'name': n, 'type': 'raw'} for n in names]
            record = self.parse(json.dumps({'cpu_probe': self.snapshot}), earlier)
            self.assertNotIn('cpu_probe', record)  # Earlier log versions were flat.
            self.assertNotIn('delay_ge_20ms_count', record)
            self.assertEqual(1234, record['max_delay_us'])
            self.assertEqual(version == '0.0.2', 'delay_histogram' in record)

    def test_histogram_is_read_without_consuming_or_differencing(self):
        command = watchdog.Command('test-host', 'efc_cpu_probe', self.config)
        output = json.dumps({'cpu_probe': self.snapshot})
        records = [command.parse('uuid', 'fsid', 'nodeid', None,
                                 (datetime(2026, 9, 22, 1, 0, second), output))
                   for second in (0, 5)]
        records.append(command.parse('uuid', 'fsid', 'nodeid',
                                     (datetime(2026, 9, 22, 1, 0, 0), output),
                                     (datetime(2026, 9, 22, 1, 0, 5), output)))
        for record in records:
            self.assertEqual(self.snapshot, record['cpu_probe'])

    def test_future_efc_extra_fields_and_reordering(self):
        future = dict(reversed(list(self.snapshot.items())))
        future['future_optional_field'] = {'text': 'value with spaces', 'values': [0, False, None]}
        record = self.parse(json.dumps({'cpu_probe': future}))
        self.assertEqual(future, record['cpu_probe'])

    def test_future_utils_missing_optional_field(self):
        record = self.parse(json.dumps({'cpu_probe': self.snapshot}))['cpu_probe']
        self.assertNotIn('future_optional_field', record)
        self.assertEqual(100, record['sample_count'])

    def test_old_efc_empty_or_no_probe_response(self):
        self.assertIsNone(self.parse(''))
        self.assertIsNone(self.parse('{}'))
        self.assertIsNone(self.parse('{"cpu_probe":'))

    def test_disabled_and_warming_up_are_not_healthy_samples(self):
        for enabled in (False, True):
            record = self.parse(json.dumps({'cpu_probe': {
                'schema_version': 1, 'enabled': enabled, 'ready': False}}))['cpu_probe']
            self.assertEqual(enabled, record['enabled'])
            self.assertFalse(record['ready'])
            self.assertNotIn('max_delay_us', record)

    def test_resource_hierarchy_survives_json_parser(self):
        groups = [{'source_id': 'a', 'nr_throttled': 0, 'path': '/group with spaces'},
                  {'source_id': 'b', 'nr_throttled': 5}]
        record = self.parse(json.dumps({'cpu_resource': {'status': 'ok', 'groups': groups}}),
                            self.configs['efc_cpu_resource'], 'efc_cpu_resource')
        self.assertEqual(groups, record['cpu_resource']['groups'])
        self.assertEqual('0.0.2', record['version'])

    def test_resource_unavailable_and_future_fields_are_preserved(self):
        resource = {'status': 'unavailable', 'error': 'Permission denied: /group with spaces',
                    'groups': [], 'future_optional_field': {'flag': False}}
        record = self.parse(json.dumps({'cpu_resource': resource}),
                            self.configs['efc_cpu_resource'], 'efc_cpu_resource')
        self.assertEqual(resource, record['cpu_resource'])
        self.assertNotIn('nr_throttled', record['cpu_resource'])

    def test_compact_and_spaced_json_keep_metadata_and_nested_values(self):
        for name, key in (('efc_cpu_probe', 'cpu_probe'), ('efc_cpu_resource', 'cpu_resource')):
            payload = {key: {'type': 'future type', 'version': 99, 'mountuuid': 'future uuid',
                             'value': None, 'count': 2 ** 60}}
            compact = self.parse(json.dumps(payload, separators=(',', ':')), self.configs[name], name)
            spaced = self.parse(json.dumps(payload), self.configs[name], name)
            self.assertEqual(compact, spaced)
            self.assertEqual(payload[key], compact[key])
            self.assertEqual('uuid', compact['mountuuid'])
            self.assertEqual(name, compact['type'])
            self.assertEqual(self.configs[name]['version'], compact['version'])

    def test_commands_require_no_previous_sample_and_script_is_guarded(self):
        for name in ('efc_cpu_probe', 'efc_cpu_resource'):
            self.assertTrue(all(rule['type'] == 'json' for rule in self.configs[name]['rules']))
            self.assertEqual('true', self.configs[name]['ignore_error'])
        self.assertIn('test -x', self.configs['efc_cpu_resource']['precondition'])


if __name__ == '__main__':
    unittest.main()
