import errno
import os
import tempfile
import unittest
from unittest.mock import patch

import cpu_resource as cpu


class CpuResourceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = self.temp.name
        self.proc = os.path.join(self.root, 'proc')
        self.cg = os.path.join(self.root, 'cgroup space')
        os.makedirs(self.cg)
        self.write('proc/sys/kernel/random/boot_id', 'test-boot')
        # Include spaces and ')' in comm to catch positional awk-style parsing.
        self.write('proc/42/stat', '42 (efc test) name) S ' + '0 ' * 18 + '1234 0')

    def write(self, path, text):
        path = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as stream:
            stream.write(text)

    def mount(self, version=2, membership='/parent/leaf', root='/'):
        controllers = '0::' if version == 2 else '4:cpu,cpuacct:'
        self.write('proc/42/cgroup', controllers + membership)
        fstype = 'cgroup2 cgroup rw' if version == 2 else 'cgroup cgroup rw,cpu,cpuacct'
        mountpoint = self.cg.replace(' ', r'\040')
        self.write('proc/self/mountinfo', '20 10 0:29 {} {} rw - {}\n'.format(
            root, mountpoint, fstype))

    def group(self, relative, quota='max 100000', stat=None, version=2):
        prefix = os.path.join('cgroup space', relative)
        if stat is None:
            stat = 'nr_periods 20\nnr_throttled 4\nfuture_counter 99\n'
            stat += 'throttled_usec 123\n' if version == 2 else 'throttled_time 123000\n'
        self.write(os.path.join(prefix, 'cpu.stat'), stat)
        if quota is not None:
            if version == 2:
                self.write(os.path.join(prefix, 'cpu.max'), quota)
            else:
                self.write(os.path.join(prefix, 'cpu.cfs_quota_us'), quota)
                self.write(os.path.join(prefix, 'cpu.cfs_period_us'), '100000')

    def collect(self):
        return cpu.collect(42, self.proc)

    def test_v2_keeps_parent_limit_when_leaf_is_unlimited(self):
        self.mount()
        self.group('parent/leaf')
        self.group('parent', '50000 100000')
        self.group('', quota=None)
        result = self.collect()
        self.assertEqual('ok', result['status'])
        self.assertEqual(1234, result['proc_starttime'])
        self.assertEqual([0, 1, 2], [g['depth'] for g in result['groups']])
        self.assertEqual([-1, 50000], [g['quota_us'] for g in result['groups'][:2]])
        self.assertEqual(123000, result['groups'][0]['throttled_time_ns'])
        self.assertNotIn('quota_us', result['groups'][2])
        again = self.collect()
        self.assertEqual(result['groups'], again['groups']) # No destructive reads/baseline.

    def test_v1_resolves_controller_mount_and_keeps_nanoseconds(self):
        self.mount(1)
        for relative in ('parent/leaf', 'parent', ''):
            self.group(relative, '-1', version=1)
        result = self.collect()
        self.assertEqual('ok', result['status'])
        self.assertEqual(1, result['cgroup_version'])
        self.assertEqual(123000, result['groups'][0]['throttled_time_ns'])

    def test_bind_mount_root_bounds_ancestor_walk(self):
        self.mount(membership='/parent/leaf', root='/parent')
        self.group('leaf')
        self.group('', '50000 100000')
        result = self.collect()
        self.assertEqual(['/parent/leaf', '/parent'], [g['path'] for g in result['groups']])
        self.assertEqual('/parent', result['mount_root'])
        self.assertEqual('visible_hierarchy', result['scope'])

    def test_outside_namespace_is_not_normalized_to_wrong_group(self):
        self.mount(membership='/../parent/leaf')
        self.group('parent/leaf')
        self.assertEqual('not_visible', self.collect()['status'])

    def test_zero_counters_and_unavailable_fields_are_distinct(self):
        self.mount(membership='/')
        self.group('', quota=None, stat='nr_periods 0\nnr_throttled 0\n')
        group = self.collect()['groups'][0]
        self.assertEqual(0, group['nr_throttled'])
        self.assertNotIn('throttled_time_ns', group)
        self.assertFalse(group['quota_available'])

    def test_permission_error_is_partial_without_fake_counters(self):
        self.mount(membership='/')
        self.group('')
        original = cpu.read_text
        def read(path):
            if path.endswith('cpu.stat'):
                raise PermissionError(errno.EACCES, 'denied')
            return original(path)
        with patch.object(cpu, 'read_text', side_effect=read):
            result = self.collect()
        self.assertEqual('partial', result['status'])
        self.assertNotIn('nr_throttled', result['groups'][0])

    def test_restart_during_collection_drops_mixed_snapshot(self):
        self.mount(membership='/')
        self.group('')
        with patch.object(cpu, 'process_starttime', side_effect=[1234, 5678]):
            result = self.collect()
        self.assertEqual('process_changed', result['status'])
        self.assertEqual([], result['groups'])

    def test_cgroup_migration_during_collection_drops_snapshot(self):
        self.mount(membership='/')
        self.group('')
        with patch.object(cpu, 'cpu_membership', side_effect=[(2, '/'), (2, '/new')]):
            self.assertEqual('process_changed', self.collect()['status'])

    def test_boot_change_changes_counter_identity(self):
        self.mount(membership='/')
        self.group('')
        before = self.collect()['groups'][0]['source_id']
        self.write('proc/sys/kernel/random/boot_id', 'next-boot')
        self.assertNotEqual(before, self.collect()['groups'][0]['source_id'])

    def test_bad_stat_does_not_leave_partial_counters(self):
        self.mount(membership='/')
        self.group('', stat='nr_periods 20\nnr_throttled invalid\n')
        result = self.collect()
        self.assertEqual('partial', result['status'])
        self.assertNotIn('nr_periods', result['groups'][0])

    def test_missing_process_is_unavailable_with_timing(self):
        result = cpu.collect(100, self.proc)
        self.assertEqual('unavailable', result['status'])
        self.assertIn('sample_monotonic_us', result)
        self.assertEqual([], result['groups'])


if __name__ == '__main__':
    unittest.main()
