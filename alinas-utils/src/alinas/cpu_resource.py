#!/usr/bin/env python3
"""Read one target process's visible CPU cgroup hierarchy; never keep a baseline.

Only stdlib / Python >= 3.6. All counters are raw, not rates. Missing fields mean
unavailable, not zero. SLS must difference the same source_id at actual sample
times and skip resets/gaps. The hierarchy ends at the collector's visible mount
root; namespaces can hide additional ancestors.
"""

import argparse
import errno
import json
import os
import re
import time


MAX_LEVELS = 64


def read_text(path):
    with open(path) as stream:
        return stream.read().strip()


def unescape_mount(value):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), value)


def process_starttime(proc_dir):
    # comm may contain whitespace or ')'; fields after its final ')' start at 3.
    stat = read_text(os.path.join(proc_dir, 'stat'))
    fields = stat[stat.rfind(')') + 1:].split()
    if len(fields) < 20 or fields[0] in ('Z', 'X'):
        raise ValueError('process not running or invalid proc stat')
    return int(fields[19])


def cpu_membership(content):
    unified = None
    for line in content.splitlines():
        hierarchy, controllers, path = line.split(':', 2)
        if 'cpu' in controllers.split(','):
            return 1, path
        if hierarchy == '0' and not controllers:
            unified = (2, path)
    return unified


def resolve_mount(mountinfo, version, group_path):
    # A target outside our cgroup namespace may be reported as /../... . Do not
    # normalize that into a different, accessible but unrelated resource group.
    if not group_path.startswith('/') or '..' in group_path.split('/'):
        return None
    matches = []
    for line in mountinfo.splitlines():
        before, after = line.split(' - ', 1)
        fields, fs = before.split(), after.split()
        if version == 2 and fs[0] != 'cgroup2':
            continue
        if version == 1 and (fs[0] != 'cgroup' or 'cpu' not in fs[2].split(',')):
            continue
        root = unescape_mount(fields[3]).rstrip('/') or '/'
        mount = unescape_mount(fields[4])
        if root != '/' and group_path != root and not group_path.startswith(root + '/'):
            continue
        relative = group_path[len(root):].lstrip('/')
        leaf = os.path.join(mount, relative) if relative else mount
        if os.path.isdir(leaf):
            matches.append((root, mount, leaf))
    # Prefer the mount exposing the most ancestors, rather than a narrow bind mount.
    return min(matches, key=lambda item: len(item[0])) if matches else None


def optional_text(path):
    try:
        return read_text(path)
    except OSError as error:
        if error.errno == errno.ENOENT:
            return None
        raise


def read_group(directory, version, boot_id, path, depth):
    record = {'path': path, 'depth': depth}
    errors = []
    identity = os.stat(directory)
    if boot_id:
        record['source_id'] = '{}:{}:{}'.format(boot_id, identity.st_dev, identity.st_ino)
    try:
        text = optional_text(os.path.join(directory, 'cpu.stat'))
        record['stats_available'] = text is not None
        if text is not None:
            for line in text.splitlines():
                parts = line.split()
                if len(parts) != 2:
                    raise ValueError('invalid cpu.stat')
                key, value = parts
                if key in ('nr_periods', 'nr_throttled', 'throttled_time',
                           'throttled_usec', 'usage_usec'):
                    number = int(value)
                    if number < 0:
                        raise ValueError('negative cpu.stat counter')
                    if key == 'throttled_usec':
                        record['throttled_time_ns'] = number * 1000
                    elif key == 'throttled_time':
                        record['throttled_time_ns'] = number
                    else:
                        record[key] = number
    except (OSError, ValueError) as error:
        # Do not leave a partially parsed set of counters looking usable.
        for key in ('nr_periods', 'nr_throttled', 'throttled_time_ns', 'usage_usec'):
            record.pop(key, None)
        record['stats_available'] = False
        errors.append('cpu.stat: ' + str(error))

    try:
        if version == 2:
            limit = optional_text(os.path.join(directory, 'cpu.max'))
            if limit is not None:
                quota, period = limit.split()
                quota = -1 if quota == 'max' else int(quota)
                period = int(period)
        else:
            limit = optional_text(os.path.join(directory, 'cpu.cfs_quota_us'))
            if limit is not None:
                quota = int(limit)
                period = int(read_text(os.path.join(directory, 'cpu.cfs_period_us')))
        record['quota_available'] = limit is not None
        if limit is not None:
            if period <= 0 or (quota != -1 and quota <= 0):
                raise ValueError('invalid CPU quota/period')
            record.update(quota_us=quota, period_us=period)
    except (OSError, ValueError) as error:
        record['quota_available'] = False
        errors.append('quota: ' + str(error))

    current = os.stat(directory)
    if (identity.st_dev, identity.st_ino) != (current.st_dev, current.st_ino):
        raise ValueError('cgroup changed during collection')
    if errors:
        record['errors'] = errors
    return record


def collect(pid, proc_root='/proc'):
    begin = time.monotonic()
    result = {'schema_version': 1, 'pid': pid, 'status': 'unavailable',
              'scope': 'visible_hierarchy', 'groups': []}
    try:
        if pid <= 0:
            raise ValueError('invalid pid')
        proc_dir = os.path.join(proc_root, str(pid))
        starttime = process_starttime(proc_dir)
        membership = cpu_membership(read_text(os.path.join(proc_dir, 'cgroup')))
        result['proc_starttime'] = starttime
        if membership is None:
            result['status'] = 'unsupported'
            return result
        version, path = membership
        result.update(cgroup_version=version, cgroup_path=path)
        mount = resolve_mount(read_text(os.path.join(proc_root, 'self', 'mountinfo')),
                              version, path)
        if mount is None:
            result['status'] = 'not_visible'
            return result
        root, mountpoint, directory = mount
        result.update(mount_root=root, mountpoint=mountpoint)
        try:
            boot_id = read_text(os.path.join(proc_root, 'sys/kernel/random/boot_id'))
        except OSError:
            boot_id = None
        result['identity_available'] = bool(boot_id)
        groups = []
        depth = 0
        while depth < MAX_LEVELS:
            try:
                groups.append(read_group(directory, version, boot_id, path, depth))
            except (OSError, ValueError) as error:
                groups.append({'path': path, 'depth': depth, 'stats_available': False,
                               'quota_available': False, 'errors': [str(error)]})
            if directory == mountpoint:
                break
            directory = os.path.dirname(directory)
            path = os.path.dirname(path.rstrip('/')) or '/'
            depth += 1
        result['hierarchy_truncated'] = depth == MAX_LEVELS
        # Mount discovery is asynchronous. Never attach another process/group's
        # data to the original mount's snapshot during a restart/migration race.
        if (process_starttime(proc_dir) != starttime or
                cpu_membership(read_text(os.path.join(proc_dir, 'cgroup'))) != membership):
            result['status'] = 'process_changed'
            return result
        result['groups'] = groups
        result['status'] = ('partial' if not boot_id or result['hierarchy_truncated'] or
                            any('errors' in group for group in groups) else 'ok')
    except (OSError, ValueError, IndexError) as error:
        result['error'] = str(error)
    finally:
        result['sample_time_us'] = int(time.time() * 1000000)
        result['sample_monotonic_us'] = int(time.monotonic() * 1000000)
        result['collect_duration_us'] = int((time.monotonic() - begin) * 1000000)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pid', type=int, required=True)
    args = parser.parse_args()
    print(json.dumps({'cpu_resource': collect(args.pid)}, separators=(',', ':')))


if __name__ == '__main__':
    main()
