"""Verify a local BOSS handoff without granting release.

Usage: python3 release_handoff.py TREE ENV ABSOLUTE_DIRECTORY < artifacts.json
"""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
import release_scope
import release_manifest

require = release_scope.require


def read_artifacts():
    raw = sys.stdin.buffer.read(release_manifest.MAX_INPUT + 1)
    require(len(raw) <= release_manifest.MAX_INPUT)
    data = json.loads(raw.decode('utf-8'), object_pairs_hook=release_scope.unique)
    require(isinstance(data, dict) and data.keys() == {'artifacts'})
    artifacts = data['artifacts']
    require(isinstance(artifacts, dict) and artifacts.keys() == set(release_scope.TARGETS))
    stripped = {}
    files = {}
    for target, original in artifacts.items():
        artifact = original.copy()
        name = artifact.pop('file')
        require(isinstance(name, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]*', name))
        require(name not in files)
        files[name] = artifact['sha256']
        stripped[target] = artifact
    return artifacts, stripped, files


def snapshot(tree):
    root = Path(__file__).resolve().parents[5]

    def utops(*args):
        result = subprocess.run([str(root / 'utops'), *args], cwd=root, timeout=60,
                                check=True, capture_output=True, stdin=subprocess.DEVNULL)
        return json.loads(result.stdout.decode('utf-8'), object_pairs_hook=release_scope.unique)

    application = utops('doctor')['application']
    revision = application['ledger_rev']
    require(application['tree'] == tree and revision == application['application_rev'])
    state = utops('flow', 'ledger')
    require(state['phase'] == 'BOSS_DECISION')
    record = state['rounds'][-1]
    require(record['tree'] == tree)

    cases = utops('plan', '--format', 'cases')
    tasks = utops('plan', '--format', 'tasks')
    require(len(cases) == 1272)
    index = {}
    packages = set()
    for case in cases:
        require(case['id'] not in index)
        index[case['id']] = [case['package']]
        packages.add(case['package'])
    require(len(packages) == 26)
    for task in tasks:
        if task['kind'] in ('cross', 'nonfunctional'):
            require(task['id'] not in index)
            index[task['id']] = task['requires']
    require(len(index) == 1296 and index.keys() == set(record['cases']))

    approved = {dep: state['approved'][dep]['proof']
                for dependencies in index.values() for dep in dependencies}
    require(all(approved.values()))
    parts = {}
    for pkg in sorted(packages):
        require(state['approved'][pkg]['closure'])
        active = {}
        for name, receipt in state['parts'][pkg].items():
            if 'stale_at' in receipt:
                continue
            require(receipt['proof'] and (receipt['edges'] or receipt.get('ranges')))
            projected = {key: receipt[key] for key in ('proof', 'covers', 'edges')}
            if 'ranges' in receipt:
                projected['ranges'] = receipt['ranges']
            active[name] = projected
        require(active)
        parts[pkg] = active
    return record, {'revision': revision, 'index': index, 'approved': approved, 'parts': parts}


def handoff(tree, environment, root):
    artifacts, stripped, files = read_artifacts()
    record, trace = snapshot(tree)
    scope = release_scope.verifyScope({'artifacts': stripped, 'round': record}, tree, environment)
    require(scope['scope_complete'] and record['by_edge'] == {})
    release_manifest.verify_files(root, files)
    require(snapshot(tree) == (record, trace))

    binding = {'artifacts': artifacts, 'tree': tree, 'environment': environment,
               'round': record, 'trace': trace}
    encoded = json.dumps(binding, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')
    remaining = [target for target in release_scope.TARGETS if target not in ('IP', 'AN', 'PW')]
    return {**release_scope.report(tree), 'trace': trace, 'order': [['IP', 'AN'], remaining, ['PW']],
            'sha256': hashlib.sha256(encoded).hexdigest()}


def main():
    try:
        _, tree, environment, root = sys.argv
        result = handoff(tree, environment, root)
        output = json.dumps(result, separators=(',', ':'), allow_nan=False)
    except Exception:
        print(json.dumps(release_scope.report(), separators=(',', ':')))
        return 1
    print(output)
    return 0


if __name__ == '__main__':
    sys.exit(main())
