"""Verify UltraTel P0 scope from one UTF-8 JSON object on stdin.

Pass the independently supplied tree SHA256 and environment as positional
arguments. Input contains artifacts by target and round from ledger rounds[-1].
This checks scope only and does not grant release or acceptance.
"""

import hashlib
import json
import math
import re
import sys
import unicodedata

TARGETS = 'IP AN PA TA MC WN WB CH ST RT AD BK PW'.split()
CASE_HASH = '86b3b7e58c0e135b99332b33d7b55d7fa56829ed783d6624ee3b3eb3bda6498b'


def require(condition):
    if not condition:
        raise ValueError


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def safe(value):
    if isinstance(value, str):
        return all(unicodedata.category(c) not in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp') for c in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and safe(k) and safe(v) for k, v in value.items())
    if isinstance(value, list):
        return all(safe(item) for item in value)
    if isinstance(value, float):
        return math.isfinite(value)
    return value is None or isinstance(value, (bool, int))


def digest(value):
    return isinstance(value, str) and value != '0' * 64 and re.fullmatch('[0-9a-f]{64}', value)


def report(tree=None):
    return {'count': 1296 if tree else 0, 'tree': tree,
            'targets': TARGETS.copy() if tree else [], 'scope_complete': tree is not None}


def verifyScope(data, expected_tree, expected_environment):
    try:
        require(digest(expected_tree))
        require(isinstance(expected_environment, str) and expected_environment.strip()
                and safe(expected_environment))
        require(isinstance(data, dict) and data.keys() == {'artifacts', 'round'} and safe(data))
        artifacts = data['artifacts']
        require(isinstance(artifacts, dict) and artifacts.keys() == set(TARGETS))
        for artifact in artifacts.values():
            require(isinstance(artifact, dict) and artifact.keys() == {'tree', 'environment', 'sha256'})
            require(artifact['tree'] == expected_tree and artifact['environment'] == expected_environment)
            require(digest(artifact['sha256']))
        record = data['round']
        require(isinstance(record, dict) and record['tree'] == expected_tree and digest(record['approval']))
        cases = record['cases']
        require(isinstance(cases, list) and len(cases) == 1296)
        require(all(isinstance(c, str) and re.fullmatch('[A-Za-z0-9.-]+', c) for c in cases))
        ids = set(cases)
        require(len(ids) == 1296)
        require(hashlib.sha256('\n'.join(sorted(ids)).encode('utf-8')).hexdigest() == CASE_HASH)
        observations = record['observations']
        require(isinstance(observations, dict) and observations.keys() == ids)
        for obs in observations.values():
            require(isinstance(obs, dict) and obs['status'] == 'PASS' and digest(obs['evidence']))
            require(obs['bug'] is None and obs['edge'] is None)
    except (KeyError, ValueError, RecursionError):
        return report()
    return report(expected_tree)


def main():
    try:
        _, tree, environment = sys.argv
        data = json.loads(sys.stdin.buffer.read().decode('utf-8'), object_pairs_hook=unique)
        result = verifyScope(data, tree, environment)
    except (ValueError, RecursionError, OverflowError, OSError):
        result = report()
    print(json.dumps(result, separators=(',', ':')))
    return int(not result['scope_complete'])


if __name__ == '__main__':
    sys.exit(main())
