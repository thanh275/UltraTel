"""Offline evidence comparison only. No proof of live ownership or deployment authority.

Usage: domain_review.py ENV EXPECTED_APPROVED_SHA256
Stdin contains approved and observed records with domain, environment, renewal,
evidence receipt hashes and routes with host, DNS, TLS and routing hashes and TLS expiry.
"""

import hashlib
import json
import re
import sys
from datetime import UTC, date, datetime

sys.dont_write_bytecode = True
from release_scope import digest, require, unique

DOMAIN = 'ultratel.app'
LIMIT = 64 * 1024
RECEIPTS = {'owner', 'registrar', 'renewal', 'dns', 'shared_services', 'change_rights'}
ROUTE_HASHES = {'dns_sha256', 'tls_sha256', 'routing_sha256'}


def future(value, today):
    require(isinstance(value, str))
    parsed = date.fromisoformat(value)
    require(parsed.isoformat() == value and parsed > today)


def validate(record, environment, today):
    require(isinstance(record, dict) and record.keys() == {
        'domain', 'environment', 'renewal', 'evidence', 'routes'})
    require(record['domain'] == DOMAIN and record['environment'] == environment)
    future(record['renewal'], today)
    evidence = record['evidence']
    require(isinstance(evidence, dict) and evidence.keys() == RECEIPTS)
    require(all(digest(value) for value in evidence.values()))
    routes = record['routes']
    require(isinstance(routes, list) and routes)
    hosts = set()
    for route in routes:
        require(isinstance(route, dict) and route.keys() == ROUTE_HASHES | {'host', 'tls_expiry'})
        host = route['host']
        require(isinstance(host, str) and len(host) <= 253 and host not in hosts)
        require(host == DOMAIN or host.endswith('.' + DOMAIN))
        require(all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                    for label in host.split('.')))
        hosts.add(host)
        require(all(digest(route[key]) for key in ROUTE_HASHES))
        future(route['tls_expiry'], today)


def main():
    try:
        _, environment, expected = sys.argv
        require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]*', environment) and digest(expected))
        raw = sys.stdin.buffer.read(LIMIT + 1)
        require(len(raw) <= LIMIT)
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
        require(isinstance(data, dict) and data.keys() == {'approved', 'observed'})
        approved = data['approved']
        today = datetime.now(UTC).date()
        validate(approved, environment, today)
        validate(data['observed'], environment, today)
        require(approved == data['observed'])
        canonical = json.dumps(approved, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
        actual = hashlib.sha256(canonical.encode('ascii')).hexdigest()
        require(actual == expected)
        result = {'records_match': True, 'route_count': len(approved['routes']),
                  'approved_sha256': actual}
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError, OSError):
        result = {'records_match': False}
    print(json.dumps(result, separators=(',', ':')))
    return int(not result['records_match'])


if __name__ == '__main__':
    sys.exit(main())
