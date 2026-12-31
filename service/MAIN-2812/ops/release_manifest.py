"""Verify P0 scope and local artifact bytes without granting release.

Usage: python3 release_manifest.py TREE ENV ABSOLUTE_DIRECTORY < manifest.json
"""

import hashlib
import json
import os
import re
import stat
import sys
from contextlib import ExitStack
from pathlib import Path

sys.dont_write_bytecode = True
import release_scope

MAX_INPUT = 4 * 1024 * 1024
CHUNK_SIZE = 128 * 1024


def require(condition):
    if not condition:
        raise ValueError


def read_manifest(tree, environment):
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    require(len(raw) <= MAX_INPUT)
    data = json.loads(raw.decode('utf-8'), object_pairs_hook=release_scope.unique)
    artifacts = data['artifacts'].copy()
    files = {}
    for target in release_scope.TARGETS:
        artifact = artifacts[target].copy()
        name = artifact.pop('file')
        require(isinstance(name, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]*', name))
        require(name not in files)
        files[name] = artifact['sha256']
        artifacts[target] = artifact
    scope = release_scope.verifyScope({**data, 'artifacts': artifacts}, tree, environment)
    require(scope['scope_complete'] and data['round']['by_edge'] == {})
    return files


def file_state(info):
    require(stat.S_ISREG(info.st_mode) and info.st_size > 0 and info.st_nlink == 1)
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def verify_file(fd, expected, initial):
    info = os.fstat(fd)
    require(file_state(info) == initial)
    remaining = info.st_size
    digest = hashlib.sha256()
    while remaining:
        chunk = os.read(fd, min(CHUNK_SIZE, remaining))
        require(chunk)
        digest.update(chunk)
        remaining -= len(chunk)
    require(not os.read(fd, 1) and digest.hexdigest() == expected)
    require(file_state(os.fstat(fd)) == initial)


def verify_files(root, files):
    require(os.path.isabs(root) and os.path.realpath(root, strict=True) == root)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as stack:
        directory = None
        for part in Path(root).parts:
            directory = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            stack.callback(os.close, directory)

        def snapshot():
            return {name: file_state(os.stat(name, dir_fd=directory, follow_symlinks=False))
                    for name in files}

        initial = snapshot()
        require(len({state[:2] for state in initial.values()}) == len(files))
        for name, expected in files.items():
            fd = os.open(name, flags, dir_fd=directory)
            try:
                verify_file(fd, expected, initial[name])
            finally:
                os.close(fd)
        require(snapshot() == initial)
        require(os.path.samestat(os.fstat(directory), os.stat(root, follow_symlinks=False)))


def main():
    try:
        _, tree, environment, root = sys.argv
        verify_files(root, read_manifest(tree, environment))
        result = release_scope.report(tree)
        result['bytes_verified'] = True
    except Exception:
        result = release_scope.report()
        result['bytes_verified'] = False
    print(json.dumps(result, separators=(',', ':')))
    return int(not result['bytes_verified'])


if __name__ == '__main__':
    sys.exit(main())
