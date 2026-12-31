"""Check the release inventory offline without importing or starting the app."""

import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
TREES = ("client", "service")
INDEX = ROOT / "SOURCE.sha256"


def check():
    if INDEX.is_symlink() or not INDEX.is_file():
        raise ValueError("Missing source index")
    entries = {}
    for line in INDEX.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([^\r\n\\]+)", line)
        if not match:
            raise ValueError("Malformed source index")
        digest, name = match.groups()
        path = PurePosixPath(name)
        if (not path.parts or path.parts[0] not in TREES or ".." in path.parts
                or path.as_posix() != name or name in entries):
            raise ValueError("Invalid or duplicate source path")
        entries[name] = digest
    actual = set()
    for tree in TREES:
        base = ROOT / tree
        if base.is_symlink() or not base.is_dir():
            raise ValueError(f"Invalid source directory {tree}")
        for directory, folders, files in os.walk(base, onerror=fail):
            for leaf in folders + files:
                item = Path(directory) / leaf
                if item.is_symlink():
                    raise ValueError("Unexpected symbolic link in source tree")
            for leaf in files:
                item = Path(directory) / leaf
                name = item.relative_to(ROOT).as_posix()
                if not item.is_file():
                    raise ValueError("Unexpected special file")
                actual.add(name)
                if name in entries:
                    digest = hashlib.sha256(item.read_bytes()).hexdigest()
                    if digest != entries[name]:
                        raise ValueError(f"Content changed in {name}")
    if actual != set(entries):
        raise ValueError(f"Missing {len(set(entries)-actual)}, additional {len(actual-set(entries))}")
    required = (
        "client/pubspec.lock", "client/lib/main.dart",
        "client/native/mls/Cargo.lock",
        "service/MAIN-2812/host/cmd/ultratel/main.go",
        "service/MAIN-2812/host/go.sum",
    )
    if not set(required).issubset(entries):
        raise ValueError("Incomplete client or service layout")
    for name in (n for n in entries if n.endswith("/go.mod")):
        manifest = ROOT / name
        for row in manifest.read_text(encoding="utf-8").splitlines():
            target = row.partition("=>")[2].strip()
            if not target.startswith("."):
                continue
            local = (manifest.parent / target.split()[0] / "go.mod").resolve()
            if not local.is_relative_to(ROOT) or local.relative_to(ROOT).as_posix() not in entries:
                raise ValueError(f"Unresolved module in {name}")
    print(f"Verified {len(actual)} application files and local Go module links.")


def fail(error):
    raise error


if __name__ == "__main__":
    try:
        check()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
