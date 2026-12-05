#!/usr/bin/env python3
"""Copy shared/diffscope.py into each self-contained skill, or check for drift.

    python3 scripts/sync_diffscope.py
    python3 scripts/sync_diffscope.py --check

Edit shared/diffscope.py; the copies under each skill are distribution files.
This repository-maintenance helper uses POSIX directory descriptors so a
symlink in a source or destination path cannot redirect a read or replacement.
It never imports or executes the shared script.
"""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import stat
import sys


SOURCE = Path("shared/diffscope.py")


class SyncError(Exception):
    pass


def child_directory(parent, name, display, missing_ok=False):
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise SyncError(f"{display}: directory is missing")
    if stat.S_ISLNK(info.st_mode):
        raise SyncError(f"{display}: refusing a symlink directory")
    if not stat.S_ISDIR(info.st_mode):
        raise SyncError(f"{display}: not a directory")
    return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)


@contextmanager
def directory(root, relative):
    handle = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    walked = Path()
    try:
        for part in relative.parts:
            walked /= part
            child = child_directory(handle, part, walked)
            os.close(handle)
            handle = child
        yield handle
    finally:
        os.close(handle)


def read_regular(parent, name, display, missing_ok=False):
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise SyncError(f"{display}: file is missing")
    if stat.S_ISLNK(info.st_mode):
        raise SyncError(f"{display}: refusing a symlink file")
    if not stat.S_ISREG(info.st_mode):
        raise SyncError(f"{display}: not a regular file")
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(handle, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise SyncError(f"{display}: not a regular file")
        return stream.read(), stat.S_IMODE(info.st_mode) & 0o777


def destinations(root):
    """Use the root Makefile's Makefile + skills/<name>/SKILL.md convention."""
    paths = []
    for makefile in sorted(root.glob("*/Makefile")):
        name = makefile.parent.name
        # pathlib matches leading dots; GNU Make's */Makefile wildcard does not.
        if name.startswith("."):
            continue
        skill = Path(name) / "skills" / name
        marker = root / skill / "SKILL.md"
        if marker.exists() or marker.is_symlink():
            paths.append(skill / "scripts" / "diffscope.py")
    if not paths:
        raise SyncError("no skills found (expected <name>/Makefile and skills/<name>/SKILL.md)")
    return paths


def inspect_copy(root, destination):
    with directory(root, destination.parent.parent) as skill:
        scripts = child_directory(skill, "scripts", destination.parent, missing_ok=True)
        if scripts is None:
            return None
        try:
            return read_regular(scripts, destination.name, destination, missing_ok=True)
        finally:
            os.close(scripts)


def write_copy(root, destination, original, content, mode):
    with directory(root, destination.parent.parent) as skill:
        scripts = child_directory(skill, "scripts", destination.parent, missing_ok=True)
        if scripts is None:
            os.mkdir("scripts", dir_fd=skill)
            scripts = child_directory(skill, "scripts", destination.parent)
        temporary = f".diffscope.py.{secrets.token_hex(12)}.tmp"
        created = False
        try:
            current = read_regular(scripts, destination.name, destination, missing_ok=True)
            if current != original:
                raise SyncError(f"{destination}: changed during sync; retry after other edits finish")
            handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=scripts)
            created = True
            with os.fdopen(handle, "wb") as stream:
                stream.write(content)
                os.fchmod(stream.fileno(), current[1] if current is not None else mode)
            if read_regular(scripts, destination.name, destination, missing_ok=True) != original:
                raise SyncError(f"{destination}: changed during sync; retry after other edits finish")
            os.replace(temporary, destination.name, src_dir_fd=scripts, dst_dir_fd=scripts)
            created = False
        finally:
            try:
                if created:
                    os.unlink(temporary, dir_fd=scripts)
            finally:
                os.close(scripts)


def synchronize(root, check=False):
    with directory(root, SOURCE.parent) as shared:
        content, mode = read_regular(shared, SOURCE.name, SOURCE)
    # Inspect every copy before changing any: a later unsafe path must not leave
    # an otherwise valid run half-synchronized.
    copies = [(path, inspect_copy(root, path)) for path in destinations(root)]
    changes = [(path, original) for path, original in copies
               if original is None or original[0] != content]
    if check:
        for path, original in changes:
            reason = "missing" if original is None else "differs from shared/diffscope.py"
            print(f"{path}: {reason}", file=sys.stderr)
        if changes:
            return 1
        print(f"diffscope copies match: {len(copies)} skills")
        return 0
    for path, original in changes:
        write_copy(root, path, original, content, mode)
        print(f"updated {path}")
    print(f"diffscope sync: {len(changes)} updated, {len(copies) - len(changes)} unchanged")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="report drift without writing anything")
    args = parser.parse_args(argv)
    try:
        return synchronize(Path(__file__).resolve().parents[1], check=args.check)
    except (SyncError, OSError) as exc:
        print(f"sync-diffscope: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
