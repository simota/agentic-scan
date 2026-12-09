#!/usr/bin/env python3
"""Resolve the change a diff-scoped review covers, and place locations against it.

    diffscope.py scope <repo> [--base REF] [--head REF | --worktree]
                       [--path PATHSPEC]... --out <scratch>/diff.json
    diffscope.py locate <diff.json> <path[:line]>... [--near N] [--json]

`scope` diffs the merge base of BASE and HEAD against HEAD (what a pull request
shows), or against the working tree with --worktree (staged, unstaged and
untracked files). Without --base it uses origin/HEAD, then main, then master.
It writes every changed file with its status and the changed line ranges on the
new side, and prints the `meta.scope` line for the record.

`locate` says, for each location, whether it is on a changed line (`changed`),
in a changed file but not on a changed line (`file`), in a deleted file
(`deleted`) or outside the diff (`outside`).

Read-only for the reviewed repository. A worktree comparison may construct a
private index in scratch; the repository's index and files are not updated.
Exit 0 on success, 2 on a usage or git error. Output must be outside the repository.
"""
import argparse
from contextlib import contextmanager
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

VERSION = 1
HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
RAW = re.compile(rb"^:([0-7]{6}) ([0-7]{6}) ([0-9a-f]+) ([0-9a-f]+) ([A-Z])[0-9]*$")
STATUS = {"A": "added", "M": "modified", "D": "deleted", "R": "renamed",
          "C": "copied", "T": "typechange"}
# A control character makes Git quote *both* header paths, including spaces.
# Ordinary a/ and b/ prefixes leave ambiguous boundaries for some rename pairs.
OLD_PREFIX, NEW_PREFIX = b"a/\t", b"b/\t"
C_ESCAPES = {ord("a"): 7, ord("b"): 8, ord("t"): 9, ord("n"): 10,
             ord("v"): 11, ord("f"): 12, ord("r"): 13,
             ord("\\"): 92, ord('"'): 34}


class DiffError(Exception):
    pass


class IndexView:
    """An independent index and object store, with original objects read as alternates."""
    def __init__(self, path, objects, alternates):
        self.environment = {"GIT_INDEX_FILE": os.fspath(path),
                            "GIT_OBJECT_DIRECTORY": os.fspath(objects),
                            "GIT_ALTERNATE_OBJECT_DIRECTORIES": alternates}


def git(repo, *args, input_data=None, allowed=(0,), index_file=None, environment=None):
    """Keep paths as bytes and suppress helpers even during repository discovery."""
    env = os.environ.copy()
    if environment:
        env.update(environment)
    if isinstance(index_file, IndexView):
        env.update(index_file.environment)
    elif index_file is not None:
        env["GIT_INDEX_FILE"] = os.fspath(index_file)
    env.pop("GIT_DIFF_OPTS", None)  # This variable overrides --unified on the CLI.
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_NO_LAZY_FETCH"] = "1"
    proc = subprocess.run(
        ["git", "--no-pager", "-C", os.fspath(repo), "-c", "core.fsmonitor=false",
         "-c", "core.quotePath=true", "-c", "diff.autoRefreshIndex=false",
         "-c", "index.sparse=false", *args],
        input=input_data, capture_output=True, env=env)
    if proc.returncode not in allowed:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        raise DiffError(f"git {args[0]} failed: {detail}")
    return proc


def _path_text(path):
    return path.decode("utf-8", "surrogateescape")


def repository_root(repo):
    """Normalize subdirectories; committed comparisons also support bare repos."""
    proc = git(repo, "rev-parse", "--show-toplevel", allowed=(0, 128))
    if proc.returncode == 0:
        return Path(_path_text(proc.stdout.removesuffix(b"\n"))).resolve(), False
    bare = git(repo, "rev-parse", "--is-bare-repository").stdout.strip()
    if bare != b"true":
        raise DiffError(proc.stderr.decode("utf-8", "replace").strip())
    root = git(repo, "rev-parse", "--absolute-git-dir").stdout.removesuffix(b"\n")
    return Path(_path_text(root)).resolve(), True


def resolve_commit(repo, ref, label="ref"):
    proc = git(repo, "rev-parse", "--verify", "--quiet", "--end-of-options",
               f"{ref}^{{commit}}", allowed=(0, 1, 128))
    commit = proc.stdout.strip()
    if proc.returncode or not re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise DiffError(f"{label} {ref!r} is not a commit in this repository")
    return commit.decode("ascii")


def ref_exists(repo, ref):
    try:
        resolve_commit(repo, ref)
    except DiffError:
        return False
    return True


def _base_commit(repo, base):
    if base is not None:
        return base, resolve_commit(repo, base, "base")
    proc = git(repo, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD",
               allowed=(0, 1))
    candidates = [_path_text(proc.stdout.removesuffix(b"\n"))] if proc.returncode == 0 else []
    for candidate in candidates + ["main", "master"]:
        try:
            return candidate, resolve_commit(repo, candidate, "base")
        except DiffError:
            pass
    raise DiffError("no base found (origin/HEAD, main, master): pass --base <ref>")


def default_base(repo):
    return _base_commit(repo, None)[0]


def _entry(path, code, old_path=None):
    return {"path": _path_text(path), "status": STATUS.get(code, code),
            "old_path": _path_text(old_path) if old_path is not None else None,
            "binary": False, "changed": [], "removed_at": [],
            "added_lines": 0, "removed_lines": 0}


def _quoted_path(text, start):
    """Read one Git C-quoted byte string; no locale or Unicode substitutions."""
    if start >= len(text) or text[start] != ord('"'):
        raise DiffError("git returned an unquoted patch path")
    result = bytearray()
    i = start + 1
    while i < len(text):
        char = text[i]
        i += 1
        if char == ord('"'):
            return bytes(result), i
        if char != ord("\\"):
            result.append(char)
            continue
        if i == len(text):
            break
        char = text[i]
        i += 1
        if char in C_ESCAPES:
            result.append(C_ESCAPES[char])
        elif ord("0") <= char <= ord("7"):
            digits = bytes([char])
            while i < len(text) and len(digits) < 3 and ord("0") <= text[i] <= ord("7"):
                digits += bytes([text[i]])
                i += 1
            value = int(digits, 8)
            if value > 255:
                raise DiffError("git returned an invalid octal path escape")
            result.append(value)
        else:
            raise DiffError("git returned an invalid quoted path escape")
    raise DiffError("git returned an unterminated quoted path")


def _patch_paths(line):
    old, end = _quoted_path(line, len(b"diff --git "))
    if line[end:end + 1] != b" ":
        raise DiffError("git returned an invalid patch path separator")
    new, end = _quoted_path(line, end + 1)
    if end != len(line) or not old.startswith(OLD_PREFIX) or not new.startswith(NEW_PREFIX):
        raise DiffError("git returned unexpected patch prefixes")
    return old[len(OLD_PREFIX):], new[len(NEW_PREFIX):]


def parse_diff(data, worktree=False):
    """Pair NUL-delimited raw records with patch blocks from the same git call."""
    if not data:
        return []
    raw, separator, patch = data.partition(b"\0\0")
    if not separator:
        if not worktree or not data.endswith(b"\0"):
            raise DiffError("git returned an incomplete raw/patch diff")
        # With autoRefreshIndex disabled, an all-stat-only diff can consist of
        # raw records alone. No patch separator is emitted in that case.
        raw, patch = data[:-1], b""
    fields = raw.split(b"\0")
    files, by_pair, stat_candidates, i = [], {}, set(), 0
    while i < len(fields):
        match = RAW.fullmatch(fields[i])
        if match is None or i + 1 >= len(fields):
            raise DiffError("git returned an invalid raw diff record")
        code = match.group(5).decode("ascii")
        if code not in STATUS:
            raise DiffError(f"cannot review unresolved or unsupported git status {code!r}")
        first = fields[i + 1]
        i += 2
        old_path = None
        if code in "RC":
            if i >= len(fields):
                raise DiffError("git returned an incomplete rename/copy record")
            old_path, path = first, fields[i]
            i += 1
        else:
            path = first
        if not path or (old_path is not None and not old_path):
            raise DiffError("git returned an empty path")
        pair = (old_path if old_path is not None else path, path)
        if pair in by_pair:
            raise DiffError("git returned duplicate raw paths")
        entry = _entry(path, code, old_path)
        files.append(entry)
        by_pair[pair] = entry
        if (worktree and code == "M" and match.group(1) == match.group(2)
                and not match.group(4).strip(b"0")):
            stat_candidates.add(pair)

    current, seen = None, set()
    # Only LF delimits a Git patch line. str/bytes.splitlines also splits CR and
    # other source-code bytes, which could turn content into forged headers.
    for line in patch.split(b"\n"):
        if line.startswith(b"diff --git "):
            pair = _patch_paths(line)
            current = by_pair.get(pair)
            if current is None:
                raise DiffError("a patch file does not match its raw diff record")
            seen.add(pair)
        elif line.startswith(b"diff "):
            raise DiffError("git returned an unsupported patch format")
        elif current is not None:
            if line.startswith(b"Binary files ") or line == b"GIT binary patch":
                current["binary"] = True
            match = HUNK.match(line)
            if match is None:
                if line.startswith(b"@@"):
                    raise DiffError("git returned an invalid patch hunk")
                continue
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            start = int(match.group(3))
            count = int(match.group(4)) if match.group(4) is not None else 1
            current["removed_lines"] += old_count
            current["added_lines"] += count
            if count:
                current["changed"].append([start, start + count - 1])
            else:
                current["removed_at"].append(start)
    if set(by_pair) - seen - stat_candidates:
        raise DiffError("git omitted a patch block for a changed file")
    # An unrefreshed index can report M from inode/mtime differences even when
    # the bytes are equal. The patch comparison decides whether those M entries
    # actually changed. Mode-only, binary and type changes still have blocks.
    return [entry for pair, entry in by_pair.items() if pair in seen]


def _check_worktree_filters(repo, pathspecs, visited=None, index_file=None, index_data=None,
                            scratch_dir=None):
    """Check conversions, including submodule status checks that diff may run."""
    visited = set() if visited is None else visited
    identity = repo.resolve()
    if identity in visited:
        raise DiffError("recursive submodule repository encountered")
    visited.add(identity)
    index = index_data
    if index is None:
        index = git(repo, "ls-files", "--cached", "--stage", "-z", "--", *pathspecs,
                    index_file=index_file).stdout
    tracked, modules = [], set()
    for record in index.split(b"\0"):
        if not record:
            continue
        metadata, separator, path = record.partition(b"\t")
        if not separator or not re.fullmatch(rb"[0-7]{6} [0-9a-f]+ [0-3]", metadata) or not path:
            raise DiffError("git returned an invalid index record")
        if metadata.startswith(b"160000 "):
            modules.add(path)
        else:
            tracked.append(path)
    configured = git(repo, "config", "--null", "--get-regexp",
                     r"^filter\..*\.(clean|process)$", allowed=(0, 1)).stdout
    commands = {}
    for record in configured.split(b"\0"):
        if not record:
            continue
        key, separator, value = record.partition(b"\n")
        if not separator:
            raise DiffError("git returned an invalid filter configuration")
        # A later local/command-line empty value can disable a global command.
        # Git uses the final value of each key, not every historical definition.
        commands[key] = value
    drivers = {key[len(b"filter."):].rsplit(b".", 1)[0]
               for key, value in commands.items() if value}
    if drivers and tracked:
        attributes = git(repo, "check-attr", "-z", "--stdin", "filter",
                         input_data=b"\0".join(tracked) + b"\0", index_file=index_file).stdout
        fields = attributes.split(b"\0")
        if fields[-1] != b"" or (len(fields) - 1) % 3:
            raise DiffError("git returned invalid filter attributes")
        for i in range(0, len(fields) - 1, 3):
            path, attribute, driver = fields[i:i + 3]
            if attribute != b"filter":
                raise DiffError("git returned an unexpected filter attribute")
            if driver in drivers:
                raise DiffError(f"worktree path {_path_text(path)!r} uses clean/process filter "
                                f"{_path_text(driver)!r}; refusing to execute repository helpers")
    dirty_modules = {}
    # Native submodule status would reopen its real index, freshening a shared
    # index or writing sparse trees. Inspect each child through its safe view;
    # the parent diff will compare gitlink pointers without launching status.
    for path in sorted(modules):
        child = repo / _path_text(path)
        component = child
        while component != repo:
            if component.is_symlink():
                raise DiffError(f"submodule path {os.fspath(child)!r} contains a symlink")
            component = component.parent
        if child.is_dir() and (child / ".git").exists():
            algorithm = git(child, "rev-parse", "--show-object-format").stdout.strip()
            if algorithm not in (b"sha1", b"sha256"):
                raise DiffError("unsupported submodule object format")
            hash_size = 20 if algorithm == b"sha1" else 32
            with _read_index_view(child, hash_size, scratch_dir) as child_index:
                nested = _check_worktree_filters(child, [], visited, index_file=child_index,
                                                 scratch_dir=scratch_dir)
                status = git(child, "status", "--porcelain=v1", "-z", "--untracked-files=normal",
                             "--ignore-submodules=dirty", index_file=child_index).stdout
                dirty_modules[_path_text(path)] = bool(status or any(nested.values()))
    return dirty_modules


def changed_files(repo, revs, pathspecs, index_file=None):
    proc = git(repo, "diff", "--raw", "-z", "--patch", "--no-abbrev", "--no-ext-diff",
               "--no-textconv", "--no-color", "--unified=0", "--inter-hunk-context=0",
               "--no-relative", "--src-prefix=" + OLD_PREFIX.decode("ascii"),
               "--dst-prefix=" + NEW_PREFIX.decode("ascii"), "--line-prefix=",
               "--submodule=short", "--ignore-submodules=" + ("dirty" if len(revs) == 1 else "none"),
               "-M", *revs, "--", *pathspecs,
               index_file=index_file)
    return parse_diff(proc.stdout, worktree=len(revs) == 1)


def untracked(repo, pathspecs, index_file=None):
    out = git(repo, "ls-files", "--others", "--exclude-standard", "--full-name", "-z",
              "--", *pathspecs, index_file=index_file).stdout
    return [_path_text(path) for path in out.split(b"\0") if path]


def _count_bytes(data):
    if b"\0" in data[:8000]:
        return 0, True
    return data.count(b"\n") + (0 if not data or data.endswith(b"\n") else 1), False


def line_count(path):
    """Read link metadata, or a verified regular file in bounded-size chunks."""
    before = path.lstat()
    if stat.S_ISLNK(before.st_mode):
        return _count_bytes(os.readlink(os.fsencode(path)))
    if not stat.S_ISREG(before.st_mode):
        raise DiffError(f"untracked path {os.fspath(path)!r} is not a regular file or symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise DiffError(f"untracked path {os.fspath(path)!r} changed while opening it")
        first = stream.read(min(8000, opened.st_size))
        if b"\0" in first:
            return 0, True
        count, last, remaining = first.count(b"\n"), first[-1:], opened.st_size - len(first)
        while remaining:
            block = stream.read(min(1024 * 1024, remaining))
            if not block:
                raise DiffError(f"untracked path {os.fspath(path)!r} changed while reading it")
            count += block.count(b"\n")
            last = block[-1:]
            remaining -= len(block)
        after = os.fstat(stream.fileno())
        if (after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns):
            raise DiffError(f"untracked path {os.fspath(path)!r} changed while reading it")
    return count + (1 if last and last != b"\n" else 0), False


def _materialized_path(repo, path, mode):
    """A former tracked path is present only through real directory parents."""
    target = repo / _path_text(path)
    parent = target.parent
    while parent != repo:
        try:
            info = parent.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return False
        if not stat.S_ISDIR(info.st_mode):
            return False
        parent = parent.parent
    try:
        info = target.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    return (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
            or (mode == b"160000" and stat.S_ISDIR(info.st_mode) and (target / ".git").exists()))


def _index_info(entries):
    return b"".join(mode + b" " + oid + b" " + stage + b"\t" + path + b"\0"
                    for path, mode, oid, stage, tag in entries)


def _parse_index_entries(exported):
    entries = []
    for record in exported.split(b"\0"):
        if not record:
            continue
        metadata, separator, path = record.partition(b"\t")
        match = re.fullmatch(rb"([A-Za-z?]) ([0-7]{6}) ([0-9a-f]+) ([0-3])", metadata)
        if not separator or not path or match is None:
            raise DiffError("git returned an invalid tagged index record")
        tag, mode, oid, stage = match.groups()
        entries.append((path, mode, oid, stage, tag))
    return entries


def _index_locations(repo, bare=False):
    marker = repo / ".git"
    if bare:
        git_dir = repo
    elif marker.is_dir() and not os.environ.get("GIT_DIR"):
        git_dir = marker.resolve()
    else:
        value = git(repo, "rev-parse", "--absolute-git-dir").stdout.removesuffix(b"\n")
        git_dir = Path(_path_text(value)).resolve()
    if os.environ.get("GIT_INDEX_FILE"):
        value = git(repo, "rev-parse", "--path-format=absolute", "--git-path", "index").stdout.removesuffix(b"\n")
        index = Path(_path_text(value))
    else:
        index = git_dir / "index"
    return git_dir, index


def _index_extensions(data, hash_size):
    """Locate link/sdir without letting Git open and mutate the original index.

    Only entry boundaries and extension framing are read here (gitformat-index,
    versions 2/3/4). Git itself still decodes split bitmaps and sparse entries.
    """
    limit = len(data) - hash_size
    if limit < 12 or data[:4] != b"DIRC":
        raise DiffError("invalid Git index header")
    version, count = int.from_bytes(data[4:8], "big"), int.from_bytes(data[8:12], "big")
    if version not in (2, 3, 4):
        raise DiffError(f"unsupported Git index version {version}")
    position = 12
    for _ in range(count):
        start = position
        flags_at = position + 40 + hash_size
        if flags_at + 2 > limit:
            raise DiffError("truncated Git index entry")
        flags = int.from_bytes(data[flags_at:flags_at + 2], "big")
        position = flags_at + 2 + (2 if flags & 0x4000 else 0)
        if version == 4:
            while position < limit:
                value = data[position]
                position += 1
                if not value & 0x80:
                    break
        end = data.find(b"\0", position, limit)
        if end < 0:
            raise DiffError("unterminated Git index entry")
        position = end + 1
        if version != 4:
            position = start + ((position - start + 7) // 8) * 8
        if position > limit:
            raise DiffError("truncated Git index entry padding")
    extensions = {}
    while position < limit:
        if position + 8 > limit:
            raise DiffError("truncated Git index extension")
        signature = data[position:position + 4]
        size = int.from_bytes(data[position + 4:position + 8], "big")
        position += 8
        if position + size > limit:
            raise DiffError("truncated Git index extension data")
        if signature in (b"link", b"sdir"):
            extensions[signature] = data[position:position + size]
        position += size
    return extensions


def _scratch_directory(repo, scratch_dir):
    scratch = Path(scratch_dir or tempfile.gettempdir()).resolve()
    if scratch == repo or repo in scratch.parents:
        raise DiffError("temporary index must be outside the reviewed repository")
    return scratch


def _objects_directory(repo, git_dir=None):
    if git_dir is None:
        git_dir = _index_locations(repo)[0]
    objects = git_dir / "objects"
    if objects.is_dir() and not os.environ.get("GIT_OBJECT_DIRECTORY"):
        return objects.resolve()
    value = git(repo, "rev-parse", "--path-format=absolute", "--git-path", "objects").stdout.removesuffix(b"\n")
    return Path(_path_text(value)).resolve()


def _alternates(objects):
    # GIT_ALTERNATE_OBJECT_DIRECTORIES accepts C-quoted entries, including a
    # colon, newline or non-UTF8 bytes in the object directory's real pathname.
    encoded = '"' + "".join(chr(byte) if 32 <= byte < 127 and byte not in (34, 92)
                            else f"\\{byte:03o}" for byte in os.fsencode(objects)) + '"'
    previous = os.environ.get("GIT_ALTERNATE_OBJECT_DIRECTORIES")
    return encoded + (os.pathsep + previous if previous else "")


def _export_index(repo, hash_size, scratch_dir, bare=False, only_special=False):
    git_dir, index = _index_locations(repo, bare)
    try:
        data = index.read_bytes()
    except FileNotFoundError:
        data = None
    extensions = _index_extensions(data, hash_size) if data is not None else {}
    special = b"link" in extensions or b"sdir" in extensions
    if not special:
        if only_special:
            return None, False
        return git(repo, "ls-files", "--cached", "--stage", "-v", "-z").stdout, False

    # ls-files itself freshens sharedindex mtimes and can write sparse trees.
    # Export copied index metadata in an empty worktree with no original object
    # access. A fixed sparse cone leaves every sparse directory compressed.
    scratch = _scratch_directory(repo, scratch_dir)
    with tempfile.TemporaryDirectory(prefix="diffscope-export-", dir=scratch) as directory:
        isolated = Path(directory)
        objects = isolated / "objects"
        objects.mkdir()
        (isolated / "refs").mkdir()
        (isolated / "worktree").mkdir()
        (isolated / "info").mkdir()
        (isolated / "info" / "sparse-checkout").write_bytes(b"/*\n!/*/\n")
        (isolated / "HEAD").write_bytes(b"ref: refs/heads/diffscope\n")
        config = "[core]\nrepositoryformatversion = " + ("1" if hash_size == 32 else "0") + "\nbare = false\n"
        if hash_size == 32:
            config += "[extensions]\nobjectformat = sha256\n"
        (isolated / "config").write_text(config, encoding="ascii")
        (isolated / "index").write_bytes(data)
        linked, copied = extensions.get(b"link"), set()
        sparse = b"sdir" in extensions
        while linked is not None:
            if len(linked) < hash_size:
                raise DiffError("truncated split-index reference")
            oid = linked[:hash_size]
            if not any(oid):
                break
            name = "sharedindex." + oid.hex()
            if name in copied:
                raise DiffError("recursive split-index reference")
            copied.add(name)
            shared = (git_dir / name).read_bytes()
            (isolated / name).write_bytes(shared)
            shared_extensions = _index_extensions(shared, hash_size)
            sparse = sparse or b"sdir" in shared_extensions
            linked = shared_extensions.get(b"link")
        overrides = {"GIT_DIR": str(isolated), "GIT_COMMON_DIR": str(isolated),
                     "GIT_WORK_TREE": str(isolated / "worktree"), "GIT_INDEX_FILE": str(isolated / "index"),
                     "GIT_OBJECT_DIRECTORY": str(objects),
                     "GIT_ALTERNATE_OBJECT_DIRECTORIES": ""}
        # Keep sparse directory entries compressed during export. Expanding an
        # index can rewrite cache trees and even freshen alternate objects, so
        # this step deliberately has no access to the original object store.
        export = git(repo, "-c", f"core.sparseCheckout={'true' if sparse else 'false'}",
                     "-c", "core.sparseCheckoutCone=true",
                     "-c", f"index.sparse={'true' if sparse else 'false'}", "ls-files", "--cached", "--stage",
                     "--sparse", "-v", "-z", environment=overrides)
        if export.stderr:
            raise DiffError("cannot safely export Git index: " + export.stderr.decode("utf-8", "replace").strip())
        exported = export.stdout
        expanded = []
        for path, mode, oid, stage, tag in _parse_index_entries(exported):
            if mode != b"040000":
                expanded.append(tag + b" " + mode + b" " + oid + b" " + stage + b"\t" + path + b"\0")
                continue
            # ls-tree reads the subtree without loading a sparse index. A
            # nonexistent index prevents any cache-tree updates during it.
            tree_env = {**overrides, "GIT_INDEX_FILE": str(isolated / "empty-index"),
                        "GIT_ALTERNATE_OBJECT_DIRECTORIES": _alternates(_objects_directory(repo, git_dir))}
            subtree = git(repo, "-c", "core.sparseCheckout=false", "ls-tree", "-r", "-z",
                          "--full-tree", oid.decode("ascii"), environment=tree_env).stdout
            for record in subtree.split(b"\0"):
                if not record:
                    continue
                metadata, separator, child = record.partition(b"\t")
                match = re.fullmatch(rb"([0-7]{6}) (?:blob|commit) ([0-9a-f]+)", metadata)
                if not separator or not child or match is None:
                    raise DiffError("git returned an invalid sparse subtree record")
                child_mode, child_oid = match.groups()
                expanded.append(tag + b" " + child_mode + b" " + child_oid + b" " + stage
                                + b"\t" + path.rstrip(b"/") + b"/" + child + b"\0")
        exported = b"".join(expanded)
    return exported, True


@contextmanager
def _private_index(repo, entries, scratch_dir):
    scratch = _scratch_directory(repo, scratch_dir)
    alternates = _alternates(_objects_directory(repo))
    with tempfile.TemporaryDirectory(prefix="diffscope-index-", dir=scratch) as directory:
        root = Path(directory)
        objects = root / "objects"
        objects.mkdir()
        private = IndexView(root / "index", objects, alternates)
        # Starting nonexistent avoids any link to a shared index. Sparse tree
        # caches, should Git write one, also belong to this object overlay.
        git(repo, "-c", "core.splitIndex=false", "-c", "core.sparseCheckout=false",
            "update-index", "-z", "--index-info", input_data=_index_info(entries), index_file=private)
        for flag, paths in (
            ("--skip-worktree", [entry[0] for entry in entries if entry[4].upper() == b"S"]),
            ("--assume-unchanged", [entry[0] for entry in entries if entry[4].islower()]),
        ):
            if paths:
                git(repo, "-c", "core.splitIndex=false", "-c", "core.sparseCheckout=false",
                    "update-index", flag, "-z", "--stdin",
                    input_data=b"\0".join(paths) + b"\0", index_file=private)
        yield private


@contextmanager
def _read_index_view(repo, hash_size, scratch_dir, bare=False):
    exported, special = _export_index(repo, hash_size, scratch_dir, bare, only_special=True)
    if not special:
        yield None
        return
    with _private_index(repo, _parse_index_entries(exported), scratch_dir) as private:
        yield private


@contextmanager
def _worktree_index(repo, base, scratch_dir):
    """Compare the materialized final tree without changing its real index."""
    exported, special = _export_index(repo, len(base) // 2, scratch_dir)
    entries = _parse_index_entries(exported)
    known = {entry[0] for entry in entries}
    tree = git(repo, "ls-tree", "-r", "-z", "--full-tree", base).stdout
    restored = {}
    for record in tree.split(b"\0"):
        if not record:
            continue
        metadata, separator, path = record.partition(b"\t")
        match = re.fullmatch(rb"([0-7]{6}) (?:blob|commit) ([0-9a-f]+)", metadata)
        if not separator or not path or match is None:
            raise DiffError("git returned an invalid base tree record")
        mode, oid = match.groups()
        if path not in known and _materialized_path(repo, path, mode):
            restored[path] = (path, mode, oid, b"0", b"H")
    if not restored and not special:
        yield None, _index_info(entries)
        return

    # A real file at a former directory path excludes staged descendants; a
    # restored child under a real directory excludes a staged file ancestor.
    prefixes = {path[:pos] for path in restored for pos, byte in enumerate(path) if byte == ord("/")}
    retained = []
    for entry in entries:
        path = entry[0]
        ancestor_restored = any(path[:pos] in restored for pos, byte in enumerate(path) if byte == ord("/"))
        if path not in prefixes and not ancestor_restored:
            retained.append(entry)
    entries = sorted(retained + list(restored.values()), key=lambda entry: (entry[0], entry[3]))
    with _private_index(repo, entries, scratch_dir) as private:
        yield private, _index_info(entries)


def _include_dirty_modules(files, dirty_modules):
    by_path = {entry["path"]: entry for entry in files}
    for path, dirty in dirty_modules.items():
        if not dirty:
            continue
        entry = by_path.get(path)
        if entry is None:
            entry = _entry(path.encode("utf-8", "surrogateescape"), "M")
            files.append(entry)
        if (entry["status"] in {"modified", "renamed", "copied"}
                and entry["added_lines"] == entry["removed_lines"] == 0):
            # A gitlink is a single line. Adding its '-dirty' suffix changes
            # that line even when the commit pointer (or a rename) is unchanged.
            entry["changed"] = [[1, 1]]
            entry["added_lines"] = entry["removed_lines"] = 1


def _scope(repo, bare, base, head, worktree, pathspecs, scratch_dir=None):
    if worktree and bare:
        raise DiffError("--worktree requires a working tree, not a bare repository")
    pathspecs = list(pathspecs)
    base, base_commit = _base_commit(repo, base)
    head_ref = head or "HEAD"
    head_commit = resolve_commit(repo, head_ref, "head")
    merge_base = git(repo, "merge-base", base_commit, head_commit).stdout.strip().decode("ascii")
    if worktree:
        with _worktree_index(repo, merge_base, scratch_dir) as (private, index_data):
            dirty_modules = _check_worktree_filters(repo, pathspecs, index_file=private,
                                                    index_data=index_data if not pathspecs else None,
                                                    scratch_dir=scratch_dir)
            files = changed_files(repo, [merge_base], pathspecs, index_file=private)
            _include_dirty_modules(files, dirty_modules)
            known = {entry["path"] for entry in files}
            for path in untracked(repo, pathspecs, index_file=private):
                if path in known:
                    continue
                count, binary = line_count(repo / path)
                files.append({"path": path, "status": "untracked", "old_path": None, "binary": binary,
                              "changed": [[1, count]] if count else [], "removed_at": [],
                              "added_lines": count, "removed_lines": 0})
    else:
        with _read_index_view(repo, len(head_commit) // 2, scratch_dir, bare) as private:
            files = changed_files(repo, [merge_base, head_commit], pathspecs, index_file=private)
    files.sort(key=lambda entry: entry["path"])
    totals = {"files": len(files), "added_lines": sum(entry["added_lines"] for entry in files),
              "removed_lines": sum(entry["removed_lines"] for entry in files)}
    head_label = "working tree" if worktree else head_ref
    line = (f"Diff {base}...{head_label} (merge base {merge_base[:12]}"
            + ("" if worktree else f", head {head_commit[:12]}") + f"): {totals['files']} files, "
            f"+{totals['added_lines']}/-{totals['removed_lines']} lines")
    if pathspecs:
        line += f", limited to {', '.join(pathspecs)}"
    return {"tool": "diffscope", "version": VERSION, "base": base, "head": head_label,
            "merge_base": merge_base, "head_commit": None if worktree else head_commit,
            "worktree": worktree, "pathspecs": pathspecs, "files": files,
            "totals": totals, "scope": line}


def scope(repo, base=None, head=None, worktree=False, pathspecs=()):
    root, bare = repository_root(repo)
    return _scope(root, bare, base, head, worktree, pathspecs)


def split_location(text):
    # Greedy path matching preserves colons in legal filenames. Historical
    # hyphen ranges still use their starting line; the public form is path:line.
    path, separator, suffix = text.rpartition(":")
    match = re.fullmatch(r"(\d+)(?:-\d+)?", suffix) if separator else None
    return (path, int(match.group(1))) if match else (text, None)


def _integer(value, minimum):
    return type(value) is int and value >= minimum


def validate_diff(diff):
    if not isinstance(diff, dict) or diff.get("tool") != "diffscope":
        raise DiffError("input was not written by diffscope.py scope")
    if diff.get("version", VERSION) != VERSION or type(diff.get("version", VERSION)) is not int:
        raise DiffError("unsupported diffscope version")
    files = diff.get("files")
    if not isinstance(files, list):
        raise DiffError("diff.files must be a list")
    by_path = {}
    for entry in files:
        if not isinstance(entry, dict):
            raise DiffError("each diff.files entry must be an object")
        path = entry.get("path")
        if not isinstance(path, str) or not path or "\0" in path or path in by_path:
            raise DiffError("diff files require unique, nonempty path strings")
        status = entry.get("status")
        if not isinstance(status, str) or status not in set(STATUS.values()) | {"untracked"}:
            raise DiffError(f"invalid status for {path!r}")
        old_path = entry.get("old_path")
        if old_path is not None and (not isinstance(old_path, str) or not old_path or "\0" in old_path):
            raise DiffError(f"invalid old_path for {path!r}")
        if type(entry.get("binary")) is not bool:
            raise DiffError(f"invalid binary flag for {path!r}")
        for key in ("added_lines", "removed_lines"):
            if not _integer(entry.get(key), 0):
                raise DiffError(f"invalid {key} for {path!r}")
        changed, removed = entry.get("changed"), entry.get("removed_at")
        if not isinstance(changed, list) or not isinstance(removed, list):
            raise DiffError(f"invalid changed/removed_at lists for {path!r}")
        for interval in changed:
            if (not isinstance(interval, list) or len(interval) != 2
                    or not _integer(interval[0], 1) or not _integer(interval[1], interval[0])):
                raise DiffError(f"invalid changed range for {path!r}")
        if any(not _integer(point, 0) for point in removed):
            raise DiffError(f"invalid removal point for {path!r}")
        by_path[path] = entry
    return by_path


def _locate(by_path, location, near):
    path, line = (location, None) if location in by_path else split_location(location)
    entry = by_path.get(path)
    if entry is None:
        return "outside"
    if entry["status"] == "deleted":
        return "deleted"
    if line is None:
        return "file"
    for start, end in entry["changed"]:
        if start - near <= line <= end + near:
            return "changed"
    for point in entry["removed_at"]:
        if point - near <= line <= point + near + 1:
            return "changed"
    return "file"


def locate(diff, location, near=0):
    if not _integer(near, 0):
        raise DiffError("--near must be a nonnegative integer")
    return _locate(validate_diff(diff), location, near)


def _protected_roots(repo, bare):
    roots = [repo]
    # A linked worktree's Git metadata can live outside its working-tree root.
    # Ordinary repositories and bare repositories need no extra Git calls.
    marker = repo / ".git"
    if not bare and (not marker.is_dir() or marker.is_symlink()):
        for option in ("--absolute-git-dir", "--git-common-dir"):
            value = git(repo, "rev-parse", "--path-format=absolute", option).stdout.removesuffix(b"\n")
            roots.append(Path(_path_text(value)).resolve())
    return roots


def _output_path(out, roots):
    original = Path(out).absolute()
    if original.name in ("", ".", ".."):
        raise DiffError("output must name a file")
    try:
        info = original.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and stat.S_ISLNK(info.st_mode):
        raise DiffError(f"output must not be a symlink: {os.fspath(original)!r}")
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise DiffError("output must be a regular file")
    try:
        parent = original.parent.resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError):
        raise DiffError("output directory does not exist") from None
    if not parent.is_dir():
        raise DiffError("output directory does not exist")
    out = parent / original.name
    if any(out == root or root in out.parents for root in (Path(r).resolve() for r in roots)):
        raise DiffError("output must be outside the reviewed repository")
    return out


def write_output(out, result, roots):
    out = _output_path(out, roots)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".tmp", dir=out.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        _output_path(out, roots)
        os.replace(temporary, out)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _reject_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def _json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member {key!r}")
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scope", help="write the changed files and line ranges")
    s.add_argument("repo")
    s.add_argument("--base", help="base branch or commit (default: origin/HEAD, main, master)")
    group = s.add_mutually_exclusive_group()
    group.add_argument("--head", help="head commit (default: HEAD)")
    group.add_argument("--worktree", action="store_true", help="diff against the working tree, untracked files included")
    s.add_argument("--path", action="append", default=[], help="git pathspec to limit the diff (repeatable)")
    s.add_argument("--out", required=True, help="where to write the JSON (outside the reviewed repository)")
    l = sub.add_parser("locate", help="place locations against a written diff")
    l.add_argument("diff")
    l.add_argument("locations", nargs="+", metavar="path[:line]")
    l.add_argument("--near", type=int, default=0, help="lines of slack around a changed range")
    l.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    try:
        if args.command == "scope":
            root, bare = repository_root(args.repo)
            roots = _protected_roots(root, bare)
            out = _output_path(args.out, roots)
            result = _scope(root, bare, args.base, args.head, args.worktree, args.path,
                            scratch_dir=out.parent)
            write_output(out, result, roots)
            print(result["scope"])
            if not result["files"]:
                print("no changes: nothing to review in diff mode")
            for entry in result["files"]:
                path = json.dumps(entry["path"], ensure_ascii=True)[1:-1]
                print(f"  {entry['status']:<10} {path}  +{entry['added_lines']}/-{entry['removed_lines']}")
        else:
            if args.near < 0:
                raise DiffError("--near must be a nonnegative integer")
            diff = json.loads(Path(args.diff).read_text(encoding="utf-8"),
                              parse_constant=_reject_constant, object_pairs_hook=_json_object)
            by_path = validate_diff(diff)
            verdicts = {location: _locate(by_path, location, args.near) for location in args.locations}
            if args.json:
                print(json.dumps(verdicts, ensure_ascii=True, indent=2))
            else:
                for location, verdict in verdicts.items():
                    print(f"{verdict}\t{location}")
    except (DiffError, OSError, ValueError, RecursionError) as exc:
        print(f"diffscope: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
