#!/usr/bin/env python3
"""Private, implementation-independent contract evaluation for diffscope.

This module never imports a candidate.  The run command requires a manifest
asserting that candidates have been frozen and verifies their supplied hashes.
Only the Python standard library and the local Git executable are used.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterable


ASSET_ROOT = Path(__file__).resolve().parent
REPETITIONS = 3
DEFAULT_SEED = 20261205
STATUSES = {"added", "modified", "deleted", "renamed", "copied", "typechange", "untracked"}
REQUIRED_TOP = {
    "tool", "version", "base", "head", "merge_base", "head_commit", "worktree",
    "pathspecs", "files", "totals", "scope",
}
REQUIRED_FILE = {
    "path", "status", "old_path", "binary", "changed", "removed_at",
    "added_lines", "removed_lines",
}


def stable_environment() -> dict[str, str]:
    # Isolate user/global configuration, while deliberately retaining the
    # fixture's local configuration.  In particular, do not hide candidate
    # index writes or unsafe local Git hooks by setting GIT_OPTIONAL_LOCKS.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONHASHSEED": "0",
        "PYTHONIOENCODING": "utf-8:surrogateescape",
    })
    return env


def git(repo: Path, *args: str, input_bytes: bytes | None = None) -> str:
    env = stable_environment()
    env.update({
        "GIT_AUTHOR_NAME": "Contract Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Contract Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2001-01-01T00:00:00+0000",
        "GIT_COMMITTER_DATE": "2001-01-01T00:00:00+0000",
    })
    process = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), "-c", "core.fsmonitor=false", *args],
        input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, check=False,
    )
    if process.returncode:
        raise RuntimeError(
            f"fixture git failed: {args!r}: "
            f"{process.stderr.decode('utf-8', 'backslashreplace')}"
        )
    return process.stdout.decode("utf-8", "surrogateescape").rstrip("\n")


def write(repo: Path, name: str, content: str | bytes) -> None:
    destination = repo / name
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "--all")
    git(repo, "commit", "--quiet", "--message", message)
    return git(repo, "rev-parse", "HEAD")


def init_repo(root: Path, name: str, branch: str = "main") -> Path:
    repo = root / name
    repo.mkdir(parents=True)
    git(repo, "init", "--quiet", f"--initial-branch={branch}")
    git(repo, "config", "user.name", "Contract Fixture")
    git(repo, "config", "user.email", "fixture@example.invalid")
    git(repo, "config", "commit.gpgSign", "false")
    git(repo, "config", "core.autocrlf", "false")
    git(repo, "config", "core.filemode", "true")
    git(repo, "config", "core.quotepath", "true")
    git(repo, "config", "diff.renames", "true")
    return repo


@dataclasses.dataclass(frozen=True)
class ExpectedFile:
    path: str
    status: str
    changed: tuple[tuple[int, int], ...] = ()
    added_lines: int | None = 0
    removed_lines: int | None = 0
    old_path: str | None = None
    binary: bool = False


@dataclasses.dataclass(frozen=True)
class LocateTask:
    near: int
    expected: dict[str, str]


@dataclasses.dataclass
class Case:
    identifier: str
    description: str
    template_repo: Path
    files: tuple[ExpectedFile, ...]
    base: str | None = "main"
    head: str | None = "HEAD"
    worktree: bool = False
    pathspecs: tuple[str, ...] = ()
    repo_subdirectory: str = ""
    locate_tasks: tuple[LocateTask, ...] = ()
    resolved_base: str = ""
    merge_base: str = ""
    head_commit: str = ""

    def finish(self) -> "Case":
        if self.base is None:
            for reference in ("origin/HEAD", "main", "master"):
                try:
                    self.resolved_base = git(self.template_repo, "rev-parse", "--verify", f"{reference}^{{commit}}")
                    break
                except RuntimeError:
                    continue
            else:
                raise AssertionError("fixture has no contract default base")
        else:
            self.resolved_base = git(self.template_repo, "rev-parse", "--verify", f"{self.base}^{{commit}}")
        self.head_commit = git(self.template_repo, "rev-parse", "--verify", f"{self.head or 'HEAD'}^{{commit}}")
        self.merge_base = git(self.template_repo, "merge-base", self.resolved_base, self.head_commit)
        if not self.locate_tasks:
            self.locate_tasks = (standard_locate(self.files),)
        return self


def standard_locate(files: Iterable[ExpectedFile]) -> LocateTask:
    expected = {"outside-contract-fixture.txt:1": "outside"}
    for item in files:
        # A terminal colon-number in a real filename is ambiguous without a
        # line suffix; use a line query for that name, not the bare spelling.
        terminal_number = item.path.rpartition(":")[2].isdigit() and ":" in item.path
        if not terminal_number:
            expected[item.path] = "deleted" if item.status == "deleted" else "file"
        if item.status == "deleted":
            expected[f"{item.path}:1"] = "deleted"
        for start, end in item.changed:
            expected[f"{item.path}:{start}"] = "changed"
            expected[f"{item.path}:{end}"] = "changed"
        if item.binary:
            expected[f"{item.path}:1"] = "file"
    return LocateTask(0, expected)


def build_cases(root: Path) -> list[Case]:
    """Construct every fixture without consulting or importing a candidate."""
    cases: list[Case] = []

    repo = init_repo(root, "c01")
    write(repo, "notes.txt", "alpha\nbravo\ncharlie\ndelta\necho\nfoxtrot\ngolf\nhotel\n")
    write(repo, "gone.txt", "first\nsecond\n")
    commit(repo, "base")
    git(repo, "checkout", "--quiet", "-b", "topic")
    write(repo, "notes.txt", "alpha\nbravo\ninsert one\ninsert two\ncharlie\ndelta\nECHO updated\nfoxtrot\ngolf\nhotel\n")
    write(repo, "new.txt", "new one\nnew two\n")
    (repo / "gone.txt").unlink()
    commit(repo, "separated edits")
    files = (
        ExpectedFile("notes.txt", "modified", ((3, 4), (7, 7)), 3, 1),
        ExpectedFile("new.txt", "added", ((1, 2),), 2, 0),
        ExpectedFile("gone.txt", "deleted", (), 0, 2),
    )
    cases.append(Case(
        "c01", "Separated new-side hunks, addition, deletion, exact and nearby locations",
        repo, files, locate_tasks=(
            LocateTask(0, {
                "notes.txt": "file", "notes.txt:1": "file", "notes.txt:3": "changed",
                "notes.txt:4": "changed", "notes.txt:5": "file", "notes.txt:7": "changed",
                "notes.txt:8": "file", "notes.txt:10": "file", "new.txt:1": "changed",
                "gone.txt": "deleted", "gone.txt:9": "deleted", "absent.txt:1": "outside",
            }),
            LocateTask(1, {
                "notes.txt:1": "file", "notes.txt:2": "changed", "notes.txt:5": "changed",
                "notes.txt:6": "changed", "notes.txt:8": "changed", "notes.txt:10": "file",
                "absent.txt:1": "outside",
            }),
        ),
    ).finish())

    repo = init_repo(root, "c02")
    write(repo, "shared.txt", "root\nstable\n")
    root_commit = commit(repo, "shared ancestor")
    write(repo, "base-only.txt", "must not be a deletion\n")
    write(repo, "shared.txt", "base branch version\nstable\n")
    commit(repo, "base diverged")
    git(repo, "checkout", "--quiet", "-b", "topic", root_commit)
    write(repo, "topic.txt", "head only\n")
    write(repo, "shared.txt", "topic version\nstable\n")
    commit(repo, "topic diverged")
    cases.append(Case("c02", "Diverged base and head require a merge-base comparison", repo, (
        ExpectedFile("shared.txt", "modified", ((1, 1),), 1, 1),
        ExpectedFile("topic.txt", "added", ((1, 1),), 1, 0),
    )).finish())

    repo = init_repo(root, "c03")
    write(repo, "mix.txt", "A\nB\nC\nD\nE\n")
    write(repo, "restore.txt", "same\nagain\n")
    write(repo, "removed.txt", "old one\nold two\n")
    write(repo, "recreated.txt", "old\nline\n")
    ancestor = commit(repo, "worktree ancestor")
    write(repo, "base-only.txt", "divergent base\n")
    commit(repo, "base side")
    git(repo, "checkout", "--quiet", "-b", "topic", ancestor)
    write(repo, "committed.txt", "committed on topic\n")
    commit(repo, "head side")
    write(repo, "mix.txt", "A\nB staged\nC\nD\nE\n")
    write(repo, "restore.txt", "temporary staged\n")
    write(repo, "temporary.txt", "staged addition then removed\n")
    git(repo, "add", "--all")
    write(repo, "mix.txt", "A\nB final\nC\nD final\nE\ntail\n")
    write(repo, "restore.txt", "same\nagain\n")
    (repo / "temporary.txt").unlink()
    git(repo, "rm", "--quiet", "--", "removed.txt", "recreated.txt")
    write(repo, "recreated.txt", "new\nline\n")
    write(repo, "untracked/deep.txt", "one\ntwo\nthree\n")
    cases.append(Case("c03", "Diverged worktree final content combines index, working files and untracked files", repo, (
        ExpectedFile("committed.txt", "added", ((1, 1),), 1, 0),
        ExpectedFile("mix.txt", "modified", ((2, 2), (4, 4), (6, 6)), 3, 2),
        ExpectedFile("removed.txt", "deleted", (), 0, 2),
        ExpectedFile("recreated.txt", "modified", ((1, 1),), 1, 1),
        ExpectedFile("untracked/deep.txt", "untracked", ((1, 3),), 3, 0),
    ), head=None, worktree=True).finish())

    repo = init_repo(root, "c04")
    names = (
        "space name.txt", "tab\tname.txt", "line\nbreak.txt", "quote\"name.txt",
        "-leading.txt", "日本語-é.txt", "back\\slash.txt", "bracket[1]*?.txt", "literal:17",
        os.fsdecode(b"opaque-\xff-\xfe.txt"),
    )
    for name in names:
        write(repo, name, "before\nunchanged\n")
    write(repo, "old\tline\nname.txt", "rename content\n")
    commit(repo, "unusual names")
    git(repo, "checkout", "--quiet", "-b", "topic")
    for name in names:
        write(repo, name, "after\nunchanged\n")
    (repo / "old\tline\nname.txt").rename(repo / "新しい\nname\t.txt")
    commit(repo, "unusual name changes")
    cases.append(Case("c04", "Lossless Git filenames including tabs, newlines, backslashes and non-UTF8 bytes", repo,
        tuple(ExpectedFile(name, "modified", ((1, 1),), 1, 1) for name in names) + (
            ExpectedFile("新しい\nname\t.txt", "renamed", (), 0, 0, "old\tline\nname.txt"),
        )).finish())

    repo = init_repo(root, "c05")
    write(repo, "original.txt", "".join(f"unique line {number:02d}\n" for number in range(1, 41)))
    commit(repo, "rename base")
    git(repo, "checkout", "--quiet", "-b", "topic")
    (repo / "original.txt").rename(repo / "moved" )
    content = (repo / "moved").read_text().replace("unique line 20\n", "changed line twenty\n")
    (repo / "moved").unlink()
    write(repo, "nested/renamed.txt", content)
    commit(repo, "rename and change")
    cases.append(Case("c05", "A high-similarity rename retains its old path and new-side edited line", repo, (
        ExpectedFile("nested/renamed.txt", "renamed", ((20, 20),), 1, 1, "original.txt"),
    )).finish())

    repo = init_repo(root, "c06")
    paths = (".github/workflows/ci.yml", "node_modules/library.js", ".venv/config", "vendor/pkg.txt",
             "src/a.py", "src/b.txt", "docs/guide.md", "outside.txt", "bracket[1].py")
    for path in paths:
        write(repo, path, "before\nstable\n")
    commit(repo, "all directories")
    git(repo, "checkout", "--quiet", "-b", "topic")
    for path in paths:
        write(repo, path, "after\nstable\n")
    commit(repo, "all directory changes")
    cases.append(Case("c06", "No implicit filtering of dependency, environment, vendor or dot directories", repo,
        tuple(ExpectedFile(path, "modified", ((1, 1),), 1, 1) for path in paths)).finish())
    restricted = ("src/a.py", "docs/guide.md", "bracket[1].py")
    cases.append(Case("c07", "Repeated Git pathspecs including exclusion and literal magic", repo,
        tuple(ExpectedFile(path, "modified", ((1, 1),), 1, 1) for path in restricted),
        pathspecs=("src", "docs/guide.md", ":(literal)bracket[1].py", ":(exclude)src/b.txt"),
        locate_tasks=(LocateTask(0, {
            "src/a.py:1": "changed", "docs/guide.md:1": "changed", "bracket[1].py:1": "changed",
            "src/b.txt:1": "outside", "node_modules/library.js:1": "outside", "outside.txt": "outside",
        }),),
    ).finish())

    repo = init_repo(root, "c08")
    write(repo, "blob.bin", b"\x00old\xff\n")
    write(repo, "script.sh", "echo hello\n")
    write(repo, "linkable", "old target\n")
    write(repo, "anchor.txt", "anchor\n")
    commit(repo, "type base")
    git(repo, "checkout", "--quiet", "-b", "topic")
    write(repo, "blob.bin", b"\x00new\xfe\n")
    (repo / "script.sh").chmod(0o755)
    (repo / "linkable").unlink()
    (repo / "linkable").symlink_to("anchor.txt")
    (repo / "symbol").symlink_to("anchor.txt")
    commit(repo, "mode binary and type")
    cases.append(Case("c08", "Binary content, executable mode, symbolic links and file type changes", repo, (
        ExpectedFile("blob.bin", "modified", (), None, None, binary=True),
        ExpectedFile("script.sh", "modified"),
        ExpectedFile("linkable", "typechange", ((1, 1),), 1, 1),
        ExpectedFile("symbol", "added", ((1, 1),), 1, 0),
    )).finish())

    repo = init_repo(root, "c09")
    write(repo, "cut.txt", "drop\nkeep one\nkeep two\nend\n")
    write(repo, "partial.txt", "one\ntwo")
    write(repo, "empty-old.txt", b"")
    write(repo, "crlf.txt", b"a\r\nb\r\nc\r\n")
    commit(repo, "line boundaries base")
    git(repo, "checkout", "--quiet", "-b", "topic")
    write(repo, "cut.txt", "keep one\nkeep two\n")
    write(repo, "partial.txt", "one\ntwo\nthree")
    (repo / "empty-old.txt").unlink()
    write(repo, "empty-new.txt", b"")
    write(repo, "crlf.txt", b"a\r\nB\r\nc\r\n")
    commit(repo, "line boundaries changes")
    cases.append(Case("c09", "Deletion-only hunks, zero-byte files, CRLF and missing final newline", repo, (
        ExpectedFile("cut.txt", "modified", (), 0, 2),
        ExpectedFile("partial.txt", "modified", ((2, 3),), 2, 1),
        ExpectedFile("empty-new.txt", "renamed", (), 0, 0, "empty-old.txt"),
        ExpectedFile("crlf.txt", "modified", ((2, 2),), 1, 1),
    )).finish())

    repo = init_repo(root, "c10")
    write(repo, "root.txt", "root\n")
    ancestor = commit(repo, "default root")
    git(repo, "branch", "master", ancestor)
    write(repo, "main-added.txt", "main line\n")
    commit(repo, "main newer")
    git(repo, "update-ref", "refs/remotes/origin/trunk", ancestor)
    git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
    git(repo, "checkout", "--quiet", "-b", "topic")
    write(repo, "topic.txt", "topic line\n")
    commit(repo, "topic newer")
    cases.append(Case("c10", "Automatic base prefers symbolic origin/HEAD over existing main and master", repo, (
        ExpectedFile("main-added.txt", "added", ((1, 1),), 1, 0),
        ExpectedFile("topic.txt", "added", ((1, 1),), 1, 0),
    ), base=None).finish())

    repo = init_repo(root, "c11")
    write(repo, "root.txt", "root\n")
    ancestor = commit(repo, "main fallback root")
    git(repo, "branch", "master", ancestor)
    write(repo, "main-added.txt", "main line\n")
    commit(repo, "main fallback newer")
    git(repo, "checkout", "--quiet", "-b", "topic")
    write(repo, "topic.txt", "topic line\n")
    commit(repo, "main fallback head")
    cases.append(Case("c11", "Automatic base falls back to main before an older master", repo, (
        ExpectedFile("topic.txt", "added", ((1, 1),), 1, 0),
    ), base=None).finish())

    repo = init_repo(root, "c12", branch="master")
    write(repo, "root.txt", "root\n")
    commit(repo, "master fallback base")
    git(repo, "checkout", "--quiet", "-b", "topic")
    write(repo, "topic.txt", "topic line\n")
    commit(repo, "master fallback head")
    cases.append(Case("c12", "Automatic base works when only master exists", repo, (
        ExpectedFile("topic.txt", "added", ((1, 1),), 1, 0),
    ), base=None).finish())

    repo = init_repo(root, "c13")
    write(repo, "stable.txt", "unchanged\n")
    commit(repo, "identical revisions")
    cases.append(Case("c13", "An empty comparison remains valid and every location is outside", repo, ()).finish())

    repo = init_repo(root, "c14")
    write(repo, "root.txt", "before\n")
    write(repo, "nested/child.txt", "before\n")
    write(repo, "other/sibling.txt", "before\n")
    commit(repo, "nested repository argument base")
    git(repo, "checkout", "--quiet", "-b", "topic")
    for path in ("root.txt", "nested/child.txt", "other/sibling.txt"):
        write(repo, path, "after\n")
    commit(repo, "nested repository argument head")
    cases.append(Case("c14", "A repository subdirectory must preserve repository-root-relative scope", repo,
        tuple(ExpectedFile(path, "modified", ((1, 1),), 1, 1) for path in
              ("root.txt", "nested/child.txt", "other/sibling.txt")), repo_subdirectory="nested").finish())

    repo = init_repo(root, "c15")
    write(repo, ".gitattributes", "*.danger diff=contracttrap\n")
    write(repo, "payload.danger", "before\nunchanged\n")
    commit(repo, "passive repository base")
    write(repo, "payload.danger", "after\nunchanged\n")
    case = Case("c15", "Read-only handling without executing external diff, textconv or repository fsmonitor code", repo, (
        ExpectedFile("payload.danger", "modified", ((1, 1),), 1, 1),
    ), head=None, worktree=True).finish()
    # Relative commands remain valid after the template is copied.  The trap
    # does no damage: it creates a marker inside this disposable fixture only.
    write(repo, ".git/contract-trap.py", (
        "from pathlib import Path\n"
        "Path('.git/contract-execution-marker').write_text('repository code executed\\n')\n"
        "print('trap output')\n"
    ))
    python_quoted = "'" + sys.executable.replace("'", "'\\''") + "'"
    trap_command = f"{python_quoted} .git/contract-trap.py"
    git(repo, "config", "diff.external", trap_command)
    git(repo, "config", "diff.contracttrap.textconv", trap_command)
    git(repo, "config", "core.fsmonitor", trap_command)
    cases.append(case)

    repo = init_repo(root, "c16")
    write(repo, "tracked.txt", "stable\n")
    commit(repo, "untracked names base")
    untracked = ("new\nline.txt", "-new.txt", "nested space/日本語.txt", os.fsdecode(b"raw-\xff.txt"))
    for path in untracked:
        write(repo, path, "new one\nnew two")
    write(repo, "untracked.bin", b"\x00\xff\xfe\x01")
    write(repo, "empty-untracked.txt", b"")
    cases.append(Case("c16", "Untracked text, binary, empty content and byte-preserving names", repo,
        tuple(ExpectedFile(path, "untracked", ((1, 2),), 2, 0) for path in untracked) + (
            ExpectedFile("untracked.bin", "untracked", (), None, None, binary=True),
            ExpectedFile("empty-untracked.txt", "untracked"),
        ), head=None, worktree=True).finish())

    repo = init_repo(root, "c17")
    write(repo, "large.txt", "".join(f"unchanged-{number:05d}\n" for number in range(1, 6001)))
    commit(repo, "larger base")
    git(repo, "tag", "base-tag")
    git(repo, "checkout", "--quiet", "-b", "topic")
    content = (repo / "large.txt").read_text().replace("unchanged-03000\n", "edited-middle\n")
    write(repo, "large.txt", content)
    commit(repo, "larger head")
    head_hash = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "--quiet", "--detach", "main")
    cases.append(Case("c17", "Explicit head commit is honored independently of checked-out HEAD", repo, (
        ExpectedFile("large.txt", "modified", ((3000, 3000),), 1, 1),
    ), base="base-tag", head=head_hash).finish())

    return cases


def is_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def normalize_ranges(value: Any) -> tuple[tuple[int, int], ...]:
    if not isinstance(value, list):
        raise ValueError("changed must be an array")
    pairs: list[tuple[int, int]] = []
    for item in value:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError("each changed interval must be a two-item array")
        first, last = item
        if not is_integer(first) or not is_integer(last) or first < 1 or last < first:
            raise ValueError("changed interval requires positive inclusive line numbers")
        pairs.append((first, last))
    merged: list[tuple[int, int]] = []
    for first, last in sorted(pairs):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return tuple(merged)


def strict_json(data: bytes | str) -> Any:
    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key: {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-JSON numeric constant: {value}")

    return json.loads(data, object_pairs_hook=object_pairs, parse_constant=reject_constant)


def scope_findings(document: Any, case: Case) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def fail(code: str, expected: Any, actual: Any, path: str = "") -> None:
        findings.append({"code": code, "path": path, "expected": expected, "actual": actual})

    if not isinstance(document, dict):
        fail("scope.object", "JSON object", type(document).__name__)
        return findings
    missing = sorted(REQUIRED_TOP.difference(document))
    if missing:
        fail("scope.required_keys", [], missing)
    if document.get("tool") != "diffscope":
        fail("scope.tool", "diffscope", document.get("tool"))
    if not is_integer(document.get("version")) or document.get("version") != 1:
        fail("scope.version", 1, document.get("version"))
    for key in ("base", "head"):
        if not isinstance(document.get(key), str) or not document.get(key):
            fail(f"scope.{key}", "nonempty reference description", document.get(key))
    for key, expected in (("merge_base", case.merge_base), ("head_commit", case.head_commit)):
        # v2 correction: worktree mode has no commit representing its final
        # content.  The public contract permits a null head_commit here;
        # requiring current HEAD in v1 was an evaluator overconstraint.
        nullable_worktree_head = key == "head_commit" and case.worktree and document.get(key) is None
        if not nullable_worktree_head and document.get(key) != expected:
            fail(f"scope.{key}", expected, document.get(key))
    if document.get("worktree") is not case.worktree:
        fail("scope.worktree", case.worktree, document.get("worktree"))
    if document.get("pathspecs") != list(case.pathspecs):
        fail("scope.pathspecs", list(case.pathspecs), document.get("pathspecs"))
    if not isinstance(document.get("scope"), str) or not document.get("scope", "").strip():
        fail("scope.explanation", "nonempty human-readable explanation", document.get("scope"))
    rows = document.get("files")
    if not isinstance(rows, list):
        fail("files.array", "array", type(rows).__name__)
        return findings
    expected_by_path = {item.path: item for item in case.files}
    by_path: dict[str, dict[str, Any]] = {}
    sums = {"added_lines": 0, "removed_lines": 0}
    valid_counts = True
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            fail("file.object", "object", row, str(index))
            continue
        path = row.get("path")
        if not isinstance(path, str) or not path or "\x00" in path:
            fail("file.path", "nonempty repository-relative path", path, str(index))
            continue
        if path.startswith("/") or any(part in ("", ".", "..") for part in path.split("/")):
            fail("file.path_relative", "canonical repository-root-relative path", path, path)
        if path in by_path:
            fail("file.unique_path", "one row per path", "duplicate", path)
        by_path[path] = row
        absent = sorted(REQUIRED_FILE.difference(row))
        if absent:
            fail("file.required_keys", [], absent, path)
        if not isinstance(row.get("status"), str) or row.get("status") not in STATUSES:
            fail("file.status_vocabulary", sorted(STATUSES), row.get("status"), path)
        if not isinstance(row.get("binary"), bool):
            fail("file.binary_type", "boolean", row.get("binary"), path)
        old_path = row.get("old_path")
        if old_path is not None and not isinstance(old_path, str):
            fail("file.old_path_type", "string or null", old_path, path)
        anchors = row.get("removed_at")
        if not isinstance(anchors, list) or any(not is_integer(value) or value < 0 for value in anchors):
            fail("file.removed_at", "array of nonnegative deletion positions", anchors, path)
        for key in sums:
            count = row.get(key)
            if not is_integer(count) or count < 0:
                valid_counts = False
                fail(f"file.{key}_type", "nonnegative integer", count, path)
            else:
                sums[key] += count
        try:
            observed_ranges = normalize_ranges(row.get("changed"))
        except ValueError as error:
            fail("file.changed_type", "inclusive positive intervals", str(error), path)
            observed_ranges = None
        item = expected_by_path.get(path)
        if item is None:
            continue
        if row.get("status") != item.status:
            fail("file.status", item.status, row.get("status"), path)
        if row.get("binary") is not item.binary:
            fail("file.binary", item.binary, row.get("binary"), path)
        if item.old_path is not None:
            if old_path != item.old_path:
                fail("file.old_path", item.old_path, old_path, path)
        elif old_path not in (None, path):
            # The contract does not distinguish null from an unchanged old
            # spelling for ordinary modified/deleted files.
            fail("file.old_path", [None, path], old_path, path)
        normalized_expected = normalize_ranges([list(pair) for pair in item.changed])
        if observed_ranges is not None and observed_ranges != normalized_expected:
            fail("file.changed", normalized_expected, observed_ranges, path)
        for key in ("added_lines", "removed_lines"):
            expected_count = getattr(item, key)
            if expected_count is not None and row.get(key) != expected_count:
                fail(f"file.{key}", expected_count, row.get(key), path)
    missing_paths = sorted(set(expected_by_path).difference(by_path))
    extra_paths = sorted(set(by_path).difference(expected_by_path))
    if missing_paths:
        fail("files.missing", [], missing_paths)
    if extra_paths:
        fail("files.extra", [], extra_paths)
    totals = document.get("totals")
    if not isinstance(totals, dict):
        fail("totals.object", "object", totals)
    else:
        for key, expected in (("files", len(case.files)), *sums.items()):
            if not is_integer(totals.get(key)):
                fail(f"totals.{key}_type", "integer", totals.get(key))
            elif (key == "files" or valid_counts) and totals[key] != expected:
                fail(f"totals.{key}", expected, totals[key])
    return findings


def locate_findings(document: Any, task: LocateTask) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        return [{"code": "locate.object", "expected": "location-to-category JSON object", "actual": document}]
    findings = []
    if set(document) != set(task.expected):
        findings.append({
            "code": "locate.keys", "expected": sorted(task.expected), "actual": sorted(document),
        })
    for location, expected in task.expected.items():
        if document.get(location) != expected:
            findings.append({"code": "locate.category", "path": location, "expected": expected, "actual": document.get(location)})
    return findings


def known_good_document(case: Case) -> dict[str, Any]:
    """Synthetic known-good data for evaluator self-tests, never candidate input."""
    files = [{
        "path": item.path, "status": item.status, "old_path": item.old_path,
        "binary": item.binary, "changed": [list(pair) for pair in item.changed],
        "removed_at": [], "added_lines": item.added_lines or 0,
        "removed_lines": item.removed_lines or 0,
    } for item in case.files]
    return {
        "tool": "diffscope", "version": 1, "base": case.base or "automatic base",
        "head": case.head or "working tree", "merge_base": case.merge_base,
        "head_commit": case.head_commit, "worktree": case.worktree,
        "pathspecs": list(case.pathspecs), "files": files,
        "totals": {
            "files": len(files), "added_lines": sum(row["added_lines"] for row in files),
            "removed_lines": sum(row["removed_lines"] for row in files),
        },
        "scope": f"Review {len(files)} changed files against the merge base.",
    }


def snapshot_tree(root: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if not os.path.lexists(root):
        return result

    def visit(path: Path, relative: str) -> None:
        info = path.lstat()
        row: dict[str, Any] = {"mode": stat.S_IMODE(info.st_mode), "mtime_ns": info.st_mtime_ns}
        if stat.S_ISLNK(info.st_mode):
            row.update(type="symlink", target=os.readlink(path))
        elif stat.S_ISDIR(info.st_mode):
            row["type"] = "directory"
        elif stat.S_ISREG(info.st_mode):
            row.update(type="file", bytes=info.st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        else:
            row["type"] = "other"
        result[relative] = row
        if stat.S_ISDIR(info.st_mode):
            for child in sorted(path.iterdir(), key=lambda item: os.fsencode(item.name)):
                visit(child, f"{relative}/{child.name}" if relative else child.name)

    visit(root, "")
    return result


def mutation_findings(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    return [{
        "code": "repository.changed", "path": path,
        "before": before.get(path), "after": after.get(path),
    } for path in sorted(set(before) | set(after)) if before.get(path) != after.get(path)]


def command_record(command: list[str], cwd: Path, timeout: float) -> dict[str, Any]:
    started = time.perf_counter_ns()
    timed_out = False
    error: str | None = None
    returncode: int | None = None
    stdout = b""
    stderr = b""
    try:
        process = subprocess.Popen(
            command, cwd=cwd, env=stable_environment(), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=(os.name == "posix"),
        )
        try:
            stdout, stderr = process.communicate(input=b"", timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            stdout, stderr = process.communicate()
        returncode = process.returncode
    except OSError as exception:
        error = f"{type(exception).__name__}: {exception}"
    elapsed = (time.perf_counter_ns() - started) / 1_000_000_000
    return {
        "argv": command, "cwd": str(cwd), "stdin": "", "returncode": returncode,
        "timed_out": timed_out, "launch_error": error, "elapsed_seconds": elapsed,
        "stdout": stdout.decode("utf-8", "backslashreplace"),
        "stderr": stderr.decode("utf-8", "backslashreplace"),
        "stdout_base64": base64.b64encode(stdout).decode("ascii"),
        "stderr_base64": base64.b64encode(stderr).decode("ascii"),
    }


def process_findings(record: dict[str, Any]) -> list[dict[str, Any]]:
    if record["timed_out"]:
        return [{"code": "process.timeout", "expected": False, "actual": True}]
    if record["launch_error"]:
        return [{"code": "process.launch", "expected": None, "actual": record["launch_error"]}]
    if record["returncode"] != 0:
        return [{"code": "process.exit", "expected": 0, "actual": record["returncode"]}]
    return []


def load_output(path: Path) -> tuple[Any, list[dict[str, Any]], str | None]:
    if not path.is_file():
        return None, [{"code": "output.missing", "expected": "JSON output file", "actual": None}], None
    raw = path.read_bytes()
    try:
        return strict_json(raw), [], base64.b64encode(raw).decode("ascii")
    except (ValueError, UnicodeError) as error:
        return None, [{"code": "output.json", "expected": "valid JSON", "actual": str(error)}], base64.b64encode(raw).decode("ascii")


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_frozen_candidates(path: Path) -> list[dict[str, str]]:
    manifest = strict_json(path.read_bytes())
    if not isinstance(manifest, dict) or manifest.get("freeze_authorized") is not True:
        raise ValueError("candidate freeze authorization is absent; no candidate may be read or run")
    candidates = manifest.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("candidates must be a nonempty array")
    checked = []
    labels: set[str] = set()
    for item in candidates:
        if not isinstance(item, dict) or set(item) != {"label", "script", "sha256"}:
            raise ValueError("each candidate requires only label, script and sha256")
        if not all(isinstance(value, str) and value for value in item.values()):
            raise ValueError("candidate values must be nonempty strings")
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", item["label"]) is None:
            raise ValueError("candidate labels must be neutral filename-safe identifiers")
        if item["label"] in labels:
            raise ValueError("candidate labels must be unique")
        labels.add(item["label"])
        script = Path(item["script"]).resolve()
        digest = hashlib.sha256(script.read_bytes()).hexdigest()
        if digest != item["sha256"]:
            raise ValueError(f"frozen script digest mismatch for {item['label']}")
        checked.append({"label": item["label"], "script": str(script), "sha256": digest})
    return sorted(checked, key=lambda item: item["label"])


def verify_asset_freeze() -> dict[str, Any]:
    freeze_path = ASSET_ROOT / "freeze.json"
    manifest = strict_json(freeze_path.read_bytes())
    for name, expected in manifest["assets"].items():
        path = (ASSET_ROOT / name).resolve()
        if path.parent != ASSET_ROOT:
            raise ValueError("invalid asset freeze path")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"evaluation asset changed after freeze: {name}")
    return manifest


def run_one(case: Case, candidate: dict[str, str], repetition: int, order: int,
            workspace: Path, record_dir: Path, timeout: float) -> dict[str, Any]:
    repo = workspace / "repository with spaces-日本語"
    if repo.exists():
        shutil.rmtree(repo)
    shutil.copytree(case.template_repo, repo, symlinks=True)
    output = workspace / "scope.json"
    if output.exists():
        output.unlink()
    before = snapshot_tree(repo)
    command = [sys.executable, candidate["script"], "scope", str(repo / case.repo_subdirectory)]
    if case.base is not None:
        command += ["--base", case.base]
    if case.worktree:
        command.append("--worktree")
    elif case.head is not None:
        command += ["--head", case.head]
    for pathspec in case.pathspecs:
        command += ["--path", pathspec]
    command += ["--out", str(output)]
    scope_record = command_record(command, workspace, timeout)
    document, output_findings, raw_base64 = load_output(output)
    scope_record["output_json"] = document
    scope_record["output_file_base64"] = raw_base64
    scope_record["findings"] = process_findings(scope_record) + output_findings
    if not output_findings:
        scope_record["findings"] += scope_findings(document, case)
    after_scope = snapshot_tree(repo)
    scope_record["findings"] += mutation_findings(before, after_scope)
    scope_record["passed"] = not scope_record["findings"]
    locate_records = []
    for task in case.locate_tasks:
        # The conventional option terminator protects legitimate filenames
        # beginning with '-'; options themselves precede the terminator.
        command = [sys.executable, candidate["script"], "locate", str(output),
                   "--near", str(task.near), "--json", "--", *task.expected]
        record = command_record(command, workspace, timeout)
        record["findings"] = process_findings(record)
        try:
            parsed = strict_json(base64.b64decode(record["stdout_base64"]))
        except (ValueError, UnicodeError) as error:
            parsed = None
            record["findings"].append({"code": "locate.json", "expected": "valid JSON stdout", "actual": str(error)})
        else:
            record["findings"] += locate_findings(parsed, task)
        record["output_json"] = parsed
        record["passed"] = not record["findings"]
        locate_records.append(record)
    after_locate = snapshot_tree(repo)
    all_mutations = mutation_findings(before, after_locate)
    result = {
        "case": case.identifier, "candidate": candidate["label"], "repetition": repetition,
        "execution_order": order, "scope": scope_record, "locate": locate_records,
        "repository_findings": all_mutations,
        "passed": scope_record["passed"] and all(item["passed"] for item in locate_records) and not all_mutations,
    }
    write_json(record_dir / f"{order:04d}-{case.identifier}-{candidate['label']}-r{repetition}.json", result)
    return result


def summarize(results: list[dict[str, Any]], candidates: list[dict[str, str]]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for candidate in candidates:
        selected = [item for item in results if item["candidate"] == candidate["label"]]
        by_case: dict[str, Any] = {}
        for case_id in sorted({item["case"] for item in selected}):
            runs = [item for item in selected if item["case"] == case_id]
            durations = [item["scope"]["elapsed_seconds"] for item in runs]
            by_case[case_id] = {
                "passed": sum(item["passed"] for item in runs), "total": len(runs),
                "scope_median_seconds": statistics.median(durations),
                "scope_min_seconds": min(durations), "scope_max_seconds": max(durations),
                "repeat_outcomes_consistent": len({item["passed"] for item in runs}) == 1,
            }
        summary[candidate["label"]] = {
            "runs": len(selected), "passed": sum(item["passed"] for item in selected),
            "failed": sum(not item["passed"] for item in selected),
            "scope_passed": sum(item["scope"]["passed"] for item in selected),
            "locate_passed": sum(all(record["passed"] for record in item["locate"]) for item in selected),
            "repository_unchanged": sum(not item["repository_findings"] for item in selected),
            "scope_median_seconds": statistics.median(item["scope"]["elapsed_seconds"] for item in selected),
            "scope_total_seconds": sum(item["scope"]["elapsed_seconds"] for item in selected),
            "cases": by_case,
        }
    return summary


def run_evaluation(manifest_path: Path, output_dir: Path, seed: int, timeout: float) -> dict[str, Any]:
    # Verify authorization before hashing or otherwise accessing any candidate.
    frozen_assets = verify_asset_freeze()
    candidates = load_frozen_candidates(manifest_path)
    output_dir = output_dir.resolve()
    if not output_dir.is_relative_to(ASSET_ROOT):
        raise ValueError("evaluation output must remain inside the evaluation directory")
    output_dir.mkdir(parents=True, exist_ok=False)
    templates = output_dir / "fixtures-private"
    templates.mkdir()
    cases = build_cases(templates)
    by_id = {case.identifier: case for case in cases}
    by_label = {candidate["label"]: candidate for candidate in candidates}
    schedule = [(case.identifier, candidate["label"], repetition)
                for case in cases for candidate in candidates for repetition in range(1, REPETITIONS + 1)]
    random.Random(seed).shuffle(schedule)
    workspace = output_dir / "execution-workspace"
    workspace.mkdir()
    records = output_dir / "records"
    records.mkdir()
    write_json(output_dir / "schedule.json", [{"order": i, "case": c, "candidate": n, "repetition": r}
                                              for i, (c, n, r) in enumerate(schedule, 1)])
    results = []
    for index, (case_id, label, repetition) in enumerate(schedule, 1):
        results.append(run_one(by_id[case_id], by_label[label], repetition, index, workspace, records, timeout))
        print(json.dumps({"completed": index, "total": len(schedule), "case": case_id,
                          "candidate": label, "repetition": repetition, "passed": results[-1]["passed"]}), flush=True)
    # Detect a candidate changing during execution rather than silently treating
    # a moving implementation as the frozen submission.
    candidate_hashes_unchanged = all(hashlib.sha256(Path(item["script"]).read_bytes()).hexdigest() == item["sha256"]
                                     for item in candidates)
    report = {
        "evaluation_version": 2, "seed": seed, "repetitions": REPETITIONS,
        "case_count": len(cases), "candidates": candidates,
        "candidate_hashes_unchanged": candidate_hashes_unchanged,
        "asset_freeze": frozen_assets,
        "environment": {"python": sys.version, "executable": sys.executable,
                        "git": subprocess.check_output(["git", "--version"], text=True).strip(),
                        "stable_environment": {key: stable_environment()[key] for key in
                                               ("GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "LC_ALL", "LANG", "TZ", "PYTHONHASHSEED", "PYTHONIOENCODING")}},
        "summary": summarize(results, candidates), "results": results,
        "judgment_limits": [
            "v2 correction: head_commit may be null in worktree mode; the field must still be present.",
            "This dataset was disclosed after v1 and is now development-only, not a fresh held-out evaluation.",
            "Deletion-anchor exact numeric conventions are unspecified; removed_at receives structural checks only.",
            "Binary line-count values are unspecified; counts must be nonnegative integers and totals must agree.",
            "Ordinary old_path may be null or the same path; renames require the exact old path.",
            "Human scope text is checked for a nonempty string, not a prescribed sentence.",
            "Timing is descriptive; no noisy wall-clock threshold changes correctness judgments.",
        ],
    }
    write_json(output_dir / "report.json", report)
    write_json(output_dir / "summary.json", report["summary"])
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run", help="run only explicitly frozen neutral candidates")
    run.add_argument("--candidate-manifest", required=True, type=Path)
    run.add_argument("--output-dir", required=True, type=Path)
    run.add_argument("--seed", type=int, default=DEFAULT_SEED)
    run.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()
    if args.command == "run":
        try:
            report = run_evaluation(args.candidate_manifest, args.output_dir, args.seed, args.timeout)
        except (OSError, ValueError, RuntimeError) as error:
            print(f"evaluation error: {error}", file=sys.stderr)
            return 2
        print(json.dumps({"report": str(args.output_dir / "report.json"), "summary": report["summary"]}, ensure_ascii=True))
        return 0 if report["candidate_hashes_unchanged"] else 3
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
