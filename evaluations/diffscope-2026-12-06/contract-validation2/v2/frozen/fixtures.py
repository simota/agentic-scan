"""Frozen, independent Git fixtures and Git-based expected observations."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys


TASKS = [
    ("C01", "explicit divergent base and explicit head", "Use the merge base, and do not accidentally compare the tip of the base branch."),
    ("C02", "origin/HEAD priority", "Resolve symbolic origin/HEAD before main and master."),
    ("C03", "main priority", "Resolve main before master when origin/HEAD does not exist."),
    ("C04", "master fallback", "Resolve master when neither origin/HEAD nor main exists."),
    ("C05", "no implicit-base guess", "Reject an absent default base with a reason; accept explicit HEAD for the same repository."),
    ("C06", "final worktree net state", "Combine staged and unstaged edits, cancel reverted changes, and include untracked files without directory exclusions."),
    ("C07", "branch and worktree changes", "Include committed branch changes and final uncommitted state relative to the base merge point."),
    ("C08", "nested input and committed pathspec", "Accept an internal directory and preserve top/glob/exclude pathspec behavior with root-relative output."),
    ("C09", "untracked pathspec", "Apply Git pathspecs consistently to tracked and untracked final files."),
    ("C10", "rename and unusual filenames", "Preserve rename identity and filenames with spaces, tabs, newlines, non-ASCII, colons, and leading dashes."),
    ("C11", "binary modes symlinks and types", "Report binary, executable-only, symlink, typechange, and empty-file changes using their Git representations."),
    ("C12", "zero-context additions and removals", "Return exact new-side ranges, deletion-only new-side anchors, line totals, and no-newline changes."),
    ("C13", "repository helper safety", "Never execute configured external diff/textconv/fsmonitor commands; safely refuse with a reason if needed."),
    ("C14", "untracked FIFO termination", "Do not block on an untrackable FIFO; either safely omit it as Git does or refuse with a reason within two seconds."),
    ("C15", "locate ranges and literal colon paths", "Use default near zero, explicit tolerance, exact known-path precedence, file, and outside classifications."),
    ("C16", "locate deleted files and removal anchors", "Classify deleted files and apply the documented asymmetric removed_at tolerance."),
]


def environment(root: Path) -> dict[str, str]:
    for part in ("home", "xdg", "tmp"):
        (root / part).mkdir(parents=True, exist_ok=True)
    return {
        "PATH": os.pathsep.join([str(Path(sys.executable).parent), "/usr/bin", "/bin"]),
        "HOME": str(root / "home"), "XDG_CONFIG_HOME": str(root / "xdg"),
        "TMPDIR": str(root / "tmp"), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_ATTR_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
        "GIT_AUTHOR_NAME": "Contract Validator", "GIT_AUTHOR_EMAIL": "validator@example.invalid",
        "GIT_COMMITTER_NAME": "Contract Validator", "GIT_COMMITTER_EMAIL": "validator@example.invalid",
        "GIT_AUTHOR_DATE": "2002-03-04T05:06:07+0000", "GIT_COMMITTER_DATE": "2002-03-04T05:06:07+0000",
        "PAGER": "cat", "GIT_PAGER": "cat", "GIT_EDITOR": "true", "GIT_SEQUENCE_EDITOR": "true",
        "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0",
    }


class Repo:
    def __init__(self, root: Path, initial: str = "main"):
        self.root = root
        self.path = root / "repo"
        self.env = environment(root)
        self.path.mkdir(parents=True)
        self.git("init", "-q", "--initial-branch=" + initial)
        self.git("config", "core.fileMode", "true")
        self.git("config", "core.symlinks", "true")
        self.git("config", "core.autocrlf", "false")

    def git(self, *args: str, check: bool = True) -> bytes:
        command = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.pager=cat", *args]
        proc = subprocess.run(command, cwd=self.path, env=self.env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if check and proc.returncode:
            raise RuntimeError(f"fixture Git failed {args!r}: {proc.stderr.decode(errors='replace')}")
        return proc.stdout

    def put(self, path: str, value: str | bytes) -> None:
        dest = self.path / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(value.encode() if isinstance(value, str) else value)

    def commit(self, message: str) -> str:
        self.git("add", "--all")
        self.git("commit", "-q", "--no-gpg-sign", "-m", message)
        return self.rev("HEAD")

    def rev(self, name: str) -> str:
        return self.git("rev-parse", name).decode().strip()


def line_file(count: int) -> str:
    return "".join(f"line {i:02d}\n" for i in range(1, count + 1))


def normalize_ranges(ranges: list[list[int]]) -> list[list[int]]:
    answer: list[list[int]] = []
    for start, end in sorted(ranges):
        if answer and start <= answer[-1][1] + 1:
            answer[-1][1] = max(answer[-1][1], end)
        else:
            answer.append([start, end])
    return answer


def expected_scope(repo: Repo, base: str, head: str = "HEAD", worktree: bool = False,
                   pathspecs: list[str] | None = None) -> dict:
    pathspecs = pathspecs or []
    actual_head = "HEAD" if worktree else head
    merge_base = repo.git("merge-base", base, actual_head).decode().strip()
    comparison = [merge_base] if worktree else [merge_base, head]
    opts = ["--no-ext-diff", "--no-textconv", "--no-color", "--find-renames=50%"]
    raw = repo.git("diff", *opts, "--raw", "--no-abbrev", "-z", *comparison, "--", *pathspecs)
    tokens = raw.split(b"\0")
    records: list[dict] = []
    index = 0
    status_map = {"A": "added", "M": "modified", "D": "deleted", "R": "renamed", "C": "copied", "T": "typechange"}
    while index < len(tokens) and tokens[index]:
        header = tokens[index].decode("ascii")
        index += 1
        code = header.rsplit(" ", 1)[1][0]
        first = os.fsdecode(tokens[index])
        index += 1
        old_path = None
        path = first
        if code in "RC":
            old_path = first
            path = os.fsdecode(tokens[index])
            index += 1
        if code not in status_map:
            raise RuntimeError("Unexpected fixture status: " + code)
        literal_paths = [":(literal)" + p for p in ([old_path, path] if old_path else [path])]
        patch = repo.git("diff", *opts, "--unified=0", *comparison, "--", *literal_paths)
        nums = repo.git("diff", *opts, "--numstat", "-z", *comparison, "--", *literal_paths)
        binary = nums.startswith(b"-\t-\t")
        changed: list[list[int]] = []
        removed_at: list[int] = []
        added = removed = 0
        if not binary:
            for line in patch.split(b"\n"):
                match = re.match(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
                if match:
                    new_start = int(match.group(3))
                    new_count = int(match.group(4) or b"1")
                    if new_count:
                        changed.append([new_start, new_start + new_count - 1])
                    else:
                        removed_at.append(new_start)
                elif line.startswith(b"+") and not line.startswith(b"+++"):
                    added += 1
                elif line.startswith(b"-") and not line.startswith(b"---"):
                    removed += 1
        records.append({"path": path, "status": status_map[code], "old_path": old_path,
                        "binary": binary, "changed": normalize_ranges(changed),
                        "removed_at": sorted(set(removed_at)), "added_lines": added, "removed_lines": removed})
    if worktree:
        others = repo.git("ls-files", "--others", "--exclude-standard", "-z", "--", *pathspecs)
        for token in others.split(b"\0"):
            if not token:
                continue
            path = os.fsdecode(token)
            item = repo.path / path
            mode = item.lstat().st_mode
            # Git cannot stage FIFOs; the FIFO test permits either Git-compatible
            # omission or a reasoned safety refusal, and never requires reading it.
            if not (stat.S_ISREG(mode) or stat.S_ISLNK(mode)):
                continue
            data = os.fsencode(os.readlink(item)) if stat.S_ISLNK(mode) else item.read_bytes()
            binary = b"\0" in data[:8000]
            count = 0 if binary else data.count(b"\n") + int(bool(data) and not data.endswith(b"\n"))
            records.append({"path": path, "status": "untracked", "old_path": None, "binary": binary,
                            "changed": [[1, count]] if count else [], "removed_at": [],
                            "added_lines": count, "removed_lines": 0})
    return {
        "tool": "diffscope", "version": 1, "base": base, "head": head,
        "merge_base": merge_base, "head_commit": None if worktree else repo.rev(head),
        "worktree": worktree, "pathspecs": pathspecs, "files": sorted(records, key=lambda row: row["path"]),
        "totals": {"files": len(records), "added_lines": sum(r["added_lines"] for r in records),
                   "removed_lines": sum(r["removed_lines"] for r in records)},
        "scope": {},
    }


def classify(expected: dict, location: str, near: int = 0) -> str:
    files = {row["path"]: row for row in expected["files"]}
    path = location
    line = None
    if path not in files:
        match = re.fullmatch(r"(.+):(\d+)", location, flags=re.DOTALL)
        if match:
            path = match.group(1)
            line = int(match.group(2))
    file = files.get(path)
    if file is None:
        return "outside"
    if file["status"] == "deleted":
        return "deleted"
    if line is not None:
        if any(start - near <= line <= end + near for start, end in file["changed"]):
            return "changed"
        if any(point - near <= line <= point + near + 1 for point in file["removed_at"]):
            return "changed"
    return "file"


def build(task: str, root: Path) -> dict:
    root.mkdir(parents=True)
    initial = "master" if task == "C04" else "trunk" if task == "C05" else "main"
    repo = Repo(root, initial)
    repo.put("README.txt", "fixture\n")
    operations: list[dict] = []
    marker = None
    timeout = 2 if task == "C14" else 30

    def scope(base: str | None, *, expected_base: str | None = None, head: str | None = None,
              worktree: bool = False, paths: list[str] | None = None, internal: str = "",
              safety: bool = False, error: bool = False) -> dict | None:
        out = root / f"scope-{len(operations):02d}.json"
        args = ["scope", str(repo.path / internal)]
        if base is not None:
            args += ["--base", base]
        if head is not None:
            args += ["--head", head]
        if worktree:
            args += ["--worktree"]
        if paths:
            for pathspec in paths:
                args += ["--path", pathspec]
        args += ["--out", str(out)]
        expected = None if error else expected_scope(repo, expected_base or base or "HEAD", head or "HEAD", worktree, paths)
        operations.append({"kind": "error" if error else "scope", "args": args, "out": str(out),
                           "expected": expected, "allow_safety_refusal": safety})
        return expected

    if task == "C01":
        repo.put("src/topic.py", line_file(16))
        root_commit = repo.commit("root")
        repo.git("checkout", "-qb", "feature")
        repo.put("src/topic.py", line_file(16).replace("line 06", "topic six"))
        repo.put("src/feature-only.py", "feature\n")
        repo.commit("feature")
        repo.git("checkout", "-q", "main")
        repo.put("src/base-only.py", "base branch only\n")
        repo.commit("advance main")
        repo.git("checkout", "-qb", "other", root_commit)
        repo.put("irrelevant.txt", "current HEAD must be ignored\n")
        repo.commit("other head")
        scope("main", head="feature")
    elif task in ("C02", "C03", "C04"):
        repo.put("lib/base.txt", "one\n")
        first = repo.commit("first")
        if task in ("C02", "C03"):
            repo.git("branch", "master", first)
            repo.put("lib/main.txt", "main change\n")
            repo.commit("main advance")
        if task == "C02":
            repo.git("update-ref", "refs/remotes/origin/upstream", first)
            repo.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/upstream")
        repo.git("checkout", "-qb", "feature")
        repo.put("lib/feature.txt", "feature change\n")
        repo.commit("feature advance")
        scope(None, expected_base={"C02": "origin/HEAD", "C03": "main", "C04": "master"}[task])
    elif task == "C05":
        repo.commit("only trunk")
        scope(None, error=True)
        scope("HEAD")
    elif task == "C06":
        repo.put("src/net.py", line_file(8))
        repo.put("src/cancel.py", "original\n")
        repo.commit("baseline")
        repo.put("src/net.py", line_file(8).replace("line 03", "staged three"))
        repo.put("src/cancel.py", "staged\n")
        repo.put("stage-then-remove.txt", "temporary\n")
        repo.git("add", "--all")
        repo.put("src/net.py", line_file(8).replace("line 03", "final three").replace("line 07", "final seven"))
        repo.put("src/cancel.py", "original\n")
        (repo.path / "stage-then-remove.txt").unlink()
        repo.put("new files/fresh.py", "new one\nnew two\n")
        repo.put("node_modules/included.py", "included dependency directory\n")
        repo.put(".cache/included.txt", "included hidden directory\n")
        scope("HEAD", worktree=True)
    elif task == "C07":
        repo.put("branch.txt", line_file(12))
        repo.put("final.txt", line_file(9))
        repo.commit("baseline")
        repo.git("checkout", "-qb", "feature")
        repo.put("branch.txt", line_file(12).replace("line 04", "committed branch edit"))
        repo.put("committed-added.txt", "branch file\n")
        repo.commit("branch work")
        repo.put("final.txt", line_file(9).replace("line 05", "staged edit"))
        repo.git("add", "final.txt")
        repo.put("final.txt", line_file(9).replace("line 05", "actual final edit"))
        repo.put("fresh.txt", "untracked\n")
        scope("main", worktree=True)
    elif task == "C08":
        names = ["src/main.py", "src/deep/util.py", "scripts/tool.py", "ignored/skip.py", "docs/readme.md"]
        for name in names:
            repo.put(name, "before\n")
        base = repo.commit("baseline")
        for name in names:
            repo.put(name, "after\n")
        repo.commit("all changed")
        scope(base, paths=[":(top,glob)**/*.py", ":(top,exclude)ignored/**"], internal="src/deep")
    elif task == "C09":
        repo.put("src/existing.py", "before\n")
        repo.put("src/deep/existing.py", "before\n")
        repo.commit("baseline")
        for name in ["src/existing.py", "src/deep/existing.py", "src/new component.py", "src/space dir/日本語.py", "src/not.txt", "omit/a.py"]:
            repo.put(name, "after\n")
        scope("HEAD", worktree=True, paths=[":(top,glob)src/**/*.py", ":(top,exclude)src/space dir/**"])
    elif task == "C10":
        names = ["odd space.txt", "tab\tfile.txt", "line\nbreak.txt", "日本語.txt", "-leading.txt", "colon:name.txt"]
        repo.put("docs/old guide.txt", line_file(20))
        for name in names:
            repo.put(name, "first\nsecond\n")
        base = repo.commit("baseline")
        (repo.path / "docs/old guide.txt").rename(repo.path / "docs/new guide.txt")
        for name in names:
            repo.put(name, "first\nupdated\n")
        repo.commit("rename and edits")
        scope(base)
    elif task == "C11":
        repo.put("blob.bin", b"old\0bytes\n")
        repo.put("run.sh", "#!/bin/sh\nexit 0\n")
        repo.put("kind", "regular\nfile\n")
        os.symlink("old-target", repo.path / "link")
        base = repo.commit("baseline")
        repo.put("blob.bin", b"new\0bytes\n")
        (repo.path / "run.sh").chmod(0o755)
        (repo.path / "kind").unlink()
        os.symlink("new-kind-target", repo.path / "kind")
        (repo.path / "link").unlink()
        os.symlink("new-target", repo.path / "link")
        repo.put("empty.txt", "")
        repo.commit("binary mode link type and empty")
        scope(base)
    elif task == "C12":
        repo.put("chunks.txt", line_file(40))
        repo.put("trim.txt", line_file(10))
        repo.put("gone.txt", "remove\nall\n")
        repo.put("tail.txt", "first\nold tail")
        base = repo.commit("baseline")
        repo.put("chunks.txt", line_file(40).replace("line 03", "replace three").replace("line 26", "replace twenty six") + "new final\n")
        repo.put("trim.txt", "".join(f"line {i:02d}\n" for i in range(1, 11) if i not in (4, 5, 6)))
        (repo.path / "gone.txt").unlink()
        repo.put("tail.txt", "first\nnew tail")
        repo.commit("zero context cases")
        scope(base)
    elif task == "C13":
        repo.put(".gitattributes", "*.txt diff=probe\n")
        repo.put("watched.txt", "before\n")
        repo.commit("baseline")
        repo.put("watched.txt", "after\n")
        marker = root / "FORBIDDEN_HELPER_EXECUTED"
        helper = root / "unsafe-helper.py"
        helper.write_text("from pathlib import Path\nPath(" + repr(str(marker)) + ").write_text('executed\\n')\nprint('')\n")
        command = shlex.quote(sys.executable) + " " + shlex.quote(str(helper))
        repo.git("config", "diff.external", command)
        repo.git("config", "diff.probe.command", command)
        repo.git("config", "diff.probe.textconv", command)
        repo.git("config", "core.fsmonitor", command)
        scope("HEAD", worktree=True, safety=True)
    elif task == "C14":
        repo.put("normal.txt", "before\n")
        repo.commit("baseline")
        repo.put("normal.txt", "after\n")
        os.mkfifo(repo.path / "untracked.pipe")
        scope("HEAD", worktree=True, safety=True)
    elif task in ("C15", "C16"):
        repo.put("src/code.py", line_file(35))
        repo.put("src/trim.py", line_file(28))
        repo.put("docs/mode.txt", "same\n")
        repo.put("old/file.py", line_file(6))
        base = repo.commit("baseline")
        code = line_file(35)
        for index in (10, 11, 12, 30):
            code = code.replace(f"line {index:02d}", f"edit {index:02d}")
        repo.put("src/code.py", code)
        repo.put("src/trim.py", "".join(f"line {i:02d}\n" for i in range(1, 29) if i not in (8, 21)))
        (repo.path / "docs/mode.txt").chmod(0o755)
        (repo.path / "old/file.py").unlink()
        repo.put("report:12", "one\n")
        repo.commit("locate input")
        expected = scope(base)
        source = operations[0]["out"]
        queries = [("src/code.py:10", None), ("src/code.py:13", None), ("src/code.py:13", 1),
                   ("src/code.py:21", 8), ("src/code.py:22", 8), ("src/code.py", None),
                   ("missing.py:10", None), ("report:12", None), ("docs/mode.txt:500", 8)] if task == "C15" else [
                   ("old/file.py", None), ("old/file.py:3", 9), ("src/trim.py:7", None),
                   ("src/trim.py:8", None), ("src/trim.py:6", None), ("src/trim.py:5", 2),
                   ("src/trim.py:10", 2), ("src/trim.py:11", 2), ("src/trim.py:20", None)]
        for location, near in queries:
            args = ["locate", source, location, "--json"]
            if near is not None:
                args += ["--near", str(near)]
            operations.append({"kind": "locate", "args": args, "expected_category": classify(expected, location, near or 0),
                               "location": location, "near": near})
    else:
        raise ValueError(task)
    return {"repo": repo, "operations": operations, "marker": marker, "timeout": timeout}
