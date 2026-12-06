"""Bounded development checks for special indexes in submodules and commit diffs."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent / sys.argv[1]
ROOT.mkdir()
SCRIPT = Path(os.environ.get("DIFFSCOPE_UNDER_TEST", str(ROOT.parent.parent / "agentic-scan/shared/diffscope.py")))
ENV = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
       "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.invalid",
       "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@example.invalid",
       "TMPDIR": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
RESULTS = {"script_sha256": hashlib.sha256(SCRIPT.read_bytes()).hexdigest(), "cases": {}}


def snapshot(repo):
    result = {}
    for path in [repo, *repo.rglob("*")]:
        info = path.lstat()
        if stat.S_ISREG(info.st_mode):
            payload = hashlib.sha256(path.read_bytes()).hexdigest()
        elif stat.S_ISLNK(info.st_mode):
            payload = os.readlink(path)
        else:
            payload = "directory"
        result[str(path.relative_to(repo))] = (info.st_mode, info.st_mtime_ns, payload)
    return result


class Case:
    def __init__(self, name):
        self.root = ROOT / name
        self.root.mkdir()
        self.log = (self.root / "commands.log").open("w")

    def run(self, *args):
        self.log.write("$ " + shlex.join(map(str, args)) + "\n")
        proc = subprocess.run(list(map(str, args)), env=ENV, capture_output=True, timeout=15)
        self.log.write(proc.stdout.decode("utf-8", "backslashreplace"))
        self.log.write(proc.stderr.decode("utf-8", "backslashreplace") + f"[exit {proc.returncode}]\n")
        self.log.flush()
        assert proc.returncode == 0, proc.stderr
        return proc.stdout

    def git(self, repo, *args):
        return self.run("git", "--no-optional-locks", "-C", repo, "-c", "protocol.file.allow=always",
                        "-c", "core.fsmonitor=false", "-c", "diff.autoRefreshIndex=false", *args)

    def init(self, name):
        repo = self.root / name
        repo.mkdir()
        self.git(repo, "init", "-q", "-b", "main")
        (repo / "included").mkdir()
        (repo / "excluded").mkdir()
        (repo / "included/edited.txt").write_text("old\nsecond\n")
        (repo / "excluded/hidden.txt").write_text("virtual\n")
        self.git(repo, "add", ".")
        self.git(repo, "commit", "-q", "-m", "base")
        return repo

    def special(self, repo, kind):
        if kind == "split":
            self.git(repo, "config", "core.splitIndex", "true")
            self.git(repo, "update-index", "--split-index")
        else:
            self.git(repo, "sparse-checkout", "init", "--cone", "--sparse-index")
            self.git(repo, "sparse-checkout", "set", "included")

    def check(self, repo, expected, *args, extra_roots=()):
        roots = [repo, *extra_roots]
        before = {str(root): snapshot(root) for root in roots}
        out = self.root / "scope.json"
        self.run(sys.executable, SCRIPT, "scope", repo, *args, "--out", out)
        after = {str(root): snapshot(root) for root in roots}
        differences = {str(root): [key for key in sorted(set(before[str(root)]) | set(after[str(root)]))
                                    if before[str(root)].get(key) != after[str(root)].get(key)] for root in roots}
        actual = {entry["path"]: (entry["status"], entry["changed"], entry["added_lines"], entry["removed_lines"])
                  for entry in json.loads(out.read_bytes())["files"]}
        result = {"files": actual, "metadata_changes": differences}
        (self.root / "observation.json").write_text(json.dumps(result, indent=2) + "\n")
        assert actual == expected, (actual, expected)
        assert not any(differences.values()), differences
        RESULTS["cases"][self.root.name] = {"passed": True, **result}


for kind in ("split", "sparse"):
    c = Case("submodule-" + kind)
    child_source = c.init("child-source")
    parent = c.init("parent")
    c.git(parent, "submodule", "add", "-q", child_source, "vendor")
    c.git(parent, "commit", "-q", "-m", "module")
    child = parent / "vendor"
    c.special(child, kind)
    c.git(child, "rm", "--cached", "included/edited.txt")
    (child / "included/edited.txt").write_text("new\nsecond\n")
    c.check(parent, {"vendor": ("modified", [[1, 1]], 1, 1)}, "--base", "HEAD", "--worktree",
            extra_roots=(child_source,))

for kind in ("split", "sparse"):
    c = Case("committed-" + kind)
    repo = c.init("repo")
    base = c.git(repo, "rev-parse", "HEAD").decode().strip()
    (repo / "included/edited.txt").write_text("committed\nsecond\n")
    c.git(repo, "add", ".")
    c.git(repo, "commit", "-q", "-m", "head")
    c.special(repo, kind)
    c.git(repo, "rm", "--cached", "included/edited.txt")
    (repo / "included/edited.txt").write_text("different worktree\nsecond\n")
    c.check(repo, {"included/edited.txt": ("modified", [[1, 1]], 1, 1)}, "--base", base, "--head", "HEAD")

(ROOT / "results.json").write_text(json.dumps(RESULTS, indent=2) + "\n")
print(json.dumps(RESULTS, indent=2))
