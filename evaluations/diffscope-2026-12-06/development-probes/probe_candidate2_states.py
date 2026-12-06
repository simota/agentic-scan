"""Fresh development cases for final worktree snapshots and index isolation."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parent / (sys.argv[1] if len(sys.argv) > 1 else "candidate2-states-01")
ROOT.mkdir()
SCRIPT = Path(os.environ.get("DIFFSCOPE_UNDER_TEST", str(ROOT.parent.parent / "agentic-scan/shared/diffscope.py")))
ENV = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
       "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.invalid",
       "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@example.invalid",
       "TMPDIR": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
RESULTS = {}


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


class Repo:
    def __init__(self, name):
        self.directory = ROOT / name
        self.directory.mkdir()
        self.repo = self.directory / "repo"
        self.repo.mkdir()
        self.log = (self.directory / "commands.log").open("w")
        self.git("init", "-q", "-b", "main")

    def run(self, args, env=ENV):
        self.log.write("$ " + shlex.join(map(str, args)) + "\n")
        result = subprocess.run(list(map(str, args)), env=env, capture_output=True, timeout=10)
        self.log.write(result.stdout.decode("utf-8", "backslashreplace"))
        self.log.write(result.stderr.decode("utf-8", "backslashreplace") + f"[exit {result.returncode}]\n")
        self.log.flush()
        assert result.returncode == 0, result.stderr
        return result.stdout

    def git(self, *args):
        return self.run(["git", "--no-optional-locks", "-C", self.repo,
                         "-c", "core.fsmonitor=false", "-c", "diff.autoRefreshIndex=false", *args])

    def write(self, name, content):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "fixture")

    def check(self, expected, *args):
        before = snapshot(self.repo)
        trace = self.directory / "trace.jsonl"
        out = self.directory / "diff.json"
        self.run([sys.executable, SCRIPT, "scope", self.repo, "--base", "HEAD", "--worktree",
                  *args, "--out", out], env={**ENV, "GIT_TRACE2_EVENT": str(trace)})
        after = snapshot(self.repo)
        differences = [path for path in sorted(set(before) | set(after)) if before.get(path) != after.get(path)]
        data = json.loads(out.read_bytes())
        actual = {entry["path"]: (entry["status"], entry["changed"], entry["added_lines"], entry["removed_lines"], entry["binary"])
                  for entry in data["files"]}
        calls = sum(json.loads(line).get("event") == "start" for line in trace.read_text().splitlines())
        observation = {"metadata_changes": differences, "files": actual, "git_calls": calls}
        (self.directory / "observation.json").write_text(json.dumps(observation, indent=2) + "\n")
        assert actual == expected, (actual, expected)
        assert not differences, differences
        assert calls <= 15, calls
        RESULTS[self.directory.name] = {"passed": True, "git_calls": calls}


r = Repo("split-index")
r.write("same.txt", "same\n")
r.write("edited.txt", "old\nline\n")
r.commit()
r.git("config", "core.splitIndex", "true")
r.git("update-index", "--split-index")
r.git("rm", "--cached", "edited.txt")
r.write("edited.txt", "new\nline\n")
r.check({"edited.txt": ("modified", [[1, 1]], 1, 1, False)})

for sparse_index in (False, True):
    r = Repo("sparse-index" if sparse_index else "sparse-checkout")
    r.write("included/keep.txt", "same\n")
    r.write("included/edited.txt", "old\n")
    r.write("excluded/hidden.txt", "must remain virtual\n")
    r.commit()
    r.git("sparse-checkout", "init", "--cone", *( ["--sparse-index"] if sparse_index else [] ))
    r.git("sparse-checkout", "set", "included")
    r.git("rm", "--cached", "included/edited.txt")
    r.write("included/edited.txt", "new\n")
    r.check({"included/edited.txt": ("modified", [[1, 1]], 1, 1, False)})

r = Repo("assume-unchanged")
r.write("assumed.txt", "same\n")
r.write("edited.txt", "old\n")
r.commit()
r.git("update-index", "--assume-unchanged", "assumed.txt")
r.write("assumed.txt", "ignored by the index flag\n")
r.git("rm", "--cached", "edited.txt")
r.write("edited.txt", "new\n")
r.check({"edited.txt": ("modified", [[1, 1]], 1, 1, False)})

r = Repo("ignored-types-and-mode")
r.write("same.txt", "same\n")
r.write("mode.sh", "run\n")
r.write("linkify.py", "one\ntwo\n")
r.write("binary.bin", b"old\0blob")
r.commit()
r.write(".gitignore", "*.txt\n*.sh\n*.py\n*.bin\n")
r.commit()
r.git("rm", "--cached", "same.txt", "mode.sh", "linkify.py", "binary.bin")
(r.repo / "mode.sh").chmod(0o755)
(r.repo / "linkify.py").unlink()
fifo = r.directory / "no-writer.fifo"
os.mkfifo(fifo)
(r.repo / "linkify.py").symlink_to(fifo)
r.write("binary.bin", b"new\0blob")
r.check({"mode.sh": ("modified", [], 0, 0, False),
         "linkify.py": ("typechange", [[1, 1]], 1, 2, False),
         "binary.bin": ("modified", [], 0, 0, True)})

r = Repo("rename-and-restore")
r.write("old.py", "".join(f"line {i}\n" for i in range(1, 21)))
r.commit()
r.git("mv", "old.py", "new.py")
r.write("old.py", "".join(f"line {i}\n" for i in range(1, 21)))
r.check({"new.py": ("added", [[1, 20]], 20, 0, False)})

r = Repo("file-directory-conflict")
r.write("node", "old\n")
r.commit()
r.git("rm", "node")
r.write("node/child", "staged\n")
r.git("add", "node/child")
(r.repo / "node/child").unlink()
(r.repo / "node").rmdir()
r.write("node", "new\n")
r.check({"node": ("modified", [[1, 1]], 1, 1, False)})

r = Repo("directory-file-conflict")
r.write("node/child", "old\n")
r.commit()
r.git("rm", "node/child")
r.write("node", "staged\n")
r.git("add", "node")
(r.repo / "node").unlink()
r.write("node/child", "new\n")
r.check({"node/child": ("modified", [[1, 1]], 1, 1, False)})

r = Repo("literal-pathspec")
names = ("app/[id]/page.tsx", "app/i/page.tsx")
for name in names:
    r.write(name, "old\n")
r.commit()
r.git("rm", "--cached", *names)
for name in names:
    r.write(name, "new\n")
r.check({names[0]: ("modified", [[1, 1]], 1, 1, False)}, "--path", ":(literal)" + names[0])

r = Repo("two-hundred-restorations")
for number in range(200):
    r.write(f"source-{number:03}.py", "first\nold\nthird\n")
r.commit()
r.git("rm", "--cached", "-r", ".")
for number in range(200):
    r.write(f"source-{number:03}.py", "first\nnew\nthird\n")
r.check({f"source-{number:03}.py": ("modified", [[2, 2]], 1, 1, False) for number in range(200)})

(ROOT / "results.json").write_text(json.dumps(RESULTS, indent=2) + "\n")
print(json.dumps(RESULTS, indent=2))
