import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

root = Path(__file__).resolve().parent / (sys.argv[1] if len(sys.argv) > 1 else "submodule-helper-01")
root.mkdir()
env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.invalid",
       "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@example.invalid",
       "TMPDIR": str(root), "PYTHONDONTWRITEBYTECODE": "1"}
log = (root / "commands.log").open("w")

def run(*args):
    log.write("$ " + shlex.join(map(str, args)) + "\n")
    result = subprocess.run(list(map(str, args)), env=env, capture_output=True, timeout=10)
    log.write(result.stdout.decode("utf-8", "backslashreplace") + result.stderr.decode("utf-8", "backslashreplace"))
    log.write(f"[exit {result.returncode}]\n")
    log.flush()
    return result

def git(repo, *args):
    result = run("git", "-C", repo, *args)
    assert result.returncode == 0, result.stderr
    return result

source = root / "source"
source.mkdir()
git(source, "init", "-q", "-b", "main")
(source / ".gitattributes").write_text("*.py filter=fixture\n")
(source / "source.py").write_text("old\n")
git(source, "add", "-A")
git(source, "commit", "-q", "-m", "base")
repo = root / "repo"
repo.mkdir()
git(repo, "init", "-q", "-b", "main")
git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", source, "module")
git(repo, "commit", "-q", "-m", "base")
marker = root / "helper-executed"
helper = root / "helper.py"
helper.write_text("from pathlib import Path\n" + f"Path({str(marker)!r}).write_text('called')\n" + "print('different')\n")
git(repo / "module", "config", "filter.fixture.clean", shlex.join([sys.executable, str(helper)]))
(repo / "module/source.py").write_text("new\n")
script = Path(os.environ.get("DIFFSCOPE_UNDER_TEST", str(root.parent.parent / "agentic-scan/shared/diffscope.py"))).resolve()
result = run(sys.executable, script, "scope", repo, "--base", "HEAD", "--worktree", "--out", root / "diff.json")
summary = {"exit_code": result.returncode, "helper_executed": marker.exists(),
           "stdout": result.stdout.decode("utf-8", "backslashreplace"),
           "stderr": result.stderr.decode("utf-8", "backslashreplace")}
git(repo / "module", "config", "--unset", "filter.fixture.clean")
normal = run(sys.executable, script, "scope", repo, "--base", "HEAD", "--worktree", "--out", root / "normal-diff.json")
summary["normal_submodule_exit"] = normal.returncode
summary["normal_submodule_files"] = json.loads((root / "normal-diff.json").read_bytes())["files"] if normal.returncode == 0 else []
(root / "observation.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
