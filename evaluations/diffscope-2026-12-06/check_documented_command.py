#!/usr/bin/env python3
"""Execute the command in the Uncommitted work row; this does not measure LLM behavior."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--script", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    text = args.reference.read_text()
    row, = [line for line in text.splitlines() if line.startswith("| Uncommitted work |")]
    command, = re.findall(r"`([^`]+)`", row)
    flags = shlex.split(command)
    # The fixture only needs the documented scope flags, never arbitrary shell text.
    if flags not in (["--worktree"], ["--base", "HEAD", "--worktree"]):
        parser.error("unexpected documented CLI flags; inspect the row before extending this checker")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    repo = out / "repo"
    repo.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
           "TMPDIR": str(out), "PYTHONDONTWRITEBYTECODE": "1"}
    commands = []

    def call(argv):
        result = subprocess.run(argv, env=env, capture_output=True, timeout=30)
        commands.append({"argv": list(map(str, argv)), "exit_code": result.returncode,
                         "stdout": result.stdout.decode("utf-8", "replace"),
                         "stderr": result.stderr.decode("utf-8", "replace")})
        if result.returncode:
            raise RuntimeError(commands[-1])

    def git(*argv):
        call(["git", "-C", str(repo), *argv])

    git("init", "-q", "-b", "main")
    (repo / "rule.py").write_text("discount = 1\n")
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    git("checkout", "-q", "-b", "feature")
    (repo / "rule.py").write_text("discount = 2\n")
    git("add", "-A")
    git("commit", "-q", "-m", "committed feature")
    results = []
    for case, content, expected in [("clean-feature", "discount = 2\n", []),
                                     ("uncommitted-revert", "discount = 1\n", ["rule.py"])]:
        (repo / "rule.py").write_text(content)
        result_path = out / f"{case}.json"
        call([sys.executable, str(args.script.resolve()), "scope", str(repo), *flags,
              "--out", str(result_path)])
        actual = [f["path"] for f in json.loads(result_path.read_bytes())["files"]]
        results.append({"case": case, "expected": expected, "actual": actual, "passed": actual == expected})
    report = {"scope": "mechanical execution of documentation, not LLM selection or instruction following",
              "reference": str(args.reference), "documented_flags": flags, "results": results,
              "commands": commands}
    (out / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"documented_flags": flags, "results": results}))
    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
