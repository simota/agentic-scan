#!/usr/bin/env python3
"""Fresh Git fixtures; exact-output checks and measured scope cost (no LLM)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import shutil
import statistics
import subprocess
import sys
import time


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(command, *, env, cwd=None, timeout=30):
    return subprocess.run(command, env=env, cwd=cwd, capture_output=True, timeout=timeout)


def fixture(directory, size, env):
    repo = directory / "repo"
    repo.mkdir()

    def git(*args):
        result = run(["git", "-C", str(repo), *args], env=env)
        if result.returncode:
            raise RuntimeError(result.stderr.decode("utf-8", "replace"))

    git("init", "-q", "-b", "main")
    for n in range(size):
        (repo / f"module_{n:04}.py").write_text("".join(f"value_{i} = {i}\n" for i in range(1, 41)))
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    git("checkout", "-q", "-b", "feature")
    for path in repo.glob("*.py"):
        path.write_text(path.read_text().replace("value_12 = 12\n", "value_12 = 99\n"))
    git("add", "-A")
    git("commit", "-q", "-m", "change")
    return repo


def source_state(repo):
    return {str(p.relative_to(repo)): digest(p.read_bytes())
            for p in sorted(repo.rglob("*")) if p.is_file() and ".git" not in p.relative_to(repo).parts}


def score(data, size):
    expected = {f"module_{n:04}.py" for n in range(size)}
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        return False
    files = data["files"]
    return (len(files) == size and {f.get("path") for f in files} == expected
            and all(f.get("changed") == [[12, 12]] and f.get("added_lines") == 1
                    and f.get("removed_lines") == 1 and f.get("status") == "modified"
                    and f.get("binary") is False for f in files)
            and data.get("totals") == {"files": size, "added_lines": size, "removed_lines": size})


def self_test():
    correct = {"files": [{"path": "module_0000.py", "changed": [[12, 12]],
                          "added_lines": 1, "removed_lines": 1,
                          "status": "modified", "binary": False}],
               "totals": {"files": 1, "added_lines": 1, "removed_lines": 1}}
    assert score(correct, 1)
    wrong = json.loads(json.dumps(correct))
    wrong["files"][0]["changed"] = [[1, 40]]
    assert not score(wrong, 1)
    wrong = json.loads(json.dumps(correct))
    wrong["files"] = []
    assert not score(wrong, 1)
    wrong = json.loads(json.dumps(correct))
    wrong["totals"]["added_lines"] = 40
    assert not score(wrong, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", action="append", default=[], metavar="ID=SCRIPT")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--sizes", nargs="+", type=int, default=[1, 200])
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--seed", type=int, default=20261206)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    self_test()
    if args.self_test:
        print("scorer self-test: correct accepted; wrong ranges, missing files, wrong totals rejected")
        return 0
    if not args.variant or args.out is None or args.repeats < 1 or any(n < 1 for n in args.sizes):
        parser.error("provide --variant ID=SCRIPT, a fresh --out, and positive sizes/repeats")
    variants = {}
    for value in args.variant:
        name, path = value.split("=", 1)
        if name in variants:
            parser.error("duplicate variant id")
        variants[name] = Path(path).resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    temp = out / "temp"
    temp.mkdir()
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
           "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
           "GIT_AUTHOR_DATE": "2020-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2020-01-01T00:00:00Z",
           "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(temp)}
    for key in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_TRACE2_EVENT", "GIT_DIFF_OPTS"]:
        env.pop(key, None)
    order = [(name, size, repeat) for name in variants for size in args.sizes
             for repeat in range(1, args.repeats + 1)]
    random.Random(args.seed).shuffle(order)
    manifest = {"seed": args.seed, "repeats": args.repeats, "sizes": args.sizes,
                "order": order, "python": sys.version,
                "git": run(["git", "--version"], env=env).stdout.decode().strip(),
                "scripts": {name: {"path": str(path), "sha256": digest(path.read_bytes())}
                            for name, path in variants.items()}}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    results = []
    for sequence, (name, size, repeat) in enumerate(order, 1):
        directory = out / f"trial-{sequence:02}"
        directory.mkdir()
        repo = fixture(directory, size, env)
        script = directory / "scope.py"
        shutil.copyfile(variants[name], script)
        before = source_state(repo)
        index_before = digest((repo / ".git/index").read_bytes())
        trace = directory / "git-trace.jsonl"
        command = [sys.executable, str(script), "scope", str(repo), "--base", "main",
                   "--out", str(directory / "result.json")]
        cpu_before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.perf_counter()
        try:
            proc = run(command, env={**env, "GIT_TRACE2_EVENT": str(trace)}, cwd=directory)
            code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            code, stdout, stderr = 124, exc.stdout or b"", exc.stderr or b""
        elapsed = time.perf_counter() - start
        cpu_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        (directory / "stdout.txt").write_bytes(stdout)
        (directory / "stderr.txt").write_bytes(stderr)
        starts = []
        if trace.exists():
            for line in trace.read_text().splitlines():
                event = json.loads(line)
                if event.get("event") == "start":
                    starts.append(event["argv"])
        try:
            data = json.loads((directory / "result.json").read_text())
        except (OSError, ValueError):
            data = None
        unchanged = before == source_state(repo) and index_before == digest((repo / ".git/index").read_bytes())
        result = {"sequence": sequence, "variant": name, "size": size, "repeat": repeat,
                  "exit_code": code, "elapsed_seconds": elapsed,
                  "cpu_seconds": (cpu_after.ru_utime + cpu_after.ru_stime
                                  - cpu_before.ru_utime - cpu_before.ru_stime),
                  "git_processes": len(starts), "stdout_bytes": len(stdout),
                  "stderr_bytes": len(stderr), "source_unchanged": unchanged,
                  "quality_pass": code == 0 and unchanged and score(data, size)}
        results.append(result)
        (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        print(json.dumps(result), flush=True)
    summary = []
    for name in variants:
        for size in args.sizes:
            rows = [r for r in results if r["variant"] == name and r["size"] == size]
            times = [r["elapsed_seconds"] for r in rows]
            summary.append({"variant": name, "size": size, "passed": sum(r["quality_pass"] for r in rows),
                            "runs": len(rows), "median_seconds": statistics.median(times),
                            "min_seconds": min(times), "max_seconds": max(times),
                            "git_processes": [r["git_processes"] for r in rows]})
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 0 if all(r["quality_pass"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
