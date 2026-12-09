#!/usr/bin/env python3
"""Run one headless agent trial of logic-scan on a task fixture and record it.

    run_trial.py --skill DIR --task shop-full --label A --rep 1 --runs RUNS_DIR [--model M]

The agent sees only the skill in DIR (as plugin `evalskill`), loads no user or
project settings, and works in a fresh repository built by tasks.build_repo.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from tasks import TASKS, build_repo, tree_state

ALLOWED_TOOLS = "Read Grep Glob Write Edit Bash Skill"


def digest_tree(root):
    h = hashlib.sha256()
    for path in sorted(p for p in Path(root).rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        h.update(str(path.relative_to(root)).encode() + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skill", required=True, type=Path)
    ap.add_argument("--task", required=True, choices=sorted(TASKS))
    ap.add_argument("--label", required=True)
    ap.add_argument("--rep", required=True, type=int)
    ap.add_argument("--runs", required=True, type=Path)
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument("--timeout", type=int, default=2700)
    args = ap.parse_args()

    run = (args.runs / f"{args.task}.{args.label}.{args.rep}").absolute()
    if run.exists():
        sys.exit(f"refusing to overwrite {run}: every attempt is kept")
    plugin = run / "plugin"
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / ".claude-plugin" / "plugin.json").write_text('{"name":"evalskill","version":"0.0.0"}\n')
    shutil.copytree(args.skill, plugin / "skills" / "logic-scan", ignore=shutil.ignore_patterns("__pycache__"))
    repo, out, tmp = run / "repo", run / "out", run / "tmp"
    build_repo(args.task, repo)
    out.mkdir()
    tmp.mkdir()
    before = tree_state(repo)
    prompt = TASKS[args.task]["prompt"].format(out=out)
    meta = {"task": args.task, "label": args.label, "rep": args.rep, "model": args.model,
            "skill_digest": digest_tree(args.skill), "prompt": prompt, "started": time.time()}
    cmd = ["claude", "-p", prompt, "--model", args.model, "--setting-sources", "project",
           "--strict-mcp-config", "--plugin-dir", str(plugin), "--settings", '{"autoMemoryEnabled":false}',
           "--allowedTools", ALLOWED_TOOLS, "--output-format", "stream-json", "--verbose",
           "--no-session-persistence"]
    env = {**os.environ, "TMPDIR": str(tmp)}
    t0 = time.monotonic()
    with open(run / "transcript.jsonl", "wb") as stdout, open(run / "stderr.txt", "wb") as stderr:
        try:
            proc = subprocess.run(cmd, cwd=repo, env=env, stdout=stdout, stderr=stderr, timeout=args.timeout)
            meta["exit"] = proc.returncode
        except subprocess.TimeoutExpired:
            meta["exit"] = "timeout"
    meta["wall_s"] = round(time.monotonic() - t0, 1)
    meta["repo_unchanged"] = tree_state(repo) == before
    (run / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(json.dumps({k: meta[k] for k in ("task", "label", "rep", "exit", "wall_s", "repo_unchanged")}))


if __name__ == "__main__":
    main()
