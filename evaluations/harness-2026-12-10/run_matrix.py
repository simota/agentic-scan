#!/usr/bin/env python3
"""Run the preregistered adoption matrix: tasks x conditions x repetitions.

    run_matrix.py --snapshots DIR --runs DIR [--tasks console-full console-diff] [--conditions A B C D]

DIR/<condition> is a frozen skill directory. The order is shuffled with the
preregistered seed; a run that ends with an API error before its first tool
call is retried once under a new repetition label, keeping the first attempt.
"""
import argparse
import itertools
import json
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SEED = 20261210


def infrastructure_failure(run):
    tools = 0
    terminal = None
    for line in (run / "transcript.jsonl").read_text(errors="replace").splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event.get("type") == "assistant":
            tools += sum(b.get("type") == "tool_use" for b in event["message"].get("content", []))
        if event.get("type") == "result":
            terminal = event.get("terminal_reason") or event.get("subtype")
    return tools == 0 and terminal in (None, "api_error", "error_during_execution")


def trial(args, task, condition, rep, label_suffix=""):
    cmd = [sys.executable, str(HERE / "run_trial.py"), "--skill", str(args.snapshots / condition), "--task", task,
           "--label", condition, "--rep", f"{rep}{label_suffix}", "--runs", str(args.runs)]
    done = subprocess.run(cmd, capture_output=True, text=True)
    print(done.stdout.strip() or done.stderr.strip(), flush=True)
    run = args.runs / f"{task}.{condition}.{rep}{label_suffix}"
    if not label_suffix and run.joinpath("transcript.jsonl").is_file() and infrastructure_failure(run):
        print(f"infrastructure failure, retrying once: {run.name}", flush=True)
        trial(args, task, condition, rep, "r")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshots", type=Path, required=True)
    ap.add_argument("--runs", type=Path, required=True)
    ap.add_argument("--tasks", nargs="+", default=["console-full", "console-diff"])
    ap.add_argument("--conditions", nargs="+", default=["A", "B", "C", "D"])
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()
    order = list(itertools.product(args.tasks, args.conditions, range(1, args.reps + 1)))
    random.Random(args.seed).shuffle(order)
    args.runs.mkdir(parents=True, exist_ok=True)
    (args.runs / "order.json").write_text(json.dumps(order) + "\n")
    with ThreadPoolExecutor(args.workers) as pool:
        list(pool.map(lambda item: trial(args, *item), order))


if __name__ == "__main__":
    main()
