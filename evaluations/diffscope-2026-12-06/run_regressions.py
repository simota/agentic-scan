#!/usr/bin/env python3
"""Replay the same development regression tests against frozen scripts.

These are known development tests, not held-out tasks or model trials.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import signal
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", action="append", required=True, metavar="ID=SCRIPT")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    tests = repo / "tests/test_diffscope_contract.py"
    variants = {}
    for value in args.variant:
        name, path = value.split("=", 1)
        if name in variants:
            parser.error("duplicate variant id")
        variants[name] = Path(path).resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    temp = out / "tmp"
    temp.mkdir()
    order = [(name, repeat) for name in variants for repeat in range(1, 4)]
    random.Random(20261206).shuffle(order)
    manifest = {"kind": "known development regressions", "seed": 20261206, "repeats": 3,
                "order": order, "tests_sha256": hashlib.sha256(tests.read_bytes()).hexdigest(),
                "scripts": {name: {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                            for name, path in variants.items()}}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    rows = []
    for sequence, (name, repeat) in enumerate(order, 1):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(DIFFSCOPE_UNDER_TEST=str(variants[name]), TMPDIR=str(temp), PYTHONDONTWRITEBYTECODE="1")
        command = [sys.executable, "-m", "unittest", "discover", "-s", "tests",
                   "-p", "test_diffscope_contract.py", "-v"]
        started = time.perf_counter()
        with (out / f"trial-{sequence:02}.log").open("wb") as stream:
            proc = subprocess.Popen(command, cwd=repo, env=env, stdout=stream,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            try:
                code, timed_out = proc.wait(timeout=300), False
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                code, timed_out = 124, True
        text = (out / f"trial-{sequence:02}.log").read_text(errors="replace")
        counts = re.findall(r"^Ran (\d+) tests? in ", text, re.M)
        summaries = re.findall(r"^(OK(?: \([^\n]*\))?|FAILED \([^\n]*\))$", text, re.M)
        row = {"sequence": sequence, "variant": name, "repeat": repeat, "command": command,
               "exit_code": code, "timed_out": timed_out,
               "elapsed_seconds_including_fixtures": time.perf_counter() - started,
               "test_count": int(counts[-1]) if counts else None, "summary": summaries,
               "failures": re.findall(r"^(?:FAIL|ERROR): ([^\n]+)", text, re.M)}
        rows.append(row)
        (out / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
        print(json.dumps(row), flush=True)
    return 0 if all(r["exit_code"] == 0 and r["test_count"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
