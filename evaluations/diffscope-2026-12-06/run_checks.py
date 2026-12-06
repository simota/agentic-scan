#!/usr/bin/env python3
"""Run each existing make check and preserve failures, skips, and raw logs."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


EXPECTED_SKILLS = {
    "architecture-scan", "bug-scan", "data-integrity-scan", "infra-security-scan",
    "logic-scan", "performance-scan", "privacy-scan", "prompt-scan", "prune-scan",
    "security-scan", "test-gap-scan", "ux-scan",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--with-root", action="store_true")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    repo, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    temporary = out / "tmp"
    temporary.mkdir()
    env = dict(os.environ, TMPDIR=str(temporary), PYTHONDONTWRITEBYTECODE="1")
    for key in ("MAKEFLAGS", "MAKEFILES", "MFLAGS", "GNUMAKEFLAGS", "ONLY"):
        env.pop(key, None)
    tasks = [(p.parent.name, p.parent, "check") for p in sorted(repo.glob("*/Makefile"))
             if (p.parent / "skills" / p.parent.name / "SKILL.md").is_file()]
    discovered = {name for name, _, _ in tasks}
    if discovered != EXPECTED_SKILLS:
        failure = {"error": "suite discovery does not match the fixed 12-skill evaluation",
                   "missing": sorted(EXPECTED_SKILLS - discovered),
                   "unexpected": sorted(discovered - EXPECTED_SKILLS), "suites_executed": 0}
        (out / "discovery-error.json").write_text(json.dumps(failure, indent=2) + "\n")
        print(json.dumps(failure), file=sys.stderr)
        return 2
    if args.with_root:
        tasks.insert(0, ("root", repo, "test-root"))
    rows = []
    for label, directory, target in tasks:
        command = ["make", "--no-print-directory", "-C", str(directory), target,
                   f"PYTHON={sys.executable}"]
        started = time.perf_counter()
        with (out / f"{label}.log").open("wb") as stream:
            process = subprocess.Popen(command, env=env, stdout=stream, stderr=subprocess.STDOUT,
                                       start_new_session=True)
            timeout = False
            try:
                code = process.wait(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                timeout = True
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                code = 124
        text = (out / f"{label}.log").read_text(errors="replace")
        totals = [int(n) for n in re.findall(r"^Ran (\d+) tests? in ", text, re.M)]
        statuses = re.findall(r"^(OK(?: \([^\n]*\))?|FAILED \([^\n]*\))$", text, re.M)
        row = {"suite": label, "command": command, "exit_code": code, "timed_out": timeout,
               "elapsed_seconds": time.perf_counter() - started, "unittest_count": sum(totals),
               "unittest_summaries": statuses,
               "failure_test_names": re.findall(r"^(?:FAIL|ERROR): ([^\n]+)", text, re.M)}
        rows.append(row)
        (out / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
        print(json.dumps(row), flush=True)
    summary = {"suites": len(rows), "successful_suites": sum(r["exit_code"] == 0 for r in rows),
               "unittest_count": sum(r["unittest_count"] for r in rows),
               "failed_suites": [r["suite"] for r in rows if r["exit_code"] != 0],
               "timeouts": sum(r["timed_out"] for r in rows),
               "skipped": sum(int(n) for r in rows for s in r["unittest_summaries"]
                              for n in re.findall(r"skipped=(\d+)", s)),
               "failures": sum(len(r["failure_test_names"]) for r in rows)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 1 if summary["failed_suites"] else 0


if __name__ == "__main__":
    sys.exit(main())
