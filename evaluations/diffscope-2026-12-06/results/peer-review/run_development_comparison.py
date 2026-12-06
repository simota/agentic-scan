#!/usr/bin/env python3
"""Run the fixed diagnostic set three times per supplied script, in fixed random order."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-script", type=Path, required=True)
    parser.add_argument("--candidate-script", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    paths = {"A": args.baseline_script.resolve(), "B": args.candidate_script.resolve()}
    runner = Path(__file__).with_name("development_repro.py")
    schedule = [(condition, rep) for condition in paths for rep in range(1, 4)]
    random.Random(20261206).shuffle(schedule)
    manifest = {"seed": 20261206, "repeats": 3, "order": schedule,
                "wrapper_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "evaluator_sha256": hashlib.sha256(runner.read_bytes()).hexdigest(),
                "expectations_sha256": hashlib.sha256(runner.with_name("development_expectations.json").read_bytes()).hexdigest(),
                "scripts": {k: {"path": str(v), "sha256": hashlib.sha256(v.read_bytes()).hexdigest()}
                            for k, v in paths.items()}}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    rows = []
    for sequence, (condition, rep) in enumerate(schedule, 1):
        directory = out / f"trial-{sequence:02}"
        directory.mkdir()
        script = directory / "scope.py"
        shutil.copyfile(paths[condition], script)
        command = [sys.executable, str(runner), "--script", str(script),
                   "--out-dir", str(directory / "observations"), "--assert-core"]
        start = time.perf_counter()
        try:
            result = subprocess.run(command, capture_output=True, timeout=60)
            code, stdout, stderr = result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired as exc:
            code, stdout, stderr = 124, exc.stdout or b"", exc.stderr or b""
        elapsed = time.perf_counter() - start
        (directory / "stdout.txt").write_bytes(stdout)
        (directory / "stderr.txt").write_bytes(stderr)
        path = directory / "observations/core-results.json"
        core = json.loads(path.read_bytes()) if path.exists() else {}
        criteria = core.get("core_criteria", {})
        row = {"sequence": sequence, "condition": condition, "repeat": rep,
               "exit_code": code, "elapsed_seconds_including_fixtures": elapsed,
               "score": 20 * sum(value is True for value in criteria.values()),
               "core_criteria": criteria, "case_count": core.get("case_count", 0),
               "case_errors": core.get("case_errors"), "command": command}
        rows.append(row)
        (out / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
        print(json.dumps(row), flush=True)
    return 0 if all(r["exit_code"] == 0 and r["score"] == 100 and r["case_count"] == 13 and not r["case_errors"]
                    for r in rows if r["condition"] == "B") else 1


if __name__ == "__main__":
    sys.exit(main())
