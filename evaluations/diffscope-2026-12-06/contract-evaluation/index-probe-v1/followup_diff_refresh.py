#!/usr/bin/env python3
"""Narrow Git-only follow-up: optional locks versus diff auto-refresh."""

from pathlib import Path
import json
import shutil

import index_probe as probe


def main() -> None:
    results = []
    conditions = [
        ("c16", "0", True, False),
        ("c16", "0", False, True),
        ("c16", None, False, True),
        ("c03", "0", False, True),
        ("c15", "0", False, True),
    ]
    for number, (case_id, optional, explicit_no_locks, disable_refresh) in enumerate(conditions, 1):
        run = probe.ROOT / "diff-refresh-runs" / f"{number:02d}-{case_id}"
        run.mkdir(parents=True)
        original = probe.make_repo(run, case_id)
        repo = run / "copied"
        shutil.copytree(original, repo, symlinks=True)
        env = probe.ev.stable_environment()
        if optional is not None:
            env["GIT_OPTIONAL_LOCKS"] = optional
        command = ["git"]
        if explicit_no_locks:
            command += ["--no-optional-locks"]
        command += ["-C", str(repo), "-c", "core.fsmonitor=false"]
        if disable_refresh:
            command += ["-c", "diff.autoRefreshIndex=false"]
        command += ["diff", "--no-ext-diff", "--no-textconv", "main"]
        before = probe.index_state(repo)
        snapshot = probe.ev.snapshot_tree(repo)
        process = probe.observed_process(command, run, env)
        after = probe.index_state(repo)
        result = {
            "case": case_id, "optional_locks": optional, "explicit_no_optional_locks": explicit_no_locks,
            "diff_autoRefreshIndex_false": disable_refresh, "process": process,
            "index_before": before, "index_after": after,
            "index_bytes_changed": before["sha256"] != after["sha256"],
            "repository_findings": probe.ev.mutation_findings(snapshot, probe.ev.snapshot_tree(repo)),
        }
        probe.ev.write_json(run / "observation.json", result)
        results.append(result)
    report = {
        "purpose": "Git-only control motivated by index-probe-v1 observations; no candidate is executed",
        "candidate_scripts_executed": False, "observations": results,
    }
    probe.ev.write_json(probe.ROOT / "diff-refresh-controls.json", report)
    print(json.dumps([{key: row[key] for key in ("case", "optional_locks", "explicit_no_optional_locks",
                                               "diff_autoRefreshIndex_false", "index_bytes_changed")}
                      for row in results]))


if __name__ == "__main__":
    main()
