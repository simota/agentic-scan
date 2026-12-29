#!/usr/bin/env python3
"""rescore.py [--drop CASE_ID]... : grade the saved issues.csv of every run again and compare with the saved records.

Exits 1 if a score differs from its record. --drop leaves out a decoy (sensitivity check) and prints the medians instead.
"""
import argparse, json, statistics, sys
from pathlib import Path
sys.dont_write_bytecode = True
H = Path(__file__).resolve().parent
sys.path.insert(0, str(H))
import grade
drop = argparse.ArgumentParser(); drop.add_argument("--drop", action="append", default=[]); drop = drop.parse_args().drop
bad, cells = 0, {}
for n in (1, 2):
    for r in map(json.loads, (H / f"records-round{n}.jsonl").read_text().splitlines()):
        key = json.loads((H / "tasks" / f"truth-{r['repo']}.json").read_text())
        key["decoys"] = [d for d in key["decoys"] if d["id"] not in drop]
        rows = grade.rows((H / "issues" / f"{r['id']}.csv").read_text(errors="replace"))
        points = grade.score(rows, key, (), r["repo_unchanged"] and r["files"] > 0)["points"]
        bad += points != r["score"]["points"]
        cells.setdefault((n, r["repo"], r["cond"]), []).append(points)
for (n, repo, cond), p in sorted(cells.items()): print(f"round {n} {repo:10} {cond:2} median {statistics.median(p):g} {sorted(p)}")
if drop: sys.exit(0)
print("differs from the records:", bad); sys.exit(bad > 0)
