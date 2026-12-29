#!/usr/bin/env python3
"""plan.py : create the 24 adoption work dirs in the preregistered order; writes plan.json (with conditions) and launch.txt (ids, repo, has-skill only)."""
import json, random, subprocess, sys
from pathlib import Path
S = Path(__file__).resolve().parents[1]
cells = [(repo, c, n) for repo in ("parcelkit", "shiftboard") for c in "ABCD" for n in (1, 2, 3)]
random.Random(20261229).shuffle(cells); plan = []
for repo, c, n in cells:
    o = subprocess.run([sys.executable, S/"ev/mk.py", "-" if c == "C" else S/f"cond/{c}/security-scan", S/"holdout"/repo, "adopt", repo], capture_output=True, text=True, check=True).stdout.split()
    rec = json.loads((S/"ev/map.jsonl").read_text().splitlines()[-1]); plan.append({**rec, "cond": c, "rep": n, "order": len(plan) + 1})
(S/"ev/plan.json").write_text(json.dumps(plan, indent=0))
for p in plan: print(p["order"], p["id"], p["repo"], "skill" if p["cond"] != "C" else "none")
