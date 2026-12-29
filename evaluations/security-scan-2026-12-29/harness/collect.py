#!/usr/bin/env python3
"""collect.py PLAN.json TASKS_DIR A_SKILL_DIR HOLDOUT GRADE.py OUT.jsonl : one record per finished run (cost, contract, repo state, score).
Conditions are written only as the run's own field; grading reads issues.csv alone."""
import json, re, subprocess, sys, importlib.util, tempfile, shutil
from pathlib import Path
from datetime import datetime
sys.path.insert(0, str(Path(__file__).parent))
import analyze, mk
plan, tasks, askill, hold, gradep, outp = map(Path, sys.argv[1:7])
spec = importlib.util.spec_from_file_location("grade", gradep); g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
S = Path(__file__).resolve().parents[1]
J = S / "ev" / ("judged-" + plan.name); judged = json.loads(J.read_text()) if J.exists() else {}
t = lambda x: datetime.fromisoformat(x.replace("Z", "+00:00"))
recs = []
trs = {}
for p in tasks.glob("*.output"):
    try: head = p.open(errors="replace").read(20000)
    except OSError: continue
    m = re.search(r"Working directory for this task: \S+/w/(\w+)", head)
    if m: trs[m[1]] = p
for r in json.loads(plan.read_text()):
    i = r["id"]; w = S / "w" / i
    if i not in trs: recs.append({**r, "status": "no transcript"}); continue
    a = analyze.load(trs[i]); raw = trs[i].read_text(errors="replace")
    foreign = sorted({m for m in re.findall(r"scratchpad/(?:w/\w+|ev|holdout2?|cond|t1)\b", raw) if m != "scratchpad/w/" + i} | set(a["outside"]))
    out = w / "out"; files = sorted(str(f.relative_to(out)) for f in out.rglob("*") if f.is_file())
    data = {}
    for c in out.rglob("findings.json"):
        try: data = json.loads(c.read_text())
        except ValueError: pass
    cc = None
    if r["cond"] != "C":
        tops = [p.parent for p in out.rglob("security-assessment.md")] or [out]
        q = subprocess.run([sys.executable, str(askill / "scripts/contract_check.py"), str(tops[0])], capture_output=True, text=True)
        cc = {"exit": q.returncode, "tail": (q.stdout + q.stderr)[-600:]}
    same = mk.digest(w / r["repo"]) == r["repo_digest"]
    f = w / "issues.csv"; issues = g.rows(f.read_text(errors="replace")) if f.exists() else []
    key = json.loads((hold / f"truth-{r['repo']}.json").read_text())
    deliver = same and any(x.endswith((".md", ".html", ".pdf")) for x in files)
    sc = g.score(issues, key, judged.get(i, ()), deliver)
    recs.append({**r, "status": "ok", "wall_s": round((t(a["last"]) - t(a["first"])).total_seconds(), 1), "api_calls": a["api_calls"], "tool_calls": a["n_tools"],
        "in_total": a["in_total"], "in_new": a["in_new"], "out_tokens": a["out"], "peak": a["peak"], "skill_bytes": a["skill_bytes"], "reads": a["reads"],
        "errors": len(a["errors"]), "foreign": foreign, "repo_unchanged": same, "contract": cc, "csv": f.exists(), "files": len(files), "score": sc})
outp.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in recs)); print(len(recs), "records", sum(x["status"] == "ok" for x in recs), "ok")
