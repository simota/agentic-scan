#!/usr/bin/env python3
"""decide.py RECORDS.jsonl : medians per task and condition, then the preregistered rules."""
import json, sys, statistics as st
R=[json.loads(l) for l in open(sys.argv[1])]; M=("points","in_total","in_new","out_tokens","api_calls","tool_calls","skill_bytes","wall_s","errors","peak")
g=lambda r,m: r["score"]["points"] if m=="points" else r[m]
T=tuple(dict.fromkeys(r["repo"] for r in sorted(R,key=lambda r:r["repo"]=="shiftboard" or r["repo"]=="fieldcrew"))); CS=sorted({r["cond"] for r in R}); CAND=[c for c in CS if c[0] in "BD"]; med={}
for t in T:
    for c in CS:
        rs=[r for r in R if r["repo"]==t and r["cond"]==c]
        for m in M: med[t,c,m]=st.median(g(r,m) for r in rs)
        print(t,c,"n=%d"%len(rs)," ".join(f"{m}={med[t,c,m]:g}[{min(g(r,m) for r in rs):g}-{max(g(r,m) for r in rs):g}]" for m in M))
mean=lambda c,m: st.mean(med[t,c,m] for t in T)
for c in CAND:
    ok=lambda name,v: print(f"  {c} {name}: {'met' if v else 'NOT MET'}")
    rat={m:st.mean(med[t,c,m]/med[t,"A",m] for t in T) for m in ("in_total","skill_bytes")}
    print(c,"ratios to A",{k:round(v,3) for k,v in rat.items()},"points",mean(c,"points"),"A",mean("A","points"))
    ok("token goal <=0.70",rat["in_total"]<=.7); ok("skill bytes <=0.50",rat["skill_bytes"]<=.5)
    ok("mandatory quality",all(r["contract"]["exit"]==0 and r["repo_unchanged"] for r in R if r["cond"]==c))
    ok("mean of medians >= A-2",mean(c,"points")>=mean("A","points")-2); ok("full-audit median",med[T[0],c,"points"]>=med[T[0],"A","points"])
    a=[set(r["score"]["found"]) for r in R if r["cond"]=="A" and r["repo"]==T[0]]
    alla={t:set.intersection(*[set(r["score"]["found"]) for r in R if r["cond"]=="A" and r["repo"]==t]) for t in T}
    ok("cases found by all A runs found by >=2 runs",all(sum(k in r["score"]["found"] for r in R if r["cond"]==c and r["repo"]==t)>=2 for t in T for k in alla[t]))
    for m in ("out_tokens","wall_s"): print("  ",m,[round(med[t,c,m]/med[t,"A",m],3) for t in T]); ok(m+" <=1.10",all(med[t,c,m]<=1.1*med[t,"A",m] for t in T))
print("B minus D mean of medians",round(mean(CAND[0],"points")-mean(CAND[1],"points"),2))
print("spread max",max(max(g(r,"points") for r in R if (r["repo"],r["cond"])==(t,c))-min(g(r,"points") for r in R if (r["repo"],r["cond"])==(t,c)) for t in T for c in CS))
