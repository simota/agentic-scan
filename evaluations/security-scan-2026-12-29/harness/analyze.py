#!/usr/bin/env python3
"""analyze.py TRANSCRIPT.jsonl... : exposure and cost of each subagent run (aggregates only)."""
import json, sys, re, collections
from pathlib import Path
KNOWN = {n for c in "AB" for q in (Path(__file__).resolve().parents[1] / "cond" / c / "security-scan").rglob("*") if q.is_file()
         for n in [q.name if q.suffix == ".md" else "scripts/" + q.name]}
def load(p):
    SAVED = {}
    calls, order, tools, reads, errs, outside, bash = {}, [], collections.Counter(), collections.defaultdict(int), [], set(), []
    pend = {}; first = last = None; model = None; prompt = ""
    for line in open(p, errors="replace"):
        try: e = json.loads(line)
        except ValueError: continue
        ts = e.get("timestamp"); first = first or (ts if e.get("type") == "user" else None); last = ts or last
        m = e.get("message") or {}; c = m.get("content")
        if e.get("type") == "assistant":
            model = m.get("model", model); calls[m.get("id")] = m.get("usage") or {}
            for b in c or []:
                if b.get("type") == "tool_use":
                    tools[b["name"]] += 1; pend[b["id"]] = b
                    s = json.dumps(b["input"], ensure_ascii=False)
                    for x in re.findall(r"/home/user/agentic-scan[^\s\"']*|/tmp/claude-0/s/\d+/scratchpad/(?:ev|t1)[^\s\"']*", s): outside.add(x[:120])
        elif e.get("type") == "user":
            if isinstance(c, str): prompt = prompt or c; continue
            for b in c or []:
                if b.get("type") == "text" and not prompt: prompt = b["text"]
                if b.get("type") != "tool_result": continue
                t = b.get("content"); t = t if isinstance(t, str) else json.dumps(t, ensure_ascii=False)
                u = pend.get(b.get("tool_use_id"), {}); inp = u.get("input", {}); n = len(t.encode())
                key = None; tgt = inp.get("file_path", "") if u.get("name") == "Read" else inp.get("command", "") if u.get("name") == "Bash" else json.dumps(inp)
                docs = [d for d in re.findall(r"([\w*{},-]+\.md|scripts/\w+\.py)", tgt) if d in KNOWN or re.search(r"[*{,]", d)]
                docs += SAVED.get(tgt.split("/")[-1], []) if u.get("name") == "Read" else [d for k, v in SAVED.items() if k in tgt for d in v]
                for f in re.findall(r"saved to: \S*?/([\w.-]+\.txt)", t):
                    if docs: SAVED[f] = docs
                if u.get("name") in ("Read", "Grep") or re.search(r"\b(cat|sed|head|tail|grep|less|awk)\b", tgt):
                    for d in set(docs): reads[d] += n // len(set(docs))
                if b.get("is_error") or re.search(r"Exit code [1-9]|Traceback|refused|VIOLATION|check failed", t[:3000]): errs.append((u.get("name"), tgt[:160].replace("\n", " "), t[:300].replace("\n", " ")))
    s = lambda k: sum((u.get(k) or 0) for u in calls.values())
    return dict(model=model, api_calls=len(calls), tools=dict(tools), n_tools=sum(tools.values()),
        in_total=s("input_tokens") + s("cache_creation_input_tokens") + s("cache_read_input_tokens"),
        in_new=s("input_tokens") + s("cache_creation_input_tokens"), out=s("output_tokens"),
        peak=max((sum((u.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")) for u in calls.values()), default=0),
        skill_bytes=sum(reads.values()), reads=dict(reads), errors=errs, outside=sorted(outside), first=first, last=last, prompt=prompt)
if __name__ == "__main__":
    for p in sys.argv[1:]:
        r = load(p); w = re.search(r"/w/(\w+)", r["prompt"]); print("==", w and w.group(1), r["model"], r["first"], r["last"])
        print({k: r[k] for k in ("api_calls", "n_tools", "tools", "in_total", "in_new", "out", "peak", "skill_bytes")})
        print(" reads", r["reads"]); print(" outside", r["outside"][:6])
        for e in r["errors"][:14]: print("  ERR", e)
