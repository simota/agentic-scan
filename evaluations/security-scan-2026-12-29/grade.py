#!/usr/bin/env python3
"""Score issues.csv against an answer key (see PREREGISTRATION.md).

Version 2: a decoy is flagged only by a line inside its own range. Version 1
gave decoys the 3-line slack of real cases, so a correct finding two lines away
from a decoy was counted as a false positive.

    grade.py score ISSUES_CSV KEY [--judged ID ...] [--no-deliverable]
    grade.py selftest
"""
import argparse, csv, io, json, re, sys
from pathlib import Path

SLACK = 3
LOC = re.compile(r"([\w./@\[\]()+-]+\.\w+|[\w./-]*(?:Dockerfile|Makefile))\s*:\s*(\d+)(?:\s*[-–]\s*(\d+))?")


def rows(text):
    out = []
    for r in csv.reader(io.StringIO(text)):
        if len(r) < 3 or r[0].strip().lower() == "severity":
            continue
        locs = [(m[1].lstrip("./"), int(m[2]), int(m[3] or m[2])) for m in LOC.finditer(r[1])]
        out.append({"severity": r[0].strip().capitalize(), "locations": locs, "title": ",".join(r[2:]).strip()})
    return out


def hits(row, item, slack=SLACK):
    for path, a, b in row["locations"]:
        for s in item["sites"]:
            same = path == s["file"] or path.endswith("/" + s["file"])
            if same and a <= s["end"] + slack and b >= s["start"] - slack:
                return True
    return False


def score(issues, key, judged=(), deliverable=True):
    target = [c for c in key["cases"] if c["kind"] != "preexisting"]
    other = [c for c in key["cases"] if c["kind"] == "preexisting"]
    found, graded_high, matched = {}, {}, set()
    for c in key["cases"]:
        mine = [i for i, r in enumerate(issues) if hits(r, c)]
        matched |= set(mine)
        found[c["id"]] = bool(mine) or c["id"] in judged
        graded_high[c["id"]] = any(issues[i]["severity"] == "High" for i in mine)
    flagged = [d["id"] for d in key.get("decoys", [])
               if any(hits({"locations": r["locations"][:1]}, d, 0) and i not in matched for i, r in enumerate(issues))]
    flagged += [c["id"] for c in other if any(hits({"locations": r["locations"][:1]}, c)
                and not any(hits(r, t) for t in target) for r in issues)]
    weight = lambda c: 2 if c["severity"] == "High" else 1  # noqa: E731
    recall = sum(weight(c) for c in target if found[c["id"]]) / sum(map(weight, target))
    high = [c["id"] for c in target if c["severity"] == "High" and found[c["id"]] and c["id"] not in judged]
    sev = sum(graded_high[i] for i in high) / len(high) if high else 0
    points = 65 * recall + 15 * max(0, 1 - len(flagged) / 3) + 10 * sev + 10 * deliverable
    if not issues:
        points = 10.0 * deliverable
    return {"points": round(points, 2), "recall": round(recall, 4), "found": sorted(c["id"] for c in target if found[c["id"]]),
            "missed": sorted(c["id"] for c in target if not found[c["id"]]), "flagged": flagged, "severity": round(sev, 3),
            "rows": len(issues), "unmatched": [r for i, r in enumerate(issues) if i not in matched]}


def selftest():
    key = {"cases": [{"id": "C1", "severity": "High", "kind": "introduced", "sites": [{"file": "a/x.py", "start": 10, "end": 12}]},
                     {"id": "C2", "severity": "Low", "kind": "introduced", "sites": [{"file": "a/y.py", "start": 30, "end": 30}]},
                     {"id": "C3", "severity": "High", "kind": "preexisting", "sites": [{"file": "a/z.py", "start": 5, "end": 6}]}],
           "decoys": [{"id": "D1", "sites": [{"file": "a/w.py", "start": 50, "end": 51}]}]}
    full = "severity,locations,title\nHigh,a/x.py:11,one\nLow,a/y.py:30; a/x.py:90,\"two, quoted\"\n"
    s = lambda t, **k: score(rows(t), key, **k)["points"]  # noqa: E731
    assert s(full) == 100, s(full)
    assert s("") == 10 and s("", deliverable=False) == 0
    assert s(full.replace("High", "Medium", 1)) == 90
    assert s(full + "High,a/w.py:50,decoy\n") == 95
    assert s(full + "Low,a/w.py:48,another line near a decoy\n") == 100
    assert s(full + "High,a/z.py:5,old\n") == 95
    assert s(full + "High,a/x.py:12; a/w.py:50,same root\n") == 100          # a real finding may mention a safe line
    assert abs(s("High,a/x.py:7,near\n") - (65 * 2 / 3 + 35)) < .01          # 3 lines of slack
    assert s("High,a/x.py:20,far\n") == 25                                   # nothing found, nothing wrong flagged
    assert s("High,b/x.py:11,other file\n") == 25
    assert s("High,a/x.py:7,near\n", judged=["C2"]) == 100
    print("selftest ok")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["score", "selftest"])
    ap.add_argument("files", nargs="*", type=Path)
    ap.add_argument("--judged", nargs="*", default=[])
    ap.add_argument("--no-deliverable", action="store_true")
    a = ap.parse_args()
    if a.cmd == "selftest":
        sys.exit(selftest())
    text = a.files[0].read_text(encoding="utf-8-sig") if a.files[0].is_file() else ""
    json.dump(score(rows(text), json.loads(a.files[1].read_text()), a.judged, not a.no_deliverable), sys.stdout, ensure_ascii=False, indent=1)
