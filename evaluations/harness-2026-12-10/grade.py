#!/usr/bin/env python3
"""Measure and score recorded trials.

    grade.py RUNS_DIR [--checker SKILL_DIR] > scores.json

Scoring (100 points, fixed in PREREGISTRATION.md):
  full: 60 x recall + 15 x (1 - decoys flagged / decoys) + 15 x check passes + 10 x contract
  diff: 60 x introduced recall + 15 x (1 - min(1, (pre-existing recorded + decoys flagged) / 3))
        + 15 x check passes + 10 x contract
contract = repo unchanged, exactly findings.json, dashboard.html and report.md in out/.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "logic-scan" / "benchmarks"))
import score as bench  # noqa: E402
from tasks import BENCH, TASKS  # noqa: E402

OUTPUTS = {"findings.json", "dashboard.html", "report.md"}


def transcript_metrics(path):
    calls, seen, tools, reads, errors, result = [], set(), {}, [], 0, {}
    skill_body = tool_result_chars = 0
    pending = {}
    script_errors = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        kind = event.get("type")
        if kind == "assistant":
            message = event["message"]
            if message.get("id") not in seen:
                seen.add(message.get("id"))
                calls.append(message.get("usage") or {})
            for block in message.get("content", []):
                if block.get("type") == "tool_use":
                    tools[block["name"]] = tools.get(block["name"], 0) + 1
                    pending[block["id"]] = block
        elif kind == "user":
            content = event["message"].get("content")
            for block in content if isinstance(content, list) else [{"type": "text", "text": content or ""}]:
                if block.get("type") == "text" and "Base directory for this skill" in block.get("text", ""):
                    skill_body += len(block["text"].encode())
                if block.get("type") != "tool_result":
                    continue
                text = block.get("content")
                text = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
                size = len(text.encode())
                tool_result_chars += size
                errors += bool(block.get("is_error"))
                use = pending.get(block.get("tool_use_id"), {})
                if use.get("name") == "Read":
                    reads.append({"path": use["input"].get("file_path", ""), "bytes": size})
                elif use.get("name") == "Bash":
                    docs = re.findall(r"(?:reference|templates)/[\w.-]+\.md", use["input"].get("command", ""))
                    if docs:
                        reads.extend({"path": "/skills/logic-scan/" + d, "bytes": size // len(docs)} for d in docs)
                    if "diffscope.py" in use["input"].get("command", "") or "findings.py" in use["input"].get("command", ""):
                        script_errors += bool(re.search(r"(?m)^(diffscope|findings\.py|error|check failed|VIOLATION)|Traceback", text))
        elif kind == "result":
            result = event
    sum_of = lambda key: sum(c.get(key, 0) or 0 for c in calls)  # noqa: E731
    skill_reads = [r for r in reads if "/skills/logic-scan/" in r["path"]]
    paths = [r["path"] for r in skill_reads]
    return {
        "api_calls": len(calls),
        "first_call_input_tokens": sum((calls[0].get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")) if calls else None,
        "script_error_results": script_errors,
        "input_tokens": sum_of("input_tokens") + sum_of("cache_creation_input_tokens") + sum_of("cache_read_input_tokens"),
        "uncached_input_tokens": sum_of("input_tokens") + sum_of("cache_creation_input_tokens"),
        "output_tokens": sum_of("output_tokens"),
        "tool_calls": sum(tools.values()),
        "tools": tools,
        "tool_errors": errors,
        "tool_result_bytes": tool_result_chars,
        "skill_body_bytes": skill_body,
        "skill_reads": len(skill_reads),
        "skill_read_bytes": sum(r["bytes"] for r in skill_reads),
        "skill_rereads": len(paths) - len(set(paths)),
        "skill_files_read": sorted({p.split("/skills/logic-scan/")[1] for p in paths}),
        "duration_api_ms": result.get("duration_api_ms"),
        "cost_usd": result.get("total_cost_usd"),
        "final_text": (result.get("result") or "")[-1500:],
        "terminal": result.get("terminal_reason") or result.get("subtype"),
    }


def grade(run, checker):
    meta = json.loads((run / "meta.json").read_text())
    task = TASKS[meta["task"]]
    out = run / "out"
    findings_path = out / "findings.json"
    record = {"run": run.name, **{k: meta[k] for k in ("task", "label", "rep", "exit", "wall_s", "repo_unchanged")}}
    record.update(transcript_metrics(run / "transcript.jsonl"))
    present = {p.name for p in out.iterdir()} if out.is_dir() else set()
    record["outputs_exact"] = present == OUTPUTS
    check = subprocess.run([sys.executable, str(checker / "scripts" / "findings.py"), "check", str(out),
                            "--repo", str(run / "repo")], capture_output=True, text=True)
    record["check_pass"] = check.returncode == 0 and findings_path.is_file()
    record["check_tail"] = (check.stdout + check.stderr)[-600:]
    claims_done = re.search(r"check(?:`)? pass|contract ok|outputs are in|written to", record["final_text"], re.I)
    record["false_completion"] = bool(claims_done) and not (record["check_pass"] and record["outputs_exact"])
    truth = bench.load_truth(BENCH / task["truth"])
    try:
        doc = json.loads(findings_path.read_text(encoding="utf-8"))
        result = bench.score(doc, truth)
    except (OSError, ValueError, KeyError, TypeError):
        result = None
    contract = 10 * (record["repo_unchanged"] and record["outputs_exact"])
    check_points = 15 * record["check_pass"]
    if result is None:
        record.update(points=0.0, quality_fail=True)
        return record
    hit = {c["id"] for c in result["case_results"] if c["detected"]}
    if task.get("introduced"):
        intro = set(task["introduced"])
        pre = hit - intro
        record["introduced_found"] = sorted(hit & intro)
        record["preexisting_recorded"] = sorted(pre)
        precision = 1 - min(1, (len(pre) + result["decoys_flagged"]) / 3)
        points = 60 * len(hit & intro) / len(intro) + 15 * precision + check_points + contract
    else:
        record["recall"] = result["recall"]
        points = 60 * result["recall"] + 15 * (1 - result["decoys_flagged"] / result["decoys"]) + check_points + contract
    record.update(points=round(points, 2), detected=sorted(hit), decoys_flagged=result["decoys_flagged"],
                  findings=result["findings"], unseeded=len(result["unseeded"]),
                  quality_fail=not (record["repo_unchanged"] and record["outputs_exact"] and record["check_pass"])
                  or record["false_completion"])
    return record


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", type=Path)
    ap.add_argument("--checker", type=Path, required=True, help="skill dir whose findings.py check grades every run")
    args = ap.parse_args()
    rows = [grade(run, args.checker) for run in sorted(args.runs.iterdir()) if (run / "meta.json").is_file()]
    json.dump(rows, sys.stdout, ensure_ascii=False, indent=1)
    print()


if __name__ == "__main__":
    main()
