#!/usr/bin/env python3
"""Summarise grade.py rows per task and condition and apply PREREGISTRATION.md.

    summarize.py scores.json [--important console-full]
"""
import argparse
import json
from statistics import median

METRICS = ("points", "input_tokens", "first_call_input_tokens", "api_calls", "tool_calls", "tool_result_bytes",
           "skill_read_bytes", "script_error_results", "duration_api_ms", "wall_s", "cost_usd")


def table(rows):
    cells = {}
    for row in rows:
        cells.setdefault((row["task"], row["label"]), []).append(row)
    out = {}
    for key, group in sorted(cells.items()):
        out[key] = {"n": len(group), "quality_fail": sum(r["quality_fail"] for r in group),
                    "false_completion": sum(bool(r.get("false_completion")) for r in group),
                    "points_all": [r["points"] for r in group]}
        for metric in METRICS:
            values = [r.get(metric) for r in group if r.get(metric) is not None]
            out[key][metric] = median(values) if values else None
    return out


def mean_of(cells, label, tasks, metric):
    return sum(cells[(t, label)][metric] for t in tasks) / len(tasks)


def quality_holds(cells, tasks, small, large, important):
    """Whether `small` keeps quality against `large` under the preregistered rule."""
    return (all(cells[(t, small)]["quality_fail"] == 0 for t in tasks)
            and mean_of(cells, small, tasks, "points") >= mean_of(cells, large, tasks, "points") - 2
            and cells[(important, small)]["points"] >= cells[(important, large)]["points"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scores")
    ap.add_argument("--important", default="console-full")
    args = ap.parse_args()
    rows = json.load(open(args.scores))
    cells = table(rows)
    tasks = sorted({t for t, _ in cells})
    labels = sorted({c for _, c in cells})
    for (task, label), cell in cells.items():
        print(f"{task:13} {label} n={cell['n']} qf={cell['quality_fail']} fc={cell['false_completion']} "
              f"pts={cell['points_all']} med={cell['points']} in={cell['input_tokens']} first={cell['first_call_input_tokens']} "
              f"calls={cell['api_calls']} tools={cell['tool_calls']} res={cell['tool_result_bytes']} "
              f"docs={cell['skill_read_bytes']} err={cell['script_error_results']} api_ms={cell['duration_api_ms']} "
              f"wall={cell['wall_s']} usd={cell['cost_usd']}")
    if not {"A", "B", "C", "D"} <= set(labels):
        return 0
    ratio = lambda label: sum(cells[(t, label)]["input_tokens"] / cells[(t, "A")]["input_tokens"] for t in tasks) / len(tasks)  # noqa: E731
    decision = {
        "token_ratio_vs_A": {c: round(ratio(c), 3) for c in "BCD"},
        "mean_points": {c: round(mean_of(cells, c, tasks, "points"), 2) for c in "ABCD"},
        "first_call_below_A": {c: all(cells[(t, c)]["first_call_input_tokens"] < cells[(t, "A")]["first_call_input_tokens"]
                                      for t in tasks) for c in "BCD"},
        "quality_B_vs_A": quality_holds(cells, tasks, "B", "A", args.important),
        "quality_C_vs_A": quality_holds(cells, tasks, "C", "A", args.important),
        "quality_D_vs_A": quality_holds(cells, tasks, "D", "A", args.important),
        "smaller_text_kept_on_H0": quality_holds(cells, tasks, "B", "A", args.important),
        "smaller_text_kept_on_H1": quality_holds(cells, tasks, "D", "C", args.important),
    }
    decision["harness_hypothesis_rejected"] = decision["token_ratio_vs_A"]["C"] > 0.95 or not decision["quality_C_vs_A"]
    decision["text_hypothesis_rejected"] = not decision["quality_B_vs_A"]
    decision["goal_met"] = decision["token_ratio_vs_A"]["D"] <= 0.90 and decision["first_call_below_A"]["D"]
    decision["adopt_D"] = decision["goal_met"] and decision["quality_D_vs_A"]
    print(json.dumps(decision, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
