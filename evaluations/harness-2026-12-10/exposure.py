#!/usr/bin/env python3
"""Classify how each skill file reached the model in recorded trials.

    exposure.py RUNS_DIR...
"""
import collections
import json
import re
import sys
from pathlib import Path

DOC = re.compile(r"(?:(?:reference|templates|scripts)/)?\b((?:conventions|diff-mode|findings-schema|perspectives|plan|recon|remedies|report|validation|corrections|follow-ups)\.md|[a-z_]+\.py|SKILL\.md)\b")


def classify(run):
    seen = collections.defaultdict(set)
    for line in (run / "transcript.jsonl").read_text(errors="replace").splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event.get("type") != "assistant":
            continue
        for block in event["message"].get("content", []):
            if block.get("type") != "tool_use":
                continue
            if block["name"] == "Read":
                path = block["input"].get("file_path", "")
                if "/skills/logic-scan/" in path:
                    kind = "partial" if block["input"].get("limit") or block["input"].get("offset") else "full"
                    seen[path.split("/skills/logic-scan/")[1]].add(kind)
            elif block["name"] == "Bash":
                command = block["input"].get("command", "")
                for segment in re.split(r"[;&|\n]+", command):
                    words = segment.split()
                    if not words:
                        continue
                    for doc in DOC.findall(segment):
                        if doc.endswith(".py") and words[0] in ("python3", "python"):
                            continue
                        kind = "full" if words[0] == "cat" else "partial" if words[0] in ("grep", "sed", "head", "tail", "awk", "wc") else None
                        if kind:
                            seen[doc].add(kind)
    return {doc: "full" if "full" in kinds else "partial" for doc, kinds in seen.items()}


def main():
    table = collections.defaultdict(collections.Counter)
    for root in map(Path, sys.argv[1:]):
        for run in sorted(p for p in root.iterdir() if (p / "meta.json").is_file()):
            label = json.loads((run / "meta.json").read_text())["label"]
            table[label]["runs"] += 1
            for doc, kind in classify(run).items():
                table[label][f"{doc}:{kind}"] += 1
    for label in sorted(table):
        print(label, dict(sorted(table[label].items())))


if __name__ == "__main__":
    main()
