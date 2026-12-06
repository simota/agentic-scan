#!/usr/bin/env python3
"""Measure immutable Git skill payloads, without treating bytes as model tokens."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--ref", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    repo = args.repo.resolve()
    commit = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "--verify",
                                      "--end-of-options", args.ref + "^{commit}"]).decode().strip()
    raw = subprocess.check_output(["git", "-C", str(repo), "ls-tree", "-rz", "--full-tree", commit])
    paths = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        info, path = record.split(b"\t", 1)
        mode, kind, sha = info.split()
        if kind == b"blob":
            paths[path.decode("utf-8", "surrogateescape")] = sha.decode()
    names = sorted(name for name in {p.split("/")[0] for p in paths}
                   if f"{name}/Makefile" in paths and f"{name}/skills/{name}/SKILL.md" in paths)
    selected = [p for p in paths if any(p.startswith(f"{n}/skills/{n}/") for n in names)]
    process = subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    records, cache = [], {}
    try:
        for path in selected:
            sha = paths[path]
            if sha not in cache:
                process.stdin.write((sha + "\n").encode())
                process.stdin.flush()
                header = process.stdout.readline().split()
                if len(header) != 3 or header[1] != b"blob":
                    raise RuntimeError(header)
                cache[sha] = process.stdout.read(int(header[2]))
                process.stdout.read(1)
            data = cache[sha]
            records.append({"path": path, "bytes": len(data),
                            "sha256": hashlib.sha256(data).hexdigest()})
    finally:
        process.stdin.close()
        process.stdout.close()
        process.wait()
    duplicates = defaultdict(list)
    for record in records:
        duplicates[record["sha256"]].append(record)
    groups = [items for items in duplicates.values() if len(items) > 1]
    result = {"commit": commit, "skills": names, "payload_files": len(records),
              "payload_bytes": sum(r["bytes"] for r in records),
              "skill_md_bytes": sum(r["bytes"] for r in records if r["path"].endswith("/SKILL.md")),
              "reference_bytes": sum(r["bytes"] for r in records if "/reference/" in r["path"]),
              "duplicate_groups": len(groups),
              "duplicate_bytes_beyond_one_copy": sum(g[0]["bytes"] * (len(g) - 1) for g in groups),
              "model_tokens": None, "actual_model_exposure": None,
              "measurement_note": "Immutable file bytes; neither model tokens nor observed model input.",
              "files": records}
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "files"}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
