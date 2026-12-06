#!/usr/bin/env python3
"""Extract the frozen CLI versions from Git and verify their recorded hashes.

This prepares CLI replay assets, not an isolated LLM evaluation filesystem.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    repo = here.parents[1]
    candidate2 = json.loads((here / "candidate-2-freeze.json").read_bytes())
    versions = {
        "A": ("e2c07bc40d0d4370cc0b0d5aeb785418f2d631f5",
              "architecture-scan/skills/architecture-scan/scripts/diffscope.py",
              "5df1d42edb3234842e955826bcce9e74e3c7963dcb0889f9d30662946f171c3c"),
        "B1": ("050b2322cda5f8bd00ccb08b53deda944b065707", "shared/diffscope.py",
               "e5a5729701eeb7f07903ffbe65aa0f64c58804b0bd637567db6dc132145dc2a1"),
        "B2": (candidate2["candidate_remote_commit"], "shared/diffscope.py",
               candidate2["candidate_script_sha256"]),
    }
    out = args.out.resolve()
    if out == repo or repo in out.parents:
        parser.error("replay output must be outside the checkout")
    out.mkdir(parents=True, exist_ok=False)
    rows = {}
    for name, (commit, path, expected) in versions.items():
        data = subprocess.check_output(["git", "-C", str(repo), "show", f"{commit}:{path}"])
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            raise RuntimeError(f"{name}: immutable source hash mismatch")
        script = out / f"{name}.py"
        script.write_bytes(data)
        rows[name] = {"commit": commit, "path": path, "script": str(script), "sha256": actual}
    (out / "versions.json").write_text(json.dumps(rows, indent=2) + "\n")
    for name, pairs in (("contract1-candidate1", (("p17", "A"), ("r42", "B1"))),
                        ("contract1-candidate2", (("p17", "A"), ("r42", "B2")))):
        manifest = {"freeze_authorized": True, "candidates": [
            {"label": label, "script": rows[version]["script"], "sha256": rows[version]["sha256"]}
            for label, version in pairs]}
        (out / f"{name}.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
