#!/usr/bin/env python3
"""Verify the documented link path and standalone payloads without global installation.

This is a filesystem/CLI check. Reading SKILL.md here is not model exposure.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    repo, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    links = out / "linked"
    links.mkdir()
    standalone = out / "standalone"
    fixture = out / "fixture"
    fixture.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="Installation Fixture", GIT_COMMITTER_NAME="Installation Fixture",
               GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_EMAIL="fixture@example.invalid",
               GIT_AUTHOR_DATE="2001-01-01T00:00:00+00:00", GIT_COMMITTER_DATE="2001-01-01T00:00:00+00:00",
               PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(out))
    for key in ("MAKEFLAGS", "MAKEFILES", "MFLAGS", "GNUMAKEFLAGS", "ONLY", "PYTHONPATH"):
        env.pop(key, None)
    commands = []

    def run(argv, cwd=out):
        completed = subprocess.run(list(map(str, argv)), cwd=cwd, env=env,
                                   capture_output=True, timeout=30)
        commands.append({"argv": list(map(str, argv)), "cwd": str(cwd), "exit_code": completed.returncode,
                         "stdout": completed.stdout.decode("utf-8", "backslashreplace"),
                         "stderr": completed.stderr.decode("utf-8", "backslashreplace")})
        if completed.returncode:
            raise RuntimeError(commands[-1])
        return completed.stdout

    def git(*argv):
        return run(["git", "-C", fixture, *argv])

    git("init", "-q", "-b", "main")
    paths = ["src/[route]/one.txt", "src/r/one.txt"]
    for path in paths:
        target = fixture / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("one\ntwo\nthree\nfour\n")
    git("add", "-A")
    git("commit", "-qm", "base")
    git("checkout", "-qb", "feature")
    (fixture / paths[0]).write_text("changed\ntwo\nthree\nfour\n")
    (fixture / paths[1]).write_text("one\ntwo\nthree\nchanged\n")
    git("add", "-A")
    git("commit", "-qm", "change")
    source_sha = digest(repo / "shared/diffscope.py")
    skills = [path.parent.name for path in sorted(repo.glob("*/Makefile"))
              if (path.parent / "skills" / path.parent.name / "SKILL.md").is_file()]
    assert len(skills) == 12, skills
    results = []
    try:
        for action in ("link", "status"):
            run(["make", "--no-print-directory", "-C", repo, action,
                 f"SKILLS_DIR={links}", "AGENT=codex", f"PYTHON={sys.executable}"])
        for skill in skills:
            payload = repo / skill / "skills" / skill
            linked = links / skill
            assert linked.is_symlink() and linked.resolve() == payload.resolve(), skill
            copy = standalone / skill
            shutil.copytree(payload, copy, symlinks=True,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            expected_hashes = {str(path.relative_to(payload)): digest(path)
                               for path in payload.rglob("*") if path.is_file() and "__pycache__" not in path.parts}
            for relative, expected in expected_hashes.items():
                assert digest(linked / relative) == expected
                assert digest(copy / relative) == expected
            assert "reference/diff-mode.md" in (linked / "SKILL.md").read_text()
            for route, root in (("linked", linked), ("standalone", copy)):
                script = root / "scripts/diffscope.py"
                assert digest(script) == source_sha
                output = out / f"{skill}-{route}.json"
                run([sys.executable, script, "scope", fixture, "--base", "main", "--out", output])
                document = json.loads(output.read_bytes())
                assert {entry["path"]: entry["changed"] for entry in document["files"]} == {
                    paths[0]: [[1, 1]], paths[1]: [[4, 4]]}
                locations = {paths[0] + ":1": "changed", paths[0] + ":4": "file", paths[1] + ":4": "changed"}
                verdicts = json.loads(run([sys.executable, script, "locate", output, *locations, "--json"]))
                assert verdicts == locations
                results.append({"skill": skill, "route": route, "passed": True, "script_sha256": source_sha,
                                "skill_sha256": digest(root / "SKILL.md"),
                                "reference_sha256": digest(root / "reference/diff-mode.md"),
                                "payload_files_verified": len(expected_hashes)})
        run(["make", "--no-print-directory", "-C", repo, "unlink",
             f"SKILLS_DIR={links}", "AGENT=codex", f"PYTHON={sys.executable}"])
        assert all(not os.path.lexists(links / name) for name in skills)
    finally:
        (out / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
        (out / "results.json").write_text(json.dumps({"kind": "installation CLI verification",
            "model_exposure": "not measured; no model ran", "global_installation": False,
            "tested_routes": results}, indent=2) + "\n")
    print(json.dumps({"skills": len(skills), "routes_passed": len(results), "sha256": source_sha,
                      "global_installation": False}))


if __name__ == "__main__":
    main()
