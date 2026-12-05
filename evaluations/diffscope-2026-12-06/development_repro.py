#!/usr/bin/env python3
"""Read-only diffscope audit. All mutations are isolated fixture repositories."""
import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

PARSER = argparse.ArgumentParser(description=__doc__)
PARSER.add_argument("--script", type=Path, required=True)
PARSER.add_argument("--out-dir", type=Path, required=True)
PARSER.add_argument("--assert-core", action="store_true", help="exit 1 if any fixed core criterion fails")
PARSER.add_argument("cases", nargs="*", help="optional Python case function names")
ARGS = PARSER.parse_args()
ROOT = ARGS.out_dir.resolve()
SCRIPT = ARGS.script.resolve()
if ROOT.exists():
    PARSER.error("--out-dir must be a new directory; preserve earlier runs")
GIT_TEMP = ROOT / "git-temp"
GIT_TEMP.mkdir(parents=True, exist_ok=True)
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "Audit Fixture", "GIT_AUTHOR_EMAIL": "audit@example.invalid",
       "GIT_COMMITTER_NAME": "Audit Fixture", "GIT_COMMITTER_EMAIL": "audit@example.invalid",
       "GIT_AUTHOR_DATE": "2001-01-01T00:00:00+00:00",
       "GIT_COMMITTER_DATE": "2001-01-01T00:00:00+00:00",
       "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(GIT_TEMP)}
ENV.pop("GIT_DIFF_OPTS", None)
SUMMARY = json.loads((ROOT / "summary.json").read_text()) if (ROOT / "summary.json").exists() else {}


class Case:
    def __init__(self, name):
        self.name = name
        self.dir = ROOT / name
        self.repo = self.dir / "repo"
        self.repo.mkdir(parents=True)
        self.log = (self.dir / "commands.log").open("w", encoding="utf-8")
        self.git("init", "-q", "-b", "main")

    def run(self, args, ok=True):
        self.log.write("$ " + shlex.join(map(str, args)) + "\n")
        self.log.flush()
        p = subprocess.run(list(map(str, args)), capture_output=True, env=ENV)
        self.log.write(p.stdout.decode("utf-8", "backslashreplace"))
        self.log.write(p.stderr.decode("utf-8", "backslashreplace"))
        self.log.write(f"[exit {p.returncode}]\n\n")
        self.log.flush()
        if ok and p.returncode:
            raise RuntimeError(p.stderr.decode("utf-8", "replace"))
        return p

    def git(self, *args):
        return self.run(["git", "-C", self.repo, *args])

    def write(self, path, text):
        f = self.repo / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")

    def commit(self, msg):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)

    def scope(self, *args, input_repo=None, out_name="diff.json", ok=True):
        out = self.dir / out_name
        p = self.run([sys.executable, SCRIPT, "scope", input_repo or self.repo,
                      *args, "--out", out], ok=ok)
        return json.loads(out.read_text()) if p.returncode == 0 else None

    def locate(self, *locs, out_name="diff.json"):
        p = self.run([sys.executable, SCRIPT, "locate", self.dir / out_name, *locs, "--json"])
        return json.loads(p.stdout)

    def finish(self, summary):
        SUMMARY[self.name] = summary
        (self.dir / "observation.json").write_text(json.dumps(summary, ensure_ascii=True, indent=2) + "\n")
        self.log.close()


def uncommitted_branch():
    c = Case("01-uncommitted-branch")
    c.write("guard.py", "allow = False\n")
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write("guard.py", "allow = True\n")
    c.commit("committed feature change")
    before = c.scope("--worktree", out_name="clean-feature.json")
    c.write("guard.py", "allow = False\n")
    c.git("status", "--short")
    c.git("diff", "HEAD", "--", "guard.py")
    after = c.scope("--worktree")
    corrected = c.scope("--base", "HEAD", "--worktree", out_name="head-worktree.json")
    c.finish({"clean_feature_reported_files": before["files"], "dirty_revert_reported_files": after["files"],
              "head_worktree_reported_files": corrected["files"]})


def staged_cancellation():
    c = Case("02-staged-cancellation")
    c.write("guard.py", "allow = False\n")
    c.commit("base")
    c.write("guard.py", "allow = True\n")
    c.git("add", "guard.py")
    c.write("guard.py", "allow = False\n")
    c.git("status", "--short")
    c.git("diff", "--cached", "HEAD", "--", "guard.py")
    c.git("diff", "--", "guard.py")
    data = c.scope("--base", "HEAD", "--worktree")
    c.finish({"reported_files": data["files"]})


def subdirectory():
    c = Case("03-subdirectory")
    c.write("packages/api/guard.py", "allow = False\n")
    c.write("packages/web/index.py", "home = True\n")
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write("packages/api/guard.py", "allow = True\n")
    c.commit("feature")
    c.write("packages/api/new.py", "hello\nworld\n")
    data = c.scope("--base", "main", "--worktree", input_repo=c.repo / "packages/api")
    locs = c.locate("packages/api/guard.py:1", "guard.py:1", "new.py:1", "packages/api/new.py:1")
    c.git("diff", "--no-ext-diff", "--unified=0", "main", "--", "packages/api/guard.py")
    c.finish({"reported_files": data["files"], "locations": locs})


def wildcard_paths():
    c = Case("04-literal-paths")
    lines = "".join(f"line {i}\n" for i in range(1, 11))
    c.write("app/[id]/page.tsx", lines)
    c.write("app/i/page.tsx", lines)
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write("app/[id]/page.tsx", lines.replace("line 1\n", "changed 1\n"))
    c.write("app/i/page.tsx", lines.replace("line 9\n", "changed 9\n"))
    c.commit("feature")
    data = c.scope("--base", "main")
    locs = c.locate("app/[id]/page.tsx:9", "app/[id]/page.tsx:1", "app/i/page.tsx:9")
    c.git("diff", "--no-ext-diff", "--unified=0", "main", "HEAD", "--", ":(literal)app/[id]/page.tsx")
    c.finish({"reported_files": data["files"], "locations": locs})


def interhunk_context():
    c = Case("05-interhunk-context")
    lines = "".join(f"line {i}\n" for i in range(1, 11))
    c.write("guard.py", lines)
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write("guard.py", lines.replace("line 2\n", "changed 2\n").replace("line 7\n", "changed 7\n"))
    c.commit("feature")
    normal = c.scope("--base", "main", out_name="normal.json")
    c.git("config", "diff.interHunkContext", "5")
    configured = c.scope("--base", "main")
    locs = c.locate("guard.py:4")
    c.git("diff", "--unified=0", "--inter-hunk-context=0", "main", "HEAD", "--", "guard.py")
    c.finish({"normal": normal["files"], "configured": configured["files"], "locations": locs})


def other_head():
    c = Case("06-noncheckout-head")
    c.write("guard.py", "allow = False\n")
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write("guard.py", "allow = True\n")
    c.write("new_route.py", "dangerous_route = True\n")
    c.commit("feature")
    c.git("checkout", "-q", "main")
    data = c.scope("--base", "main", "--head", "feature")
    c.git("show", "feature:guard.py")
    c.finish({"reported_files": data["files"], "current_guard": (c.repo / "guard.py").read_text(),
              "current_new_route_exists": (c.repo / "new_route.py").exists()})


def pathspec_magic():
    c = Case("07-pathspec-magic")
    c.write("safe.py", "safe = True\n")
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write(":(exclude)safe.py", "allow = True\n")
    c.write("safe.py", "safe = False\n")
    c.commit("feature")
    data = c.scope("--base", "main")
    locs = c.locate(":(exclude)safe.py:1", "safe.py:1")
    c.git("diff", "--unified=0", "main", "HEAD", "--", ":(literal):(exclude)safe.py")
    c.finish({"reported_files": data["files"], "locations": locs})


def nonutf8_filename():
    c = Case("08-nonutf8-filename")
    c.write("safe.py", "safe = True\n")
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    path = os.fsencode(c.repo) + b"/bad-\xff.py"
    with open(path, "wb") as f:
        f.write(b"allow = True\n")
    c.commit("feature")
    data = c.scope("--base", "main")
    c.git("diff", "--numstat", "main", "HEAD")
    c.finish({"reported_files": data["files"], "reported_path_exists": (c.repo / data["files"][0]["path"]).exists()})


def stale_output():
    c = Case("09-stale-output")
    c.write("guard.py", "allow = False\n")
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write("guard.py", "allow = True\n")
    c.commit("feature")
    data = c.scope("--base", "main")
    old = (c.dir / "diff.json").read_bytes()
    c.scope("--base", "missing", ok=False)
    locs = c.locate("guard.py:1")
    c.finish({"output_unchanged_after_error": old == (c.dir / "diff.json").read_bytes(), "locations": locs,
              "original_scope": data["scope"]})


def textconv_execution():
    c = Case("10-textconv-execution")
    c.write(".gitattributes", "*.py diff=auditfixture\n")
    c.write("guard.py", "allow = False\n")
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write("guard.py", "allow = True\n")
    c.commit("feature")
    driver = c.dir / "textconv.py"
    driver.write_text("from pathlib import Path\n"
                      "with Path(__file__).with_name('textconv-called.log').open('a') as f:\n"
                      "    f.write('external converter executed\\n')\n"
                      "print('constant normalized representation')\n")
    c.git("config", "diff.auditfixture.textconv", shlex.join([sys.executable, str(driver)]))
    side_effect = c.dir / "textconv-called.log"
    before = side_effect.exists()
    data = c.scope("--base", "main")
    c.git("diff", "--no-ext-diff", "--no-textconv", "--unified=0", "main", "HEAD", "--", "guard.py")
    c.finish({"side_effect_existed_before": before,
              "external_execution_log": side_effect.read_text() if side_effect.exists() else "",
              "reported_files": data["files"]})


def untracked_symlink():
    c = Case("11-untracked-symlink")
    c.write("safe.py", "safe = True\n")
    c.commit("base")
    fifo = c.dir / "no-writer.fifo"
    os.mkfifo(fifo)
    (c.repo / "symlink.py").symlink_to(fifo)
    c.git("ls-files", "--others", "--exclude-standard", "--stage")
    args = [sys.executable, str(SCRIPT), "scope", str(c.repo), "--base", "HEAD", "--worktree", "--out", str(c.dir / "diff.json")]
    c.log.write("$ " + shlex.join(args) + "\n")
    c.log.flush()
    timed_out = False
    exit_code = None
    try:
        p = subprocess.run(args, capture_output=True, env=ENV, timeout=2)
        exit_code = p.returncode
        c.log.write(p.stdout.decode() + p.stderr.decode() + f"[exit {p.returncode}]\n")
    except subprocess.TimeoutExpired:
        timed_out = True
        c.log.write("[timed out after 2 seconds; subprocess terminated]\n")
    c.finish({"timed_out": timed_out, "exit_code": exit_code,
              "untracked_symlink_points_outside_repo": str(fifo),
              "output_exists": (c.dir / "diff.json").exists()})


def invalid_pathspec_magic():
    c = Case("12-pathspec-magic-error")
    c.write("safe.py", "safe = True\n")
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write(":(audit)file.py", "allow = True\n")
    c.commit("feature")
    data = c.scope("--base", "main", ok=False)
    c.git("diff", "--unified=0", "main", "HEAD", "--", ":(literal):(audit)file.py")
    c.finish({"scope_failed": data is None, "output_exists": (c.dir / "diff.json").exists(),
              "reported_files": data["files"] if data else []})


def ranged_location():
    c = Case("13-ranged-location")
    lines = "".join(f"line {i}\n" for i in range(1, 11))
    c.write("guard.py", lines)
    c.commit("base")
    c.git("checkout", "-q", "-b", "feature")
    c.write("guard.py", lines.replace("line 7\n", "changed 7\n"))
    c.commit("feature")
    data = c.scope("--base", "main")
    locs = c.locate("guard.py:5-8", "guard.py:7", "guard.py:5:8")
    c.finish({"reported_files": data["files"], "locations": locs})


for function in [uncommitted_branch, staged_cancellation, subdirectory, wildcard_paths,
                 interhunk_context, other_head, pathspec_magic, nonutf8_filename, stale_output,
                 textconv_execution, untracked_symlink, invalid_pathspec_magic, ranged_location]:
    if not ARGS.cases or function.__name__ in ARGS.cases:
        try:
            function()
        except Exception as exc:
            SUMMARY[function.__name__] = {"execution_error": f"{type(exc).__name__}: {exc}"}
(ROOT / "summary.json").write_text(json.dumps(SUMMARY, ensure_ascii=True, indent=2) + "\n")

# Fixed criteria are intentionally independent of any future candidate's output.
# Workflow-dependent and contract-dependent observations stay out of this set.
core = {}
case = SUMMARY.get("04-literal-paths")
if case:
    files = {f["path"]: f for f in case["reported_files"]}
    core["literal_path_ranges"] = (files["app/[id]/page.tsx"]["changed"] == [[1, 1]]
                                   and files["app/[id]/page.tsx"]["added_lines"] == 1
                                   and files["app/[id]/page.tsx"]["removed_lines"] == 1
                                   and case["locations"]["app/[id]/page.tsx:9"] == "file")
case = SUMMARY.get("05-interhunk-context")
if case:
    core["hunk_context_independence"] = (case["configured"] == case["normal"]
                                        and case["locations"]["guard.py:4"] == "file")
case = SUMMARY.get("10-textconv-execution")
if case:
    files = {f["path"]: f for f in case["reported_files"]}
    core["no_textconv_execution_or_transformation"] = (not case["external_execution_log"]
                                                      and files["guard.py"]["changed"] == [[1, 1]]
                                                      and files["guard.py"]["added_lines"] == 1
                                                      and files["guard.py"]["removed_lines"] == 1)
case = SUMMARY.get("11-untracked-symlink")
if case:
    core["symlink_must_not_block"] = (not case["timed_out"] and case["exit_code"] == 0
                                      and case["output_exists"])
case = SUMMARY.get("12-pathspec-magic-error")
if case:
    files = {f["path"]: f for f in case["reported_files"]}
    entry = files.get(":(audit)file.py", {})
    core["literal_magic_filename_supported"] = (not case["scope_failed"] and case["output_exists"]
                                                 and entry.get("status") == "added"
                                                 and entry.get("changed") == [[1, 1]]
                                                 and entry.get("added_lines") == 1
                                                 and entry.get("removed_lines") == 0)
result = {"script": str(SCRIPT), "core_criteria": core,
          "all_executed_core_criteria_passed": len(core) == 5 and all(core.values()),
          "case_count": sum(k[:2].isdigit() for k in SUMMARY),
          "case_errors": {k: v for k, v in SUMMARY.items() if "execution_error" in v}}
(ROOT / "core-results.json").write_text(json.dumps(result, ensure_ascii=True, indent=2) + "\n")
print(json.dumps(result, ensure_ascii=True, indent=2))
if ARGS.assert_core and (not result["all_executed_core_criteria_passed"] or result["case_errors"]):
    sys.exit(1)
