"""The default run as SKILL.md describes it: its two references agree with the scripts."""
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/security-scan"
SCRIPTS = SKILL / "scripts"
sys.path.insert(0, str(SCRIPTS))
import contract_check  # noqa: E402
import findings  # noqa: E402

READ_LIMIT = 30_000  # bytes a host's shell tool returns before it truncates a file


def text(name):
    return (SKILL / name).read_text(encoding="utf-8")


def examples():
    return [json.loads(block) for block in re.findall(r"```json\n(.*?)```", text("reference/record.md"), re.S)]


class DefaultRunTexts(unittest.TestCase):
    def test_sweep_names_are_the_contract_names(self):
        table = text("reference/hunt.md").split("## 3. Sweep", 1)[1].split("\n## ", 1)[0]
        names = [line.split("|")[1].strip() for line in table.splitlines() if line.startswith("| ")]
        self.assertEqual(names[1:], contract_check.perspective_names())

    def test_each_default_text_fits_one_read(self):
        for name in ("SKILL.md", "reference/hunt.md", "reference/record.md"):
            self.assertLess((SKILL / name).stat().st_size, READ_LIMIT, name)

    def test_ledger_wording_satisfies_the_contract_check(self):
        self.assertIn(contract_check.NO_LEDGER, findings.NO_LEDGER)


class DefaultRunFlow(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="security-scan-default-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo, self.out, self.tmp = (self.root / n for n in ("app", "out", "tmp"))
        for path in (self.repo, self.out, self.tmp):
            path.mkdir()
        (self.repo / "a.py").write_text("def show(id):\n    return load(id)\n")
        (self.repo / "b.py").write_text("def index(user):\n    return load_all(user.tenant)\n")
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        for args in (["init", "-q"], ["add", "-A"],
                     ["-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-qm", "app"]):
            subprocess.run(["git", *args], cwd=self.repo, env=env, check=True, capture_output=True)

    def run_script(self, name, *args, code=0):
        proc = subprocess.run([sys.executable, str(SCRIPTS / name), *map(str, args)], capture_output=True, text=True,
                              env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        return proc.stdout + proc.stderr

    def fragment(self, name, value):
        path = self.tmp / name
        path.write_text(json.dumps(value, ensure_ascii=False))
        return path

    def test_documented_fragments_pass_the_contract(self):
        meta, finding, rest = examples()
        meta["meta"]["date"] = "2026-01-02"
        record = self.out / "findings.json"
        self.run_script("findings.py", "merge", record, self.fragment("meta.json", meta))
        self.run_script("deps_scan.py", self.repo, "--out", self.out / "deps.json", "--into", record)
        printed = self.run_script("evidence_capture.py", self.repo, "--findings", record, "a.py", "b.py")
        self.assertIn("SRC-002", printed)

        def item(number, severity, location):
            value = copy.deepcopy(finding["findings"][0])
            value.update(id=f"F-{number:03d}", severity=severity, confidence="Confirmed",
                         category="Actor and tenant", location=location)
            return value
        # More than one batch in one merge, out of severity order.
        first = [item(n, "Low", f"b.py:{n % 2 + 1}") for n in range(1, 6)]
        second = [item(6, "High", "a.py:1-2")]
        names = contract_check.perspective_names()
        rest["perspectives"] = [{"name": n, "result": "No finding"} for n in names]
        rest["decisions"] = ["Critical assets were assumed; confirm F-006"]
        rest["limitations"].append("assessment.pdf not produced: no PDF engine")
        self.run_script("findings.py", "merge", record, self.fragment("f1.json", {"findings": first}),
                        self.fragment("f2.json", {"findings": second}), self.fragment("rest.json", rest))
        listing = self.run_script("findings.py", "renumber", record)
        self.assertIn("\n  F-001 High a.py:1-2 ", listing)
        self.assertEqual(self.run_script("findings.py", "renumber", record).count("\n  F-0"), 6)
        # The next correction still names the entry by the text it was written with.
        self.run_script("findings.py", "merge", record, self.fragment("fix.json", {
            "remove": {"decisions": ["Critical assets were assumed; confirm F-006"]},
            "decisions": ["Critical assets were assumed; confirm F-001 with the owner"]}))
        self.run_script("render.py", record, "--out", self.out, "--lang", "en", "--repo", self.repo, "--no-pdf")
        self.assertIn("contract ok - 6 findings", self.run_script("contract_check.py", self.out, "--no-pdf"))
        data = json.loads(record.read_text())
        self.assertEqual((data["findings"][0]["id"], data["findings"][0]["severity"]), ("F-001", "High"))
        self.assertIn("confirm F-001 with the owner", data["decisions"][0])
        self.assertEqual(len(data["decisions"]), 1)
        self.assertEqual(data["limitations"].count(findings.NO_LEDGER), 1)

    def test_a_refused_fragment_leaves_the_record_untouched(self):
        record = self.out / "findings.json"
        base = {"id": "F-001", "title": "t", "severity": "Low", "confidence": "Confirmed", "location": "a.py:1"}
        good = self.fragment("good.json", {"meta": {"project": "p", "date": "2026-01-02"}, "findings": [base]})
        self.run_script("findings.py", "merge", record, good)
        before = record.read_bytes()
        many = self.fragment("many.json", {"findings": [dict(base, id=f"F-{n:03d}") for n in range(2, 8)]})
        more = self.fragment("more.json", {"findings": [dict(base, id="F-009")]})
        self.assertIn("at most 5 per fragment", self.run_script("findings.py", "merge", record, more, many, code=1))
        self.assertEqual(record.read_bytes(), before)

    def test_remove_names_exactly_one_entry(self):
        items = ["Fix F-002 first", "Fix the rest", "Ask the owner about F-003"]
        for wanted, found in (("Fix the rest", 1), ("Ask", 2), ("Fix F-007 first", 0), ("Ask the owner about F-001", 2),
                              ("Fix", None), ("the owner", None), ("", None), (" ", None)):
            self.assertEqual(findings.recorded_entry(wanted, items), None if found is None else items[found], wanted)
        # An exact entry wins over the longer entries it starts.
        self.assertEqual(findings.recorded_entry("Fix", [*items, "Fix"]), "Fix")

    def test_a_refused_removal_shows_what_is_recorded(self):
        record = self.out / "findings.json"
        start = self.fragment("start.json", {"meta": {"project": "p", "date": "2026-01-02"}, "findings": [],
                                             "decisions": ["Fix F-001", "Fix F-002"]})
        self.run_script("findings.py", "merge", record, start)
        before = record.read_bytes()
        printed = self.run_script("findings.py", "merge", record,
                                  self.fragment("bad.json", {"remove": {"decisions": ["Fix"]}}), code=1)
        self.assertIn("recorded in decisions: 'Fix F-002'", printed)
        self.assertEqual(record.read_bytes(), before)

    def test_ledger_limitation_follows_the_record(self):
        for before, ledger, expected in (([], False, 1), ([findings.NO_LEDGER], False, 1), ([findings.NO_LEDGER], True, 0)):
            data = {"schema_version": 2, "limitations": list(before), **({"invariant_ledger": {}} if ledger else {})}
            findings.note_missing_ledger(data)
            self.assertEqual(data["limitations"].count(findings.NO_LEDGER), expected)
        legacy = {"limitations": []}
        findings.note_missing_ledger(legacy)
        self.assertEqual(legacy["limitations"], [])


if __name__ == "__main__":
    unittest.main()
