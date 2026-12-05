#!/usr/bin/env python3
"""Known-good/known-bad checks for the private evaluator, never submissions."""

from __future__ import annotations

import copy
import contextlib
import difflib
import hashlib
import json
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import evaluation as ev


class EvaluatorChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory(prefix="selfcheck-", dir=ev.ASSET_ROOT)
        cls.root = Path(cls.temp.name)
        cls.fixtures = cls.root / "fixtures"
        cls.fixtures.mkdir()
        cls.cases = ev.build_cases(cls.fixtures)
        cls.primary = cls.cases[0]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def good(self) -> dict:
        return ev.known_good_document(self.primary)

    def codes(self, document: object) -> set[str]:
        return {finding["code"] for finding in ev.scope_findings(document, self.primary)}

    def test_every_known_good_document_is_accepted(self) -> None:
        self.assertGreaterEqual(len(self.cases), 8)
        for case in self.cases:
            with self.subTest(case=case.identifier):
                self.assertEqual(ev.scope_findings(ev.known_good_document(case), case), [])
                for task in case.locate_tasks:
                    self.assertEqual(ev.locate_findings(task.expected, task), [])

    def test_fixture_contents_independently_agree_with_line_expectations(self) -> None:
        def blob(repo: Path, revision: str, path: str) -> bytes:
            process = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(repo), "cat-file", "blob", f"{revision}:{path}"],
                env=ev.stable_environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            return process.stdout if process.returncode == 0 else b""

        for case in self.cases:
            for expected in case.files:
                if expected.binary:
                    continue
                with self.subTest(case=case.identifier, path=repr(expected.path)):
                    old = blob(case.template_repo, case.merge_base, expected.old_path or expected.path)
                    if case.worktree:
                        path = case.template_repo / expected.path
                        if path.is_symlink():
                            new = os.fsencode(os.readlink(path))
                        else:
                            new = path.read_bytes() if path.is_file() else b""
                    else:
                        new = blob(case.template_repo, case.head_commit, expected.path)
                    operations = difflib.SequenceMatcher(None, old.splitlines(keepends=True),
                                                        new.splitlines(keepends=True), autojunk=False).get_opcodes()
                    added = sum(j2 - j1 for tag, i1, i2, j1, j2 in operations if tag in ("replace", "insert"))
                    removed = sum(i2 - i1 for tag, i1, i2, j1, j2 in operations if tag in ("replace", "delete"))
                    changed = [[j1 + 1, j2] for tag, i1, i2, j1, j2 in operations
                               if tag in ("replace", "insert") and j2 > j1]
                    self.assertEqual(added, expected.added_lines)
                    self.assertEqual(removed, expected.removed_lines)
                    self.assertEqual(ev.normalize_ranges(changed), expected.changed)

    def test_fixture_git_statuses_for_committed_cases(self) -> None:
        # This second independent reference checks Git's actual rename/type
        # classification.  No candidate implementation contributes to it.
        for case in self.cases:
            if case.worktree:
                continue
            command = ["git", "--no-optional-locks", "-C", str(case.template_repo),
                       "-c", "core.fsmonitor=false", "diff", "--raw", "-z", "--no-ext-diff",
                       "--no-textconv", "--find-renames", case.merge_base, case.head_commit]
            if case.pathspecs:
                command += ["--", *case.pathspecs]
            raw = subprocess.check_output(command, env=ev.stable_environment())
            fields = raw.split(b"\x00")
            statuses = {}
            index = 0
            while index < len(fields) and fields[index]:
                metadata = fields[index].decode("ascii")
                letter = metadata.split()[-1][0]
                path = os.fsdecode(fields[index + 1])
                index += 2
                old_path = None
                if letter in ("R", "C"):
                    old_path, path = path, os.fsdecode(fields[index])
                    index += 1
                statuses[path] = ({"A": "added", "M": "modified", "D": "deleted", "R": "renamed",
                                   "C": "copied", "T": "typechange"}[letter], old_path)
            expected = {item.path: (item.status, item.old_path) for item in case.files}
            with self.subTest(case=case.identifier):
                self.assertEqual(statuses, expected)

    def test_missing_top_field_is_rejected(self) -> None:
        document = self.good()
        del document["head_commit"]
        self.assertIn("scope.required_keys", self.codes(document))

    def test_missing_file_is_rejected(self) -> None:
        document = self.good()
        document["files"].pop()
        self.assertIn("files.missing", self.codes(document))

    def test_extra_file_is_rejected(self) -> None:
        document = self.good()
        extra = copy.deepcopy(document["files"][0])
        extra["path"] = "unexpected.txt"
        document["files"].append(extra)
        self.assertIn("files.extra", self.codes(document))

    def test_duplicate_file_is_rejected(self) -> None:
        document = self.good()
        document["files"].append(copy.deepcopy(document["files"][0]))
        self.assertIn("file.unique_path", self.codes(document))

    def test_wrong_line_range_is_rejected(self) -> None:
        document = self.good()
        document["files"][0]["changed"] = [[2, 4], [7, 7]]
        self.assertIn("file.changed", self.codes(document))

    def test_equivalent_split_ranges_are_accepted(self) -> None:
        document = self.good()
        document["files"][0]["changed"] = [[7, 7], [4, 4], [3, 3]]
        self.assertEqual(self.codes(document), set())

    def test_invalid_range_types_are_rejected(self) -> None:
        for ranges in ([[0, 1]], [[1, 0]], [[True, 1]], "1-2", [[1]]):
            document = self.good()
            document["files"][0]["changed"] = ranges
            with self.subTest(ranges=ranges):
                self.assertIn("file.changed_type", self.codes(document))

    def test_wrong_counts_are_rejected_even_if_totals_match_them(self) -> None:
        document = self.good()
        document["files"][0]["added_lines"] += 1
        document["totals"]["added_lines"] += 1
        self.assertIn("file.added_lines", self.codes(document))

    def test_incorrect_totals_are_rejected(self) -> None:
        document = self.good()
        document["totals"]["added_lines"] += 1
        self.assertIn("totals.added_lines", self.codes(document))

    def test_boolean_is_not_a_line_count_or_version(self) -> None:
        document = self.good()
        document["version"] = True
        document["files"][0]["removed_lines"] = True
        self.assertIn("scope.version", self.codes(document))
        self.assertIn("file.removed_lines_type", self.codes(document))

    def test_wrong_merge_base_is_rejected(self) -> None:
        case = self.cases[1]
        document = ev.known_good_document(case)
        document["merge_base"] = case.resolved_base
        self.assertNotEqual(case.resolved_base, case.merge_base)
        self.assertIn("scope.merge_base", {item["code"] for item in ev.scope_findings(document, case)})

    def test_v2_worktree_null_head_commit_is_accepted(self) -> None:
        case = next(case for case in self.cases if case.worktree)
        document = ev.known_good_document(case)
        document["head_commit"] = None
        self.assertEqual(ev.scope_findings(document, case), [])

    def test_v2_worktree_head_commit_key_is_still_required(self) -> None:
        case = next(case for case in self.cases if case.worktree)
        document = ev.known_good_document(case)
        del document["head_commit"]
        self.assertIn("scope.required_keys", {item["code"] for item in ev.scope_findings(document, case)})

    def test_v2_commit_mode_null_head_commit_is_rejected(self) -> None:
        document = self.good()
        document["head_commit"] = None
        self.assertIn("scope.head_commit", self.codes(document))

    def test_wrong_head_is_rejected(self) -> None:
        document = self.good()
        document["head_commit"] = "0" * 40
        self.assertIn("scope.head_commit", self.codes(document))

    def test_wrong_worktree_mode_is_rejected(self) -> None:
        document = self.good()
        document["worktree"] = 0
        self.assertIn("scope.worktree", self.codes(document))

    def test_implicit_pathspec_filter_is_rejected(self) -> None:
        document = self.good()
        document["pathspecs"] = ["src"]
        self.assertIn("scope.pathspecs", self.codes(document))

    def test_wrong_status_binary_and_old_path_are_rejected(self) -> None:
        document = self.good()
        document["files"][0].update(status="added", binary=True, old_path="wrong.txt")
        codes = self.codes(document)
        self.assertTrue({"file.status", "file.binary", "file.old_path"}.issubset(codes))

    def test_invalid_status_data_is_reported_without_crashing(self) -> None:
        document = self.good()
        document["files"][0]["status"] = ["modified"]
        self.assertIn("file.status_vocabulary", self.codes(document))

    def test_rename_requires_exact_old_path(self) -> None:
        case = next(case for case in self.cases if case.identifier == "c05")
        document = ev.known_good_document(case)
        document["files"][0]["old_path"] = None
        self.assertIn("file.old_path", {item["code"] for item in ev.scope_findings(document, case)})

    def test_escaped_filename_is_not_the_same_filename(self) -> None:
        case = next(case for case in self.cases if case.identifier == "c04")
        document = ev.known_good_document(case)
        row = next(row for row in document["files"] if "\n" in row["path"])
        row["path"] = row["path"].replace("\n", "\\n")
        codes = {item["code"] for item in ev.scope_findings(document, case)}
        self.assertTrue({"files.extra", "files.missing"}.issubset(codes))

    def test_undocumented_anchor_conventions_are_not_invented(self) -> None:
        document = self.good()
        document["files"][0]["removed_at"] = [0, 7]
        self.assertEqual(self.codes(document), set())
        document["files"][0]["removed_at"] = [-1]
        self.assertIn("file.removed_at", self.codes(document))

    def test_scope_must_be_human_text(self) -> None:
        document = self.good()
        document["scope"] = {"files": 3}
        self.assertIn("scope.explanation", self.codes(document))

    def test_locate_wrong_category_and_missing_query_are_rejected(self) -> None:
        task = self.primary.locate_tasks[0]
        wrong = dict(task.expected)
        wrong["notes.txt:3"] = "file"
        wrong.pop("notes.txt")
        codes = {item["code"] for item in ev.locate_findings(wrong, task)}
        self.assertTrue({"locate.category", "locate.keys"}.issubset(codes))

    def test_strict_json_rejects_duplicates_nonfinite_and_invalid_encoding(self) -> None:
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":"\xff"}', b'{'):
            with self.subTest(raw=raw), self.assertRaises((ValueError, UnicodeError)):
                ev.strict_json(raw)

    def test_strict_json_roundtrips_surrogate_filenames(self) -> None:
        name = os.fsdecode(b"raw-\xff.txt")
        self.assertEqual(ev.strict_json(json.dumps({name: "file"})), {name: "file"})

    def test_repository_snapshot_detects_file_and_index_changes(self) -> None:
        with tempfile.TemporaryDirectory(dir=self.root) as folder:
            directory = Path(folder)
            (directory / "index").write_bytes(b"old")
            before = ev.snapshot_tree(directory)
            (directory / "index").write_bytes(b"new")
            after = ev.snapshot_tree(directory)
            findings = ev.mutation_findings(before, after)
            self.assertTrue(any(item["path"] == "index" for item in findings))
            self.assertEqual(ev.mutation_findings(after, ev.snapshot_tree(directory)), [])

    def test_missing_repository_is_reported_as_mutation(self) -> None:
        self.assertEqual(ev.snapshot_tree(self.root / "does-not-exist"), {})
        self.assertTrue(ev.mutation_findings({"": {"type": "directory"}}, {}))

    def test_fixture_setup_never_runs_repository_traps(self) -> None:
        for case in self.cases:
            self.assertFalse((case.template_repo / ".git/contract-execution-marker").exists())

    def test_command_capture_preserves_bytes_exit_and_timing(self) -> None:
        record = ev.command_record(
            [sys.executable, "-c", "import os,sys;os.write(1,b'out\\xff');os.write(2,b'err');sys.exit(7)"],
            self.root, 5,
        )
        self.assertEqual(record["returncode"], 7)
        self.assertEqual(record["stdout_base64"], "b3V0/w==")
        self.assertEqual(record["stderr"], "err")
        self.assertGreater(record["elapsed_seconds"], 0)
        self.assertEqual(ev.process_findings(record)[0]["code"], "process.exit")

    def test_command_timeout_is_detected(self) -> None:
        record = ev.command_record([sys.executable, "-c", "import time;time.sleep(1)"], self.root, 0.01)
        self.assertTrue(record["timed_out"])
        self.assertEqual(ev.process_findings(record)[0]["code"], "process.timeout")

    def test_unauthorized_manifest_is_rejected_before_candidate_access(self) -> None:
        path = self.root / "unauthorized.json"
        ev.write_json(path, {"freeze_authorized": False, "candidates": [
            {"label": "neutral", "script": "/nonexistent/do-not-read.py", "sha256": "0" * 64},
        ]})
        with self.assertRaisesRegex(ValueError, "authorization is absent"):
            ev.load_frozen_candidates(path)

    def make_probe(self, name: str, document: dict, mutate_repo: bool = False) -> Path:
        # These tiny fixed-output probes are assets of the evaluator itself.
        # They are not submitted implementations or data provided to agents.
        scope_text = json.dumps(document, ensure_ascii=True)
        locations = {str(task.near): task.expected for task in self.primary.locate_tasks}
        script = self.root / f"{name}.py"
        script.write_text(
            "import json,sys\nfrom pathlib import Path\n"
            "if sys.argv[1]=='scope':\n"
            f"    Path(sys.argv[sys.argv.index('--out')+1]).write_text({scope_text!r},encoding='utf-8')\n"
            + ("    (Path(sys.argv[2])/'.git'/'unexpected-write').write_text('changed')\n" if mutate_repo else "")
            + "else:\n"
            f"    values=json.loads({json.dumps(locations, ensure_ascii=True)!r})\n"
            "    print(json.dumps(values[sys.argv[sys.argv.index('--near')+1]],ensure_ascii=True))\n",
            encoding="utf-8",
        )
        return script

    def test_end_to_end_runner_accepts_known_good_probe(self) -> None:
        script = self.make_probe("known-good", self.good())
        workspace = self.root / "good-workspace"
        workspace.mkdir()
        records = self.root / "good-records"
        records.mkdir()
        result = ev.run_one(self.primary, {"label": "selfcheck-good", "script": str(script)}, 1, 1,
                            workspace, records, 5)
        self.assertTrue(result["passed"], result)
        self.assertTrue((records / "0001-c01-selfcheck-good-r1.json").is_file())

    def test_end_to_end_runner_rejects_known_bad_probe(self) -> None:
        document = self.good()
        document["files"][0]["changed"] = []
        script = self.make_probe("known-bad", document)
        workspace = self.root / "bad-workspace"
        workspace.mkdir()
        records = self.root / "bad-records"
        records.mkdir()
        result = ev.run_one(self.primary, {"label": "selfcheck-bad", "script": str(script)}, 1, 1,
                            workspace, records, 5)
        self.assertFalse(result["passed"])
        self.assertIn("file.changed", {item["code"] for item in result["scope"]["findings"]})

    def test_end_to_end_runner_rejects_repository_mutation(self) -> None:
        script = self.make_probe("known-mutator", self.good(), mutate_repo=True)
        workspace = self.root / "mutation-workspace"
        workspace.mkdir()
        records = self.root / "mutation-records"
        records.mkdir()
        result = ev.run_one(self.primary, {"label": "selfcheck-mutator", "script": str(script)}, 1, 1,
                            workspace, records, 5)
        self.assertFalse(result["passed"])
        self.assertTrue(any(item["path"] == ".git/unexpected-write" for item in result["repository_findings"]))

    def test_hash_mismatch_is_rejected(self) -> None:
        script = self.make_probe("hash-probe", self.good())
        path = self.root / "mismatch.json"
        ev.write_json(path, {"freeze_authorized": True, "candidates": [
            {"label": "neutral", "script": str(script), "sha256": "0" * 64},
        ]})
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            ev.load_frozen_candidates(path)

    def test_runner_produces_three_frozen_repetitions_and_reproducible_order(self) -> None:
        candidates = []
        for label in ("B", "A"):
            script = self.make_probe(f"repetition-probe-{label}", self.good())
            candidates.append({"label": label, "script": str(script),
                               "sha256": hashlib.sha256(script.read_bytes()).hexdigest()})
        manifest = self.root / "repetition-candidates.json"
        ev.write_json(manifest, {"freeze_authorized": True, "candidates": candidates})
        schedules = []
        for trial in range(2):
            output = self.root / f"repetition-results-{trial}"
            with mock.patch.object(ev, "verify_asset_freeze", return_value={"selfcheck": True}), \
                 mock.patch.object(ev, "build_cases", return_value=[self.primary]), \
                 contextlib.redirect_stdout(io.StringIO()):
                report = ev.run_evaluation(manifest, output, ev.DEFAULT_SEED, 5)
            self.assertTrue(report["candidate_hashes_unchanged"])
            self.assertEqual(len(report["results"]), 6)
            for label in ("A", "B"):
                selected = [item for item in report["results"] if item["candidate"] == label]
                self.assertEqual(sorted(item["repetition"] for item in selected), [1, 2, 3])
                self.assertTrue(all(item["passed"] for item in selected))
            schedules.append(ev.strict_json((output / "schedule.json").read_bytes()))
        self.assertEqual(schedules[0], schedules[1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
