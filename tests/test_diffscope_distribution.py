"""Distribution checks operate only on isolated copies of a tiny repository."""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SYNC = ROOT / "scripts" / "sync_diffscope.py"
CONTENT = b"#!/usr/bin/env python3\n# shared bytes: \xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\nprint('fixture')\n"


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "fixture"
        (self.root / "scripts").mkdir(parents=True)
        shutil.copyfile(SYNC, self.root / "scripts" / "sync_diffscope.py")
        (self.root / "shared").mkdir()
        self.source = self.root / "shared" / "diffscope.py"
        self.source.write_bytes(CONTENT)
        self.alpha = self.skill("alpha-scan")
        self.beta = self.skill("beta-scan")
        self.env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        for key in ("MAKEFLAGS", "MAKEFILES", "MFLAGS", "GNUMAKEFLAGS", "ONLY", "PYTHONPATH"):
            self.env.pop(key, None)

    def skill(self, name):
        base = self.root / name
        payload = base / "skills" / name
        (payload / "scripts").mkdir(parents=True)
        (payload / "SKILL.md").write_text(f"---\nname: {name}\n---\n", encoding="utf-8")
        (base / "Makefile").write_text(
            ".PHONY: test check\ntest check:\n\t@echo child-$@-" + name + "\n", encoding="utf-8")
        copy = payload / "scripts" / "diffscope.py"
        copy.write_bytes(CONTENT)
        return copy

    def run_sync(self, *args):
        return subprocess.run([sys.executable, str(self.root / "scripts" / "sync_diffscope.py"), *args],
                              cwd=self.temp.name, env=self.env, capture_output=True, text=True, timeout=5)

    def snapshot(self):
        result = {}
        for path in self.root.rglob("*"):
            info = path.lstat()
            payload = (os.readlink(path) if stat.S_ISLNK(info.st_mode) else
                       path.read_bytes() if stat.S_ISREG(info.st_mode) else None)
            result[str(path.relative_to(self.root))] = (info.st_mode, info.st_mtime_ns, info.st_ino, payload)
        return result

    def assert_success(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_matching_check_is_read_only_and_works_outside_repository_cwd(self):
        before = self.snapshot()
        proc = self.run_sync("--check")
        self.assert_success(proc)
        self.assertIn("2 skills", proc.stdout)
        self.assertEqual(self.snapshot(), before)

    def test_drift_check_is_read_only_and_sync_changes_only_the_drifting_copy(self):
        self.alpha.write_bytes(b"old copy\n")
        before = self.snapshot()
        proc = self.run_sync("--check")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("alpha-scan/skills/alpha-scan/scripts/diffscope.py", proc.stderr)
        self.assertIn("differs", proc.stderr)
        self.assertEqual(self.snapshot(), before)
        proc = self.run_sync()
        self.assert_success(proc)
        self.assertIn("1 updated, 1 unchanged", proc.stdout)
        self.assertEqual(self.alpha.read_bytes(), CONTENT)
        after = self.snapshot()
        for path in ("shared/diffscope.py", "beta-scan/skills/beta-scan/scripts/diffscope.py"):
            self.assertEqual(after[path], before[path])
        self.assert_success(self.run_sync("--check"))
        before = self.snapshot()
        proc = self.run_sync()
        self.assert_success(proc)
        self.assertIn("0 updated, 2 unchanged", proc.stdout)
        self.assertEqual(self.snapshot(), before)

    def test_missing_copy_and_scripts_directory_are_reported_then_created(self):
        self.alpha.unlink()
        self.beta.unlink()
        self.beta.parent.rmdir()
        before = self.snapshot()
        proc = self.run_sync("--check")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stderr.count(": missing"), 2)
        self.assertEqual(self.snapshot(), before)
        self.assert_success(self.run_sync())
        self.assertEqual(self.alpha.read_bytes(), CONTENT)
        self.assertEqual(self.beta.read_bytes(), CONTENT)
        self.assert_success(self.run_sync("--check"))

    def test_discovery_adds_new_skills_but_ignores_directories_missing_either_marker(self):
        gamma = self.skill("gamma-scan")
        gamma.write_bytes(b"outdated")
        (self.root / "makefile-only").mkdir()
        (self.root / "makefile-only" / "Makefile").write_text("test:\n", encoding="utf-8")
        marker = self.root / "skill-only" / "skills" / "skill-only" / "SKILL.md"
        marker.parent.mkdir(parents=True)
        marker.write_text("name: skill-only\n", encoding="utf-8")
        proc = self.run_sync()
        self.assert_success(proc)
        self.assertIn("1 updated, 2 unchanged", proc.stdout)
        self.assertEqual(gamma.read_bytes(), CONTENT)
        self.assertFalse((marker.parent / "scripts").exists())
        self.assertFalse((self.root / "makefile-only" / "skills").exists())

    def test_missing_source_is_an_error_and_preserves_all_copies(self):
        self.source.unlink()
        before = self.snapshot()
        for args in ((), ("--check",)):
            with self.subTest(args=args):
                proc = self.run_sync(*args)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("shared/diffscope.py", proc.stderr)
                self.assertEqual(self.snapshot(), before)

    def test_hidden_backup_is_not_a_distribution_target(self):
        hidden = self.skill(".hidden-scan")
        hidden.write_bytes(b"preserve this backup\n")
        self.alpha.write_bytes(b"outdated normal copy\n")
        hidden_path = str(hidden.relative_to(self.root))
        before = self.snapshot()[hidden_path]
        proc = self.run_sync()
        self.assert_success(proc)
        self.assertIn("1 updated, 1 unchanged", proc.stdout)
        self.assertEqual(self.alpha.read_bytes(), CONTENT)
        self.assertEqual(self.snapshot()[hidden_path], before)
        proc = self.run_sync("--check")
        self.assert_success(proc)
        self.assertIn("2 skills", proc.stdout)
        self.assertEqual(self.snapshot()[hidden_path], before)

    def test_no_skills_is_an_error(self):
        shutil.rmtree(self.root / "alpha-scan")
        shutil.rmtree(self.root / "beta-scan")
        proc = self.run_sync("--check")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("no skills found", proc.stderr)

    def test_source_symlink_is_refused_even_when_it_points_to_expected_bytes(self):
        external = Path(self.temp.name) / "external.py"
        external.write_bytes(CONTENT)
        self.source.unlink()
        self.source.symlink_to(external)
        before = self.snapshot()
        for args in ((), ("--check",)):
            with self.subTest(args=args):
                proc = self.run_sync(*args)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("symlink", proc.stderr)
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(external.read_bytes(), CONTENT)

    def test_destination_symlink_is_refused_before_any_copy_is_changed(self):
        self.alpha.write_bytes(b"drifted first copy")
        self.beta.unlink()
        self.beta.symlink_to(self.source)
        before = self.snapshot()
        for args in ((), ("--check",)):
            with self.subTest(args=args):
                proc = self.run_sync(*args)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("symlink", proc.stderr)
                self.assertEqual(self.snapshot(), before)
                self.assertEqual(self.source.read_bytes(), CONTENT)

    def test_dangling_destination_symlink_is_not_replaced(self):
        self.alpha.unlink()
        self.alpha.symlink_to(Path(self.temp.name) / "absent.py")
        before = self.snapshot()
        proc = self.run_sync()
        self.assertEqual(proc.returncode, 1)
        self.assertIn("symlink", proc.stderr)
        self.assertEqual(self.snapshot(), before)

    def test_symlink_source_or_destination_parent_is_refused(self):
        for relative in (Path("shared"), self.alpha.parent.relative_to(self.root)):
            with self.subTest(parent=relative):
                original = self.root / relative
                external = Path(self.temp.name) / "outside"
                original.rename(external)
                original.symlink_to(external, target_is_directory=True)
                try:
                    before = self.snapshot()
                    for args in ((), ("--check",)):
                        proc = self.run_sync(*args)
                        self.assertEqual(proc.returncode, 1)
                        self.assertIn("symlink", proc.stderr)
                        self.assertEqual(self.snapshot(), before)
                    self.assertEqual((external / "diffscope.py").read_bytes(), CONTENT)
                finally:
                    original.unlink()
                    external.rename(original)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX FIFO")
    def test_nonregular_source_or_destination_is_refused_without_blocking(self):
        for path in (self.source, self.alpha):
            with self.subTest(path=path.name):
                path.unlink()
                os.mkfifo(path)
                try:
                    proc = self.run_sync()
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("not a regular file", proc.stderr)
                finally:
                    path.unlink()
                    path.write_bytes(CONTENT)

    def prepare_make(self, fail_root_test=False):
        shutil.copyfile(ROOT / "Makefile", self.root / "Makefile")
        tests = self.root / "tests"
        tests.mkdir()
        (tests / "test_fixture.py").write_text(
            "import unittest\n"
            "class FixtureTests(unittest.TestCase):\n"
            "    def test_root(self):\n"
            "        print('ROOT_TEST_SENTINEL')\n"
            f"        self.assertTrue({not fail_root_test!r})\n", encoding="utf-8")

    def run_make(self, *args):
        return subprocess.run(["make", "--no-print-directory", f"PYTHON={sys.executable}", *args],
                              cwd=self.root, env=self.env, capture_output=True, text=True, timeout=10)

    @unittest.skipUnless(shutil.which("make"), "make is not installed")
    def test_make_test_and_check_run_root_gates_before_only_the_selected_skill(self):
        self.prepare_make()
        for target in ("test", "check"):
            with self.subTest(target=target):
                proc = self.run_make(target, "ONLY=beta-scan")
                self.assert_success(proc)
                self.assertIn("diffscope copies match: 2 skills", proc.stdout)
                self.assertIn("ROOT_TEST_SENTINEL", proc.stdout)
                self.assertIn(f"child-{target}-beta-scan", proc.stdout)
                self.assertNotIn(f"child-{target}-alpha-scan", proc.stdout)
                self.assertLess(proc.stdout.index("ROOT_TEST_SENTINEL"), proc.stdout.index(f"child-{target}-beta-scan"))

    @unittest.skipUnless(shutil.which("make"), "make is not installed")
    def test_make_subset_still_rejects_drift_elsewhere_before_root_or_skill_tests(self):
        self.prepare_make()
        self.alpha.write_bytes(b"drift")
        before = self.snapshot()
        for target in ("test", "check"):
            with self.subTest(target=target):
                proc = self.run_make(target, "ONLY=beta-scan")
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("alpha-scan/skills/alpha-scan/scripts/diffscope.py", proc.stderr)
                self.assertNotIn("ROOT_TEST_SENTINEL", proc.stdout)
                self.assertNotIn("child-", proc.stdout)
                self.assertEqual(self.snapshot(), before)

    @unittest.skipUnless(shutil.which("make"), "make is not installed")
    def test_make_root_test_failure_blocks_skill_suites(self):
        self.prepare_make(fail_root_test=True)
        proc = self.run_make("check", "ONLY=alpha-scan")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ROOT_TEST_SENTINEL", proc.stdout)
        self.assertNotIn("child-", proc.stdout)

    @unittest.skipUnless(shutil.which("make"), "make is not installed")
    def test_standalone_skill_check_does_not_require_root_source_or_tests(self):
        self.source.unlink()
        proc = self.run_make("-C", "alpha-scan", "check")
        self.assert_success(proc)
        self.assertIn("child-check-alpha-scan", proc.stdout)


if __name__ == "__main__":
    unittest.main()
