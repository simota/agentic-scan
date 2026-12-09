"""Black-box regressions for review scope, independent of the parser design."""
import errno
import json
import hashlib
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(os.environ.get("DIFFSCOPE_UNDER_TEST", ROOT / "shared/diffscope.py")).resolve()


class ScopeContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.repo = self.directory / "repo"
        self.repo.mkdir()
        self.out = self.directory / "diff.json"
        self.env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                    "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
                    "GIT_AUTHOR_DATE": "2001-01-01T00:00:00+00:00",
                    "GIT_COMMITTER_DATE": "2001-01-01T00:00:00+00:00",
                    "TMPDIR": str(self.directory), "PYTHONDONTWRITEBYTECODE": "1"}
        for key in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_DIFF_OPTS"]:
            self.env.pop(key, None)
        self.git("init", "-q", "-b", "main")

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        result = subprocess.run(["git", "-C", str(self.repo), *map(str, args)],
                                env=self.env, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def write(self, name, contents):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents if isinstance(contents, bytes) else contents.encode())

    def commit(self, message="base"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def branch(self):
        self.git("checkout", "-q", "-b", "feature")

    def invoke(self, *args, timeout=10):
        return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                              env=self.env, cwd=self.directory, capture_output=True, timeout=timeout)

    def scope(self, *args, repo=None):
        result = self.invoke("scope", repo or self.repo, "--base", "main", *args, "--out", self.out)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(self.out.read_bytes())

    def locate(self, *locations, extra=()):
        result = self.invoke("locate", self.out, *locations, *extra, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_literal_filename_does_not_select_neighbour(self):
        source = "".join(f"row {i}\n" for i in range(1, 11))
        for name in ("app/[id]/page.tsx", "app/i/page.tsx"):
            self.write(name, source)
        self.commit()
        self.branch()
        self.write("app/[id]/page.tsx", source.replace("row 1\n", "first\n"))
        self.write("app/i/page.tsx", source.replace("row 9\n", "ninth\n"))
        self.commit("change")
        files = {f["path"]: f for f in self.scope()["files"]}
        self.assertEqual(files["app/[id]/page.tsx"]["changed"], [[1, 1]])
        self.assertEqual(files["app/i/page.tsx"]["changed"], [[9, 9]])
        self.assertEqual(self.locate("app/[id]/page.tsx:9"), {"app/[id]/page.tsx:9": "file"})

    def test_generated_legal_names_round_trip_and_keep_their_own_lines(self):
        names = ["a space.py", 'a"quote.py', "a\\slash.py", "a\ttab.py", "a\nline.py",
                 "日本語.py", ":(audit)file.py", "[xy].py", "x.py", "star*.py", "star1.py"]
        random.Random(271828).shuffle(names)
        source = "".join(f"row {i}\n" for i in range(1, 31))
        for name in names:
            self.write(name, source)
        self.commit()
        self.branch()
        expected = {}
        for line, name in enumerate(names, 1):
            self.write(name, source.replace(f"row {line}\n", f"changed {line}\n"))
            expected[name] = [[line, line]]
        self.commit("changes")
        data = self.scope()
        self.assertEqual({f["path"]: f["changed"] for f in data["files"]}, expected)
        self.assertEqual(data["totals"], {"files": len(names), "added_lines": len(names), "removed_lines": len(names)})
        locations = {name + ":" + str(ranges[0][0]): "changed" for name, ranges in expected.items()}
        self.assertEqual(self.locate(*locations, extra=("--near", "0")), locations)

    def test_staged_deletion_then_recreation_compares_final_contents(self):
        originals = {"restored.txt": "same\n", "changed.txt": "old\nline\n",
                     "longer.txt": "start\n"}
        for name, contents in originals.items():
            self.write(name, contents)
        self.commit()
        self.git("rm", "--", *originals)
        self.write("restored.txt", originals["restored.txt"])
        self.write("changed.txt", "new\nline\n")
        self.write("longer.txt", "start\nsecond\nthird\n")
        files = {entry["path"]: entry for entry in self.scope("--worktree")["files"]}
        self.assertEqual(set(files), {"changed.txt", "longer.txt"})
        self.assertEqual(files["changed.txt"]["status"], "modified")
        self.assertEqual(files["changed.txt"]["changed"], [[1, 1]])
        self.assertEqual(files["changed.txt"]["added_lines"], 1)
        self.assertEqual(files["changed.txt"]["removed_lines"], 1)
        self.assertEqual(files["longer.txt"]["status"], "modified")
        self.assertEqual(files["longer.txt"]["changed"], [[2, 3]])
        self.assertEqual(files["longer.txt"]["added_lines"], 2)
        self.assertEqual(files["longer.txt"]["removed_lines"], 0)

    def test_worktree_scope_does_not_refresh_copied_repository_index(self):
        self.write("unchanged.txt", "same\n")
        self.write("changed.txt", "old\n")
        self.commit()
        self.write("changed.txt", "new\n")
        self.write("untracked.txt", "new\n")
        copied = self.directory / "copied"
        shutil.copytree(self.repo, copied, symlinks=True)
        index = copied / ".git/index"
        before = (index.read_bytes(), index.stat().st_mtime_ns,
                  (copied / ".git").stat().st_mtime_ns)
        files = self.scope("--worktree", repo=copied)["files"]
        self.assertEqual({entry["path"] for entry in files}, {"changed.txt", "untracked.txt"})
        self.assertEqual((index.read_bytes(), index.stat().st_mtime_ns,
                          (copied / ".git").stat().st_mtime_ns), before)

    def test_recreated_tracked_file_remains_in_scope_when_now_ignored(self):
        self.write("tracked.log", "old\n")
        self.commit()
        self.write(".gitignore", "*.log\n")
        self.commit("ignore future logs")
        self.git("rm", "--", "tracked.log")
        self.write("tracked.log", "new\n")
        entry, = self.scope("--worktree")["files"]
        self.assertEqual(entry["path"], "tracked.log")
        self.assertEqual(entry["status"], "modified")
        self.assertEqual(entry["changed"], [[1, 1]])
        self.assertEqual(entry["added_lines"], 1)
        self.assertEqual(entry["removed_lines"], 1)

    def test_removed_gitlink_replaced_by_plain_directory_keeps_vendored_files(self):
        child = self.repo / "vendor"
        child.mkdir()
        self.git("-C", child, "init", "-q", "-b", "main")
        self.write("vendor/library.txt", "old\n")
        self.git("-C", child, "add", "-A")
        self.git("-C", child, "commit", "-qm", "library")
        self.commit("parent gitlink")
        self.git("rm", "--cached", "--", "vendor")
        shutil.rmtree(child / ".git")
        self.write("vendor/library.txt", "new\n")
        files = {entry["path"]: entry for entry in self.scope("--worktree")["files"]}
        self.assertEqual(set(files), {"vendor", "vendor/library.txt"})
        self.assertEqual(files["vendor"]["status"], "deleted")
        self.assertEqual(files["vendor/library.txt"]["status"], "untracked")
        self.assertEqual(files["vendor/library.txt"]["changed"], [[1, 1]])

    def test_sparse_index_scope_preserves_git_objects_and_metadata(self):
        self.write("included/restored.txt", "old\n")
        self.write("excluded/hidden.txt", "hidden\n")
        self.commit()
        self.git("sparse-checkout", "init", "--cone", "--sparse-index")
        self.git("sparse-checkout", "set", "included")
        self.git("rm", "--", "included/restored.txt")
        self.write("included/restored.txt", "new\n")

        def metadata():
            result = {}
            for path in [self.repo / ".git", *(self.repo / ".git").rglob("*")]:
                info = path.lstat()
                value = (hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file()
                         else os.readlink(path) if path.is_symlink() else None)
                result[str(path.relative_to(self.repo))] = (info.st_mode, info.st_mtime_ns, value)
            return result

        before = metadata()
        entry, = self.scope("--worktree")["files"]
        self.assertEqual(entry["path"], "included/restored.txt")
        self.assertEqual(entry["changed"], [[1, 1]])
        self.assertEqual(entry["status"], "modified")
        self.assertEqual(metadata(), before)

    def test_non_utf8_path_round_trips_without_replacement(self):
        self.write("base.py", "base\n")
        self.commit()
        self.branch()
        name = os.fsdecode(b"bad-\xff.py")
        try:
            self.write(name, "one\ntwo\n")
        except OSError as error:
            if error.errno != errno.EILSEQ:
                raise
            self.skipTest("this filesystem refuses non-UTF-8 file names (APFS)")
        self.commit("path")
        entry, = self.scope()["files"]
        self.assertEqual(os.fsencode(entry["path"]), b"bad-\xff.py")
        self.assertEqual(entry["changed"], [[1, 2]])
        self.assertEqual(self.locate(name + ":2"), {name + ":2": "changed"})

    def test_subdirectory_input_uses_repository_root_for_all_paths(self):
        self.write("packages/api/handler.py", "old\n")
        self.write("packages/web/view.py", "old\n")
        self.commit()
        self.write("packages/api/handler.py", "new\n")
        self.write("packages/web/view.py", "new\n")
        self.write("packages/api/new.py", "a\nb\n")
        data = self.scope("--worktree", repo=self.repo / "packages/api")
        self.assertEqual({f["path"]: f["changed"] for f in data["files"]}, {
            "packages/api/handler.py": [[1, 1]], "packages/web/view.py": [[1, 1]],
            "packages/api/new.py": [[1, 2]]})

    def test_explicit_pathspec_is_still_a_pattern(self):
        for name in ("a.py", "b.py", "c.py"):
            self.write(name, "old\n")
        self.commit()
        self.branch()
        for name in ("a.py", "b.py", "c.py"):
            self.write(name, "new\n")
        self.commit("change")
        self.assertEqual([f["path"] for f in self.scope("--path", "[ab].py")["files"]], ["a.py", "b.py"])

    def test_inter_hunk_context_does_not_turn_context_into_changes(self):
        source = "".join(f"row {i}\n" for i in range(1, 11))
        self.write("rule.py", source)
        self.commit()
        self.branch()
        self.write("rule.py", source.replace("row 2\n", "second\n").replace("row 7\n", "seventh\n"))
        self.commit("change")
        expected = self.scope()["files"]
        self.git("config", "diff.interHunkContext", "10")
        self.assertEqual(self.scope()["files"], expected)
        self.assertEqual(self.locate("rule.py:4"), {"rule.py:4": "file"})

    def test_display_configuration_does_not_change_scope(self):
        self.write("a.py", "old\n")
        self.commit()
        self.branch()
        self.write("a.py", "new\n")
        self.commit("change")
        expected = self.scope()["files"]
        for key, value in [("diff.noprefix", "true"), ("diff.mnemonicPrefix", "true"),
                           ("diff.srcPrefix", "original/"), ("diff.dstPrefix", "modified/"),
                           ("diff.relative", "true"), ("color.ui", "always")]:
            self.git("config", key, value)
        self.assertEqual(self.scope()["files"], expected)

    def test_control_characters_in_content_are_not_patch_headers(self):
        self.write("rule.py", "old\n")
        self.commit()
        self.branch()
        self.write("rule.py", b"text\r@@ -100,400 +200,600 @@\n")
        self.commit("change")
        entry, = self.scope()["files"]
        self.assertEqual(entry["changed"], [[1, 1]])
        self.assertEqual((entry["added_lines"], entry["removed_lines"]), (1, 1))

    def converter(self):
        marker = self.directory / "helper-executed"
        helper = self.directory / "converter.py"
        helper.write_text("from pathlib import Path\n" + f"Path({str(marker)!r}).write_text('executed')\n" + "print('same')\n")
        import shlex
        return marker, shlex.join([sys.executable, str(helper)])

    def test_textconv_and_external_diff_do_not_execute_or_hide_code(self):
        marker, command = self.converter()
        self.write(".gitattributes", "*.py diff=fixture\n")
        self.write("guard.py", "allow = False\n")
        self.commit()
        self.branch()
        self.write("guard.py", "allow = True\n")
        self.commit("change")
        self.git("config", "diff.fixture.textconv", command)
        self.git("config", "diff.external", command)
        entry, = self.scope()["files"]
        self.assertFalse(marker.exists(), "a configured helper executed")
        self.assertEqual(entry["changed"], [[1, 1]])

    def test_missing_promisor_blob_does_not_execute_a_remote_helper(self):
        self.write("source.py", "old\n")
        self.commit()
        missing = self.git("rev-parse", "main:source.py").strip().decode("ascii")
        self.branch()
        self.write("source.py", "new\n")
        self.commit("change")
        self.git("config", "core.repositoryformatversion", "1")
        self.git("config", "extensions.partialClone", "origin")
        self.git("config", "remote.origin.url", "scopeprobe::fixture")
        self.git("config", "remote.origin.promisor", "true")
        self.git("config", "remote.origin.partialclonefilter", "blob:none")
        marker = self.directory / "remote-helper-executed"
        binaries = self.directory / "bin"
        binaries.mkdir()
        helper = binaries / "git-remote-scopeprobe"
        helper.write_text(f"#!{sys.executable}\nfrom pathlib import Path\n"
                          f"Path({str(marker)!r}).write_text('executed')\nraise SystemExit(7)\n")
        helper.chmod(0o755)
        self.env["PATH"] = str(binaries) + os.pathsep + self.env["PATH"]
        self.env["GIT_NO_LAZY_FETCH"] = "0"
        (self.repo / ".git/objects" / missing[:2] / missing[2:]).unlink()
        result = self.invoke("scope", self.repo, "--base", "main", "--out", self.out)
        self.assertFalse(marker.exists(), "Git lazy fetch executed a configured remote helper")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(self.out.exists())

    def test_active_worktree_clean_filter_is_blocked_before_execution(self):
        marker, command = self.converter()
        self.write(".gitattributes", "*.py filter=fixture\n")
        self.write("guard.py", "old\n")
        self.commit()
        self.write("guard.py", "new\n")
        self.git("config", "filter.fixture.clean", command)
        result = self.invoke("scope", self.repo, "--base", "HEAD", "--worktree", "--out", self.out)
        self.assertFalse(marker.exists(), "clean filter ran before refusal")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(self.out.exists())

    def test_recreated_path_cannot_bypass_clean_filter_preflight(self):
        marker, command = self.converter()
        self.write(".gitattributes", "*.py filter=fixture\n")
        self.write("guard.py", "old\n")
        self.commit()
        self.git("rm", "--", "guard.py")
        self.write("guard.py", "new\n")
        self.git("config", "filter.fixture.clean", command)
        result = self.invoke("scope", self.repo, "--base", "HEAD", "--worktree", "--out", self.out)
        self.assertFalse(marker.exists(), "clean filter ran before refusal")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(self.out.exists())

    def test_unused_filter_configuration_does_not_block_worktree(self):
        marker, command = self.converter()
        self.write("guard.py", "old\n")
        self.commit()
        self.write("guard.py", "new\n")
        self.git("config", "filter.unused.clean", command)
        entry, = self.scope("--worktree")["files"]
        self.assertFalse(marker.exists())
        self.assertEqual(entry["changed"], [[1, 1]])

    def test_committed_diff_does_not_need_clean_filter_execution(self):
        marker, command = self.converter()
        self.write(".gitattributes", "*.py filter=fixture\n")
        self.write("guard.py", "old\n")
        self.commit()
        self.branch()
        self.write("guard.py", "new\n")
        self.commit("change")
        self.git("config", "filter.fixture.clean", command)
        entry, = self.scope()["files"]
        self.assertFalse(marker.exists())
        self.assertEqual(entry["changed"], [[1, 1]])

    def test_submodule_dirty_check_cannot_execute_its_clean_filter(self):
        source = self.directory / "submodule-source"
        source.mkdir()

        def child_git(repo, *args):
            result = subprocess.run(["git", "-C", str(repo), *map(str, args)],
                                    env=self.env, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)

        child_git(source, "init", "-q", "-b", "main")
        (source / ".gitattributes").write_text("*.py filter=fixture\n")
        (source / "source.py").write_text("old\n")
        child_git(source, "add", "-A")
        child_git(source, "commit", "-q", "-m", "base")
        # File transport is enabled only for this local, test-created repository.
        self.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", source, "module")
        self.commit()
        marker, command = self.converter()
        child_git(self.repo / "module", "config", "filter.fixture.clean", command)
        (self.repo / "module/source.py").write_text("new\n")
        result = self.invoke("scope", self.repo, "--base", "HEAD", "--worktree", "--out", self.out)
        self.assertFalse(marker.exists(), "submodule dirty checking executed a clean filter")
        self.assertEqual(result.returncode, 2, result.stderr)
        child_git(self.repo / "module", "config", "--unset", "filter.fixture.clean")
        entry, = self.scope("--worktree")["files"]
        self.assertEqual(entry["path"], "module")
        self.assertEqual(entry["changed"], [[1, 1]])

    def test_untracked_symlink_uses_link_not_referent(self):
        self.write("base.py", "base\n")
        self.commit()
        referent = self.directory / "many-lines"
        referent.write_text("a\n" * 30)
        (self.repo / "link.py").symlink_to(referent)
        entry, = self.scope("--worktree")["files"]
        self.assertEqual(entry["path"], "link.py")
        self.assertEqual(entry["changed"], [[1, 1]])
        self.assertEqual(entry["added_lines"], 1)

    def test_untracked_symlink_to_fifo_finishes_without_opening_it(self):
        self.write("base.py", "base\n")
        self.commit()
        fifo = self.directory / "fifo"
        os.mkfifo(fifo)
        (self.repo / "link.py").symlink_to(fifo)
        result = self.invoke("scope", self.repo, "--base", "HEAD", "--worktree", "--out", self.out, timeout=2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.out.read_bytes())["files"][0]["changed"], [[1, 1]])

    def test_broken_symlink_is_still_one_line_of_link_metadata(self):
        self.write("base.py", "base\n")
        self.commit()
        (self.repo / "missing.py").symlink_to("missing-target")
        entry, = self.scope("--worktree")["files"]
        self.assertEqual(entry["changed"], [[1, 1]])

    def test_rewritten_source_and_new_copy_have_separate_hunks(self):
        source = "".join(f"row {i}\n" for i in range(1, 41))
        self.write("old.py", source)
        self.commit()
        self.branch()
        self.git("mv", "old.py", "new.py")
        self.write("new.py", source.replace("row 4\n", "changed four\n"))
        self.write("old.py", "entirely new\n")
        self.commit("rename and reuse")
        files = {f["path"]: f for f in self.scope()["files"]}
        # -M does not break a still-existing source into delete+add (-B would).
        # Preserve Git's M+A classification instead of inventing a rename.
        self.assertEqual(files["new.py"]["status"], "added")
        self.assertIsNone(files["new.py"]["old_path"])
        self.assertEqual(files["new.py"]["changed"], [[1, 40]])
        self.assertEqual(files["old.py"]["changed"], [[1, 1]])

    def test_rename_with_quoted_names_has_only_its_own_hunks(self):
        source = "".join(f"row {i}\n" for i in range(1, 41))
        old, new = 'old "name.py', "new\tname.py"
        self.write(old, source)
        self.commit()
        self.branch()
        self.git("mv", old, new)
        self.write(new, source.replace("row 4\n", "changed four\n"))
        self.commit("rename")
        entry, = self.scope()["files"]
        self.assertEqual(entry["status"], "renamed")
        self.assertEqual(entry["old_path"], old)
        self.assertEqual(entry["path"], new)
        self.assertEqual(entry["changed"], [[4, 4]])

    def test_typechange_retains_new_and_removed_line_counts(self):
        self.write("entry", "one\ntwo\nthree\n")
        self.commit()
        self.branch()
        (self.repo / "entry").unlink()
        (self.repo / "entry").symlink_to("elsewhere")
        self.commit("symlink")
        entry, = self.scope()["files"]
        self.assertEqual(entry["status"], "typechange")
        self.assertEqual(entry["changed"], [[1, 1]])
        self.assertEqual((entry["added_lines"], entry["removed_lines"]), (1, 3))

    def test_mode_only_change_has_no_changed_lines(self):
        self.write("run.sh", "true\n")
        self.commit()
        self.branch()
        self.git("update-index", "--chmod=+x", "run.sh")
        self.git("commit", "-q", "-m", "executable")
        entry, = self.scope()["files"]
        self.assertEqual(entry["changed"], [])
        self.assertEqual((entry["added_lines"], entry["removed_lines"]), (0, 0))

    def test_binary_diff_has_no_fabricated_line_ranges(self):
        self.write("data.bin", b"a\0b")
        self.commit()
        self.branch()
        self.write("data.bin", b"a\0c")
        self.commit("change")
        entry, = self.scope()["files"]
        self.assertTrue(entry["binary"])
        self.assertEqual(entry["changed"], [])

    def test_output_inside_audited_repository_is_refused_without_mutation(self):
        self.write("source.py", "keep this\n")
        self.commit()
        result = self.invoke("scope", self.repo, "--base", "HEAD", "--out", self.repo / "source.py")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual((self.repo / "source.py").read_text(), "keep this\n")

    def test_output_symlink_is_refused_without_mutating_referent(self):
        self.write("source.py", "keep\n")
        self.commit()
        target = self.directory / "keep.json"
        target.write_text("preserve")
        self.out.symlink_to(target)
        result = self.invoke("scope", self.repo, "--base", "HEAD", "--out", self.out)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertTrue(self.out.is_symlink())
        self.assertEqual(target.read_text(), "preserve")

    def test_output_under_symlinked_directory_outside_repository_is_written(self):
        self.write("source.py", "keep\n")
        self.commit()
        real = self.directory / "real-scratch"
        real.mkdir()
        (self.directory / "scratch").symlink_to(real)
        result = self.invoke("scope", self.repo, "--base", "HEAD", "--out", self.directory / "scratch" / "diff.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((real / "diff.json").read_bytes())["tool"], "diffscope")

    def test_output_through_symlinked_directory_into_repository_is_refused(self):
        self.write("sub/source.py", "keep\n")
        self.commit()
        (self.directory / "into-repo").symlink_to(self.repo / "sub")
        for out in [self.directory / "into-repo" / "diff.json",
                    self.directory / "into-repo" / ".." / "diff.json"]:
            with self.subTest(out=out):
                result = self.invoke("scope", self.repo, "--base", "HEAD", "--out", out)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(b"outside the reviewed repository", result.stderr)
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=all"), b"")

    def test_failed_rerun_preserves_previous_output_and_returns_error(self):
        self.write("source.py", "keep\n")
        self.commit()
        self.scope()
        before = self.out.read_bytes()
        result = self.invoke("scope", self.repo, "--base", "no-such-ref", "--out", self.out)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.out.read_bytes(), before)

    def test_malformed_locate_input_is_a_controlled_error(self):
        for data in [{"tool": "diffscope"}, {"tool": "diffscope", "files": None},
                     {"tool": "diffscope", "files": [{}]},
                     {"tool": "diffscope", "files": [{"path": "a", "changed": "bad"}]}]:
            with self.subTest(data=data):
                self.out.write_text(json.dumps(data))
                result = self.invoke("locate", self.out, "a:1")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)

    def test_negative_near_is_refused(self):
        self.write("source.py", "keep\n")
        self.commit()
        self.scope()
        result = self.invoke("locate", self.out, "source.py:1", "--near", "-1")
        self.assertEqual(result.returncode, 2)

    def test_colon_digits_in_a_real_filename_are_not_a_line_range(self):
        self.write("base.py", "base\n")
        self.commit()
        self.branch()
        self.write("file:12", "first\nsecond\nthird\n")
        self.commit("new")
        self.scope()
        self.assertEqual(self.locate("file:12", "file:12:3"), {"file:12": "file", "file:12:3": "changed"})

    def test_bare_repository_still_supports_committed_diff(self):
        self.write("source.py", "old\n")
        self.commit()
        self.branch()
        self.write("source.py", "new\n")
        self.commit("change")
        bare = self.directory / "bare.git"
        self.git("clone", "--bare", "-q", self.repo, bare)
        entry, = self.scope(repo=bare)["files"]
        self.assertEqual(entry["changed"], [[1, 1]])


if __name__ == "__main__":
    unittest.main()
