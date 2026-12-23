"""Every skill's own PDF engine wrapper, run against fake Chrome executables."""
import importlib
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
REPORT_PDF_SKILLS = ("infra-security-scan", "prompt-scan", "prune-scan", "security-scan", "ux-scan")
DISTINCT_WRAPPERS = ("bug-scan", "security-scan")
COMPLETE = "out.write_bytes(b'%PDF-1.7\\nassessment\\n%%EOF\\n')\n"
TRUNCATED = "out.write_bytes(b'%PDF-1.7\\nassess')\n"
IDLE = "while True:\n    time.sleep(0.05)\n"


def on_sigterm(action):
    return f"signal.signal(signal.SIGTERM, lambda *_: ({action}))\n"


def scripts(skill):
    return ROOT / skill / "skills" / skill / "scripts"


def load(skill):
    """The wrapper as its skill imports it, without leaving that skill's modules behind for the next one."""
    name = "scan_report_kit.pdf" if skill == "bug-scan" else "report_pdf"
    with mock.patch.object(sys, "path", [str(scripts(skill)), *sys.path]), mock.patch.dict(sys.modules):
        for loaded in [m for m in sys.modules if m.split(".")[0] in ("scan_report_kit", "report_pdf", "report_output")]:
            del sys.modules[loaded]
        return importlib.import_module(name)


@unittest.skipIf(os.name == "nt", "POSIX signals and executable scripts")
class StoppedEngineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "report.html").write_text("<p>x</p>", encoding="utf-8")
        self.pdf = self.root / "report.pdf"

    def print_with(self, module, body, timeout=10):
        chrome = self.root / "chrome"
        chrome.write_text(f"#!{sys.executable}\nimport os, signal, sys, time\nfrom pathlib import Path\n"
                          "out = Path(next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--print-to-pdf=')))\n" + body,
                          encoding="utf-8")
        chrome.chmod(0o755)
        failures = []
        with mock.patch.dict(os.environ, {"CHROME": str(chrome), "PATH": str(self.root)}):
            return module.to_pdf(self.root / "report.html", self.pdf, failures, timeout=timeout), failures

    def test_exit_status_after_our_stop_does_not_discard_a_complete_pdf(self):
        for skill in DISTINCT_WRAPPERS:
            with self.subTest(skill=skill):
                engine, failures = self.print_with(load(skill), on_sigterm("os._exit(2)") + COMPLETE + IDLE)
                self.assertEqual((engine, failures), ("chrome", []))
                self.assertTrue(self.pdf.read_bytes().endswith(b"%%EOF\n"))

    def test_engine_that_failed_by_itself_is_refused(self):
        for skill in DISTINCT_WRAPPERS:
            with self.subTest(skill=skill):
                engine, failures = self.print_with(load(skill), COMPLETE + "sys.exit(2)\n")
                self.assertIsNone(engine)
                self.assertIn("exited with status 2", failures[0][1])
                self.assertFalse(self.pdf.exists())

    @unittest.skipUnless(sys.platform == "darwin", "only macOS refuses to signal a group whose members have all exited")
    def test_engine_that_failed_just_before_the_signal_is_refused(self):
        killpg = os.killpg
        for skill in DISTINCT_WRAPPERS:
            gate = self.root / f"{skill}.gate"

            def fail_first(pid, sig):
                if not gate.exists():
                    gate.touch()
                    time.sleep(0.5)
                killpg(pid, sig)

            module = load(skill)
            with self.subTest(skill=skill), mock.patch.object(module.os, "killpg", fail_first):
                engine, failures = self.print_with(
                    module, COMPLETE + f"while not os.path.exists({str(gate)!r}):\n    time.sleep(0.01)\nos._exit(2)\n")
                self.assertIsNone(engine)
                self.assertIn("exited with status 2", failures[0][1])
                self.assertFalse(self.pdf.exists())

    def test_incomplete_pdf_is_refused_when_stopping_the_engine(self):
        spoiled = on_sigterm("out.write_bytes(b'%PDF-1.7 rewriting'), os._exit(2)") + COMPLETE + IDLE
        truncated = on_sigterm("os._exit(2)") + TRUNCATED + IDLE
        for skill in DISTINCT_WRAPPERS:
            for body, reason in ((spoiled, "incomplete PDF"), (truncated, "timed out")):
                with self.subTest(skill=skill, reason=reason):
                    engine, failures = self.print_with(load(skill), body, timeout=2)
                    self.assertIsNone(engine)
                    self.assertIn(reason, failures[0][1])
                    self.assertFalse(self.pdf.exists())


class ReportPdfCopiesTests(unittest.TestCase):
    def test_the_five_copies_are_byte_identical(self):
        copies = {skill: (scripts(skill) / "report_pdf.py").read_bytes() for skill in REPORT_PDF_SKILLS}
        self.assertEqual([skill for skill, body in copies.items() if body != copies["security-scan"]], [])


if __name__ == "__main__":
    unittest.main()
