#!/usr/bin/env python3
"""Check a finished run against the bug-scan contract. Exit 1 lists every violation.

    contract_check.py <out> [--repo <checkout>] [--no-pdf] [--allow NAME]

It checks shape and consistency, not whether a finding is true. Standard library only.
"""
import argparse
import glob
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import LOCATION, RecordError, as_list, closed, excluded, load_json  # noqa: E402
from findings import CITES_LINE, contract_errors, shape_errors  # noqa: E402
import render  # noqa: E402

REQUIRED = ("findings.json", "surfaces.json", "history.json", "dashboard.html", "report.html")


LINES = r":(?P<line>[1-9][0-9]*)(?:-(?P<end>[1-9][0-9]*))?"
MENTION = re.compile(r"(?<![\w./:-])(?P<path>[\w./-]+)" + LINES)
WHOLE_CITATION = re.compile(r"(?!\.{3}|…)(?P<path>[^\s:/][^\s:]*/[^\s:]*)" + LINES)
PATH_CHARACTER = re.compile(r"[A-Za-z0-9_./:-]")


def file_ending_at(root, text, end):
    """The longest path in text that stops at `end` and names a file; a path may hold spaces, brackets or any script."""
    for start in range(end):
        if text[start] != "/" and (start == 0 or not PATH_CHARACTER.match(text[start - 1])) and os.path.isfile(root / text[start:end]):
            return text[start:end]
    return None


def names_a_source_file(root, path, line):
    """Tell a citation from the host:port, image tag or ratio that shares its shape."""
    if path.startswith(("/", "...")) or not CITES_LINE.fullmatch(f"{path}:{line}"):
        return False
    suffix = Path(path).suffix
    if "/" in path:
        return suffix[1:2].isalpha()
    return not suffix or any(root.rglob(f"*{suffix}"))


def citations(root, text):
    """(path, last line) for each file of the checkout that recorded text cites, including one that is not there."""
    whole = WHOLE_CITATION.fullmatch(text)
    for match in [whole] if whole else MENTION.finditer(text):
        path, cited = file_ending_at(root, text, match.end("path")), match.group(0)
        if path:
            cited = path + text[match.end("path"):match.end()]
        else:
            path = match.group("path")
            if not whole and not names_a_source_file(root, path, match.group("line")):
                continue
            shortened = [] if ".." in Path(path).parts else [p for p in root.rglob(glob.escape(path)) if p.is_file()]
            if len(shortened) > 1:
                continue
            if shortened:
                path = shortened[0].relative_to(root).as_posix()
        yield path, int(match.group("end") or match.group("line")), cited


def citation_error(root, path, last, cited):
    target = (root / path).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        return f"{cited} is outside the checkout"
    if not target.is_file():
        return f"{cited} does not exist in the checkout"
    with open(target, "rb") as handle:
        count = sum(1 for _ in handle)
    return f"{cited} is past the end of the file ({count} lines)" if last > count else None


def location_errors(record, repo):
    root = Path(repo).resolve()
    if not root.is_dir():
        return [f"--repo {repo} is not a directory"]
    errors = {}

    def refuse(where, path, last, cited):
        error = citation_error(root, path, last, cited)
        if error:
            errors[f"{where}: {error}"] = True

    for gate in record.get("gates", []):
        if gate.get("status") == "present":
            for citation in citations(root, gate["evidence"]):
                refuse(gate["id"], *citation)
    for finding in record.get("findings", []):
        if excluded(finding) or closed(finding):
            continue
        for location in as_list(finding.get("location")) + [s["location"] for s in finding.get("sibling_sites", [])]:
            match = LOCATION.match(location)
            refuse(finding["id"], match.group("path"), int(match.group("end") or match.group("line")), location)
        prose = [hop.get("at") for hop in finding.get("path", [])] + [(finding.get("validation") or {}).get("evidence")]
        for text in prose:
            for citation in citations(root, str(text or "")):
                refuse(finding["id"], *citation)
    return list(errors)


def check(out, repo=None, no_pdf=False, allow=()):
    out = Path(out)
    errors = []
    expected = set(REQUIRED) | set(allow) | ({"report.pdf"} if not no_pdf else set())
    present = {p.name for p in out.iterdir()} if out.is_dir() else set()
    for name in sorted(expected - present):
        errors.append(f"missing {name}")
    for name in sorted(present - expected):
        if name != ".findings.lock":
            errors.append(f"unexpected {name}; use --allow to keep it")
    if any(name not in present for name in REQUIRED[:3]):
        return errors
    try:
        record = load_json(out / "findings.json")
        surfaces = load_json(out / "surfaces.json")
        history = load_json(out / "history.json")
    except RecordError as error:
        return errors + [str(error)]
    errors.extend(contract_errors(record, surfaces, history))
    if repo and not shape_errors(record):
        errors.extend(location_errors(record, repo))
    if no_pdf and not any("report.pdf" in line for line in record.get("limitations", [])):
        errors.append("limitations: --no-pdf needs the limitation 'report.pdf not produced: <reason>'")
    if "report.pdf" in present and not no_pdf:
        with open(out / "report.pdf", "rb") as handle:
            if handle.read(5) != b"%PDF-":
                errors.append("report.pdf is not a PDF")
    lang = record.get("meta", {}).get("lang")
    if lang in ("ja", "en") and not errors:
        dashboard, document = render.build(record, surfaces, history, lang)
        for name, text in (("dashboard.html", dashboard), ("report.html", document)):
            if name in present and (out / name).read_text(encoding="utf-8") != text:
                errors.append(f"{name} does not match a fresh render of findings.json; render again after the last merge")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("out")
    parser.add_argument("--repo", help="a checkout of the assessed revision; cited files and lines must exist in it")
    parser.add_argument("--no-pdf", action="store_true")
    parser.add_argument("--allow", action="append", default=[], metavar="NAME")
    args = parser.parse_args(argv)
    try:
        errors = check(args.out, args.repo, args.no_pdf, args.allow)
    except (RecordError, OSError) as error:
        errors = [str(error)]
    for line in errors:
        print(line, file=sys.stderr)
    if errors:
        print(f"contract_check.py: {len(errors)} violation(s)", file=sys.stderr)
        return 1
    print("contract ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
