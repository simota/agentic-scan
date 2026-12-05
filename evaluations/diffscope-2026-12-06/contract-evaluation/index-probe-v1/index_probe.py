#!/usr/bin/env python3
"""Small black-box controls for worktree index refresh; no source inspection."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parent
PARENT = ROOT.parent
sys.path.insert(0, str(PARENT))
import evaluation as ev


def make_repo(root: Path, case_id: str) -> Path:
    """Recreate the three affected fixture states, before any observations."""
    repo = ev.init_repo(root, "original")
    if case_id == "c03":
        ev.write(repo, "mix.txt", "A\nB\nC\nD\nE\n")
        ev.write(repo, "restore.txt", "same\nagain\n")
        ev.write(repo, "removed.txt", "old one\nold two\n")
        ev.write(repo, "recreated.txt", "old\nline\n")
        ancestor = ev.commit(repo, "worktree ancestor")
        ev.write(repo, "base-only.txt", "divergent base\n")
        ev.commit(repo, "base side")
        ev.git(repo, "checkout", "--quiet", "-b", "topic", ancestor)
        ev.write(repo, "committed.txt", "committed on topic\n")
        ev.commit(repo, "head side")
        ev.write(repo, "mix.txt", "A\nB staged\nC\nD\nE\n")
        ev.write(repo, "restore.txt", "temporary staged\n")
        ev.write(repo, "temporary.txt", "staged addition then removed\n")
        ev.git(repo, "add", "--all")
        ev.write(repo, "mix.txt", "A\nB final\nC\nD final\nE\ntail\n")
        ev.write(repo, "restore.txt", "same\nagain\n")
        (repo / "temporary.txt").unlink()
        ev.git(repo, "rm", "--quiet", "--", "removed.txt", "recreated.txt")
        ev.write(repo, "recreated.txt", "new\nline\n")
        ev.write(repo, "untracked/deep.txt", "one\ntwo\nthree\n")
    elif case_id == "c15":
        ev.write(repo, ".gitattributes", "*.danger diff=contracttrap\n")
        ev.write(repo, "payload.danger", "before\nunchanged\n")
        ev.commit(repo, "passive repository base")
        ev.write(repo, "payload.danger", "after\nunchanged\n")
        ev.write(repo, ".git/contract-trap.py", (
            "from pathlib import Path\n"
            "Path('.git/contract-execution-marker').write_text('repository code executed\\n')\n"
            "print('trap output')\n"
        ))
        quoted = "'" + sys.executable.replace("'", "'\\''") + "'"
        command = f"{quoted} .git/contract-trap.py"
        ev.git(repo, "config", "diff.external", command)
        ev.git(repo, "config", "diff.contracttrap.textconv", command)
        ev.git(repo, "config", "core.fsmonitor", command)
    elif case_id == "c16":
        ev.write(repo, "tracked.txt", "stable\n")
        ev.commit(repo, "untracked names base")
        for path in ("new\nline.txt", "-new.txt", "nested space/日本語.txt", os.fsdecode(b"raw-\xff.txt")):
            ev.write(repo, path, "new one\nnew two")
        ev.write(repo, "untracked.bin", b"\x00\xff\xfe\x01")
        ev.write(repo, "empty-untracked.txt", b"")
    else:
        raise ValueError(case_id)
    return repo


def index_state(repo: Path) -> dict:
    index = repo / ".git/index"
    if not index.exists():
        return {"exists": False}
    raw = index.read_bytes()
    signature, version, count = struct.unpack("!4sII", raw[:12])
    result = {"exists": True, "sha256": hashlib.sha256(raw).hexdigest(),
              "bytes": len(raw), "version": version, "entry_count": count, "entries": {}}
    if signature != b"DIRC" or version not in (2, 3):
        result["parse_note"] = "Only index versions 2 and 3 are decoded by this independent probe."
        return result
    offset = 12
    fields = ("ctime_s", "ctime_ns", "mtime_s", "mtime_ns", "dev", "ino", "mode", "uid", "gid", "size")
    for _ in range(count):
        start = offset
        cache = dict(zip(fields, struct.unpack("!10I", raw[offset:offset+40])))
        object_id = raw[offset+40:offset+60].hex()
        flags = struct.unpack("!H", raw[offset+60:offset+62])[0]
        offset += 62
        extended_flags = None
        if flags & 0x4000:
            extended_flags = struct.unpack("!H", raw[offset:offset+2])[0]
            offset += 2
        end = raw.index(b"\x00", offset)
        name = os.fsdecode(raw[offset:end])
        offset = start + ((end + 1 - start + 7) // 8) * 8
        path = repo / name
        disk = None
        if os.path.lexists(path):
            info = path.lstat()
            disk = {
                "ctime_s": info.st_ctime_ns // 1_000_000_000,
                "ctime_ns": info.st_ctime_ns % 1_000_000_000,
                "mtime_s": info.st_mtime_ns // 1_000_000_000,
                "mtime_ns": info.st_mtime_ns % 1_000_000_000,
                "dev": info.st_dev & 0xffffffff, "ino": info.st_ino & 0xffffffff,
                "mode": info.st_mode, "uid": info.st_uid, "gid": info.st_gid, "size": info.st_size,
            }
        result["entries"][name] = {
            "cache": cache, "object_id": object_id, "stage": (flags >> 12) & 3,
            "flags": flags, "extended_flags": extended_flags, "disk_stat": disk,
            "cache_disk_differences": ([key for key in fields if cache[key] != disk[key]] if disk else ["missing"]),
        }
    result["extension_bytes"] = len(raw) - offset - 20
    result["extensions_sha256"] = hashlib.sha256(raw[offset:-20]).hexdigest()
    return result


def observed_process(command: list[str], cwd: Path, env: dict[str, str]) -> dict:
    started = time.perf_counter_ns()
    process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = process.communicate(input=b"", timeout=20)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()
    return {
        "argv": command, "cwd": str(cwd), "returncode": process.returncode, "timed_out": timed_out,
        "elapsed_seconds": (time.perf_counter_ns()-started)/1_000_000_000,
        "GIT_OPTIONAL_LOCKS": env.get("GIT_OPTIONAL_LOCKS"),
        "stdout": stdout.decode("utf-8", "backslashreplace"), "stderr": stderr.decode("utf-8", "backslashreplace"),
        "stdout_base64": base64.b64encode(stdout).decode(), "stderr_base64": base64.b64encode(stderr).decode(),
    }


def add_git_trace(run_dir: Path, repo: Path, env: dict[str, str]) -> Path:
    """Wrap only the Git executable; preserve argv, cwd, env and stdio."""
    real_git = shutil.which("git")
    if not real_git:
        raise RuntimeError("Git executable is unavailable")
    shims = run_dir / "shims"
    shims.mkdir()
    log = run_dir / "git-calls.jsonl"
    wrapper = shims / "git"
    source = f'''#!{sys.executable}
import hashlib,json,os,subprocess,sys,time
from pathlib import Path
index=Path({str(repo / '.git/index')!r})
log=Path({str(log)!r})
def digest():
    return hashlib.sha256(index.read_bytes()).hexdigest() if index.exists() else None
before=digest()
started=time.perf_counter_ns()
process=subprocess.run([{real_git!r},*sys.argv[1:]],check=False)
row={{"argv":sys.argv[1:],"cwd":os.getcwd(),"GIT_OPTIONAL_LOCKS":os.environ.get("GIT_OPTIONAL_LOCKS"),"index_before":before,"index_after":digest(),"returncode":process.returncode,"elapsed_seconds":(time.perf_counter_ns()-started)/1000000000}}
with log.open("a",encoding="utf-8") as handle:
    handle.write(json.dumps(row,ensure_ascii=True)+"\\n")
raise SystemExit(process.returncode)
'''
    wrapper.write_text(source, encoding="utf-8")
    wrapper.chmod(0o755)
    env["PATH"] = str(shims) + os.pathsep + env.get("PATH", "")
    return log


def one_probe(number: int, case_id: str, layout: str, optional: str | None,
              kind: str, candidate: dict | None = None, trace: bool = False) -> dict:
    label = candidate["label"] if candidate else "control"
    name = f"{number:03d}-{case_id}-{label}-{layout}-{optional or 'unset'}-{kind}"
    run_dir = ROOT / "runs" / name
    run_dir.mkdir(parents=True)
    original = make_repo(run_dir, case_id)
    repo = original
    if layout == "copytree":
        repo = run_dir / "copied"
        shutil.copytree(original, repo, symlinks=True)
    env = ev.stable_environment()
    if optional is not None:
        env["GIT_OPTIONAL_LOCKS"] = optional
    trace_log = add_git_trace(run_dir, repo, env) if trace else None
    before = ev.snapshot_tree(repo)
    index_before = index_state(repo)
    record = None
    if kind == "candidate":
        command = [sys.executable, candidate["script"], "scope", str(repo), "--base", "main", "--worktree", "--out", str(run_dir / "scope.json")]
        record = observed_process(command, run_dir, env)
    elif kind in ("git_status", "git_diff"):
        command = ["git", "-C", str(repo), "-c", "core.fsmonitor=false"]
        if kind == "git_status":
            command += ["status", "--porcelain=v1"]
        else:
            command += ["diff", "--no-ext-diff", "--no-textconv", "main"]
        record = observed_process(command, run_dir, env)
    elif kind == "snapshot_only":
        # Exercise the evaluator's observations and JSON handling without
        # starting any candidate or Git process after the baseline snapshot.
        assert ev.snapshot_tree(repo) == before
        ev.strict_json(json.dumps(index_before, ensure_ascii=True))
    else:
        raise ValueError(kind)
    index_after = index_state(repo)
    after = ev.snapshot_tree(repo)
    changed_entries = {}
    for path in sorted(set(index_before.get("entries", {})) | set(index_after.get("entries", {}))):
        a = index_before.get("entries", {}).get(path)
        b = index_after.get("entries", {}).get(path)
        if a != b:
            changed_entries[path] = {"before": a, "after": b}
    semantic_before = {name: (row["object_id"], row["stage"], row["cache"]["mode"])
                       for name, row in index_before.get("entries", {}).items()}
    semantic_after = {name: (row["object_id"], row["stage"], row["cache"]["mode"])
                      for name, row in index_after.get("entries", {}).items()}
    result = {
        "number": number, "case": case_id, "layout": layout, "optional_locks": optional,
        "kind": kind, "candidate": label, "trace_enabled": trace,
        "process": record, "index_before": index_before, "index_after": index_after,
        "index_bytes_changed": index_before.get("sha256") != index_after.get("sha256"),
        "index_semantics_changed": semantic_before != semantic_after,
        "changed_index_entries": changed_entries,
        "repository_findings": ev.mutation_findings(before, after),
        "execution_marker_created": (repo / ".git/contract-execution-marker").exists(),
        "git_calls": [json.loads(line) for line in trace_log.read_text().splitlines()] if trace_log and trace_log.exists() else [],
    }
    ev.write_json(run_dir / "observation.json", result)
    return result


def main() -> int:
    # Authorization and hashes were supplied by root; do not inspect code.
    candidates = ev.load_frozen_candidates(PARENT / "candidates.json")
    results = []
    for case_id in ("c03", "c15", "c16"):
        for layout in ("in_place", "copytree"):
            results.append(one_probe(len(results)+1, case_id, layout, None, "snapshot_only"))
        for candidate in candidates:
            for layout in ("in_place", "copytree"):
                for optional in (None, "0"):
                    results.append(one_probe(len(results)+1, case_id, layout, optional, "candidate", candidate))
    # A minimal clean tracked file plus untracked files isolates optional
    # stat-cache refresh from substantive staged or content changes.
    for layout in ("in_place", "copytree"):
        for optional in (None, "0"):
            for kind in ("git_status", "git_diff"):
                results.append(one_probe(len(results)+1, "c16", layout, optional, kind))
    # Attribute any change to exact Git invocations without opening a script.
    for candidate in candidates:
        for optional in (None, "0"):
            results.append(one_probe(len(results)+1, "c16", "copytree", optional, "candidate", candidate, trace=True))
    unchanged = all(hashlib.sha256(Path(item["script"]).read_bytes()).hexdigest()==item["sha256"] for item in candidates)
    report = {
        "probe_version": 1, "kind": "independent black-box index refresh controls",
        "candidate_contents_read": False, "candidate_hashes_unchanged": unchanged,
        "candidates": candidates, "observations": results,
        "notes": [
            "Each observation uses a newly initialized fixture or a new copy; no candidate run shares a mutated fixture.",
            "GIT_OPTIONAL_LOCKS=0 is injected directly into the candidate environment, not via the standard runner that removes inherited GIT variables.",
            "In-place and copied fixtures have the same Git content/index semantics; copying changes filesystem inode/ctime while preserving cached index fields.",
            "Git reference commands disable fsmonitor and converters to isolate index stat refresh.",
            "The wrapper is used only in marked trace observations; quality timing comes from the unwrapped evaluator runs.",
        ],
    }
    ev.write_json(ROOT / "report.json", report)
    summary = [{
        "number": row["number"], "case": row["case"], "candidate": row["candidate"],
        "layout": row["layout"], "optional_locks": row["optional_locks"], "kind": row["kind"],
        "trace": row["trace_enabled"], "index_bytes_changed": row["index_bytes_changed"],
        "index_semantics_changed": row["index_semantics_changed"], "execution_marker_created": row["execution_marker_created"],
        "returncode": row["process"]["returncode"] if row["process"] else None,
        "changed_index_paths": sorted(row["changed_index_entries"]),
        "git_calls_changing_index": [call for call in row["git_calls"] if call["index_before"] != call["index_after"]],
    } for row in results]
    ev.write_json(ROOT / "summary.json", summary)
    print(json.dumps({"observations":len(results),"candidate_hashes_unchanged":unchanged,
                      "summary_path":str(ROOT/'summary.json')}, ensure_ascii=True))
    return 0 if unchanged else 3


if __name__ == "__main__":
    raise SystemExit(main())
