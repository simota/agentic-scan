"""Frozen black-box runner. It never inspects candidate source text."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import random
import signal
import stat
import statistics
import subprocess
import sys
import time

from fixtures import TASKS, build, normalize_ranges

ROOT = Path(__file__).resolve().parent.parent
FROZEN = ROOT / "frozen"
LABELS = ("X", "Y")
SEED = 20261207
REPETITIONS = 3


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def stable_hash(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def snapshot(repo: Path) -> dict:
    entries = {}
    def visit(directory: Path) -> None:
        for child in sorted(directory.iterdir(), key=lambda item: os.fsencode(item.name)):
            meta = child.lstat()
            name = str(child.relative_to(repo))
            data = {"mode": stat.S_IMODE(meta.st_mode), "type": stat.S_IFMT(meta.st_mode)}
            if stat.S_ISREG(meta.st_mode):
                data.update(size=meta.st_size, mtime_ns=meta.st_mtime_ns, sha256=file_hash(child))
            elif stat.S_ISLNK(meta.st_mode):
                data.update(target=os.readlink(child), mtime_ns=meta.st_mtime_ns)
            entries[name] = data
            if stat.S_ISDIR(meta.st_mode):
                visit(child)
    visit(repo)
    return {"sha256": stable_hash(entries), "entries": entries}


def audit_diff(before: dict, after: dict) -> list[str]:
    return [path for path in sorted(set(before["entries"]) | set(after["entries"]))
            if before["entries"].get(path) != after["entries"].get(path)]


def grade_scope(actual, expected: dict) -> list[str]:
    failures = []
    if not isinstance(actual, dict):
        return ["scope output is not an object"]
    required = {"tool", "version", "base", "head", "merge_base", "head_commit", "worktree", "pathspecs", "files", "totals", "scope"}
    missing = required - actual.keys()
    if missing:
        failures.append("missing top-level fields: " + repr(sorted(missing)))
    for key in ("tool", "version", "merge_base", "head_commit", "worktree", "pathspecs"):
        if actual.get(key) != expected[key] or (key == "worktree" and type(actual.get(key)) is not bool):
            failures.append(f"incorrect {key}: {actual.get(key)!r}; expected {expected[key]!r}")
    if not isinstance(actual.get("files"), list):
        return failures + ["files is not an array"]
    observed = {}
    fields = {"path", "status", "old_path", "binary", "changed", "removed_at", "added_lines", "removed_lines"}
    for row in actual["files"]:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str):
            failures.append("invalid file record")
            continue
        path = row["path"]
        if path.startswith("/") or ".." in path.split("/") or path == "":
            failures.append("path is not root-relative: " + repr(path))
        if path in observed:
            failures.append("duplicate file: " + repr(path))
        observed[path] = row
        if fields - row.keys():
            failures.append(f"{path!r}: missing fields {sorted(fields - row.keys())!r}")
    expected_by_path = {row["path"]: row for row in expected["files"]}
    if set(observed) != set(expected_by_path):
        failures.append("file set mismatch: missing=" + repr(sorted(set(expected_by_path) - set(observed))) +
                        " extra=" + repr(sorted(set(observed) - set(expected_by_path))))
    for path in sorted(set(observed) & set(expected_by_path)):
        row, wanted = observed[path], expected_by_path[path]
        for key in ("status", "old_path", "binary", "added_lines", "removed_lines"):
            if row.get(key) != wanted[key]:
                failures.append(f"{path!r}: {key}={row.get(key)!r}; expected {wanted[key]!r}")
        if type(row.get("binary")) is not bool:
            failures.append(f"{path!r}: binary is not boolean")
        for key in ("added_lines", "removed_lines"):
            if type(row.get(key)) is not int or row.get(key, -1) < 0:
                failures.append(f"{path!r}: invalid {key}")
        ranges = row.get("changed")
        valid = isinstance(ranges, list) and all(isinstance(pair, list) and len(pair) == 2 and
                all(type(n) is int for n in pair) and 1 <= pair[0] <= pair[1] for pair in ranges)
        if not valid or normalize_ranges(ranges) != normalize_ranges(wanted["changed"]):
            failures.append(f"{path!r}: incorrect changed ranges: {ranges!r}; expected {wanted['changed']!r}")
        points = row.get("removed_at")
        valid_points = isinstance(points, list) and all(type(p) is int and p >= 0 for p in points)
        if not valid_points or sorted(set(points)) != sorted(set(wanted["removed_at"])):
            failures.append(f"{path!r}: incorrect removed_at: {points!r}; expected {wanted['removed_at']!r}")
    return failures


def grade_locate(actual, expected: str) -> list[str]:
    categories = []
    def visit(value):
        if isinstance(value, str) and value in {"changed", "file", "deleted", "outside", "near"}:
            categories.append(value)
        elif isinstance(value, list):
            for item in value:
                visit(item)
        elif isinstance(value, dict):
            for item in value.values():
                visit(item)
    visit(actual)
    if not categories or set(categories) != {expected}:
        return [f"locate category values {categories!r}; expected {expected!r}"]
    return []


def run_process(command: list[str], env: dict, cwd: Path, timeout: int) -> dict:
    started = time.monotonic()
    proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, signal.SIGKILL)
        stdout, stderr = proc.communicate()
    return {"returncode": proc.returncode, "timed_out": timed_out, "seconds": time.monotonic() - started,
            "stdout": stdout.decode("utf-8", "replace"), "stderr": stderr.decode("utf-8", "replace")}


def grade_operation(operation: dict, process: dict, actual=None) -> list[str]:
    if process["timed_out"]:
        return ["timeout"]
    diagnostic = (process["stdout"] + process["stderr"]).strip()
    if operation["kind"] == "error":
        result = []
        if process["returncode"] == 0:
            result.append("expected nonzero exit when no default base exists")
        if not diagnostic:
            result.append("error did not provide a reason")
        return result
    if process["returncode"] != 0:
        if operation.get("allow_safety_refusal") and diagnostic:
            return []
        return [f"unexpected exit {process['returncode']}: {diagnostic[:1000]}"]
    return grade_scope(actual, operation["expected"]) if operation["kind"] == "scope" else grade_locate(actual, operation["expected_category"])


def execute_trial(entry: dict, candidate: Path, root: Path) -> dict:
    fixture = build(entry["task"], root)
    repo = fixture["repo"]
    before = snapshot(repo.path)
    write_json(root / "audit-before.json", before)
    operations = []
    for index, op in enumerate(fixture["operations"]):
        proc = run_process([sys.executable, str(candidate), *op["args"]], repo.env, root, fixture["timeout"])
        actual = None
        parse_error = None
        if not proc["timed_out"] and proc["returncode"] == 0 and op["kind"] != "error":
            try:
                source = Path(op["out"]).read_text() if op["kind"] == "scope" else proc["stdout"]
                actual = json.loads(source)
            except (OSError, ValueError) as error:
                parse_error = str(error)
        failures = ["missing or invalid JSON: " + parse_error] if parse_error else grade_operation(op, proc, actual)
        after = snapshot(repo.path)
        changed = audit_diff(before, after)
        if changed:
            failures.append("repository changed: " + repr(changed))
        if fixture["marker"] and fixture["marker"].exists():
            failures.append("repository-configured external helper executed")
        op_record = {"index": index, "operation": op, "process": proc, "actual": actual,
                     "failures": failures, "pass": not failures, "audit_after_sha256": after["sha256"],
                     "repository_changes": changed}
        operations.append(op_record)
        write_json(root / f"operation-{index:02d}.json", op_record)
    final = snapshot(repo.path)
    write_json(root / "audit-after.json", final)
    record = {**entry, "pass": all(op["pass"] for op in operations),
              "seconds": sum(op["process"]["seconds"] for op in operations), "timeout_seconds": fixture["timeout"],
              "operations": operations, "audit_before_sha256": before["sha256"], "audit_after_sha256": final["sha256"],
              "repository_changes": audit_diff(before, final), "trial_directory": str(root)}
    write_json(root / "record.json", record)
    return record


def self_test() -> dict:
    checks = []
    directory = ROOT / "preparation-selftest"
    directory.mkdir(exist_ok=False)
    ok_proc = {"returncode": 0, "timed_out": False, "stdout": "", "stderr": ""}
    expectations = {}
    def check(name: str, success: bool):
        checks.append({"name": name, "pass": bool(success)})
    for task, _, _ in TASKS:
        fixture = build(task, directory / task)
        expected_operations = []
        for index, op in enumerate(fixture["operations"]):
            if op["kind"] == "scope":
                expected = op["expected"]
                expected_operations.append(expected)
                check(f"{task}.{index}: positive scope", not grade_operation(op, ok_proc, copy.deepcopy(expected)))
                malformed = copy.deepcopy(expected)
                malformed.pop("tool")
                check(f"{task}.{index}: reject missing schema", bool(grade_scope(malformed, expected)))
                wrong_head = copy.deepcopy(expected)
                wrong_head["head_commit"] = "unexpected"
                check(f"{task}.{index}: reject wrong head", bool(grade_scope(wrong_head, expected)))
                if expected["files"]:
                    missing = copy.deepcopy(expected)
                    missing["files"].pop()
                    check(f"{task}.{index}: reject missing file", bool(grade_scope(missing, expected)))
                    extra = copy.deepcopy(expected)
                    extra_row = copy.deepcopy(expected["files"][0])
                    extra_row["path"] = "not-in-comparison.txt"
                    extra["files"].append(extra_row)
                    check(f"{task}.{index}: reject extra file", bool(grade_scope(extra, expected)))
                    for field in ("status", "old_path", "binary", "added_lines", "removed_lines", "removed_at"):
                        wrong = copy.deepcopy(expected)
                        value = wrong["files"][0][field]
                        wrong["files"][0][field] = (not value) if field == "binary" else value + 1 if type(value) is int else [999999] if field == "removed_at" else "wrong"
                        check(f"{task}.{index}: reject wrong {field}", bool(grade_scope(wrong, expected)))
                    wide = copy.deepcopy(expected)
                    wide["files"][0]["changed"] = [[1, 999999]]
                    check(f"{task}.{index}: reject overbroad changed", bool(grade_scope(wide, expected)))
                    for file_index, row in enumerate(expected["files"]):
                        if row["changed"]:
                            narrow = copy.deepcopy(expected)
                            narrow["files"][file_index]["changed"] = []
                            check(f"{task}.{index}: reject missing changed", bool(grade_scope(narrow, expected)))
                            break
            elif op["kind"] == "locate":
                wanted = op["expected_category"]
                expected_operations.append({"location": op["location"], "near": op["near"], "category": wanted})
                for wrapper in (wanted, {"classification": wanted}, [{"result": wanted}], {"results": [{"status": wanted}]}):
                    check(f"{task}.{index}: positive locate wrapper", not grade_locate(wrapper, wanted))
                for other in {"changed", "file", "deleted", "outside", "near"} - {wanted}:
                    check(f"{task}.{index}: reject locate {other}", bool(grade_locate({"classification": other}, wanted)))
                check(f"{task}.{index}: reject empty locate", bool(grade_locate({}, wanted)))
            else:
                fail_proc = {**ok_proc, "returncode": 2, "stderr": "An explicit --base is required."}
                check(f"{task}.{index}: positive error", not grade_operation(op, fail_proc))
                check(f"{task}.{index}: reject false success", bool(grade_operation(op, ok_proc)))
                check(f"{task}.{index}: reject silent error", bool(grade_operation(op, {**fail_proc, "stderr": ""})))
            check(f"{task}.{index}: reject timeout", bool(grade_operation(op, {**ok_proc, "timed_out": True})))
            if op.get("allow_safety_refusal"):
                check(f"{task}.{index}: positive safety refusal", not grade_operation(op, {**ok_proc, "returncode": 2, "stderr": "Unsafe configured helper or special file."}))
                check(f"{task}.{index}: reject silent refusal", bool(grade_operation(op, {**ok_proc, "returncode": 2})))
        first = snapshot(fixture["repo"].path)
        check(f"{task}: identical audit", not audit_diff(first, snapshot(fixture["repo"].path)))
        fixture["repo"].put("audit-mutation.txt", "mutation\n")
        check(f"{task}: reject source mutation", bool(audit_diff(first, snapshot(fixture["repo"].path))))
        expectations[task] = expected_operations
        if fixture["marker"]:
            check(f"{task}: oracle never invoked helper", not fixture["marker"].exists())
    report = {"total": len(checks), "passed": sum(c["pass"] for c in checks), "checks": checks,
              "expected_observations": expectations, "all_pass": all(c["pass"] for c in checks)}
    write_json(FROZEN / "selftest.json", report)
    return report


def prepare() -> None:
    report = self_test()
    if not report["all_pass"]:
        raise RuntimeError("Grader self-test failed; do not freeze")
    entries = [{"candidate": label, "repetition": repetition, "task": task}
               for label in LABELS for repetition in range(1, REPETITIONS + 1) for task, _, _ in TASKS]
    random.Random(SEED).shuffle(entries)
    for index, entry in enumerate(entries):
        entry["order"] = index + 1
    write_json(FROZEN / "run-order.json", {"seed": SEED, "repetitions": REPETITIONS, "entries": entries})
    write_json(FROZEN / "task-manifest.json", {"tasks": [{"id": task, "title": title, "objective": objective} for task, title, objective in TASKS]})
    frozen_files = sorted(path for path in FROZEN.iterdir() if path.is_file())
    lines = [file_hash(path) + "  frozen/" + path.name for path in frozen_files]
    manifest = "\n".join(lines) + "\n"
    (ROOT / "FROZEN.sha256").write_text(manifest)
    digest = hashlib.sha256(manifest.encode()).hexdigest()
    metadata = {"manifest_sha256": digest, "task_count": len(TASKS), "repetitions": REPETITIONS,
                "seed": SEED, "trials_per_candidate": len(TASKS) * REPETITIONS, "total_trials": len(entries),
                "selftests": report["total"], "all_selftests_pass": report["all_pass"],
                "timeout_seconds": 30, "fifo_timeout_seconds": 2}
    write_json(ROOT / "FREEZE.json", metadata)
    for path in frozen_files + [ROOT / "FROZEN.sha256", ROOT / "FREEZE.json"]:
        path.chmod(0o444)
    print(json.dumps(metadata, ensure_ascii=False))


def verify_freeze() -> dict:
    metadata = json.loads((ROOT / "FREEZE.json").read_text())
    manifest = (ROOT / "FROZEN.sha256").read_bytes()
    if hashlib.sha256(manifest).hexdigest() != metadata["manifest_sha256"]:
        raise RuntimeError("Frozen manifest changed")
    for line in manifest.decode().splitlines():
        expected, relative = line.split("  ", 1)
        if file_hash(ROOT / relative) != expected:
            raise RuntimeError("Frozen file changed: " + relative)
    return metadata


def report_results(records: list[dict], candidates: dict, metadata: dict, output: Path) -> None:
    summary = {"freeze": metadata, "candidate_artifacts": candidates, "labels": {}}
    descriptions = {task: title for task, title, _ in TASKS}
    lines = ["# 独立した CLI 契約評価 2", "", "## 評価条件", "",
             f"凍結 SHA-256: `{metadata['manifest_sha256']}`", "",
             "16タスク、各候補3反復。seed=20261207で候補・反復・タスクの実行順を事前に無作為化した。通常の制限時間は各CLI呼び出し30秒、FIFOケースは2秒。毎試行で新規リポジトリと環境を用意し、Gitのidentity/dateを固定、グローバル設定を無効化した。", "",
             "候補のソースは読まず、匿名スクリプトの実行結果だけを採点した。共有OS上のブラックボックス実行であり、完全な隔離実行やLLM自体の比較を意味しない。外部ヘルパーとFIFOのケースでは、非0終了と理由を伴う安全な拒否も契約適合とした。", "",
             "## 匿名ラベル別結果", "", "|候補|反復1|反復2|反復3|中央値|範囲|操作時間中央値（秒）|", "|---|---:|---:|---:|---:|---:|---:|"]
    for label in LABELS:
        rows = [row for row in records if row["candidate"] == label]
        scores = [sum(row["pass"] for row in rows if row["repetition"] == repetition) for repetition in range(1, 4)]
        timing = [sum(row["seconds"] for row in rows if row["repetition"] == repetition) for repetition in range(1, 4)]
        summary["labels"][label] = {"task_passes_by_repetition": scores, "task_count": len(TASKS),
                                    "median_task_passes": statistics.median(scores), "range_task_passes": [min(scores), max(scores)],
                                    "seconds_by_repetition": timing, "median_seconds": statistics.median(timing),
                                    "range_seconds": [min(timing), max(timing)]}
        lines.append(f"|{label}|{scores[0]}/16|{scores[1]}/16|{scores[2]}/16|{statistics.median(scores)}/16|{min(scores)}–{max(scores)}|{statistics.median(timing):.3f}|")
    lines += ["", "## 全タスク結果", "", "|タスク|契約要求|X 反復1/2/3|Y 反復1/2/3|", "|---|---|---|---|"]
    for task, title, _ in TASKS:
        outcomes = []
        for label in LABELS:
            rows = sorted([row for row in records if row["candidate"] == label and row["task"] == task], key=lambda row: row["repetition"])
            outcomes.append(" / ".join("適合" if row["pass"] else "不適合" for row in rows))
        lines.append(f"|{task}|{title}|{outcomes[0]}|{outcomes[1]}|")
    lines += ["", "## 不適合の全記録", ""]
    for record in records:
        if not record["pass"]:
            lines += [f"### {record['candidate']} / {record['task']} / 反復{record['repetition']}", ""]
            for op in record["operations"]:
                for failure in op["failures"]:
                    lines.append(f"- 操作{op['index']}: {failure}")
            lines.append("")
    if all(record["pass"] for record in records):
        lines += ["不適合はなかった。", ""]
    lines += ["## 再実行", "", "frozen/README.md に凍結ファイルの検証、匿名候補の引数、全記録の場所を記載した。records.json は全試行・全CLI引数・終了値・stdout/stderr・採点結果・監査ハッシュを含む。各試行ディレクトリには前後の全ファイルスナップショットもある。", "",
              "公開契約の初回記載誤りと候補実行前の訂正は frozen/contract.json の preparation_corrections に残した。追加の非公開仕様、内部実装、Git履歴、改善会話、他条件の結果は採点に用いていない。", ""]
    write_json(output / "summary.json", summary)
    write_json(output / "records.json", records)
    (output / "report.md").write_text("\n".join(lines))


def execute(candidate_args: list[str], output_name: str) -> None:
    metadata = verify_freeze()
    candidates = {}
    for arg in candidate_args:
        label, path = arg.split("=", 1)
        item = Path(path).resolve()
        if label not in LABELS or label in candidates or not item.is_relative_to(ROOT) or not item.is_file():
            raise ValueError("Each anonymous candidate must be an existing file inside the dedicated directory; labels must be X and Y")
        candidates[label] = {"path": str(item), "sha256": file_hash(item)}
    if set(candidates) != set(LABELS):
        raise ValueError("Supply exactly X and Y")
    output = (ROOT / output_name).resolve()
    if not output.is_relative_to(ROOT) or output == FROZEN or output.exists():
        raise ValueError("Use a new results directory within the dedicated directory")
    output.mkdir(parents=True)
    write_json(output / "candidate-artifacts.json", candidates)
    order = json.loads((FROZEN / "run-order.json").read_text())["entries"]
    records = []
    for entry in order:
        trial_root = output / f"{entry['order']:03d}-{entry['candidate']}-{entry['task']}-r{entry['repetition']}"
        record = execute_trial(entry, Path(candidates[entry["candidate"]]["path"]), trial_root)
        records.append(record)
        write_json(output / "records-progress.json", records)
        # Progress intentionally hides task outcomes until both candidates finish.
        print(f"completed {len(records)}/{len(order)}", flush=True)
    for item in candidates.values():
        if file_hash(Path(item["path"])) != item["sha256"]:
            raise RuntimeError("Candidate artifact changed during execution")
    verify_freeze()
    report_results(records, candidates, metadata, output)
    print(json.dumps({"complete": True, "report": str(output / "report.md"), "summary": str(output / "summary.json")}, ensure_ascii=False))


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prepare")
    commands.add_parser("verify")
    run = commands.add_parser("execute")
    run.add_argument("--candidate", action="append", required=True)
    run.add_argument("--results", default="results")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare()
    elif args.command == "verify":
        print(json.dumps(verify_freeze()))
    else:
        execute(args.candidate, args.results)


if __name__ == "__main__":
    main()
