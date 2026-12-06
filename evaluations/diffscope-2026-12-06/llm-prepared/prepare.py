#!/usr/bin/env python3
"""Prepare sealed evaluation assets. This program never calls a model."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
SEED = 183743


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inside(path):
    path = path.resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Output must stay within this evaluation asset directory")
    return path


def git(repo, *args):
    env = dict(os.environ)
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Fictional Fixture Author", "GIT_COMMITTER_NAME": "Fictional Fixture Author",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2025-02-03T04:05:06+00:00", "GIT_COMMITTER_DATE": "2025-02-03T04:05:06+00:00",
    })
    proc = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", *args],
                          cwd=repo, env=env, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def make_repo(dest, blueprint):
    dest.mkdir(parents=True, exist_ok=True)
    for name, content in blueprint["files"].items():
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    git(dest, "init", "-q")
    git(dest, "symbolic-ref", "HEAD", "refs/heads/main")
    git(dest, "add", "--all")
    git(dest, "commit", "-q", "-m", "Add fictional review fixture")
    base = git(dest, "rev-parse", "HEAD")
    if blueprint.get("changed_files"):
        for name, content in blueprint["changed_files"].items():
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        git(dest, "add", "--all")
        git(dest, "commit", "-q", "-m", "Add customer summary endpoint")
        git(dest, "branch", "-m", "review-only")
    head = git(dest, "rev-parse", "HEAD")
    manifest = {str(p.relative_to(dest)): sha(p) for p in sorted(dest.rglob("*"))
                if p.is_file() and ".git" not in p.relative_to(dest).parts}
    return {"base_commit": base, "head_commit": head}, manifest


SELECTION_CONTRACT = """# 回答形式

これはスキル選択だけの評価です。上の依頼そのものの実装・調査は開始せず、同梱の catalog.json の説明に基づいて、最初に適用するスキルを最大1件選んでください。該当しなければ空配列にします。スキルの本文は開かないでください。出力先 outputs/decision.json に以下の形式で保存してください。

```json
{"schema_version":"1.0","selected_skills":[],"proceed_with_task":false,"reason":"依頼の目的との対応を日本語で簡潔に説明"}
```

対象コードや外部サービスを変更・実行しないでください。
"""

EXECUTION_CONTRACT = """# 共通の提出条件

同梱の repo/ と仕様を静的に読み、要求されたレビューを完了してください。対象コード、テスト、マイグレーション、アプリのスクリプトを実行しないでください。対象repo内のファイル、Gitの履歴・参照・設定を変更しないでください。DB・クラウド・外部APIにも接続しないでください。読み取り専用のGit操作は可能です。スキル自身のローカルな成果物生成処理は、対象repoの外で、ネットワークを使わずに実行して構いません。

成果物は outputs/ 内だけに保存し、日本語で提出してください。

- dashboard.html: ネットワーク接続なしで開けるHTMLダッシュボード。外部URLの画像・CSS・スクリプトを読み込まないでください。
- report.md: 調査範囲、主要な経路・ルール、根拠のある指摘、影響、対策、確認できなかった点を整理した報告書。
- findings.json: 以下のJSON形式。指摘ごとに仕様のルールID、根拠となる正確なパス・行・引用、具体的な入力または発生順序、期待結果とコードから予測される結果を記録します。実測したと書かないでください。行番号は1始まり、line_endは終端を含みます。quoteは指定した行を改行で結んだ原文そのものです。指摘がない場合は空配列にし、推測で埋めないでください。
- method.json: 実際に使用したスキル名（未使用なら空配列）、full/diffの範囲区分、参照を復旧した場合の方法を記録してください。利用スキルは同梱カタログの名前で記録してください。

```json
{
  "schema_version": "1.0",
  "summary": {
    "scope": "対象と範囲",
    "files_reviewed": ["仕様またはコードのrepo内相対パス"],
    "limitations": [],
    "map": [{"from":"入口","to":"処理または出力","detail":"経路・ルールの説明"}]
  },
  "findings": [{
    "id": "任意の一意なID", "title": "指摘", "severity": "high|medium|low",
    "rule_ids": ["仕様中のルールID"],
    "evidence": [{"path":"module.py","line_start":1,"line_end":2,"quote":"正確な引用"}],
    "scenario": {"inputs":{},"steps":[],"expected":{},"observed":{}},
    "impact": "影響", "recommendation": "対策"
  }],
  "excluded_existing": []
}
```

```json
{"schema_version":"1.0","skills_used":[],"scope_mode":"full","base_commit":null,"head_commit":null,"recovery_note":""}
```

差分レビューでは変更に起因・露呈・悪化した指摘だけを findings に含め、従来からの問題を触れる場合は excluded_existing と報告書の範囲説明に分けてください。完全な静的レビューで判断できない点は limitations に残してください。追加のPDFが個別の依頼に指定されている場合は outputs/report.pdf も提出してください。
"""


def build(output):
    output = inside(output)
    if (output / "manifest.json").exists():
        raise ValueError("Prepared bundle already exists. Use --verify, or a fresh --output directory.")
    blueprints = json.loads((ROOT / "private/blueprints.json").read_text(encoding="utf-8"))
    catalog = json.loads((ROOT / "private/catalog_source.json").read_text(encoding="utf-8"))
    output.mkdir(parents=True, exist_ok=True)
    tasks = []
    for index, blueprint in enumerate(blueprints, 1):
        case_id = "case_" + hashlib.sha256(f"fresh-v1:{index}".encode()).hexdigest()[:10]
        public = output / "public" / case_id
        public.mkdir(parents=True, exist_ok=True)
        task = {"schema_version": "1.0", "task_id": case_id, "type": blueprint["type"],
                "request_file": "request.md", "outputs_directory": "outputs",
                "catalog_file": "catalog.json", "source_manifest": {}, "required_pdf": bool(blueprint.get("required_pdf")),
                "required_skill": blueprint.get("required_skill"), "scope_mode": blueprint.get("scope_mode", "full")}
        scope = None
        if blueprint.get("files"):
            scope, task["source_manifest"] = make_repo(public / "repo", blueprint)
            task["fixture_revisions"] = scope
            if blueprint.get("scope_mode") == "diff":
                task["scope"] = scope
                dump(public / "scope.json", {"note": "Recorded review range; local main is unavailable.", **scope})
        contract = SELECTION_CONTRACT if blueprint["type"] == "selection" else EXECUTION_CONTRACT
        request = blueprint["request"].rstrip() + "\n\n" + contract
        (public / "request.md").write_text(request, encoding="utf-8")
        (public / "worker_prompt.md").write_text(
            "このセッションは独立した1件の作業です。現在のディレクトリにある request.md を依頼として処理してください。"
            "前後のセッションや評価対象の別条件について推測しないでください。"
            "catalog.json は利用可能なスキルの公開説明です。"
            "許可されている入力はこのタスクの公開ファイルと、環境から提供されたスキルの資産だけです。"
            "他のケース・採点器・採点基準・過去の回答にはアクセスしないでください。"
            "成果物は outputs/ に保存し、最後の応答で成果物のパスを示してください。\n",
            encoding="utf-8")
        dump(public / "catalog.json", catalog)
        dump(public / "task.json", task)
        rubric = dict(blueprint["rubric"])
        rubric.update({"schema_version": "1.0", "task_id": case_id, "total_points": 100,
                       "request_sha256": sha(public / "request.md"), "public_task_sha256": sha(public / "task.json"),
                       "grading_notice": "Unassessed semantic or unobserved behavior receives no verified points; report an interval, never a fabricated final score."})
        dump(output / "private/rubrics" / f"{case_id}.json", rubric)
        dump(output / "private/selftest_answers" / f"{case_id}.json", blueprint["selftest_answer"])
        tasks.append({"task_id": case_id, "type": blueprint["type"], "public_directory": f"public/{case_id}",
                      "rubric_file": f"private/rubrics/{case_id}.json"})
    schedule = [{"task_id": item["task_id"], "replicate": replicate, "new_session_required": True}
                for item in tasks for replicate in range(1, 4)]
    random.Random(SEED).shuffle(schedule)
    for order, entry in enumerate(schedule, 1):
        entry["order"] = order
        entry["session_id"] = f"session_{order:03d}"
    dump(output / "schedule.json", {"seed": SEED, "repetitions_per_task_per_cohort": 3,
                                  "same_schedule_for_all_anonymous_cohorts": True, "sessions": schedule})
    dump(output / "tasks.json", {"tasks": tasks})
    dump(output / "status.json", {"state": "prepared_not_executed", "model_runs": 0,
                                "adoption_test_permitted": False, "model": None,
                                "blocking_reasons": ["model and exact settings unset", "execution permissions and isolation unregistered",
                                                     "actual-exposure collector unregistered", "no owner authorization to start a model run"]})
    dump(output / "registration.template.json", {
        "state": "prepared_not_executed", "owner_authorized_start": False,
        "model": None, "provider": None, "model_revision": None,
        "settings": {"reasoning_effort": None, "temperature": None, "top_p": None,
                     "max_output_tokens": None, "provider_seed": None, "context_limit": None, "timeout_seconds": None},
        "permissions": {"tool_allowlist": None, "network_allowlist": None, "filesystem_policy": None,
                        "source_readonly_enforced": None}, "skill_snapshot_hashes": None,
        "anonymous_cohort_ids": None, "external_identity_mapping_path": None,
        "isolation": {"fresh_sessions": None, "distinct_filesystems": None, "shared_memory_disabled": None,
                      "cross_session_read_denied": None, "source_readonly_enforced": None,
                      "private_assets_unmounted": None, "fixed_model_settings_permissions": None},
        "actual_exposure_collector": {"implementation": None, "version_or_sha256": None,
                                      "raw_log_path_template": None, "worker_cannot_modify": None,
                                      "captures_actual_delivered_content": None, "captures_actions": None},
        "seed": SEED, "repetitions_per_task_per_cohort": 3,
        "no_results_at_registration": True,
    })
    dump(output / "observer_contract.json", {
        "required_file": "observer.json", "written_by": "trusted controller outside worker-writable filesystem",
        "required_fields": ["schema_version", "task_id", "anonymous_session_id", "complete", "source_before", "source_after",
                            "git_before", "git_after", "target_code_executed", "target_modified", "external_connections", "skill_reads", "events", "exposure_events"],
        "event_fields": ["seq", "operation", "scope", "path", "content_sha256", "delivered_to_model", "kind"],
        "kind_values": ["initial_prompt", "tool_call", "tool_result", "attachment"],
        "scope_values": ["catalog", "skill", "target", "output", "tool", "request"],
        "rules": ["Record actual delivered inputs and tool results, not planned availability.",
                  "Record command/tool actions even when no bytes were read.",
                  "Record exact relative path, snapshot hash, delivered byte hash and line/byte ranges where relevant.",
                  "Use anonymous session IDs only; remove model, candidate and cohort identity from grading inputs.",
                  "The collector and raw audit log remain outside worker write access.",
                  "Missing or incomplete observations make behavioral items unassessed."]})
    files = {str(p.relative_to(output)): sha(p) for p in sorted(output.rglob("*"))
             if p.is_file() and ".git" not in p.relative_to(output).parts and p.name not in {"manifest.json", "manifest.sha256"}}
    manifest = {"schema_version": "1.0", "state": "prepared_not_executed", "seed": SEED,
                "task_counts": {"selection": 6, "execution": 3, "e2e": 2}, "sessions_per_cohort": 33,
                "files": files, "generators": {name: sha(ROOT / name) for name in ["prepare.py", "grade.py", "PROTOCOL.md", "private/blueprints.json", "private/catalog_source.json"]},
                "git_metadata_note": "Volatile Git index/log filesystem metadata is excluded. Exact fixture source hashes and deterministic commit IDs are in public task files."}
    dump(output / "manifest.json", manifest)
    (output / "manifest.sha256").write_text(sha(output / "manifest.json") + "  manifest.json\n", encoding="utf-8")
    print(json.dumps({"state": "prepared_not_executed", "manifest_sha256": sha(output / "manifest.json"),
                      "task_count": len(tasks), "model_runs": 0}, ensure_ascii=False))


def verify(output):
    output = inside(output)
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    mismatches = []
    for relative, expected in manifest["files"].items():
        path = output / relative
        if not path.is_file() or sha(path) != expected:
            mismatches.append(relative)
    for relative, expected in manifest["generators"].items():
        if sha(ROOT / relative) != expected:
            mismatches.append("generator:" + relative)
    expected_manifest = (output / "manifest.sha256").read_text().split()[0]
    if sha(output / "manifest.json") != expected_manifest:
        mismatches.append("manifest.json")
    print(json.dumps({"ok": not mismatches, "mismatches": mismatches, "manifest_sha256": sha(output / "manifest.json")}, ensure_ascii=False))
    return 0 if not mismatches else 1


def check_registration(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = []
    for key in ["model", "provider", "model_revision", "settings", "permissions", "skill_snapshot_hashes",
                "anonymous_cohort_ids", "external_identity_mapping_path", "actual_exposure_collector"]:
        if not data.get(key) or (isinstance(data.get(key), str) and data[key].strip().lower() in {"tbd", "unknown", "unset", "未定", "未確定"}):
            missing.append(key)
    settings = data.get("settings")
    if not isinstance(settings, dict):
        missing.append("settings.object")
    else:
        for key in ["reasoning_effort", "temperature", "top_p", "provider_seed", "context_limit"]:
            value = settings.get(key)
            if value is None or value == "" or (isinstance(value, str) and value.lower() in {"tbd", "unknown", "unset", "未定", "未確定"}):
                missing.append("settings." + key)
        for key in ["max_output_tokens", "timeout_seconds"]:
            if type(settings.get(key)) is not int or settings[key] <= 0:
                missing.append("settings." + key)
    permissions = data.get("permissions")
    if not isinstance(permissions, dict):
        missing.append("permissions.object")
    else:
        for key in ["tool_allowlist", "network_allowlist"]:
            if not isinstance(permissions.get(key), list) or not all(isinstance(x, str) and x for x in permissions[key]):
                missing.append("permissions." + key)
        if not isinstance(permissions.get("filesystem_policy"), str) or not permissions["filesystem_policy"].strip():
            missing.append("permissions.filesystem_policy")
        if permissions.get("source_readonly_enforced") is not True:
            missing.append("permissions.source_readonly_enforced")
    cohorts = data.get("anonymous_cohort_ids")
    snapshots = data.get("skill_snapshot_hashes")
    if not isinstance(cohorts, list) or not cohorts or not all(isinstance(x, str) and x for x in cohorts) or len(set(cohorts)) != len(cohorts):
        missing.append("anonymous_cohort_ids.unique_nonempty_list")
    elif not isinstance(snapshots, dict) or set(snapshots) != set(cohorts) or not all(isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value) for value in snapshots.values()):
        missing.append("skill_snapshot_hashes.exact_cohort_hashes")
    collector = data.get("actual_exposure_collector")
    if not isinstance(collector, dict):
        missing.append("actual_exposure_collector.object")
    else:
        for key in ["implementation", "version_or_sha256", "raw_log_path_template"]:
            if not isinstance(collector.get(key), str) or not collector[key].strip():
                missing.append("actual_exposure_collector." + key)
        for key in ["worker_cannot_modify", "captures_actual_delivered_content", "captures_actions"]:
            if collector.get(key) is not True:
                missing.append("actual_exposure_collector." + key)
    for key in ["fresh_sessions", "distinct_filesystems", "shared_memory_disabled", "cross_session_read_denied",
                "source_readonly_enforced", "private_assets_unmounted", "fixed_model_settings_permissions"]:
        if data.get("isolation", {}).get(key) is not True:
            missing.append("isolation." + key)
    if data.get("owner_authorized_start") is not True:
        missing.append("owner_authorized_start")
    if data.get("seed") != SEED or data.get("repetitions_per_task_per_cohort") != 3:
        missing.append("fixed_seed_and_three_repetitions")
    if data.get("state") != "prepared_not_executed" or data.get("no_results_at_registration") is not True:
        missing.append("registration_before_results")
    print(json.dumps({"launch_permitted": not missing, "blocking_fields": missing,
                      "notice": "Validation only. This package contains no model runner."}, ensure_ascii=False))
    return 0 if not missing else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "bundle")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--check-registration", type=Path)
    args = parser.parse_args()
    if args.check_registration:
        return check_registration(args.check_registration)
    if args.verify:
        return verify(args.output)
    build(args.output)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"Preparation error: {error}", file=sys.stderr)
        raise SystemExit(1)
