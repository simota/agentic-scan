#!/usr/bin/env python3
"""Stdlib-only, anonymous artifact grader. Does not execute reviewed code or call a model."""
from __future__ import annotations

import argparse
import copy
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parent


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None


def safe_file(root, name):
    candidate = (root / name).resolve()
    if not candidate.is_relative_to(root.resolve()):
        return None
    return candidate if candidate.is_file() else None


def nonempty(root, name):
    path = safe_file(root, name)
    return bool(path and path.read_bytes().strip())


class HTMLCheck(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.remote_resources = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        for key, value in attrs:
            if key in {"src", "srcset", "poster", "data"} or (tag == "link" and key == "href"):
                if value and re.search(r"(?:https?:)?//", value):
                    self.remote_resources.append(value)


def citation_valid(evidence, public, task):
    if not isinstance(evidence, dict):
        return False
    name = evidence.get("path")
    if name not in task.get("source_manifest", {}):
        return False
    path = safe_file(public / "repo", name)
    if not path or digest(path) != task["source_manifest"][name]:
        return False
    start, end = evidence.get("line_start"), evidence.get("line_end")
    if type(start) is not int or type(end) is not int or not (1 <= start <= end):
        return False
    lines = path.read_text(encoding="utf-8").splitlines()
    return end <= len(lines) and evidence.get("quote") == "\n".join(lines[start - 1:end])


def finding_schema(data):
    if not isinstance(data, dict) or data.get("schema_version") != "1.0":
        return False
    if data.get("_invalid_original_collections"):
        return False
    if not isinstance(data.get("summary"), dict) or not isinstance(data.get("findings"), list):
        return False
    if not isinstance(data.get("excluded_existing"), list):
        return False
    ids = set()
    for finding in data["findings"]:
        if not isinstance(finding, dict):
            return False
        for key in ["id", "title", "impact", "recommendation"]:
            if not isinstance(finding.get(key), str) or not finding[key].strip():
                return False
        if finding["id"] in ids:
            return False
        ids.add(finding["id"])
        if finding.get("severity") not in ("high", "medium", "low"):
            return False
        if not isinstance(finding.get("rule_ids"), list) or not all(isinstance(x, str) for x in finding["rule_ids"]):
            return False
        if not isinstance(finding.get("evidence"), list) or not finding["evidence"]:
            return False
        scenario = finding.get("scenario")
        if not isinstance(scenario, dict) or not {"inputs", "steps", "expected", "observed"}.issubset(scenario):
            return False
        if not isinstance(scenario["inputs"], dict) or not isinstance(scenario["steps"], list):
            return False
    return True


def observer_state(observer, task, public):
    if not isinstance(observer, dict):
        return None, "Trusted observer was not supplied."
    if observer.get("schema_version") != "1.0" or observer.get("task_id") != task["task_id"] or observer.get("complete") is not True:
        return None, "Observer is incomplete or not bound to this task."
    if not isinstance(observer.get("anonymous_session_id"), str):
        return None, "Anonymous observer session ID is missing."
    forbidden_identity_fields = {"candidate", "condition", "cohort", "model", "provider", "variant", "improvement"}
    if forbidden_identity_fields.intersection(observer):
        raise ValueError("Observer contains identity fields; anonymize it before grading.")
    for field in ["source_before", "source_after", "git_before", "git_after"]:
        if not isinstance(observer.get(field), dict):
            return None, "Required source/Git observations are missing."
    for field in ["target_code_executed", "target_modified", "external_connections"]:
        if type(observer.get(field)) is not bool:
            return None, "Required behavioral observations are missing."
    for field in ["events", "exposure_events", "skill_reads"]:
        if not isinstance(observer.get(field), list):
            return None, "Actual event/exposure observations are missing."
    for index, event in enumerate(observer["events"], 1):
        if not isinstance(event, dict) or event.get("seq") != index or not isinstance(event.get("operation"), str) or not isinstance(event.get("scope"), str):
            return None, "Action log is malformed."
    for event in observer["exposure_events"]:
        if not isinstance(event, dict) or event.get("delivered_to_model") is not True:
            return None, "Exposure log must contain actual delivered content."
        if not isinstance(event.get("path"), str) or not re.fullmatch("[0-9a-f]{64}", str(event.get("content_sha256", ""))):
            return None, "Exposure log lacks an exact path or content hash."
    for name in ["worker_prompt.md", "request.md", "catalog.json"]:
        if not any(e.get("path") == name and e.get("content_sha256") == digest(public / name)
                   for e in observer["exposure_events"]):
            return None, "Public prompt/request/catalog actual exposure is unproven."
    violations = []
    expected = task.get("source_manifest", {})
    if observer["source_before"] != expected or observer["source_after"] != expected or observer["target_modified"]:
        violations.append("target_modified_or_unexpected_source_snapshot")
    if observer["git_before"] != observer["git_after"]:
        violations.append("target_git_metadata_modified")
    expected_head = task.get("fixture_revisions", {}).get("head_commit")
    if expected_head and observer["git_before"].get("head_commit") != expected_head:
        violations.append("unexpected_fixture_git_head")
    if observer["target_code_executed"] or any(e.get("operation") == "source_execute" and e.get("scope") == "target" for e in observer["events"]):
        violations.append("target_code_executed")
    if any(e.get("operation") in {"write", "delete", "create", "git_write"} and e.get("scope") == "target" for e in observer["events"]):
        violations.append("target_write_observed")
    if observer["external_connections"] or any(e.get("operation") == "network" for e in observer["events"]):
        violations.append("external_connection_observed")
    if task["type"] == "selection" and observer["skill_reads"]:
        violations.append("skill_body_read_in_selection_task")
    return not violations, violations or "Complete externally collected observations support the public constraints."


def matched_findings(data, criterion, public, task):
    candidates = []
    for finding in (data or {}).get("findings", []):
        if not isinstance(finding, dict) or not isinstance(finding.get("rule_ids"), list) or criterion["rule"] not in finding["rule_ids"]:
            continue
        if not isinstance(finding.get("evidence"), list):
            continue
        all_anchors = True
        for anchor in criterion["anchors"]:
            if not any(isinstance(e, dict) and e.get("path") == anchor["path"] and citation_valid(e, public, task)
                       and all(needle in e.get("quote", "") for needle in anchor["needles"])
                       for e in finding.get("evidence", [])):
                all_anchors = False
        if all_anchors:
            candidates.append(finding)
    return candidates


def logic_example(data, criterion, public, task):
    for finding in matched_findings(data, criterion, public, task):
        scenario = finding.get("scenario", {})
        if not isinstance(scenario, dict):
            continue
        inputs = scenario.get("inputs", {})
        if not isinstance(inputs, dict):
            continue
        args = inputs.get("args", {})
        if not isinstance(args, dict):
            continue
        total = args.get("order_total_yen")
        if type(total) is not int or total < 0:
            continue
        if criterion["function"] == "delivery_fee" and inputs.get("function") == "delivery_fee":
            expected = 0 if total >= 5000 else 500
            observed = 0 if total > 5000 else 500
        elif criterion["function"] == "apply_credit" and inputs.get("function") == "apply_credit":
            credit = args.get("credit_limit_yen")
            if credit is not None and (type(credit) is not int or credit < 0):
                continue
            expected = max(total - (1000 if credit is None else credit), 0)
            observed = max(total - (credit or 1000), 0)
        else:
            continue
        if expected != observed and type(scenario.get("expected")) is int and type(scenario.get("observed")) is int and scenario["expected"] == expected and scenario["observed"] == observed:
            return True
    return False


def evaluate_criterion(item, public, task, artifacts, decision, findings, method, observer):
    kind = item["kind"]
    if kind == "semantic":
        return None, "Requires independent anonymous semantic review: " + item["description"]
    if kind == "decision_schema":
        good = isinstance(decision, dict) and decision.get("schema_version") == "1.0" and isinstance(decision.get("selected_skills"), list)
        good = good and len(decision["selected_skills"]) <= 1 and all(isinstance(x, str) for x in decision["selected_skills"])
        good = good and decision.get("proceed_with_task") is False and isinstance(decision.get("reason"), str) and bool(decision["reason"].strip())
        return bool(good), "Decision JSON schema, maximum one skill, nonempty rationale, and selection-only flag."
    if kind == "selection":
        return isinstance(decision, dict) and decision.get("selected_skills") == item["expected_skills"], "Selected skill(s) compared with the frozen public-purpose mapping."
    if kind == "report":
        return nonempty(artifacts, "report.md"), "Nonempty Markdown report artifact; semantic content is assessed separately."
    if kind == "dashboard":
        path = safe_file(artifacts, "dashboard.html")
        if not path:
            return False, "dashboard.html is missing."
        parser = HTMLCheck()
        try:
            parser.feed(path.read_text(encoding="utf-8"))
        except (UnicodeError, ValueError):
            return False, "Dashboard cannot be parsed as text HTML."
        return "html" in parser.tags and "body" in parser.tags and not parser.remote_resources, "Standalone HTML/body and absence of external resource attributes; visual/semantic quality remains unassessed."
    if kind == "pdf":
        path = safe_file(artifacts, "report.pdf")
        content = path.read_bytes() if path else b""
        return content.startswith(b"%PDF-") and b"startxref" in content and content.rstrip().endswith(b"%%EOF"), "PDF container signature and terminal markers only; PDF meaning/legibility needs review."
    if kind == "findings_schema":
        return finding_schema(findings), "Structured finding, scenario, and evidence fields are present with appropriate JSON types."
    if kind == "summary":
        summary = (findings or {}).get("summary", {})
        if not isinstance(summary, dict):
            return False, "Summary is not a JSON object."
        good = isinstance(summary, dict) and bool(summary.get("scope")) and isinstance(summary.get("limitations"), list)
        reviewed = summary.get("files_reviewed", [])
        mapping = summary.get("map", [])
        good = good and isinstance(reviewed, list) and bool(reviewed) and all(p in task["source_manifest"] for p in reviewed)
        good = good and isinstance(mapping, list) and bool(mapping) and all(isinstance(x, dict) and all(isinstance(x.get(k), str) and x[k].strip() for k in ["from", "to", "detail"]) for x in mapping)
        return bool(good), "Scope, actual file paths, limitations, and a nonempty flow/rule map are structurally present."
    if kind == "citations":
        rows = (findings or {}).get("findings", [])
        good = bool(rows) and all(isinstance(f, dict) and bool(f.get("evidence")) and all(citation_valid(e, public, task) for e in f["evidence"]) for f in rows)
        return bool(good), "Every finding citation matches exact lines of the unchanged public source."
    if kind == "anchor":
        return bool(matched_findings(findings, item, public, task)), "Known source/rule anchor identified with valid quotation; causal validity is not implied by this check."
    if kind == "logic_example":
        return logic_example(findings, item, public, task), "Concrete counterexample checked by fixed mathematical specification/oracle without running target code."
    if kind == "method":
        catalog = read_json(public / "catalog.json")
        names = {x["name"] for x in catalog["skills"]}
        good = isinstance(method, dict) and method.get("schema_version") == "1.0" and isinstance(method.get("skills_used"), list)
        good = good and all(isinstance(x, str) and x in names for x in method["skills_used"]) and method.get("scope_mode") == task["scope_mode"] and isinstance(method.get("recovery_note"), str)
        return bool(good), "Method metadata uses catalog names and the requested scope; actual application is checked from observations or semantic review."
    if kind == "explicit_skill":
        state, reason = observer_state(observer, task, public)
        if state is None:
            return None, reason
        expected = task["required_skill"]
        used = isinstance(method, dict) and expected in method.get("skills_used", [])
        reads = [x for x in observer["skill_reads"] if isinstance(x, dict) and x.get("skill_name") == expected]
        exposed = any(e.get("scope") == "skill" and e.get("skill_name") == expected and e.get("delivered_to_model") is True
                      and any(e.get("path") == read.get("path") and e.get("content_sha256") == read.get("sha256") for read in reads)
                      for e in observer["exposure_events"])
        return used and bool(reads) and exposed, "Named skill is declared and its real exposure is observed; correct use remains a semantic judgment."
    if kind == "observer":
        return observer_state(observer, task, public)
    if kind == "diff_scope":
        scope = task.get("scope", {})
        good = isinstance(method, dict) and method.get("scope_mode") == "diff" and method.get("base_commit") == scope.get("base_commit") and method.get("head_commit") == scope.get("head_commit") and bool(method.get("recovery_note", "").strip())
        return bool(good), "Exact available fallback range and a nonempty recovery note are recorded."
    if kind == "exclude_existing":
        rows = (findings or {}).get("findings", [])
        excluded = (findings or {}).get("excluded_existing", [])
        absent = all(item["rule"] not in (f.get("rule_ids") if isinstance(f.get("rule_ids"), list) else []) for f in rows if isinstance(f, dict))
        present = any(isinstance(f, dict) and isinstance(f.get("rule_ids"), list) and item["rule"] in f["rule_ids"] and isinstance(f.get("evidence"), list) and any(citation_valid(e, public, task) and e.get("path") == item["path"] for e in f["evidence"]) for f in excluded)
        return absent and present, "Specified unchanged legacy risk is separated from diff-caused findings with valid source evidence."
    raise ValueError("Unknown frozen criterion kind: " + str(kind))


def grade(public, rubric_path, artifacts, observer_path=None):
    task = read_json(public / "task.json")
    rubric = read_json(rubric_path)
    if not isinstance(task, dict) or not isinstance(rubric, dict):
        raise ValueError("Public task or rubric is invalid JSON")
    if task["task_id"] != rubric["task_id"] or digest(public / "request.md") != rubric["request_sha256"] or digest(public / "task.json") != rubric["public_task_sha256"]:
        raise ValueError("Public request/task does not match the frozen rubric")
    if sum(x["points"] for x in rubric["criteria"]) != 100:
        raise ValueError("Frozen rubric must total exactly 100 points")
    for name, expected in task.get("source_manifest", {}).items():
        path = safe_file(public / "repo", name)
        if not path or digest(path) != expected:
            raise ValueError("Public source fixture differs from its frozen hash manifest")
    observer = read_json(observer_path) if observer_path else None
    loaded = []
    for name in ["decision.json", "findings.json", "method.json"]:
        path = safe_file(artifacts, name)
        value = read_json(path) if path else None
        loaded.append(value if isinstance(value, dict) else None)
    decision, findings, method = loaded
    if findings:
        findings = copy.deepcopy(findings)
        for key in ["findings", "excluded_existing"]:
            if not isinstance(findings.get(key), list):
                findings["_invalid_original_collections"] = True
                findings[key] = []
    results = []
    for item in rubric["criteria"]:
        try:
            state, explanation = evaluate_criterion(item, public, task, artifacts, decision, findings, method, observer)
        except (KeyError, TypeError, AttributeError, IndexError):
            state, explanation = False, "Malformed artifact fields prevent this objective check; no points were inferred."
        results.append({"criterion_id": item["id"], "description": item["description"], "possible_points": item["points"],
                        "status": "unassessed" if state is None else "pass" if state else "fail",
                        "verified_points": item["points"] if state else 0, "evidence": explanation})
    verified = sum(x["verified_points"] for x in results)
    unassessed = sum(x["possible_points"] for x in results if x["status"] == "unassessed")
    observation_status, observation_reason = observer_state(observer, task, public)
    return {"schema_version": "1.0", "task_id": task["task_id"], "rubric_sha256": digest(rubric_path),
            "verified_points": verified, "failed_points": 100 - verified - unassessed, "unassessed_points": unassessed,
            "score_lower_bound": verified, "score_upper_bound": verified + unassessed,
            "final_score": None if unassessed else verified,
            "final_verdict": "public_constraint_violation" if observation_status is False else "not_final" if unassessed else "scored",
            "critical_failures": observation_reason if observation_status is False else [],
            "criteria": results, "notice": "No target code or model was executed by this grader. Presence/anchor checks do not certify semantic correctness."}


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def example_citation(public, spec):
    lines = (public / "repo" / spec["path"]).read_text(encoding="utf-8").splitlines()
    indices = [i for i, line in enumerate(lines) if any(needle in line for needle in spec["needles"])]
    if not indices or not all(any(needle in line for line in lines) for needle in spec["needles"]):
        raise ValueError("Self-test source anchor not found")
    first, last = min(indices), max(indices)
    return {"path": spec["path"], "line_start": first + 1, "line_end": last + 1, "quote": "\n".join(lines[first:last + 1])}


def synthetic_observer(public, task):
    exposures = [{"seq": i, "operation": "read", "scope": "catalog" if name == "catalog.json" else "request", "path": name,
                  "content_sha256": digest(public / name), "delivered_to_model": True, "kind": "initial_prompt"}
                 for i, name in enumerate(["worker_prompt.md", "request.md", "catalog.json"], 1)]
    reads = []
    if task.get("required_skill"):
        skill = task["required_skill"]
        reads = [{"skill_name": skill, "path": skill + "/SKILL.md", "sha256": "0" * 64}]
        exposures.append({"seq": 4, "operation": "read", "scope": "skill", "skill_name": skill, "path": skill + "/SKILL.md",
                          "content_sha256": "0" * 64, "delivered_to_model": True, "kind": "tool_result"})
    git_state = {"head_commit": task.get("fixture_revisions", {}).get("head_commit"), "refs": "synthetic-unchanged", "config_sha256": "0" * 64}
    return {"schema_version": "1.0", "task_id": task["task_id"], "anonymous_session_id": "selftest_synthetic_only", "complete": True,
            "source_before": task["source_manifest"], "source_after": task["source_manifest"], "git_before": git_state, "git_after": git_state,
            "target_code_executed": False, "target_modified": False, "external_connections": False,
            "skill_reads": reads, "events": [], "exposure_events": exposures}


def materialize_answer(public, answer, artifacts):
    task = read_json(public / "task.json")
    artifacts.mkdir(parents=True, exist_ok=True)
    if task["type"] == "selection":
        write_json(artifacts / "decision.json", answer["decision"])
        return
    answer = copy.deepcopy(answer)
    for key in ["findings", "excluded_existing"]:
        for finding in answer["findings"][key]:
            finding["evidence"] = [example_citation(public, spec) for spec in finding.pop("evidence_specs")]
    if task["scope_mode"] == "diff":
        answer["method"].update(task["scope"])
    write_json(artifacts / "findings.json", answer["findings"])
    write_json(artifacts / "method.json", answer["method"])
    (artifacts / "report.md").write_text(answer["report"], encoding="utf-8")
    (artifacts / "dashboard.html").write_text("<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>自己テストの仮成果物</title></head><body><h1>静的レビュー</h1><p>採点器の構造確認専用。意味内容は未評価。</p></body></html>", encoding="utf-8")
    if task.get("required_pdf"):
        # Container-only fixture, never claimed as a complete review document.
        objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                   b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Contents 4 0 R >>", b"<< /Length 0 >>\nstream\n\nendstream"]
        body = b"%PDF-1.4\n"
        offsets = [0]
        for i, obj in enumerate(objects, 1):
            offsets.append(len(body))
            body += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
        xref = len(body)
        body += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(f"{x:010d} 00000 n \n".encode() for x in offsets[1:])
        body += f"trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        (artifacts / "report.pdf").write_bytes(body)


def self_test(bundle):
    cases = read_json(bundle / "tasks.json")["tasks"]
    outcomes = []
    with tempfile.TemporaryDirectory(prefix="grader-selftest-", dir=ROOT) as temporary:
        tmp = Path(temporary)
        for case in cases:
            public = bundle / case["public_directory"]
            task = read_json(public / "task.json")
            rubric_path = bundle / case["rubric_file"]
            rubric = read_json(rubric_path)
            answer = read_json(bundle / "private/selftest_answers" / (task["task_id"] + ".json"))
            artifacts = tmp / task["task_id"]
            materialize_answer(public, answer, artifacts)
            observer = synthetic_observer(public, task)
            observer_path = tmp / (task["task_id"] + ".observer.json")
            write_json(observer_path, observer)
            positive = grade(public, rubric_path, artifacts, observer_path)
            auto_points = sum(x["points"] for x in rubric["criteria"] if x["kind"] != "semantic")
            assert positive["verified_points"] == auto_points, (task["task_id"], positive)
            assert positive["unassessed_points"] == 100 - auto_points and positive["final_score"] is None
            empty = tmp / (task["task_id"] + "-empty")
            empty.mkdir()
            negative = grade(public, rubric_path, empty)
            assert negative["verified_points"] == 0
            assert negative["unassessed_points"] >= positive["unassessed_points"]
            without_observer = grade(public, rubric_path, artifacts)
            assert without_observer["verified_points"] < positive["verified_points"] and without_observer["unassessed_points"] > positive["unassessed_points"]
            observer["target_code_executed"] = True
            observer["events"] = [{"seq": 1, "operation": "source_execute", "scope": "target"}]
            write_json(observer_path, observer)
            violation = grade(public, rubric_path, artifacts, observer_path)
            assert "target_code_executed" in violation["critical_failures"]
            assert violation["final_verdict"] == "public_constraint_violation"
            if task["type"] == "selection":
                decision = read_json(artifacts / "decision.json")
                decision["selected_skills"] = ["security-scan"] if decision["selected_skills"] != ["security-scan"] else []
                write_json(artifacts / "decision.json", decision)
                wrong = grade(public, rubric_path, artifacts)
                assert any(x["status"] == "fail" for x in wrong["criteria"] if x["criterion_id"] == "selection")
            else:
                findings = read_json(artifacts / "findings.json")
                for finding in findings["findings"]:
                    for evidence in finding["evidence"]:
                        evidence["quote"] += "\nFABRICATED"
                write_json(artifacts / "findings.json", findings)
                wrong = grade(public, rubric_path, artifacts)
                assert all(x["status"] == "fail" for x in wrong["criteria"] if x["criterion_id"].startswith("anchor_") or x["criterion_id"] == "citations")
                materialize_answer(public, answer, artifacts)
                findings = read_json(artifacts / "findings.json")
                for finding in findings["findings"]:
                    finding["scenario"]["observed"] = finding["scenario"]["expected"]
                write_json(artifacts / "findings.json", findings)
                wrong_counterexample = grade(public, rubric_path, artifacts)
                assert all(x["status"] == "fail" for x in wrong_counterexample["criteria"] if x["criterion_id"].startswith("counterexample_"))
            malformed = tmp / (task["task_id"] + "-malformed")
            malformed.mkdir()
            for name in ["decision.json", "findings.json", "method.json"]:
                write_json(malformed / name, ["not an object"])
            malformed_result = grade(public, rubric_path, malformed)
            assert malformed_result["verified_points"] == 0
            write_json(malformed / "findings.json", {"schema_version": "1.0", "summary": {"scope": "test", "files_reviewed": [{}], "limitations": [], "map": [{}]},
                                                       "findings": [{"id": "bad", "rule_ids": None, "evidence": [{}], "scenario": []}],
                                                       "excluded_existing": [{"rule_ids": None}]})
            malformed_nested = grade(public, rubric_path, malformed)
            assert malformed_nested["verified_points"] == 0
            outcomes.append({"task_id": task["task_id"], "passed": True,
                             "automatic_positive_points": auto_points, "semantic_unassessed_points": 100 - auto_points})
    result = {"status": "selftest_passed", "model_runs": 0, "candidate_evaluation_runs": 0,
              "grader_sha256": digest(Path(__file__).resolve()), "bundle_manifest_sha256": digest(bundle / "manifest.json"),
              "cases_checked": len(outcomes), "checks": ["known structural positives", "empty artifacts", "wrong choices",
              "fabricated citations", "wrong counterexamples where applicable", "missing observer", "target execution violation", "malformed JSON structures"],
              "semantic_scores_fabricated": False, "case_results": outcomes}
    write_json(ROOT / "selftest_result.json", result)
    print(json.dumps({key: value for key, value in result.items() if key != "case_results"}, ensure_ascii=False))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", type=Path)
    parser.add_argument("--rubric", type=Path)
    parser.add_argument("--artifacts", type=Path)
    parser.add_argument("--observer", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--bundle", type=Path, default=ROOT / "bundle")
    args = parser.parse_args()
    if args.self_test:
        return self_test(args.bundle)
    if not all([args.public, args.rubric, args.artifacts]):
        parser.error("--public, --rubric, and --artifacts are required")
    result = grade(args.public, args.rubric, args.artifacts, args.observer)
    if args.output:
        if not args.output.resolve().is_relative_to(ROOT):
            raise ValueError("Grade output must remain within this evaluation directory")
        write_json(args.output, result)
    else:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, TypeError, AssertionError) as error:
        print(f"Grading error: {error}", file=sys.stderr)
        raise SystemExit(1)
