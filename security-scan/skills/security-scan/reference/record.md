# Record: the fragments a default run writes

**Read when:** every default run, before the first fragment. Extension
profiles, test runs, remediation and every validation rule are in
`reference/findings-schema.md`.

Three kinds of JSON file, all written to scratch and merged by
`scripts/findings.py merge`, which checks them and names the field when it
refuses one. If one fragment of a merge is refused, none is written: fix that
one and repeat the command. A later fragment corrects a finding by sending its
`id` and the fields that change; list entries are deleted with
`{"remove": {"limitations": ["how the entry starts"]}}`.

## 1. `meta.json`, before capture

```json
{"meta": {"project": "name", "date": "YYYY-MM-DD", "assessor": "Claude Code (<model>)",
  "scope": "what was reviewed", "method": "static source review, read-only", "axis": "assumed"}}
```

`axis` is `confirmed` only when the requester confirmed the critical assets.

## 2. Findings: one to five new ones per file

Every field below is required except `cwe`. The IDs are provisional: `renumber`
orders them, rewrites every mention of them in the record, and prints the final
list to use for the chat summary and any list the requester asked for.

```json
{"findings": [{
  "id": "F-001",
  "title": "One line: the rule broken and where",
  "severity": "High | Medium | Low | Info",
  "confidence": "Confirmed | Environment-dependent | Suspected",
  "category": "a perspective name from §3, exactly",
  "location": "path/from/repo/root.py:41-47",
  "cwe": "CWE-639",
  "actor": "signed-in member of tenant A, no admin role",
  "request": "Preconditions: 1. tenant B has an invoice. Steps: 1. GET /invoices/<id of tenant B's invoice>/pdf. Contrast: the detail route applies the tenant scope at path:line (or: none, uniformly absent)",
  "impact": "Expected: not found, as the detail route answers. Actual: tenant B's invoice, because path:line loads it by id alone",
  "fix": "Load invoices only inside the caller's tenant, with the scope at path:line. Test: a member of tenant A asking for tenant B's invoice gets not-found and no data",
  "validation": {"verdict": "Valid", "evidence": "why it is real, in one sentence", "method": "review"},
  "verification": {
    "reviewer": "same text as meta.assessor",
    "claims": {
      "reachability": {"status": "supported", "reason": "one sentence", "evidence_ids": ["SRC-001"]},
      "preconditions": {"status": "supported", "reason": "…", "evidence_ids": ["SRC-001"]},
      "defenses": {"status": "supported", "reason": "no control blocks it: what was looked for", "evidence_ids": ["SRC-002"]},
      "impact": {"status": "supported", "reason": "…", "evidence_ids": ["SRC-001"]}},
    "falsification": [{"check": "what would have made it safe", "result": "clear", "reason": "…", "evidence_ids": ["SRC-002"]}],
    "reviews": [],
    "environment": {"status": "not_required", "reason": "decided by the code alone", "evidence_ids": []},
    "run_ids": []}}]}
```

- `location` is one path with a line or range, where the fix goes; every other
  place is named in `request` or `impact`.
- The Japanese markers are `前提条件：`, `手順：`, `対比：`, `期待：`, `実際：`,
  `テスト：`. Keep each `reason` to one sentence; the detail belongs in
  `request` and `impact`.
- `evidence_ids` are the `SRC-NNN` IDs `evidence_capture.py` printed for the
  files read. A cited file not captured yet: run capture again with its path.
- Verdicts: `Valid` needs all four claims `supported` with evidence and every
  falsification check `clear`. `Likely` when a needed link is not confirmed: give
  that claim `status` `unknown` and `evidence_ids` `[]`. A setting that decides it
  outside the repository makes `environment.status` `unknown` and `confidence`
  `Environment-dependent`.
- Ruled out but worth showing: verdict `FalsePositive` or `NotApplicable`, at
  least one claim `contradicted` with evidence, and
  `verification.exclusion`: `{"basis": "condition_absent" (or "not_applicable"), "reason": "…", "evidence_ids": […]}`.
- A committed secret: capture refuses the file, so `Likely`, claims `unknown`,
  location and kind only, and a limitation that the value was not captured.
- Prose holding a literal trigger string is refused: name the parameter and
  describe the value.

## 3. `rest.json`

```json
{"perspectives": [{"name": "Actor and tenant", "result": "2 High, 1 Medium", "note": "what was applied, what was left out and why"}],
 "checked_ok": ["what was examined and held, with path:line"],
 "decisions": ["questions for a human; name every High F-* when axis is assumed"],
 "limitations": ["what static reading could not show: deployed settings, data, infrastructure outside the repository"],
 "next_steps": ["fix order"]}
```

Perspectives: Actor and tenant, Role and privilege, Identity and session, Input handling, Data exposure, Business rules, Files and content, Availability, Configuration and deployment, Secrets, Dependencies and platform, Build and delivery, Integrations, Client side, Privacy.
All fifteen appear once, each with a
`result`: counts, `No finding`, `N/A` with the reason, or `Not checked` with
what is needed. In a diff review, one the diff does not reach is `N/A` with the
note "outside the diff". `merge` and `deps_scan.py` add the limitations the contract
words themselves; leave those lines in place.
