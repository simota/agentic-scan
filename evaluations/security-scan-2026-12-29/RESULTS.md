# security-scan default run: results

Base `54984b3`. Adopted: condition D2 of round 2, the skill as committed with
this file (`harness/mk.py` digest of `security-scan/skills/security-scan`:
`ea68523ae883401d8c1300328d63b672fd4e25ae4e1d18581ec8db6121dbd170`).
Rules: `PREREGISTRATION.md` (round 1), `PREREGISTRATION-2.md` (round 2).

## Outcome

| Round | Candidate | Token ratio to A (goal 0.70) | Skill-text ratio (goal 0.50) | Quality and cost bounds | Decision |
|---|---|---|---|---|---|
| 1 | B, full text | 0.66 | 0.24 | met | not adopted: text gain over D was 1.66 points, 2 needed |
| 1 | D, no hunt text | 0.76 | 0.19 | met | not adopted: token goal missed |
| 2 | D2, no hunt text, fixed scripts | 0.61 | 0.25 | met | **adopted** |
| 2 | B2, full text, fixed scripts | 0.61 | 0.27 | met | not adopted: 0 points over D2, larger text |

Round 2, median [min-max] of 3 runs. `clinicdesk` is a full audit, `fieldcrew` a branch diff.

| Task | Condition | Points | Input tokens (M) | Output tokens | API calls | Skill text (bytes) | Wall (s) |
|---|---|---|---|---|---|---|---|
| clinicdesk | A base | 93.33 [93.33-93.33] | 2.12 [1.46-2.33] | 40,082 | 15 | 118,896 | 303.5 |
| clinicdesk | D2 adopted | 93.33 [93.33-93.33] | 1.34 [0.94-1.50] | 37,784 | 12 | 36,911 | 243.2 |
| clinicdesk | B2 | 93.33 [93.33-95.00] | 1.10 [0.95-1.14] | 33,833 | 10 | 24,902 | 251.2 |
| clinicdesk | C no skill | 93.33 [93.33-93.33] | 1.27 [1.26-1.45] | 29,122 | 12 | 0 | 288.6 |
| fieldcrew | A base | 100 [100-100] | 1.74 [1.38-1.81] | 27,733 | 14 | 143,109 | 207.2 |
| fieldcrew | D2 adopted | 100 [100-100] | 1.04 [0.84-1.22] | 25,030 | 11 | 28,315 | 181.6 |
| fieldcrew | B2 | 100 [100-100] | 1.22 [1.02-1.24] | 26,046 | 12 | 46,306 | 203.3 |
| fieldcrew | C no skill | 100 [100-100] | 0.87 [0.66-1.13] | 14,780 | 10 | 0 | 128.0 |

All 48 runs finished; none was void or rerun. Every repository was unchanged,
every A, B, D, B2 and D2 run passed A's `contract_check.py`, and no transcript
shows a path outside the run's own directory. Round 1 per cell:
`decision-round1.txt`; every run: `records-round1.jsonl`, `records-round2.jsonl`.

## What this does and does not show

- Every run of every condition found every seeded case, in both rounds. The
  claim is therefore "no loss on tasks of this difficulty", not "better
  detection". The no-skill runs found as much, for less output.
- Three runs per cell. Token use varies widely between runs: D2 and A overlap
  on `clinicdesk` (one D2 run used more than the cheapest A run).
- All 12 `clinicdesk` runs lose 5 points to decoy CD-1. The rows describe a
  different, plausible weakness at the same line (the overlap check tells other
  clinics' bookings apart), so the deduction looks like a grader error. It is
  equal in every condition; `rescore.py --drop CD-1` shows the same ordering.
  The preregistered scores are left as they were.
- Isolation was by instruction plus transcript audit, not by a sandbox.
- Large codebases, the on-request modes and expert reviews were not run.

## Selection check on the installed copy

`make link AGENT=claude`, then four ordinary requests that name no skill, one
run each. The installed copy had the digest above; all twelve skills were
listed to the agents.

| Request | Skill used |
|---|---|
| Look for security weaknesses before release, write a report | `security-scan`; contract ok, no seeded case missed, 0.74 M input tokens |
| Before merging this branch, check the change for tenant or privilege leaks | the host's built-in `security-review` failed to start; the agent then worked without a skill |
| Fix `is_lead` in the profile form and add a test | none (correct) |
| Pages are slow, find slow queries | `performance-scan` (correct) |

`name` and `description` are the base's, so the second row is not a regression,
but it is an open gap: the description does not mention reviewing a change.

## Run it again

    python3 rescore.py                 # grade the 48 saved issue lists again
    python3 harness/decide.py records-round2.jsonl
    git clone tasks/clinicdesk.bundle  # the task repositories, with branches

For fresh trials: `harness/mk.py` makes a neutral run directory,
`harness/plan-round2.py` the randomised order, `harness/collect.py` the records
from the agent transcripts. They expect `ev/`, `cond/`, `holdout2/` and `w/`
next to each other. These tasks and keys are now public to the skill's authors:
use them as development data and write new ones to decide an adoption.

## Restore the base

    git checkout 54984b3 -- security-scan
    git rm security-scan/tests/test_default_run.py security-scan/skills/security-scan/reference/{record,on-request,runner}.md
