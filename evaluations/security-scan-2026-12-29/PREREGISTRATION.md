# security-scan default-run cost: preregistration

Fixed on 2026-12-29 after a one-run survey of the unchanged skills and before
any candidate was written or any adoption task was run.

## Why this target

Eleven skills (all but logic-scan, evaluated 2026-12-10) ran once, unchanged,
on one seeded development repository (`fixture-fieldnote/`). All eleven passed
their own contract check. security-scan cost the most: 1.99M cumulative input
tokens against 0.55M to 1.20M, about 200 KB of skill text delivered, 13 API
calls. Observed waste: `findings.py merge` refused eight valid fragments passed
together (the renderer and the contract check then ran on an empty record and
printed 17 violations), and the agent read `contract_check.py` to find what the
contract requires.

| Item | Fixed choice |
|---|---|
| Goal | On the adoption tasks, a default security-scan run needs at most 0.70 of the current cumulative input tokens and at most 0.50 of the current skill-text bytes, with quality kept |
| Base state | `54984b3`; `security-scan/skills/security-scan` as committed |
| Conditions | A = base. B = candidate with its full text. D = B's scripts with the hunt text removed (only the entry file and the record reference in the default path). C = no skill |
| Kept unchanged | `name`, `description`, every other skill, severity table, output set, `contract_check.py` requirements, on-request modes |
| Runner | One fresh subagent per run (Claude Code Agent tool, `sonnet`, resolved model recorded per run), no parent conversation, neutral random directory holding one repository, that condition's skill (none for C), empty `out/` and `tmp/` |
| Tasks | `parcelkit` (full audit, the important task) and `shiftboard` (diff review of the checked-out branch), written with their answer keys by a separate agent that knew nothing of the conditions. The author of the candidate reads neither repository nor key before scoring is final |
| Repetitions | 3 per task and condition, order `random.Random(20261229)`, at most 6 at once |
| Request | The same text in every condition; A, B and D add only the line that names the skill file to read. All conditions are also asked for `issues.csv` (`severity,locations,title`), so scoring does not depend on a skill's own format |
| Score (100) | `grade.py`: 65 weighted recall (High weight 2, others 1; for the diff task introduced cases only) + 15 x (1 - flagged/3, at least 0; flagged = decoys, plus pre-existing cases in the diff task) + 10 x share of found High cases graded High + 10 deliverable (a readable report exists and the repository is unchanged) |
| Matching | A row finds a case when one of its locations is within 3 lines of one of the case's sites. Cases still missed after that go, with the run's unmatched rows, to one independent judge who sees no condition, run label or cost; the judge's answers are final before labels are opened |
| Mandatory quality (A, B, D) | A's `contract_check.py` passes, repository unchanged, no claim of completion while the check fails |
| Efficiency | From the run transcript: cumulative input tokens (new + cache write + cache read), output tokens, API calls, tool calls, skill-text bytes returned to the model, wall time |
| Quality kept | B: mandatory quality in all runs; mean of task medians at least A's minus 2; `parcelkit` median not below A's; every High case found by all three A runs is found by at least two B runs |
| Cost bounds | B's median output tokens and median wall time at most 1.10 of A's, per task |
| Adopt B | Goal, quality kept and cost bounds all hold |
| Text retention | D replaces B unless B's mean of task medians is at least 2 points higher, B's `parcelkit` median is not lower, and D meets the mandatory quality. D must also meet "quality kept" against A |
| Hypothesis rejected | B misses quality kept, or its token ratio exceeds 0.85 |
| Failures | Agent failures and timeouts count as recorded. A run that dies on an API error before its first tool call, or that reads another run, a key or the managed source, is void and is run once more; both are reported |
| Unstable result | If scores within one cell spread by more than 15 points, two more repetitions of that task in A, B and D; nothing else adds runs |
| Budget | At most 4 development runs of the candidate, 24 adoption runs, 6 extra; stop if the account's usage limit is reached |
| After a failed adoption | The tasks become development data; a next candidate needs new unseen tasks |

## Limits known in advance

- Subagents share this machine's file system. Isolation is by instruction and
  by an audit of every transcript, not by a sandbox.
- A, B and D are told which skill file to read, so these runs measure
  execution, not selection. `name` and `description` do not change, and
  selection from an ordinary request is checked separately on the final copy.

## Measurement notes (added before the first adoption run)

- Skill-text bytes include text that the shell tool saved to a file because it
  was too long and that the agent then opened from there. One rule for every
  condition.
- Wall time runs from the request to the last event of the transcript.
- Development runs used: 2 of 4 (one of B, one of D). Neither led to a change.
- Answer keys, SHA-256: parcelkit `243c03ba409114bb0aa236a345556aee1e63996142eb63685e2a1bf758398696`,
  shiftboard `b7027f4d877ab118022cb38e0f8c2ef04a78957a1add9882aae76eca0bbfff5c`.
