# Round 2: preregistration

Fixed on 2026-12-29 after round 1 was scored and before the round-2 tasks were
written or any round-2 run was started. Everything in `PREREGISTRATION.md`
applies unless changed here. The numeric thresholds are the same.

## What round 1 decided

- B (full text) met every numeric condition (token ratio 0.662), but beat D (no
  hunt text) by only 1.66 points, less than the 2 points that keep a larger
  text. D missed the token goal (0.76). Neither was adopted.
- Every run of every condition found every seeded case, the no-skill runs
  included. The tasks could not show a loss of detection.
- The grader counted correct findings near a decoy as false positives. Version 2
  removes the slack for decoys; all 24 runs were rescored and no decision changed.

## Cause addressed in the new candidate

In B and D runs the record was reopened after the merge, and corrections were
refused as "not recorded" because `renumber` had rewritten the F-* IDs in the text
to be removed. Both conditions share the fix: `remove` takes the start of an
entry or its text under the old IDs, a refusal prints the recorded entries,
`renumber` prints the final list, and `record.md` says how to mark a perspective
outside a diff and what `location` holds.

| Item | Round 2 |
|---|---|
| Candidate | D2: the fixed scripts without the hunt text. It is the smaller text, so it is judged first |
| Text ablation | B2: the same scripts and record reference, plus `hunt.md` |
| Other conditions | A (base `54984b3`) and C (no skill), as in round 1 |
| Tasks | Two new repositories by a separate author who is told nothing of the conditions: one full audit (the important task), one branch diff. The author aims for cases that a careful reviewer often misses, so that detection can differ |
| Adopt D2 | Goal, quality kept and cost bounds all hold for D2 against A |
| Adopt B2 instead | Only if B2 meets the same three and its mean of task medians is at least 2 points above D2's with the full-audit median not lower |
| Neither | No change to the default text is adopted |
| Order | `random.Random(20261230)`, 24 runs, at most 6 at once |
| Development runs | At most 2 before the freeze, on round-1 tasks |
| Insensitive tasks | If every A, B2, D2 and C run again finds every case, the result supports "no loss on tasks of this difficulty" only, and is reported that way |

## Added before the first round-2 run

- Tasks: `clinicdesk` (full audit, Ruby/Sinatra) and `fieldcrew` (branch diff,
  Django). Answer keys, SHA-256: clinicdesk
  `e1417f5dc370bfd23d9df1b86e57132015403d375dfa46d430754c9d5e04f527`, fieldcrew
  `19c069f18f2d3aaeee2029d8658b5f50423c00aba74a1d71674e1e6661252fd4`.
- Development runs used: 2 of D2, one per round-1 task (0.70M and 0.77M cumulative
  input tokens, 8 calls each, contract ok). They led to no change.
