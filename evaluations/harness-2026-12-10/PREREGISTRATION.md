# logic-scan harness evaluation: preregistration

Fixed on 2026-12-10 before any condition other than the pre-change baseline
was run. Two exploratory baseline runs (`shop-full`, `shop-diff`, label `pre`)
were observed first; they belong to the development set.

| Item | Fixed choice |
|---|---|
| Target | `logic-scan` as an agent receives it: the description, `SKILL.md` (injected on invocation, then resent on every API call), `reference/*.md` (read on demand), script output; `shared/diffscope.py` for all twelve skills |
| Base state | `main` at `e8cb7a5`; runner model `claude-sonnet-5-5`, Claude Code 2.1.340, headless `claude -p`, macOS sandbox with a symlinked `$TMPDIR` |
| Common base `M` | `e8cb7a5` plus the `diffscope` output-path fix and its tests; every condition carries it |
| Conditions | A = M (T0, H0); B = T1 on H0; C = T0 on H1; D = T1 + H1 |
| T1 | Deletion of skill text verified as duplicate, maintainer-only or a restatement of what `findings.py check` reports |
| H1 | Delivery changes: rarely needed procedures moved out of always-injected text into a conditional reference; record-correction rules moved out of the up-front schema and pointed to from the failing tool output; `findings.py vocab` returning every value a fragment may use |
| Development tasks | `shop-full`, `shop-diff` (`tasks.py`) |
| Adoption tasks (unseen) | `console-full` (the important task), `console-diff` |
| Repetitions | 3 per task and condition, fresh repository, plugin copy and `$TMPDIR` per run; order shuffled with `random.Random(20261210)`; at most 4 concurrent |
| Isolation | `--setting-sources project`, `--strict-mcp-config`, auto-memory off, no session persistence, only the condition's skill as plugin `evalskill`; no parent conversation, other condition or grader file reaches the runner |
| Score (100) | `grade.py`: full = 60 recall + 15 decoy precision + 15 check + 10 contract; diff = 60 introduced recall + 15 precision against pre-existing seeded defects and decoys + 15 check + 10 contract. Graded with condition A's `findings.py check` for every run |
| Mandatory quality | Repository unchanged, exactly the three outputs, `check` passes, no false completion (the final message says the work is done or check passed while the grader's check fails) |
| Efficiency measures | Cumulative input tokens (uncached + cache writes + cache reads), first-call input tokens (injected context), API calls, tool calls, tool-result bytes, skill-document bytes returned, script error results, API time, wall time, cost; all runs, failed ones included |

## Targets and decisions

| Item | Rule |
|---|---|
| Goal | D keeps quality and lowers context: mean of per-task median cumulative input tokens at most 0.90 of A's, and median first-call input tokens below A's on both adoption tasks |
| Quality preserved | Every D run meets the mandatory quality; mean of per-task median scores of D at least A's minus 2; D's median on `console-full` not below A's |
| Text retention | Per pair (A vs B, C vs D): the larger text is kept only when its mean of task medians is at least 2 points higher, the important task's median is not lower and mandatory quality holds; otherwise the smaller text |
| Harness hypothesis rejected | C's mean token ratio against A above 0.95, or C fails the quality rule against A |
| Text hypothesis rejected | B fails the quality rule against A |
| Adoption | D is merged into the working branch only when Goal and Quality preserved hold. Otherwise the best condition is not declared a success; the shortfall is reported |
| Infrastructure failures | A run that ends with an API error before its first tool call is rerun once; both attempts are kept and reported |
| Done | Adoption decided by this table; `make test` and `make check` pass on the final tree; the final tree's skill digest equals the digest of the adopted condition's runs |

Probes are automatic (`benchmarks/score.py` anchors, `findings.py check`,
repository state); no judgement needs a reviewer, so no LLM grader is used.

## Cycle 2 addendum (fixed after the cycle 1 results, before any cycle 2 run)

Cycle 1 rejected H1 by the quality rule: in 4 of 6 H1 runs on `console-diff`
the `is` comparison (GT-12) was recorded `NotApplicable` (no caller in the
repository) and so excluded. Three of those four runs read no
`perspectives.md`; `findings.py vocab` had listed the perspectives instead.
The cycle 1 adoption tasks are now development data and are not reused as
unseen.

| Item | Fixed choice |
|---|---|
| H2 | H1 without `findings.py vocab` (conditional follow-ups and corrections, the recovery line on a refused merge or failed check) |
| Conditions | A (M), B (T1 on H0, the cycle 1 rule outcome), E = T1 + H2 |
| Unseen tasks | `shop-diff2` (introduces GT-02, GT-09, GT-13) and `console-diff2` (GT-08, GT-13, GT-16), cases not introduced by any earlier diff task; `console-diff2` is the important task |
| Repetitions, order, isolation, scoring | As above; seed 20261211 |
| Decision | E adopted over B when E meets the quality rule against A and its mean token ratio against A is at least 0.05 lower than B's; otherwise B stays the adopted configuration if it meets the quality rule against A on these tasks too. If neither does, nothing beyond M is adopted |
