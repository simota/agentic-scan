# Report — output formats

**Read when:** CHECKLIST, to deliver a checklist; REPORT, to deliver findings.
Write in the language that `SKILL.md` (*Report language*) selects.

## Checklist deliverable

- First line: how many budgets were derived, the perspective counts (applied /
  N/A / not checked), and that suspicions are unverified
- **Budget ledger first** (`reference/budgets.md` §2, without the *Status*
  column, which has no meaning before review): each budget with its source, the
  paths that pay it and which of them to trace; mark `inferred` bounds as
  questions for the requester
- Then one section per perspective from `reference/perspectives.md`, most
  important first, listing only the hunt steps no ledger entry covers (a step
  is covered only when an entry's rows hunt that step's own construct on the
  same paths, as `reference/perspectives.md` *Rules* defines; a shared family
  is not enough); list the ones judged N/A with a reason
- Each item: the question, concrete routes/files, and an optional
  `initial note (unverified)`
- A limitations line: a static plan, nothing traced yet, data volumes unknown
- Close with the decisions: inferred bounds to confirm first, then one
  recommended starting point

## Findings report (chat summary)

`scripts/summary.py <out>/findings.json --scratch <scratch>` prints items 1–7
from the record (items 1 and 2 only as far as the record states them; add what
was read and traced end to end). With `--baseline <earlier findings.json>` it
adds what changed since that run.

1. **First line** — severity counts and review scope; whether the work was
   static or included authorised local measurements; the `Likely`,
   `Unverified` and `Unlikely` counts and how many High findings are not
   `Valid`
2. **Evidence line** — assessed revision, whether the severity axis was
   confirmed or assumed (`meta.axis`), what was read, what the reporting agent
   traced end to end, what remains environment-unknown (data volumes, deployed
   indexes and settings), and the scratch directory's path
3. **Findings, by severity** — one line each (`P-NNN`, severity, confidence,
   verdict, title, location), then the full block below for High findings
   only; `report.md` carries every block:

   ```
   P-NNN [High|Medium|Low|Info][Confirmed|Environment-dependent|Suspected] one-line title
     perspective: category (hunt step)
     location: path:line at the assessed revision
     workload: who pays it and how often
     scale driver: what grows, and its cap (or "uncapped")
     cost model: formula in the driver
     steps: numbered preconditions (data shape), numbered request shapes
     contrast: the sibling path that keeps the budget, path:line (or "none")
     what happens: expected (the budget) vs actual (the cost model) and its consequence
     budget: the ledger ID
     fix direction: one line — the bound restored and where
     regression test: at least one deterministic assertion
     recorded verdict / verification: Valid … / static or measured
     evidence: path:line and what it shows
     measurement (when recorded): environment, then before and after, each
       with its result, command and raw log
   ```

   The fields follow the order of `report.md` so both read the same way.

4. **Checked and sound** — what was examined and held
5. **Decisions for a human** — bounds to confirm, production volumes and
   settings to check, trade-offs (e.g. cache staleness)
6. **Next step** — the fix order (highest-frequency workload and uncapped
   driver first), and whether a MEASURE go-ahead would settle open findings
7. **Files** — link `dashboard.html` and `report.md` rendered from
   `findings.json` (`reference/findings-schema.md`). The output directory holds
   exactly the set named in `SKILL.md` (*Run contract*)

Use the same verdicts, confidence and verification basis in chat, dashboard
and report. `findings.json` is the record; every chat finding must exist there.

State limitations prominently: static cost models are not measurements, a
local measurement on synthetic data is not production behaviour, and zero
findings is not evidence that the application is fast under real load.
