# Bounded runner: private paths, deadlines, checkpoints and progress

**Read when:** the requester wants progress estimates, the host kills or times
out long commands, or an interrupted run must be resumed. The default run in
`SKILL.md` calls the scripts directly and does not need this.

Use `scripts/scan_run.py` on POSIX hosts for the mechanical operations below.
It prepares private, physical output/scratch paths, bounds each child command
to 60 seconds by default (`--timeout` changes it), and publishes a stage only
after it succeeds. Failed attempts and their locks stay in isolated scratch;
the last published outputs remain available. It never performs the source
review, runs the target application, authorizes a host-rejected action, or
retries failed work automatically.

From the installed skill directory, first write a meta-only JSON fragment with
the host's file-write tool. `init` prints the fresh `<run>` path and `<run>/out`:

```sh
python3 scripts/scan_run.py init <repo> --meta <metadata-fragment> --parent <writable-parent> --lang <ja|en>
python3 scripts/scan_run.py preflight <run>
python3 scripts/scan_run.py phase <run> REVIEW --total <units> --done <n>   # at each phase start and as units finish
python3 scripts/scan_run.py progress <run> --text   # phase, percent, estimated finish
python3 scripts/scan_run.py inventory <run>
python3 scripts/scan_run.py merge <run> <scratch-fragment>
python3 scripts/scan_run.py capture <run> <repo-relative-source-path>
python3 scripts/scan_run.py finish <run>
python3 scripts/scan_run.py status <run>
python3 scripts/scan_run.py triage <run> <scratch-decisions>   # after the report: requester's decisions
```

Use `<run>/scratch` for finding fragments; `<run>/out` is the contract's
`<out>`. The first metadata merge is performed by `init`; update scope metadata
after RECON rather than initializing the record again. Continue the ordinary
review phases between commands. Record each phase as it starts with
`phase <run> <PHASE>` (`DONE` after the chat summary); in REVIEW pass `--total`
as the number of review units and `--done` as each finishes, in VERIFY the
findings to verify. At each phase change, give the requester the
`progress <run> --text` line. Its estimate comes only from these marks, assumed
phase weights and the run's own pace; report it as an estimate.

Inventory is offline unless `inventory --audit` is explicitly requested and its
package-list disclosure authorized; a later inventory replaces `D-*` reviews
just as `deps_scan.py --into` does. Use `renumber <run>` before capture if
required.

After source review, `finish <run>` performs any first-time offline inventory,
renders the report, then runs the contract check even if a preceding operation
was incomplete or failed. It preserves an existing inventory and per-package
reviews, never starts an online audit, and does not retry a previously failed
inventory. A missing inventory is recorded as a report limitation. Repair or
re-run inventory only when permitted. Current user interruption stops the
remaining operations. Use standalone `render` and `check` when only that
operation is wanted. PDF failure or timeout publishes HTML with an explicit
limitation; `render --no-pdf` also records its intentional omission. Standalone
operations return `3` for incomplete optional work, `124` for a deadline, and
preserve other tools' failure codes. After continuing its remaining stages,
`finish` returns `3` for optional omissions or `2` for a failed/deadline stage,
with all individual results in its JSON summary. Inspect the result and continue
independent phases; do not treat these as verified completion or blindly rerun
an action refused by the host.

`check` must still pass before claiming the run contract holds: no successful
status record replaces a fresh contract check. State is in `<run>/state.json`,
outside the report. While another operation owns the lock, `status` returns a
read-only journal snapshot with `busy: true` (exit `3`), without recovering or
editing the live operation.

The underlying scripts remain available on other hosts and for opt-in profiles.
Once using the runner, use its commands for these operations rather than
editing its published outputs concurrently. The runner owns only its control
records and fixed PDF/inventory-limitation fragments; finding prose still comes
from file-written fragments. Checkpoint history is operational data, never evidence
that a finding is true.
