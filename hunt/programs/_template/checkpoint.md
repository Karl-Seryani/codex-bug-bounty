# Program checkpoint

Updated: pending

Current state only, under 150 lines and 16 KB (`test_harness_policy.py` enforces it). Move settled
history to `archive/checkpoint-<date>.md`; attempts and evidence already live in JSONL.

## Verified state

Record the last rebuilt index result, the strongest ready hypothesis, and the exact saved
evidence paths. State what has been executed separately from what remains a lead. Note any new
fact that changes the priorities in `business-context.md`.

## Active assignments

| Codex thread/task | Procedure and target | Host/account resource | State and evidence |
|---|---|---|---|

Inspect an active thread before resending its task. An uncertain assignment stays reserved.

## Blockers and next step

For each blocker, record the action, exact error, attempts made (maximum three), and what is
needed to unblock it. Name one next verified step. A pause is not hunt completion.

After a confirmed primitive or relevant new fact, run `chain-solver.py run --seed` and reopen any
parked bridge whose trigger is now satisfied, rebuild the typed chain inventory, and
repeat safe chain tests until the last round adds no capability or trigger. Do not call a finding
ready for the operator until its validation note and `validation/<attempt-id>.gate.json` prove the real
attacker path, privilege delta, escalation matrix, and fixed point, and
`workflow/tools/finding-gate.py check` passes.
