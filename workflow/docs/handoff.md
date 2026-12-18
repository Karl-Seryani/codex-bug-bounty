# Handoff

Read this file at the start of every session and before taking over a running hunt. Keep it short:
it records the current state of the workspace, not its history.

## Current state

- Active program: none. Copy `hunt/programs/_template/` to `hunt/programs/<program>/` and fill
  `scope.md`, `exclusions.md`, `payout-model.md`, `auth.md`, and `business-context.md` before any
  target traffic.
- Active hunt goal: none.
- Open bridges, leads, and claims: run `python3 workflow/tools/coord.py status` and
  `python3 workflow/tools/chain-solver.py summary --program <program>` once a program exists.

## Open decisions with the operator

- None.

## Notes for the next session

Append dated notes here when a session ends at a checkpoint: what was in progress, what blocked
it, and the exact command or record the next session should start from.
