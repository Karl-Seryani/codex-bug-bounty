---
name: coordinate
description: Run a hunt with one coordinator and several short-lived Codex workers on the coord.py board. Use when the operator asks for parallel or multi-agent hunting on a program.
---

# Coordinate

The coordinator owns scope, hypothesis selection, evidence review, chaining, and reporting. Workers execute one task each and stop.

## Loop

1. `python3 workflow/tools/chain-solver.py run --program <p> --seed`, then `python3 workflow/tools/coord.py plan --program <p>`.
2. `python3 workflow/tools/coord.py status --program <p>`. Pick at most 4 workers. Give each a different test identity from `identities.json` (or `anonymous`) and, ideally, a different host.
3. Spawn each worker as a Codex subagent with `.agents/skills/hunt-worker/SKILL.md`, its agent name, its identity, and its Chrome profile (`workflow/tools/chrome-profile.py launch --program <p> --identity <id>`). Do not pick the task for it; the worker claims the next one.
4. When a worker returns, read its attempt rows and raw evidence yourself. A worker's summary is a lead, not evidence.
5. After each confirmed attempt: rerun the solver with `--seed`, then `plan` again. New bridges go to the top of the board.
6. A ruled-out attempt on a goal or bridge hypothesis gets a `second_look` task; `coord.py` requires a different agent to close it.
7. A confirmed candidate goes through `validate-finding` and `kill-review` in the main thread. Workers never write gates, reports, or the checkpoint.

## Rules

- Never assign two workers the same host or identity; `claim` enforces both.
- A lease lasts 45 minutes; workers heartbeat. Expired claims return to the board.
- Record the worker roster under "Active assignments" in the checkpoint as `coord.py status` output, not prose.
- Stop spawning when the board is empty; rebuild the queue (solver, feature-watch, js-diff) before declaring it empty.
