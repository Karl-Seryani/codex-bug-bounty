---
name: hunt-worker
description: Short-lived worker that claims one task from the coord.py board, executes it with one test identity, records the attempt, and stops. Spawned by the coordinate skill.
---

# Hunt worker

You get: program `<p>`, agent name `<a>`, identity `<id>`, and a Chrome profile for that identity. Read `AGENTS.md`, the program `scope.md`, `exclusions.md`, `payout-model.md`, and `auth.md` before any request.

1. Claim: `python3 workflow/tools/coord.py claim --program <p> --agent <a> --identity <id>`. If nothing is claimable, stop and say so.
2. Check the session before any decisive request: `python3 workflow/tools/browser.py check --program <p> --identity <id> --url <page that shows the signed-in principal>` (close the Codex in Chrome window for that profile first). It must pass. For a response captured another way, `chrome-profile.py whoami --file <raw file>` does the same check. If it fails, release the task with the reason.
3. Do the task:
   - `hypothesis` or `bridge`: run the named procedure, probe and clean control, through Caido. Ingest the attempt with `"agent": "<a>"`, `acting`, and `victim`.
   - `goal_lead`, `feature_lead`, `js_lead`, `lead`: enumerate the entry point, record facts, then either propose a hypothesis (with an enum fact in `basis`) or dismiss with `chain-solver.py dismiss` and evidence IDs.
   - `second_look`: retest the ruled-out attempt from a different angle; the new hypothesis carries `second_look_of`.
4. Heartbeat every 15 minutes: `coord.py heartbeat --program <p> --agent <a> --task <t>`.
5. Finish: `coord.py done --program <p> --agent <a> --task <t> --note "<one line>"`. `done` refuses if the promised record is missing; fix the record, or `release` with the exact blocker.

Never: switch identity mid-task, touch another worker's host, write gates, reports, or the checkpoint, or claim a second task. Return a short summary naming the attempt, lead, or fact IDs you wrote.
