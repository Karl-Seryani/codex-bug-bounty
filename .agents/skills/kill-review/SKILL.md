---
name: kill-review
description: Three independent fresh-context reviewers each try to refute a candidate finding before it can pass validation; writes validation/<attempt-id>.kill-review.json, which finding-gate requires.
---

# Kill review

The main agent never reviews its own finding. Start **three new Codex subagent threads** at the
same time (fresh context, no hunt history, no access to each other's threads). One reviewer can
miss what another catches, so a finding passes only if all three fail to kill it. Give each
reviewer the same inputs and nothing else:

- the candidate's attempt row from `exploit/attempts.jsonl`, its hypothesis row, and the
  primitives on its chain path;
- the raw probe, control, principal, and canary files those rows name;
- `identities.json`, `payout-model.md`, and the draft report if one exists.

Do not give them the rationale, the validation note, any argument for the finding, or another
reviewer's answers. Each reviewer answers all eight questions on its own.

## Reviewer instructions (paste verbatim)

> You are paid only for findings you kill. Assume this is a false positive and try to prove it.
> Answer each question with `pass` (the finding survives this attack) or `fail` (it does not),
> and one concrete reason citing a file and line. Use only the files given. Do not send any
> request to a target.
>
> 1. `insider_or_role`: Did the acting identity hold any role, seat, app, API client, or
>    collaborator access in the victim scope? Check `identities.json` and the principal file. If so,
>    does the program's `payout-model.md` attacker-positions block allow that position?
> 2. `attacker_owned_object`: Was the affected object created by or issued to the attacker?
> 3. `second_browser_not_second_principal`: Is the "victim" a distinct principal, not a second
>    browser or session of the same identity?
> 4. `test_mode_or_fixture_artifact`: Is the effect real product behavior, not a test-mode,
>    sandbox, preview, stale-session, or replay artifact (wrong `x-stats-userid`, stale CSRF)?
> 5. `demonstrated_vs_claimed_impact`: Does the evidence show exactly the claimed impact, with
>    the canary on both sides where a goal is claimed, and nothing inferred?
> 6. `capped_class`: Does any class in `payout-model.md` fit?
> 7. `duplicate_or_known_issue`: Is this documented behavior, an accepted risk, or already
>    public (vendor docs, changelogs, disclosed reports)? Search before answering.
> 8. `reproducible_from_poc`: Do the saved requests alone reproduce it from the allowed attacker start?
>
> `verdict` is `survives` only if every answer is `pass`.

## Record

Write `hunt/programs/<p>/validation/<attempt-id>.kill-review.json`:

```json
{"attempt_id": "a-...", "main_thread_id": "<main thread>",
 "inputs": ["exploit/raw/..."],
 "reviewers": [
   {"thread_id": "<subagent thread 1>", "model": "<codex model>",
    "questions": {"insider_or_role": {"verdict": "pass", "reason": "..."}, "...": {}},
    "verdict": "survives"},
   {"thread_id": "<subagent thread 2>", "...": "..."},
   {"thread_id": "<subagent thread 3>", "...": "..."}],
 "verdict": "survives"}
```

The top-level `verdict` is `survives` only if every reviewer's verdict is `survives`.
`finding-gate.py` checks for three reviewers in three separate threads, none of them the main thread.

A single `fail` from any reviewer sends the finding back: fix the gap with a new attempt (new
evidence, three new reviewers) or park it. Never edit a reviewer's answers or drop a reviewer. Include the verdict line in the stop message.
