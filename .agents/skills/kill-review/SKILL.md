---
name: kill-review
description: Fresh-context adversarial review that tries to refute a candidate finding before the hunt stops; writes validation/<attempt-id>.kill-review.json, which finding-gate requires.
---

# Kill review

The main agent never reviews its own finding. Start a **new Codex subagent thread** (fresh
context, no hunt history) and give it only:

- the candidate's attempt row from `exploit/attempts.jsonl`, its hypothesis row, and the
  primitives on its chain path;
- the raw probe, control, principal, and canary files those rows name;
- `identities.json`, `payout-model.md`, and the draft report if one exists.

Do not give it the rationale, the validation note, or any argument for the finding.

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
 "reviewer": {"thread_id": "<subagent thread>", "model": "<codex model>"},
 "inputs": ["exploit/raw/..."],
 "questions": {"insider_or_role": {"verdict": "pass", "reason": "..."}, "...": {}},
 "verdict": "survives"}
```

A `fail` sends the finding back: fix the gap with a new attempt (new evidence, new review) or
park it. Never edit the reviewer's answers. Include the verdict line in the stop message.
