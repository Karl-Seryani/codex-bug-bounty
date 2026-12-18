---
name: hunt
description: Run an authorized bug bounty hunt from company and program research to a validated P1/P2 report, using durable evidence and early safe probe/control tests.
---

# Hunt

The main Codex agent coordinates one program. The operator supplies the program and files any report.
Do not stop a running hunt merely because coverage is large, the lead queue is empty, or one
surface is blocked. The deliverable is a validated, calculator-scored P1/P2 finding from an attacker position the
program pays for (`payout-model.md`; outsiders only unless the program says otherwise), never a
capped class in `payout-model.md`,, with probe and separate
clean-control evidence, written with `report-finding`. A paused or blocked hunt needs an exact
checkpoint; it is not a finding.

## Autonomous goal

The operator only runs this skill with a program. Set or resume the Codex goal yourself using the
objective template in `AGENTS.md`; do not ask the operator for products, impact, or confirmation. Before
promoting any hypothesis, run `python3 workflow/tools/program-check.py <program>`. If the program
directory is missing or the check fails, run the `scaffold-program` skill first; it reads the
program's own policy, rewards, and precedents pages and records what this program caps, excludes,
and pays for. Recheck the live rewards page at each session start and rerun `scaffold-program`
when it differs from the Read line in `payout-model.md`.

## Start or resume

Read `AGENTS.md`, the program's `scope.md`, `exclusions.md`, `applicability.md`, `auth.md`,
`payout-model.md`, `business-context.md` (summary; open `business-context-detail.md` only for the
surface being ranked or tested), and `hunt/phase-contract.md`. For a new program, run the
`scaffold-program` skill, which records the official policy, exact target and exclusion language,
scope model, rate and window, payout model, and a short business-context map **before active
target requests**. Research current first-party program and product sources: what the company
sells, who uses it, its central customer workflows, and the data or authority those workflows
protect. Use credible independent sources when they help estimate reach. Map plausible attacker
positions, trust boundaries, relevant surfaces, and safe
probe/control ideas in `business-context.md`. Separate sourced facts from inference. Program
bug-type priorities are clues, not a complete list of worthwhile failures; a class name alone
does not establish business impact. Start with a useful map and update it during the hunt rather
than waiting for exhaustive research. Then run the R0 reference in `hunt/procedures/`.
For active HTTP/S evidence, load `.agents/skills/caido-mode/SKILL.md` and use
`workflow/tools/caido` to find and export the original history pair.
Never infer authorization from reachability. Public work needs no account; a second account or
test-owned object is required only for a procedure whose probe or control needs it.

Rebuild and inspect durable state:

```bash
python3 workflow/tools/reindex.py build
python3 workflow/tools/reindex.py status
python3 workflow/tools/reindex.py queue --program <slug>
python3 workflow/tools/reindex.py blocked --program <slug>
python3 workflow/tools/reindex.py leads --program <slug>
python3 workflow/tools/reindex.py recon --program <slug>
python3 workflow/tools/reindex.py enum --program <slug>
python3 workflow/tools/chain-solver.py run --program <slug> --seed
python3 workflow/tools/chain-solver.py summary --program <slug>
```

Take every task from the board, including when working alone. Before each new task:

```bash
python3 workflow/tools/coord.py claim --program <slug> --agent main --identity <id or anonymous>
```

The claim refuses while the previous task's record is missing, and returns the operator's portal priorities
(`priority: 0`, with `operator_note`) before anything else. Do the claimed task, then claim again.


Pending bridges outrank every other ready hypothesis. Next come open `feature-watch` leads (the
feature-watch skill writes them with `goal`, `attacker_position`, and `first_probe`); new product surface is
the likeliest place for an outsider bug. Then `goal-seed` leads, which the solver writes backward
from each unreached goal (goal, asset, bridge pattern, `procedure_hint`). Promote or dismiss each
lead; never re-create it. Every hypothesis carries an `attacker_position` that `payout-model.md`
allows; ingest rejects any other position. Every hypothesis names its `goal`; once that goal has 5 more decisive attempts than another goal with open goal-seed leads, or its procedure has 3 decisive attempts while the goal has open leads for other procedures, ingest refuses it (bridge and second-look hypotheses are exempt).

Before promoting, run `reindex.py seen <operation>` and set `target_operation`. Confirmed
attempts carry `acting`, `victim`, and (for goal grants) `goal_proof` canaries; see the
Deterministic proof section of `AGENTS.md`. Before stopping, run the `kill-review` skill.

Read the program checkpoint and inspect any existing Codex subagent threads before assigning
work. Do not repeat a settled attempt or duplicate an active assignment. Treat JSONL and raw
files as the record; the SQLite index is derived.

## Rolling work loop

1. **Choose the strongest ready test first.** After each reviewed recon or enumeration result,
   inspect new facts and leads. Use `business-context.md` to rank which concrete failure would
   matter most to the company's customers, who could exploit it, how ordinary its prerequisites
   are, and which affected surface is actually observed. Revisit the map when a new surface,
   role, product fact, or result changes those assumptions. A test is ready only when the main
   agent can name an indexed asset/surface, saved evidence IDs, a specific P1/P2 failure mode,
   one applicable `x-*`
   procedure, the exact bounded probe, a separate clean control, and all required test-owned
   identities or objects. Source strings, redirects, 401/403s, and scanner hits alone are leads.
   Leave weak leads unpromoted with the missing prerequisite; do not create filler hypotheses.
   Put the business reason and attacker position in the hypothesis rationale, not just the bug type.
   **Payout triage first:** reject any hypothesis that fits a capped class in `payout-model.md` or
   whose attacker position the program does not allow. When the program caps insiders, that
   includes any attacker holding a role, seat, collaborator access, installed app, API client, or
   issued credential in the victim organization: a calculator-8.0 bug can still be paid a small
   flat amount for exactly that reason. Record such an idea only as a `capped_precedent` lead when
   it could feed a chain from an allowed position.
2. **Check the action before dispatch.** Verify scope and exclusions, run target preflight,
   confirm Caido and the program rate/window, and identify any side effect. The operator's standing
   authorization in `AGENTS.md` covers non-destructive test-only state changes, including
   self-signup, trial-credit environment setup, terms/consent, test profiles, invitations, app
   installs and grants, email links and OTPs, test-session switching, and test-account MFA or
   recovery setup. This authorization persists across turns and resumed sessions. Do not invent an
   action-time approval gate merely because an authorized test-only action sends email, persists
   access, creates a credential, or changes future sign-in. Complete an ordinary CAPTCHA through
   the normal Cloud or Chrome browser UI when supported; retry only while each attempt is safe and
   has a concrete reason to change the outcome, and never bypass, forge, replay, or outsource it.
   A technically unavailable CAPTCHA, inaccessible SMS, credit-card requirement, blocked
   feature, or unavailable environment blocks only that path and is a reason to pivot, not to end
   the hunt. Never add or use a credit card. A free development store, test tenant, controlled app,
   app installation, permission grant, invitation, or test credential needed for a safe escalation
   is an ordinary authorized fixture, not a reason to ask the operator or mark the hunt goal blocked.
   Create it, record its provenance, and continue. A goal may be blocked only by an actual
   technical or policy condition after safe in-scope alternatives are exhausted, never by a
   standing-authorized confirmation screen. Ingest a director-approved hypothesis through
   `workflow/tools/exploit-ingest.py`; read `hunt/exploit-procedure-contract.md` and only its
   named reference in `hunt/procedures/`. A specific safe test may run while R1/R2 or unrelated
   enumeration remains incomplete. `ADVANCE READY: no` describes coverage, not an exploit veto.
3. **Run probe and control.** Use one bounded task per hypothesis. If parallel work helps, give
   independent tasks to Codex-native subagents with the current Codex-family model. The main
   agent keeps scope and hypothesis decisions. Never overlap active work on one host or account;
   run parallel work through `.agents/skills/coordinate/SKILL.md` and the `coord.py` board. A blocked or uncertain
   subagent remains assigned until its state is inspected. Do not silently switch models,
   bypass a failed tool, or run duplicate traffic.
4. **Keep recon moving independently.** Use R0-R5 and E1-E5 references only for the asset and
   surface that need them. Prioritize an exploit-ready host/account over broader recon on that
   same resource; run recon on independent resources. A passive hostname is a candidate until
   scope/ownership and DNS preflight pass. HTTPS/443 confirmation is not a port inventory.
5. **Review every result.** Read executed raw evidence, ingest a completed or exact blocked
   pass/attempt, rebuild the index, and refill the ready queue. A decisive attempt needs
   separate probe and control files. A failed parser, proxy, DNS check, account gate, or control
   is blocked or inconclusive, never a negative. After each new confirmed capability or relevant
   fact, update `business-context.md`, run `chain-solver.py run --seed`, and run the
   `validate-finding` escalation and chain review. Model the capability as typed output and compare
   it with every confirmed primitive, open lead, parked trigger, and confirmed chain. Promote each
   feasible safe high-impact handoff to its own hypothesis and repeat after every new capability
   until a review round adds nothing, satisfies no parked trigger, and leaves no feasible
   high-impact edge unresolved. Validation must also produce the reviewed
   evidence package in `findings/evidence/<attempt-id>/`; do not defer screenshots, concise
   transcripts, or other reviewer-visible proof until report writing. Stop each test at sufficient
   safe proof; do not stop the hunt at the first primitive.

For an independent read-only challenge, use a Codex-family subagent. Its feedback can change
priorities or require a stop, but a pending review does not stall an otherwise safe test that
the main agent has already checked. Recheck priorities after material evidence changes and
settled attempts; no fixed batch is required.

6. **Chain every confirmed primitive.** Ingest each confirmed attempt with its typed `chain`
   object; ingest reseeds `chain-solver.py`. Turn every pending bridge into a director hypothesis
   with `"bridge": "<id>"` and run it like any other test. Repeat until `chain-solver.py run`
   shows no pending bridge. A confirmed bridge that grants a missing token reaches the next
   primitive automatically; reseed and continue until the outsider path reaches a goal or every
   bridge is closed with evidence or a reopen trigger. A goal gap (no primitive grants a goal
   token) is a recon priority, not a stop condition.

## Stop and handoff

Stop only when `finding-gate.py check` (payout, chain-solver, readiness), `submission-gate.py
check`, and `report-lint.py` pass for one finding. Send the operator the handoff defined in `AGENTS.md`
("Autonomous stop and handoff contract"), including the verbatim `chain-solver.py summary`
output. Never stop to ask whether to try chaining; it is already done.

## Procedure references

`hunt/procedures/` contains short, named R (recon), E (enumeration), and X (exploit)
procedures plus Caido and account guidance. These are references, not automatically loaded
skills. Read the relevant file only when its prerequisite is ready. The `x-*` frontmatter
names the surface and vulnerability class used by `exploit-ingest.py`. Do not treat the
procedure catalog as authorization to test an unlisted target or an unsafe class.

## Reporting and handoff

A confirmed attempt is not a finished finding. Use `.agents/skills/validate-finding/SKILL.md`
to verify the claim, calibrate real-world risk, and build the package defined in
`hunt/finding-evidence-package.md` before `.agents/skills/report-finding/SKILL.md`. A reportable
candidate must also pass `hunt/finding-readiness-gate.md` and
`workflow/tools/finding-gate.py check`; `reindex.py build` rejects `status: ready` without that
current structured gate. A policy or documentation mismatch, attacker-created object, separate
browser, or imagined attacker-operated service does not substitute for a real attacker path,
crossed principal boundary, and net-new authority.
Preserve a valid lower-priority bug at its honest severity for the operator's decision while continuing
the P1/P2 hunt. The operator files; no agent contacts a program. Before pausing or ending a session,
update the program checkpoint (current state only, under 150 lines; move settled history to
`archive/`) with completed work, pending assignments, exact blockers, and next verified step. Keep existing
assignments reserved until they are known to have finished or the operator explicitly cancels them.
The hunt remains active until a validated P1/P2 report is ready for the operator. Negative attempts,
parked leads, incomplete coverage, or a missing entitlement do not satisfy that deliverable.
Keep the complete test environment intact until the operator says they submitted the report. Then pause
paid services to stop trial-credit use. Do not delete a service, test object, identity, token, or
other evidence-bearing resource unless the operator separately instructs deletion. Save the submission ID,
platform status, cleanup requests, and verified final power state in the finding record, program
checkpoint, and authentication state. Export the original Caido cleanup pairs. Review the complete
worktree, run the relevant workflow and skill checks, commit the full intended state, and push the
current branch to the configured GitHub remote so the completed handoff is durable.
