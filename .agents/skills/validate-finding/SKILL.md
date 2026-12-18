---
name: validate-finding
description: Verify a bug bounty claim against original evidence and clean controls, produce a reviewer-facing proof package, then estimate real-world severity from attacker prerequisites, affected users, and business impact. Use after a promising attempt and before reporting.
---

# Validate a finding

Validate the behavior **and** the risk. A vulnerability class or VRT default is a starting label,
not a severity decision. Keep the result in `hunt/programs/<program>/validation/<attempt-id>.md`;
this is an internal assessment, not a submission. Read `hunt/finding-evidence-package.md` and
`hunt/finding-readiness-gate.md`. A confirmed result is a primitive, not a reportable finding,
until its reviewer-facing evidence package exists and its structured readiness gate passes. The operator
files reports.

## Payout triage

Before spending validation effort, read the program's `payout-model.md` and answer each capped
class's test. If any capped class applies, or the attacker's position is not one the program's
attacker-positions block allows (for a program that caps insiders, any role, seat, collaborator
access, installed app, API client, or issued credential in the victim organization), stop: record
the primitive as a `capped_precedent` lead with the chain from an allowed position that would
reopen it. It is not the hunt deliverable. Otherwise carry the attacker position, why the program
pays it, and the per-class rationale into the gate's `payout_model` section.

## Deterministic proof

Before judging the finding yourself, make the code checks pass: the confirmed attempt names
`acting` (identity plus a raw principal file) and `victim`, and `proof-checks.py` computes no role
overlap; every goal it grants has a `goal_proof` canary planted on one side and observed on the
other. Then run the `kill-review` skill, which starts three independent fresh subagents, and fix or park
anything any of them refutes.

## Verify the claim

Read the hypothesis, attempt, original raw evidence, program policy, `business-context.md`, and
the exact test account and object ownership. Treat the business map as a prior hypothesis, not
proof of impact. Check each material claim against an executed request or command whose
output was read. For target HTTP/S behavior, verify the original request and response in Caido
history, then run the minimum safe probe and a separate clean control through Caido if the
existing pair does not distinguish the claim. Preserve their unmodified bytes, history IDs,
roles, account state, and timing. A response body alone, a scanner hit, source code, or a model's
interpretation cannot stand in for the target's behavior. For a non-HTTP component, save its
exact artifact version, command, and runtime output; use Caido for any target HTTP portion.

Separate **observed** from **inferred** impact. Verify the security boundary, the attacker role,
and the result on test-owned identities or objects. Stop each test at sufficient safe proof; do
not pursue destructive effects, persistence, mass data, or an unapproved state change to raise
the rating. A failed proxy,
preflight, account, or control is `blocked` or `inconclusive`, never confirmation or a negative.

Record every material consequence in the structured gate's `impact_claims`. A claim is
`demonstrated` only when separate control, exploit, and postcondition evidence prove the effect.
Reaching a resolver, business-rule guard, permission check, mutation handler, or empty response
shape proves reachability, not a successful integrity or confidentiality consequence. An
`inferred`, `blocked`, or `parked` claim cannot drive the title, summary, severity, impact field,
or attack scenario. Use `schema_version: 2` and run the gate before reporting.

## Prove the real attack path and privilege delta

Model principals and authority, not browsers or HTTP clients. Record who creates and owns every
material object, who receives each token, key, URL, request body, or other capability, and whether
the product intends that principal to retain it. A second browser, session, or device is not a
separate security principal without evidence. When the attacker creates the object and the product
issues the capability to that attacker, possession of the capability is the baseline; prove an
independent transfer, revocation, victim boundary, or cross-principal consequence before treating
continued use as unauthorized.

Write the attack as a complete, evidenced path: legitimate attacker starting position -> product
or capture mechanism -> target principal/resource -> crossed boundary -> net-new authority ->
business consequence. If a victim must act, prove how the platform, target product, or victim
organization puts a real victim on that path. “The attacker hosts a service and gives the victim a
link” is speculative unless an independent product-supported distribution or trust path is saved
as evidence. A documentation mismatch is useful evidence of intended behavior, but it does not
replace the privilege delta or consequence.

State the counterfactual: what the same attacker can already read, choose, or cause without the
candidate bug. If the reported result gives no additional authority over that baseline, park or
rule out the claim even when the request violates documentation. Save every source used for the
entry, delivery, principal separation, boundary, and privilege delta as a program-relative file.

## Build the reviewer-facing evidence package

Create `hunt/programs/<program>/findings/evidence/<attempt-id>/` as part of validation, not as a
later reporting chore. Preserve the raw originals in the phase `raw/` directory, then prepare the
smallest visual and transcript set that proves the material identity or permission, clean control,
exploit, and consequence. Write `index.md` with the exact lineage and submission classification
required by `hunt/finding-evidence-package.md`.

Capture screenshots from the executed session or original Caido rows whenever the program accepts
screenshots. For native or CLI protocols, retain the execution transcript and the terminal state;
do not type expected output into a new window and call it evidence. Use a recording only when
motion, timing, or a state transition is material and stills plus logs cannot carry the proof.
Program attachment rules control what the operator submits, not whether validation preserves the package.

Review the finished artifacts at readable size. Check that actor, command or request, result,
markers, and relevant row IDs are legible and that no crop or redaction changes the claim. A list
of planned screenshots, a marker in the report, or raw paths without reviewed artifacts does not
satisfy this gate.

## Exhaust direct escalation

Do this **before** calling the finding validated or ready. Build the escalation matrix required by
`hunt/finding-readiness-gate.md`: object provenance, other principals, other tenants, lifecycle,
authority, action, data, scope, distribution, and persistence, plus product-specific money,
payment, order, recovery, app, credential, or cross-service dimensions suggested by the observed
workflow. For each dimension name the strongest plausible safe consequence, then test it, rule it
out, or park it with the exact missing condition and reopen trigger. Do not use a clean control on
the same attacker-owned object as proof of a cross-principal boundary.

A confirmed escalation gets its own evidence-backed hypothesis, probe, clean control, and attempt.
Unsafe or destructive escalation stays parked with the minimum provider-side validation needed.
The goal is bounded exhaustion of plausible paths supported by the product model, not infinite
brainstorming or dangerous traffic.

Do not park a safe escalation merely because it needs a free test store, tenant, account, app,
installation, permission grant, invitation, or other test-owned fixture covered by the operator's standing
authorization. Create the fixture, record provenance, and run the bounded test. Do not ask the operator to
confirm the browser's normal create/install/grant screen, and do not mark the hunt goal blocked for
that screen. Credit-card, inaccessible SMS, destructive, third-party, or policy-forbidden
requirements remain path-local blockers.

## Search chains to a fixed point

Start with the deterministic solver: confirm the candidate's typed row in
`exploit/primitives.jsonl`, run `python3 workflow/tools/chain-solver.py run --program <program>
--seed`, and work every pending bridge as its own hypothesis before the manual review below.
`chain-solver.py check --program <program> --attempt <attempt-id>` must pass; `finding-gate.py`
runs it too.

Read every confirmed attempt, open lead, confirmed chain, primitive in `exploit/primitives.jsonl`, and bridge in
`exploit/bridges.jsonl`.
Represent the current primitive's output precisely: role, token, object reference, read/write
authority, code-execution context, trust signal, or product placement. For every other inventory
item, record whether that output satisfies an input or reopen trigger and whether the same attacker
can hold both in the same realistic deployment. An incompatible pair still gets an explicit
handoff review; do not stop at bug-class labels.

New confirmed attempts must preserve that typed output in their `capability_output` record. Use
the gate's inventory fields to state what each item produces and what the candidate would consume;
do not replace an output/input match with “these bugs might chain.”

Promote every feasible safe high-impact edge into its own hypothesis and execute it. Record a
verified combination in `exploit/chains.jsonl`; park a blocked, unsafe, or not-yet-reachable edge
with its exact trigger. Then add every newly confirmed capability, reopen newly satisfied ledger
rows, rebuild the inventory, and repeat. The last round must add no capability, satisfy no reopen
trigger, and leave no feasible high-impact edge unresolved. A new attempt, lead, chain, or ledger
change makes the gate stale and requires another round.

Use `python3 workflow/tools/finding-gate.py state --program <program>` to obtain the current
inventory and digest. Write `validation/<attempt-id>.gate.json`, run `finding-gate.py check`, and
only then permit a finding record to use `status: ready`. The submitted report leads with the
proven primitive or chain; parked possibilities remain internal.

## Judge real-world risk

Answer these questions with evidence and explicit unknowns:

1. **Who is affected?** Which users, tenants, products, regions, configurations, and deployed
   versions have the vulnerable path? Distinguish a tested deployment from an inferred wider
   population. Do not claim all customers from one account or one region.
2. **Who can exploit it?** Name the actual attacker position, required role or credentials,
   access to a shared object, victim action, timing, setup, and any other gate. State whether
   those conditions are ordinary, uncommon, or attacker-controlled, and why.
3. **What can the attacker actually cause?** Name the demonstrated confidentiality, integrity,
   availability, or trust-boundary consequence. Keep a plausible higher-impact chain separate
   until its necessary links are verified.
4. **Why does that matter to this business?** Research the company's product, customers, and
   security promises using current first-party program, product, and documentation sources when
   available. Cite dated sources in the internal assessment. Explain how the affected feature
   relates to the company's core service and what a realistic incident would change for it.
5. **How reachable is the scenario tomorrow?** Weigh the exposed population and prerequisites
   together with the consequence. Explain the limiting factor; do not invent a numeric exploit
   probability or assume a large company makes every defect high priority.

If any answer depends on a victim voluntarily trusting an attacker-operated service, an
unsupported marketplace or discovery channel, a guessed capability, or another unproven
acquisition step, the candidate is not ready. Park it with the concrete chain or product-flow
evidence that would reopen it.

Compare these answers with the hunt's initial business map. Correct the map when testing or
research changes the expected attacker path, affected population, or consequence. The initial
ranking does not pre-decide the final severity.

Use the program's severity rules and `hunt/vulnerability-rating-taxonomy.json` to name the VRT
category, then make a separate, justified P1/P2/P3 estimate. CVSS can describe technical
properties but cannot substitute for the business-risk assessment. An RCE can land below P2
when its path requires a narrow deployment and uncommon attacker position; a flaw in a core
security control can rank higher even when an attacker needs a prior credential. Neither example
sets a universal rating. Never promote a finding to P2 merely to meet the hunt target. Preserve
real P3 findings for the operator's decision and continue the P1/P2 hunt.

## Record the decision

The validation note must identify the exact attempt and raw probe/control paths and Caido IDs;
state the verified boundary and result; answer the five risk questions; distinguish executed
evidence, sourced business context, and inference; give the VRT path and severity estimate with
the strongest reason for and against it; include the escalation matrix, iterative chain audit,
real attacker path, capability/object provenance, counterfactual, and privilege delta; and end with
`confirmed`, `ruled_out`, `inconclusive`, or `blocked`. Name any remaining safe test that could
materially change the decision. If none is needed, say so. For `confirmed`, also name the reviewed
evidence-package path and summarize which artifact proves each decisive fact. Hand a confirmed,
risk-calibrated claim and its completed proof package to `report-finding` only after the readiness
gate passes. Otherwise park the primitive or keep the blocker or uncertainty in the checkpoint.
