# Finding readiness gate

A confirmed request or command is a primitive, not automatically a reportable finding. Before a
finding record can use `status: ready`, create
`hunt/programs/<program>/validation/<attempt-id>.gate.json` and run:

```bash
python3 workflow/tools/finding-gate.py state --program <program>
python3 workflow/tools/finding-gate.py check --program <program> --attempt <attempt-id>
python3 workflow/tools/reindex.py build
```

`reindex.py build` rejects a ready finding whose gate is missing, stale, or incomplete. A new
confirmed attempt, open lead, confirmed chain, primitive, or bridge change invalidates the saved state
digest and forces another chain-search pass.

## Payout model

Before any other section, the gate's `payout_model` object proves the finding is calculator-scored,
not a capped precedent. It records `scoring_model: "calculator"`, an outsider
`attacker_position` (`unauthenticated`, `buyer_or_customer`, `end_user`, `unrelated_tenant`, or
`unaffiliated_partner_or_developer`), `attacker_holds_victim_org_authority: false`, an
`outsider_rationale`, and a `capped_classes` row with `applies: false` and a rationale for every
class listed in the program's `payout-model.md`. An attacker who holds a role, staff seat,
collaborator access, installed app, API client, or issued credential in the victim organization
fails this gate however high the technical score. A program without `payout-model.md` cannot
produce a ready finding.

## Real attack path

The gate's `attacker_path` must prove all of these with program-relative evidence files:

- the attacker's real starting principal and legitimately available authority;
- the target principal and resource, including who created or owns the resource;
- how any token, key, object reference, request body, or other capability reaches the attacker;
- how the target product, platform, or victim organization puts a real victim on the vulnerable
  path when victim interaction is required;
- the exact authorization or trust boundary crossed; and
- the net-new authority gained compared with the same attacker's baseline and the counterfactual
  result without the bug.

An attacker-created object and a capability intentionally issued to that same attacker are not a
cross-principal finding merely because a second browser touches the object. Directly asking a
victim to use an attacker-operated service is not a product reachability path. Such a primitive
stays parked until an independently evidenced platform, target-product, victim-organization, or
validated capture path exists. Documentation disagreement alone does not replace the privilege
delta or consequence.

Allowed `entry_kind` values for a ready result are `public_exposure`,
`legitimate_low_privilege_role`, `platform_distribution`, `target_product_delivery`, and
`target_supported_user_interaction`, and `validated_capture`. Allowed `delivery_control` values are
`none`, `platform`, `target_product`, `victim_org`, and `attacker`. Attacker delivery is acceptable
only when evidence shows a concrete interaction on the platform or target product, such as a
target-supported share or vulnerable route; asking a victim to trust an unrelated attacker-operated
service is not sufficient. `delivery_surface` records `none`, `platform`, `target_product`,
`victim_org`, or `external_service`. Save current first-party documentation or product-flow proof
under program raw evidence; a live URL or model inference is not a gate artifact.

## Escalation matrix

Disposition every relevant safe escalation before readiness. The gate requires rows for these
dimensions: `object_provenance`, `principal`, `tenant`, `lifecycle`, `authority`, `action`, `data`,
`scope`, `distribution`, and `persistence`. Add product-specific rows whenever the primitive
suggests them, such as payment, order, account recovery, app installation, credential issuance,
or cross-service propagation.

Each row names the stronger candidate, rationale, and one of `tested`, `ruled_out`, `confirmed`,
`blocked`, `parked`, or `not_applicable`. Executed states cite saved evidence. A blocked or parked
row names the exact missing condition and reopen trigger. A confirmed escalation gets its own
hypothesis and attempt; do not silently broaden the original attempt.

This is bounded exhaustion of plausible safe paths from the observed product model, not an excuse
to invent infinite scenarios or run destructive tests. Unsafe escalation remains parked with the
minimum provider-side validation needed.

## Iterative chain search

Treat each confirmed primitive as typed output: a role, token, object reference, read capability,
write capability, code execution context, trust signal, or product placement. Treat each confirmed
primitive, open lead, parked ledger row, and confirmed chain as a potential consumer. Record the
handoff explicitly: what one step produces, what the next step needs, whether the same attacker can
hold both in the same deployment, and the resulting consequence.

Run the search to a fixed point:

1. Inventory every current confirmed attempt, open lead, and confirmed chain reported by the
   `state` command. For each item state what it produces and what the candidate would consume.
   Review an explicit edge between the candidate and every other inventory item, even when the
   result is an evidenced or reasoned incompatibility.
2. Promote each feasible safe high-impact edge into its own hypothesis and execute a separate
   probe and control. Record blocked or unsafe edges with exact reopen triggers.
3. Add newly confirmed capabilities and reopen every ledger row whose trigger they satisfy.
4. Repeat. The last round must add no capability, satisfy no reopen trigger, and leave no feasible
   high-impact edge unresolved.

The fixed point does not mean the wider hunt is complete. It means this candidate was not handed
off while an identified escalation or chain was still safely testable.

## Demonstrated impact claims

The gate uses `schema_version: 2` and contains `impact_claims`. Every consequence that may drive
the title, summary, severity, Impact field, or Attack scenario is a separate claim. A demonstrated
claim names control, exploit, and postcondition evidence. An inferred, ruled-out, blocked, or
parked claim has an empty `used_for` list and states its limitation; blocked and parked claims also
state an exact reopen trigger. Reaching business logic is not a demonstrated state change.

At least one demonstrated claim must support the summary, severity, and impact. This requirement
prevents a reachable mutation, empty response, or speculative permission from being promoted into
an integrity or confidentiality claim during report writing.

## Deterministic proof

`finding-gate.py check` also runs `proof-checks.py`: the acting identity is computed from
`identities.json` and the principal file and must hold no role in the victim scope; every goal
grant on the chain path needs a two-file canary proof; and
`validation/<attempt-id>.kill-review.json` must record three reviewers in separate fresh threads,
each with eight answers that are all `pass` and verdict `survives`.

## Gate shape

The JSON object uses `schema_version: 2`, the exact `attempt_id`, `decision: ready`, a
`payout_model` object, an `attacker_path` object, an `impact_claims` list, an `escalations` list, and a `chain_search` object. `chain_search` contains
`inventory`, `candidate_edges`, ordered `rounds`, and `fixed_point`. Use the gate tool's errors as
the schema contract; do not bypass them by marking a candidate ready in prose.
