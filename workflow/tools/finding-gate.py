#!/usr/bin/env python3
"""Check the structured real-world-impact, escalation, and chain-readiness gate."""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import sys


ROOT = pathlib.Path(__file__).resolve().parents[2]
PROGRAMS = ROOT / "hunt" / "programs"

REQUIRED_ESCALATION_DIMENSIONS = {
    "object_provenance",
    "principal",
    "tenant",
    "lifecycle",
    "authority",
    "action",
    "data",
    "scope",
    "distribution",
    "persistence",
}

READY_ENTRY_KINDS = {
    "public_exposure",
    "legitimate_low_privilege_role",
    "platform_distribution",
    "target_product_delivery",
    "target_supported_user_interaction",
    "validated_capture",
}

READY_DELIVERY_CONTROLS = {"none", "platform", "target_product", "victim_org", "attacker"}
DELIVERY_SURFACES = {"none", "platform", "target_product", "victim_org", "external_service"}
RESOURCE_PROVENANCE = {"attacker_created", "victim_owned", "other_tenant", "shared", "system_owned"}
CAPABILITY_PROVENANCE = {
    "none",
    "issued_to_attacker",
    "issued_to_victim",
    "captured",
    "derived",
    "public",
}
TERMINAL_REVIEW_STATES = {"tested", "ruled_out", "confirmed", "blocked", "parked", "not_applicable"}
IMPACT_KINDS = {"confidentiality", "integrity", "availability", "authorization", "trust"}
IMPACT_STATUSES = {"demonstrated", "inferred", "ruled_out", "blocked", "parked"}
IMPACT_USES = {"title", "summary", "severity", "impact", "attack_scenario"}


def read_jsonl(path):
    if not path.is_file():
        return []
    rows = []
    for line_no, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_no}: {exc}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"{path}:{line_no}: expected object")
        rows.append(row)
    return rows


def state_snapshot(program_dir):
    """Return the exact capability/lead state a readiness review must cover."""
    tracked = (
        program_dir / "exploit" / "attempts.jsonl",
        program_dir / "exploit" / "leads.jsonl",
        program_dir / "exploit" / "chains.jsonl",
        program_dir / "exploit" / "primitives.jsonl",
        program_dir / "exploit" / "bridges.jsonl",
    )
    digest = hashlib.sha256()
    for path in tracked:
        relative = path.relative_to(program_dir).as_posix()
        digest.update(relative.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes() if path.is_file() else b"")
        digest.update(b"\0")

    attempts = read_jsonl(program_dir / "exploit" / "attempts.jsonl")
    leads = read_jsonl(program_dir / "exploit" / "leads.jsonl")
    chains = read_jsonl(program_dir / "exploit" / "chains.jsonl")
    confirmed = {
        str(row["id"]): row.get("capability_output")
        for row in attempts if row.get("result") == "confirmed" and row.get("id")
    }
    return {
        "state_digest": digest.hexdigest(),
        "confirmed_attempts": sorted(confirmed),
        "capability_outputs": confirmed,
        "open_leads": sorted(
            str(row["id"]) for row in leads if row.get("status") == "new" and row.get("id")
        ),
        "confirmed_chains": sorted(str(row["id"]) for row in chains if row.get("id")),
    }


def evidence_errors(program_dir, references, label):
    errors = []
    if not isinstance(references, list) or not references:
        return [f"{label} needs at least one program-relative evidence file"]
    base = program_dir.resolve()
    for reference in references:
        if not isinstance(reference, str) or not reference.strip():
            errors.append(f"{label} contains an empty evidence reference")
            continue
        relative = pathlib.Path(reference.split("#", 1)[0])
        if relative.is_absolute() or not relative.parts:
            errors.append(f"{label} must use program-relative evidence files: {reference}")
            continue
        path = (base / relative).resolve()
        if not path.is_relative_to(base) or not path.is_file():
            errors.append(f"{label} evidence file is missing or outside the program: {reference}")
    return errors


def require_text(mapping, fields, prefix, errors):
    for field in fields:
        if not isinstance(mapping.get(field), str) or not mapping[field].strip():
            errors.append(f"{prefix}.{field} needs concrete text")


_policy_spec = importlib.util.spec_from_file_location(
    "program_policy_gate", pathlib.Path(__file__).with_name("program_policy.py"))
policy = importlib.util.module_from_spec(_policy_spec)
_policy_spec.loader.exec_module(policy)


def payout_classes(program_dir):
    """Return the capped payout classes listed in the program's payout-model.md."""
    path = program_dir / "payout-model.md"
    if not path.is_file():
        raise ValueError(
            f"{path} is missing; copy hunt/programs/_template/payout-model.md and fill it from the live rewards page"
        )
    classes, in_block = [], False
    for line_no, line in enumerate(path.read_text().splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_block = stripped == "```jsonl"
            continue
        if not in_block or not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_no}: {exc}") from exc
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or "<" in row["id"]:
            raise ValueError(f"{path}:{line_no}: capped class needs a concrete id")
        classes.append(row["id"])
    return classes


def payout_errors(program_dir, gate):
    """Require a calculator-scored finding, from an allowed attacker position, outside every capped class."""
    errors = []
    try:
        classes = payout_classes(program_dir)
        rules_pos = policy.load(program_dir)
    except ValueError as exc:
        return [str(exc)]
    model = gate.get("payout_model")
    if not isinstance(model, dict):
        return ["payout_model must be an object; triage the finding against payout-model.md"]
    if model.get("scoring_model") != "calculator":
        errors.append("payout_model.scoring_model must be calculator; capped precedent findings are not hunt deliverables")
    if model.get("attacker_position") not in rules_pos["allowed"]:
        errors.append(
            "payout_model.attacker_position must be a position payout-model.md allows: " + ", ".join(rules_pos["allowed"])
        )
    if rules_pos["insider_capped"] and model.get("attacker_holds_victim_org_authority") is not False:
        errors.append(
            "payout_model.attacker_holds_victim_org_authority must be false; this program caps findings where the attacker holds a role, seat, installed app, or API client in the victim organization"
        )
    if not any(isinstance(model.get(k), str) and model[k].strip() for k in ("position_rationale", "outsider_rationale")):
        errors.append("payout_model.position_rationale needs concrete text: why this attacker position is paid at full severity")
    reviewed = {}
    rows = model.get("capped_classes")
    if not isinstance(rows, list):
        errors.append("payout_model.capped_classes must be a list")
        rows = []
    for index, row in enumerate(rows):
        label = f"payout_model.capped_classes[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object")
            continue
        require_text(row, ("id", "rationale"), label, errors)
        if row.get("applies") is not False:
            errors.append(f"{label} ({row.get('id')}) must have applies: false; a finding in a capped class is out of hunt scope")
        reviewed[row.get("id")] = row
    for class_id in classes:
        if class_id not in reviewed:
            errors.append(f"payout_model.capped_classes has not dispositioned capped class: {class_id}")
    return errors


def proof_errors(program_dir, attempt_id, gate):
    """Computed attacker identity and a surviving fresh-context kill review."""
    spec = importlib.util.spec_from_file_location(
        "proof_checks_gate", pathlib.Path(__file__).with_name("proof-checks.py"))
    proofs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proofs)
    attempt = next((r for r in read_jsonl(program_dir / "exploit" / "attempts.jsonl")
                    if r.get("id") == attempt_id), None)
    if attempt is None:
        return []
    errors, kind = proofs.identity_errors(program_dir, attempt)
    claimed = (gate.get("payout_model") or {}).get("attacker_position")
    if kind == "outsider" and attempt.get("acting", {}).get("identity") == "anonymous" and claimed != "unauthenticated":
        errors.append("acting identity is anonymous; payout_model.attacker_position must be unauthenticated")
    errors += proofs.kill_review_errors(program_dir, attempt_id)
    return [f"proof: {e}" for e in errors]


def chain_solver_errors(program_dir, attempt_id):
    """Require outsider reachability to a goal and an exhausted bridge queue."""
    spec = importlib.util.spec_from_file_location(
        "chain_solver_shared", pathlib.Path(__file__).with_name("chain-solver.py")
    )
    solver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(solver)
    try:
        state = solver.load(program_dir)
    except ValueError as exc:
        return [f"chain-solver: {exc}"]
    return [f"chain-solver: {error}" for error in solver.check(state, solver.solve(state), attempt_id)]


def validate_gate(program_dir, attempt_id, gate):
    """Return readiness errors. An empty list means the candidate may be indexed as ready."""
    errors = []
    if not isinstance(gate, dict):
        return ["gate must be a JSON object"]
    if gate.get("schema_version") != 2:
        errors.append("schema_version must be 2")
    if gate.get("attempt_id") != attempt_id:
        errors.append("attempt_id does not match the finding")
    if gate.get("decision") != "ready":
        errors.append("decision must be ready before a finding can use status: ready")

    errors.extend(payout_errors(program_dir, gate))
    errors.extend(chain_solver_errors(program_dir, attempt_id))
    errors.extend(proof_errors(program_dir, attempt_id, gate))

    attempts = read_jsonl(program_dir / "exploit" / "attempts.jsonl")
    attempts_by_id = {str(row.get("id")): row for row in attempts if row.get("id")}
    if attempt_id not in attempts_by_id:
        errors.append(f"attempt is not recorded: {attempt_id}")
    elif attempts_by_id[attempt_id].get("result") != "confirmed":
        errors.append("ready finding must reference a confirmed attempt")

    path = gate.get("attacker_path")
    if not isinstance(path, dict):
        errors.append("attacker_path must be an object")
        path = {}
    require_text(path, (
        "starting_principal", "starting_authority", "target_principal", "target_resource",
        "entry_mechanism", "victim_action", "delivery_surface", "boundary_from", "boundary_to",
        "baseline_authority", "gained_authority", "counterfactual_without_bug",
    ), "attacker_path", errors)

    entry_kind = path.get("entry_kind")
    if entry_kind not in READY_ENTRY_KINDS:
        errors.append(
            "attacker_path.entry_kind must be a demonstrated product path, not an attacker-operated or speculative service"
        )
    delivery_control = path.get("delivery_control")
    if delivery_control not in READY_DELIVERY_CONTROLS:
        errors.append(
            "attacker_path.delivery_control is invalid"
        )
    if path.get("delivery_surface") not in DELIVERY_SURFACES:
        errors.append("attacker_path.delivery_surface is invalid")
    if delivery_control == "attacker" and path.get("delivery_surface") not in {"platform", "target_product"}:
        errors.append(
            "attacker delivery needs an evidenced platform or target-product interaction; an external attacker-operated service is not a ready path"
        )
    if path.get("resource_provenance") not in RESOURCE_PROVENANCE:
        errors.append("attacker_path.resource_provenance is invalid")
    if path.get("capability_provenance") not in CAPABILITY_PROVENANCE:
        errors.append("attacker_path.capability_provenance is invalid")
    if path.get("baseline_authority") == path.get("gained_authority"):
        errors.append("attacker_path must show net-new authority, not a restatement of the starting capability")

    for field in (
        "entry_evidence",
        "delivery_evidence",
        "boundary_evidence",
        "privilege_delta_evidence",
        "principal_separation_evidence",
    ):
        errors.extend(evidence_errors(program_dir, path.get(field), f"attacker_path.{field}"))

    impact_claims = gate.get("impact_claims")
    if not isinstance(impact_claims, list) or not impact_claims:
        errors.append("impact_claims must contain at least one structured claim")
        impact_claims = []
    seen_claim_ids = set()
    demonstrated_uses = set()
    for index, claim in enumerate(impact_claims):
        label = f"impact_claims[{index}]"
        if not isinstance(claim, dict):
            errors.append(f"{label} must be an object")
            continue
        require_text(claim, ("id", "claim", "kind", "status"), label, errors)
        claim_id = claim.get("id")
        if isinstance(claim_id, str):
            if claim_id in seen_claim_ids:
                errors.append(f"{label}.id is duplicated: {claim_id}")
            seen_claim_ids.add(claim_id)
        if claim.get("kind") not in IMPACT_KINDS:
            errors.append(f"{label}.kind is invalid")
        status = claim.get("status")
        if status not in IMPACT_STATUSES:
            errors.append(f"{label}.status is invalid")
        used_for = claim.get("used_for")
        if not isinstance(used_for, list) or any(item not in IMPACT_USES for item in used_for):
            errors.append(f"{label}.used_for must be a list containing only report claim surfaces")
            used_for = []
        if status == "demonstrated":
            demonstrated_uses.update(used_for)
            for field in ("control_evidence", "exploit_evidence", "postcondition_evidence"):
                errors.extend(evidence_errors(program_dir, claim.get(field), f"{label}.{field}"))
        else:
            if used_for:
                errors.append(
                    f"{label} is {status} and cannot drive title, summary, severity, impact, or attack-scenario claims"
                )
            require_text(claim, ("limitation",), label, errors)
            if status in {"blocked", "parked"}:
                require_text(claim, ("reopen_trigger",), label, errors)
            evidence = claim.get("evidence")
            if evidence is not None:
                errors.extend(evidence_errors(program_dir, evidence, f"{label}.evidence"))
    for surface in ("summary", "severity", "impact"):
        if surface not in demonstrated_uses:
            errors.append(f"at least one demonstrated impact claim must support the report {surface}")

    if path.get("resource_provenance") == "attacker_created" and \
            path.get("capability_provenance") == "issued_to_attacker":
        if delivery_control not in {"platform", "target_product", "victim_org"}:
            errors.append(
                "an attacker-created resource with an attacker-issued capability needs an evidenced independent product or platform path to the victim"
            )
        errors.extend(evidence_errors(
            program_dir,
            path.get("cross_principal_consequence_evidence"),
            "attacker_path.cross_principal_consequence_evidence",
        ))

    escalations = gate.get("escalations")
    if not isinstance(escalations, list):
        errors.append("escalations must be a list")
        escalations = []
    seen_dimensions = set()
    for index, row in enumerate(escalations):
        label = f"escalations[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object")
            continue
        require_text(row, ("dimension", "candidate", "rationale"), label, errors)
        dimension = row.get("dimension")
        if isinstance(dimension, str):
            seen_dimensions.add(dimension)
        status = row.get("status")
        if status not in TERMINAL_REVIEW_STATES:
            errors.append(f"{label}.status is invalid")
        if status in {"tested", "ruled_out", "confirmed"}:
            errors.extend(evidence_errors(program_dir, row.get("evidence"), f"{label}.evidence"))
        if status in {"blocked", "parked"} and not str(row.get("reopen_trigger") or "").strip():
            errors.append(f"{label} needs an exact reopen_trigger")
        if status == "confirmed":
            result_id = row.get("resulting_attempt_id")
            if result_id not in attempts_by_id or attempts_by_id[result_id].get("result") != "confirmed":
                errors.append(f"{label}.resulting_attempt_id must name a confirmed attempt")
    missing_dimensions = sorted(REQUIRED_ESCALATION_DIMENSIONS - seen_dimensions)
    if missing_dimensions:
        errors.append("escalations do not cover: " + ", ".join(missing_dimensions))

    chain = gate.get("chain_search")
    if not isinstance(chain, dict):
        errors.append("chain_search must be an object")
        chain = {}
    snapshot = state_snapshot(program_dir)
    fixed = chain.get("fixed_point")
    if not isinstance(fixed, dict):
        errors.append("chain_search.fixed_point must be an object")
        fixed = {}
    if fixed.get("state_digest") != snapshot["state_digest"]:
        errors.append("chain_search is stale; rerun it against the current attempts, leads, chains, and ledger")
    for field in (
        "new_capabilities_last_round",
        "satisfied_reopen_triggers_last_round",
        "unresolved_feasible_high_impact_edges",
    ):
        value = fixed.get(field)
        if value != []:
            errors.append(f"chain_search.fixed_point.{field} must be an empty list before readiness")

    expected_inventory = {
        **{item: "confirmed_attempt" for item in snapshot["confirmed_attempts"]},
        **{item: "open_lead" for item in snapshot["open_leads"]},
        **{item: "confirmed_chain" for item in snapshot["confirmed_chains"]},
    }
    inventory = chain.get("inventory")
    if not isinstance(inventory, list):
        errors.append("chain_search.inventory must be a list")
        inventory = []
    reviewed = {}
    compatible = set()
    for index, row in enumerate(inventory):
        label = f"chain_search.inventory[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object")
            continue
        item_id = row.get("id")
        if not isinstance(item_id, str) or not item_id:
            errors.append(f"{label}.id is required")
            continue
        reviewed[item_id] = row.get("kind")
        require_text(row, ("produces", "candidate_consumes", "reason"), label, errors)
        if row.get("compatibility") not in {"compatible", "incompatible", "self"}:
            errors.append(f"{label}.compatibility is invalid")
        elif row.get("compatibility") == "compatible":
            compatible.add(item_id)
    for item_id, kind in expected_inventory.items():
        if reviewed.get(item_id) != kind:
            errors.append(f"chain_search.inventory has not reviewed current {kind}: {item_id}")

    edges = chain.get("candidate_edges")
    if not isinstance(edges, list):
        errors.append("chain_search.candidate_edges must be a list")
        edges = []
    edge_inputs = set()
    for index, row in enumerate(edges):
        label = f"chain_search.candidate_edges[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object")
            continue
        require_text(row, ("id", "output", "rationale"), label, errors)
        inputs = row.get("inputs")
        if not isinstance(inputs, list) or not inputs or any(not isinstance(item, str) for item in inputs):
            errors.append(f"{label}.inputs must name one or more reviewed IDs")
            inputs = []
        edge_inputs.update(inputs)
        status = row.get("status")
        if status not in TERMINAL_REVIEW_STATES:
            errors.append(f"{label}.status is invalid")
        if status in {"tested", "ruled_out", "confirmed"}:
            errors.extend(evidence_errors(program_dir, row.get("evidence"), f"{label}.evidence"))
        if status in {"blocked", "parked"} and not str(row.get("reopen_trigger") or "").strip():
            errors.append(f"{label} needs an exact reopen_trigger")
    for item_id in sorted(compatible - edge_inputs):
        errors.append(f"compatible chain inventory item has no candidate edge: {item_id}")
    for item_id in sorted(set(expected_inventory) - {attempt_id}):
        if not any(
            isinstance(row, dict)
            and attempt_id in (row.get("inputs") or [])
            and item_id in (row.get("inputs") or [])
            for row in edges
        ):
            errors.append(
                f"chain_search has no explicit handoff review between {attempt_id} and {item_id}"
            )

    rounds = chain.get("rounds")
    if not isinstance(rounds, list) or not rounds:
        errors.append("chain_search.rounds must contain at least one review round")
        rounds = []
    for index, row in enumerate(rounds, 1):
        label = f"chain_search.rounds[{index - 1}]"
        if not isinstance(row, dict):
            errors.append(f"{label} must be an object")
            continue
        if row.get("round") != index:
            errors.append(f"{label}.round must be {index}")
        for field in ("new_hypotheses", "new_capabilities", "satisfied_reopen_triggers"):
            if not isinstance(row.get(field), list):
                errors.append(f"{label}.{field} must be a list")
    if rounds and isinstance(rounds[-1], dict):
        for field in ("new_capabilities", "satisfied_reopen_triggers"):
            if rounds[-1].get(field) != []:
                errors.append(f"the last chain-search round has {field}; another round is required")

    return errors


def load_gate(path):
    try:
        value = json.loads(path.read_text())
    except FileNotFoundError as exc:
        raise ValueError(f"readiness gate is missing: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected object")
    return value


def program_path(name):
    path = PROGRAMS / name
    if not path.is_dir() or name == "_template":
        raise ValueError(f"invalid program: {name}")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    state = sub.add_parser("state", help="print the current chain-search state and digest")
    state.add_argument("--program", required=True)
    check = sub.add_parser("check", help="validate one readiness gate")
    check.add_argument("--program", required=True)
    check.add_argument("--attempt", required=True)
    check.add_argument("--file")
    args = parser.parse_args()
    try:
        directory = program_path(args.program)
        if args.action == "state":
            print(json.dumps(state_snapshot(directory), indent=2, sort_keys=True))
            return 0
        gate_path = pathlib.Path(args.file) if args.file else directory / "validation" / f"{args.attempt}.gate.json"
        if not gate_path.is_absolute():
            gate_path = ROOT / gate_path
        errors = validate_gate(directory, args.attempt, load_gate(gate_path))
        if errors:
            for error in errors:
                print(f"finding-gate: {error}", file=sys.stderr)
            return 1
        print(f"READY: {args.program} {args.attempt}")
        return 0
    except ValueError as exc:
        print(f"finding-gate: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
