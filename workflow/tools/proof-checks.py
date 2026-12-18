#!/usr/bin/env python3
"""Deterministic proof checks shared by exploit-ingest, chain-solver, and finding-gate.

The model supplies evidence; these functions decide. Nothing here trusts a model-written label.

- Acting identity: who actually sent the decisive request is computed from
  hunt/programs/<p>/identities.json and a saved response that names the principal. An identity
  with any membership in the victim organization or store is an insider. Whether an insider is
  capped is the program's decision (payout-model.md, see program_policy.py).
- Goal proof (canary): a primitive that grants a chain-model goal must show a unique marker
  planted by the victim side and observed on the attacker side (read) or planted by the attacker
  and observed on the victim side (write).
- Kill review: at least KILL_REVIEWERS independent fresh-context reviewers must each try to refute
  the finding and fail.
"""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
KILL_REVIEWERS = 3
KILL_QUESTIONS = (
    "insider_or_role",
    "attacker_owned_object",
    "second_browser_not_second_principal",
    "test_mode_or_fixture_artifact",
    "demonstrated_vs_claimed_impact",
    "capped_class",
    "duplicate_or_known_issue",
    "reproducible_from_poc",
)
CANARY = re.compile(r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_.:-]{16,}$")


def load_identities(program_dir):
    path = pathlib.Path(program_dir) / "identities.json"
    if not path.is_file():
        raise ValueError(f"{path} is missing; record every test identity and its memberships")
    data = json.loads(path.read_text())
    identities = {row["id"]: row for row in data.get("identities", [])}
    identities.setdefault("anonymous", {"id": "anonymous", "principals": [], "memberships": []})
    return identities, {str(k): str(v) for k, v in data.get("stores", {}).items()}


def raw_file(program_dir, reference):
    base = pathlib.Path(program_dir).resolve()
    path = (base / str(reference)).resolve()
    if not path.is_relative_to((base / "exploit" / "raw").resolve()) or not path.is_file():
        raise ValueError(f"evidence file is missing or outside exploit/raw/: {reference}")
    return path


def member_scopes(identity, stores):
    """Every organization and store the identity holds any role in."""
    orgs, shops = set(), set()
    for m in identity.get("memberships", []):
        if m.get("org"):
            orgs.add(str(m["org"]))
        if m.get("store"):
            shops.add(str(m["store"]))
            if stores.get(str(m["store"])):
                orgs.add(stores[str(m["store"])])
    return orgs, shops


def victim_scopes(victim, identities, stores):
    orgs, shops = set(), set()
    if victim.get("identity"):
        if victim["identity"] not in identities:
            raise ValueError(f"victim.identity {victim['identity']} is not in identities.json")
        o, s = member_scopes(identities[victim["identity"]], stores)
        orgs |= o
        shops |= s
    if victim.get("org"):
        orgs.add(str(victim["org"]))
    if victim.get("store"):
        shops.add(str(victim["store"]))
        if stores.get(str(victim["store"])):
            orgs.add(stores[str(victim["store"])])
    return orgs, shops


def identity_errors(program_dir, attempt):
    """Return (errors, computed_position_kind) where kind is 'outsider' or 'insider'."""
    errors = []
    acting, victim = attempt.get("acting"), attempt.get("victim")
    if not isinstance(acting, dict) or not acting.get("identity"):
        return ["confirmed attempt needs acting.identity (identities.json id or anonymous)"], None
    if not isinstance(victim, dict) or not any(victim.get(k) for k in ("identity", "org", "store")):
        return ["confirmed attempt needs victim with identity, org, or store"], None
    try:
        identities, stores = load_identities(program_dir)
    except (ValueError, json.JSONDecodeError) as exc:
        return [str(exc)], None
    who = identities.get(acting["identity"])
    if who is None:
        return [f"acting.identity {acting['identity']} is not in identities.json"], None
    if acting["identity"] == victim.get("identity"):
        errors.append("acting identity is the victim identity; a self-test is not a boundary crossing")
    if who.get("principals"):
        try:
            text = raw_file(program_dir, acting.get("principal_evidence", "")).read_text(errors="replace")
        except ValueError as exc:
            errors.append(f"acting.principal_evidence: {exc}")
        else:
            if not any(str(p) in text for p in who["principals"]):
                errors.append(
                    "acting.principal_evidence does not name any principal of "
                    f"{acting['identity']} (e.g. x-stats-userid); the request may have run as another identity"
                )
    try:
        v_orgs, v_shops = victim_scopes(victim, identities, stores)
    except ValueError as exc:
        return errors + [str(exc)], None
    a_orgs, a_shops = member_scopes(who, stores)
    overlap = sorted((a_orgs & v_orgs) | (a_shops & v_shops))
    if overlap:
        errors.append(
            f"acting identity {acting['identity']} holds a role in the victim scope {overlap}: "
            "insider, capped if payout-model.md caps insider positions"
        )
        return errors, "insider"
    return errors, "outsider"


def goal_proof_errors(program_dir, attempt, goal_tokens):
    """Every goal token the attempt grants needs a canary proof."""
    grants = [t for t in (attempt.get("chain") or {}).get("grants", []) if t in goal_tokens]
    if not grants:
        return []
    proofs = {p.get("goal"): p for p in attempt.get("goal_proof") or [] if isinstance(p, dict)}
    errors = []
    try:
        identities, stores = load_identities(program_dir)
    except (ValueError, json.JSONDecodeError) as exc:
        return [str(exc)]
    for goal in grants:
        proof = proofs.get(goal)
        label = f"goal_proof[{goal}]"
        if not proof:
            errors.append(f"{label} missing: a goal grant needs a canary planted on one side and observed on the other")
            continue
        canary = str(proof.get("canary", ""))
        if not CANARY.match(canary):
            errors.append(f"{label}.canary must be a unique marker of 16+ chars with letters and digits")
            continue
        kind = proof.get("kind")
        if kind not in ("read", "write"):
            errors.append(f"{label}.kind must be read or write")
            continue
        files = {}
        for key in ("planted_evidence", "observed_evidence"):
            try:
                files[key] = raw_file(program_dir, proof.get(key, ""))
            except ValueError as exc:
                errors.append(f"{label}.{key}: {exc}")
        if len(files) == 2:
            if files["planted_evidence"] == files["observed_evidence"]:
                errors.append(f"{label}: planted and observed evidence must be different files")
            for key, path in files.items():
                if canary not in path.read_text(errors="replace"):
                    errors.append(f"{label}.{key} does not contain the canary")
        planter = proof.get("planted_by")
        if planter not in identities:
            errors.append(f"{label}.planted_by must be an identities.json id")
            continue
        try:
            v_orgs, v_shops = victim_scopes(attempt.get("victim") or {}, identities, stores)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        p_orgs, p_shops = member_scopes(identities[planter], stores)
        victim_side = planter == (attempt.get("victim") or {}).get("identity") or bool(
            (p_orgs & v_orgs) | (p_shops & v_shops))
        acting = (attempt.get("acting") or {}).get("identity")
        if kind == "read" and not victim_side:
            errors.append(f"{label}: a read canary must be planted by the victim side, not {planter}")
        if kind == "write" and planter != acting:
            errors.append(f"{label}: a write canary must be planted (sent) by the acting identity {acting}")
    return errors


def _reviewer_errors(name, index, reviewer, main_thread):
    label = f"{name}: reviewers[{index}]"
    errors = []
    thread = reviewer.get("thread_id")
    if not thread or thread == main_thread:
        errors.append(f"{label}: thread_id must name a separate fresh-context thread")
    answers = reviewer.get("questions") or {}
    for q in KILL_QUESTIONS:
        a = answers.get(q)
        if not isinstance(a, dict) or a.get("verdict") not in ("pass", "fail") or not str(a.get("reason", "")).strip():
            errors.append(f"{label}: question {q} needs verdict pass/fail and a reason")
        elif a["verdict"] == "fail":
            errors.append(f"{label} refuted the finding on {q}: {a['reason']}")
    if reviewer.get("verdict") != "survives":
        errors.append(f"{label}: verdict is {reviewer.get('verdict')!r}, not survives")
    return errors


def kill_review_errors(program_dir, attempt_id):
    path = pathlib.Path(program_dir) / "validation" / f"{attempt_id}.kill-review.json"
    if not path.is_file():
        return [f"{path.name} is missing: {KILL_REVIEWERS} fresh-context reviewers must try to refute the finding (kill-review skill)"]
    try:
        review = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        return [f"{path.name}: {exc}"]
    errors = []
    if review.get("attempt_id") != attempt_id:
        errors.append(f"{path.name}: attempt_id mismatch")
    inputs = review.get("inputs") or []
    if not inputs:
        errors.append(f"{path.name}: inputs must list the evidence files the reviewers read")
    for ref in inputs:
        if not (pathlib.Path(program_dir) / ref).is_file():
            errors.append(f"{path.name}: input file missing: {ref}")
    reviewers = review.get("reviewers")
    if not isinstance(reviewers, list) or len(reviewers) < KILL_REVIEWERS:
        count = len(reviewers) if isinstance(reviewers, list) else 0
        errors.append(f"{path.name}: needs {KILL_REVIEWERS} independent reviewers, found {count}")
        reviewers = reviewers if isinstance(reviewers, list) else []
    threads = [r.get("thread_id") for r in reviewers if isinstance(r, dict) and r.get("thread_id")]
    if len(threads) != len(set(threads)):
        errors.append(f"{path.name}: each reviewer must run in its own thread")
    for i, reviewer in enumerate(reviewers):
        if not isinstance(reviewer, dict):
            errors.append(f"{path.name}: reviewers[{i}] must be an object")
            continue
        errors += _reviewer_errors(path.name, i, reviewer, review.get("main_thread_id"))
    if review.get("verdict") != "survives":
        errors.append(f"{path.name}: verdict is {review.get('verdict')!r}, not survives")
    return errors
