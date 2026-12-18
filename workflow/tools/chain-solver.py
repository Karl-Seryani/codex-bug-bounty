#!/usr/bin/env python3
"""Deterministic chain solver: typed primitives, outsider reachability, goals, and bridge obligations.

Files (per program):
  chain-model.json            outsider_starts, goals, program bridges
  exploit/primitives.jsonl    one typed row per confirmed attempt: requires, grants, score, capped_class
  exploit/bridges.jsonl       bridge obligations seeded by this tool; agents record their outcome
Shared:
  hunt/chain-bridges.json     generic bridge library and token classes
"""

import argparse
import datetime
import importlib.util
import fnmatch
import hashlib
import json
import pathlib
import re
import sys


ROOT = pathlib.Path(__file__).resolve().parents[2]
PROGRAMS = ROOT / "hunt" / "programs"
LIBRARY = ROOT / "hunt" / "chain-bridges.json"
TOKEN_RE = re.compile(r"^([a-z_]+):[^\s:][^\s]*$")
BRIDGE_STATUSES = {"pending", "obsolete", "tested", "ruled_out", "confirmed", "blocked", "parked"}
DONE_WITH_ATTEMPT = {"tested", "ruled_out", "confirmed"}
DECISIVE = {"confirmed", "ruled_out"}

_spec = importlib.util.spec_from_file_location("proof_checks_solver", pathlib.Path(__file__).with_name("proof-checks.py"))
proofs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(proofs)


def read_jsonl(path):
    rows = []
    if not path.is_file():
        return rows
    for line_no, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: {exc}") from exc
    return rows


def write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))


def program_path(name):
    path = PROGRAMS / name
    if not path.is_dir() or name == "_template":
        raise ValueError(f"invalid program: {name}")
    return path


def load(program_dir):
    model_path = program_dir / "chain-model.json"
    if not model_path.is_file():
        raise ValueError(f"{model_path} is missing; copy hunt/programs/_template/chain-model.json")
    model = json.loads(model_path.read_text())
    library = json.loads(LIBRARY.read_text())
    classes = set(library["token_classes"])
    errors = []

    def check_token(token, label):
        match = TOKEN_RE.match(token) if isinstance(token, str) else None
        if not match or match.group(1) not in classes or "<" in token:
            errors.append(f"{label}: invalid token {token!r}; use <class>:<subject>@<scope> with class in {sorted(classes)}")

    for token in model.get("outsider_starts", []):
        check_token(token, "chain-model.outsider_starts")
        if not token.startswith("position:"):
            errors.append(f"chain-model.outsider_starts must be position:* tokens: {token}")
    for goal in model.get("goals", []):
        check_token(goal.get("token"), "chain-model.goals")
        assets = goal.get("assets")
        if not isinstance(assets, list) or not assets or not all(
                isinstance(a, dict) and a.get("asset") and a.get("surface") for a in assets):
            errors.append(f"chain-model.goals {goal.get('token')}: assets must list {{asset, surface}} rows (indexed in recon/assets.jsonl)")

    attempts = read_jsonl(program_dir / "exploit" / "attempts.jsonl")
    confirmed = {str(r["id"]) for r in attempts if r.get("result") == "confirmed" and r.get("id")}
    all_attempts = {str(r["id"]) for r in attempts if r.get("id")}
    primitives = {}
    for index, row in enumerate(read_jsonl(program_dir / "exploit" / "primitives.jsonl")):
        label = f"primitives[{index}]"
        attempt_id = row.get("attempt_id")
        if attempt_id not in confirmed:
            errors.append(f"{label}: attempt_id must name a confirmed attempt: {attempt_id}")
            continue
        if attempt_id in primitives:
            errors.append(f"{label}: duplicate attempt_id {attempt_id}")
        for field in ("requires", "grants"):
            values = row.get(field)
            if not isinstance(values, list) or not values:
                errors.append(f"{label}.{field} must be a non-empty token list")
                continue
            for token in values:
                check_token(token, f"{label}.{field}")
        score = row.get("calculator_score")
        if score is not None and not isinstance(score, (int, float)):
            errors.append(f"{label}.calculator_score must be a number or null")
        if row.get("state", "live") not in {"live", "fixed"}:
            errors.append(f"{label}.state must be live or fixed")
        primitives[attempt_id] = row
    typed = set(primitives)
    fixed = {k for k, v in primitives.items() if v.get("state") == "fixed"}
    primitives = {k: v for k, v in primitives.items() if k not in fixed}
    untyped = sorted(confirmed - typed)

    bridges = read_jsonl(program_dir / "exploit" / "bridges.jsonl")
    patterns = library["bridges"] + model.get("bridges", [])
    procs = {path.stem for path in (ROOT / "hunt" / "procedures").glob("x-*.md")} | {"chain", "recon"}
    for pattern in patterns:
        if pattern.get("procedure_hint") and pattern["procedure_hint"] not in procs:
            errors.append(f"bridge pattern {pattern.get('id')}: procedure_hint {pattern['procedure_hint']!r} is not a hunt/procedures x-* name")
    digest = hashlib.sha256()
    for path in (
        program_dir / "chain-model.json",
        program_dir / "exploit" / "attempts.jsonl",
        program_dir / "exploit" / "primitives.jsonl",
        program_dir / "exploit" / "bridges.jsonl",
        LIBRARY,
    ):
        digest.update(path.read_bytes() if path.is_file() else b"")
    return {
        "model": model, "patterns": patterns, "primitives": primitives, "untyped": untyped,
        "bridges": bridges, "errors": errors, "all_attempts": all_attempts,
        "attempt_rows": {str(r["id"]): r for r in attempts if r.get("id")},
        "digest": digest.hexdigest(), "program_dir": program_dir, "fixed": fixed,
    }


def solve(state):
    """Forward closure from outsider starts over typed primitives."""
    model, primitives = state["model"], state["primitives"]
    reached = {token: None for token in model.get("outsider_starts", [])}
    fired = []
    changed = True
    while changed:
        changed = False
        for attempt_id in sorted(primitives):
            row = primitives[attempt_id]
            if attempt_id in fired:
                continue
            if all(token in reached for token in row["requires"]):
                fired.append(attempt_id)
                for token in row["grants"]:
                    if token not in reached:
                        reached[token] = attempt_id
                        changed = True

    def path_for(token, seen=None):
        seen = seen or set()
        provider = reached.get(token)
        if provider is None or provider in seen:
            return []
        seen.add(provider)
        path = []
        for need in primitives[provider]["requires"]:
            for step in path_for(need, seen):
                if step not in path:
                    path.append(step)
        return path + [provider]

    goals = []
    for goal in model.get("goals", []):
        token = goal["token"]
        if token in reached:
            goals.append({**goal, "path": path_for(token)})
    goal_gaps = [
        goal["token"] for goal in model.get("goals", [])
        if token_unreached(goal["token"], reached)
        and not any(goal["token"] in row["grants"] for row in primitives.values())
    ]
    goal_tokens = {goal["token"] for goal in model.get("goals", [])}
    relevant, changed = set(), True
    while changed:
        changed = False
        wanted = goal_tokens | {t for a in relevant for t in primitives[a]["requires"]}
        for attempt_id, row in primitives.items():
            if attempt_id not in relevant and any(t in wanted for t in row["grants"]):
                relevant.add(attempt_id)
                changed = True
    needs = {}
    for attempt_id in sorted(relevant):
        if attempt_id in fired:
            continue
        for token in primitives[attempt_id]["requires"]:
            if token not in reached:
                needs.setdefault(token, []).append(attempt_id)
    return {
        "reached": reached, "fired": fired, "goals": goals, "goal_gaps": goal_gaps,
        "needs": [{"need": k, "primitives": v} for k, v in sorted(needs.items())],
        "irrelevant": sorted(set(primitives) - relevant),
    }


def token_unreached(token, reached):
    return token not in reached


def bridge_id(need, pattern_id):
    raw = f"{need}\0{pattern_id}".encode()
    return "b-" + hashlib.sha256(raw).hexdigest()[:12]


def expected_bridges(state, result):
    rows = []
    for item in result["needs"]:
        for pattern in state["patterns"]:
            if fnmatch.fnmatchcase(item["need"], pattern["need"]):
                rows.append({
                    "id": bridge_id(item["need"], pattern["id"]),
                    "primitives": item["primitives"],
                    "need": item["need"],
                    "pattern": pattern["id"],
                    "hypothesis": pattern["hypothesis"],
                    "procedure_hint": pattern.get("procedure_hint", ""),
                })
    return rows


SEED_SKIP_HINTS = {"chain", "recon"}


def expected_goal_leads(state, result):
    """Backward seeding: one lead per (unreached goal, bridge pattern that can grant it)."""
    reached = {goal["token"] for goal in result["goals"]}
    rows = []
    for goal in state["model"].get("goals", []):
        token = goal.get("token")
        if token in reached or not goal.get("assets"):
            continue
        primary = goal["assets"][0]
        others = ", ".join(a["asset"] for a in goal["assets"][1:])
        for pattern in state["patterns"]:
            if pattern.get("procedure_hint", "") in SEED_SKIP_HINTS or pattern["need"] == "*":
                continue
            if not fnmatch.fnmatchcase(token, pattern["need"]):
                continue
            rows.append({
                "id": "l-goal-" + hashlib.sha256(f"{token}\0{pattern['id']}".encode()).hexdigest()[:12],
                "asset": primary["asset"], "surface": primary["surface"],
                "status": "new", "source": "goal-seed", "goal": token, "pattern": pattern["id"],
                "procedure_hint": pattern.get("procedure_hint", ""),
                "observation": (
                    f"Untried outsider path to {token} ({goal.get('impact')}): {pattern['hypothesis']}. "
                    f"Find the concrete operation on {primary['asset']}"
                    + (f" (also {others})" if others else "")
                    + "; promote it as a hypothesis with an outsider attacker_position or dismiss it with the reason."
                ),
            })
    return rows


def bridge_errors(state, result):
    errors = []
    existing = {row.get("id"): row for row in state["bridges"]}
    for row in expected_bridges(state, result):
        if row["id"] not in existing:
            errors.append(f"bridge not seeded: {row['id']} ({', '.join(row['primitives'])} need {row['need']} via {row['pattern']}); run chain-solver.py run --seed")
    for row in state["bridges"]:
        label = f"bridge {row.get('id')}"
        status = row.get("status")
        if status not in BRIDGE_STATUSES:
            errors.append(f"{label}: invalid status {status!r}")
            continue
        if status == "pending":
            errors.append(f"{label}: pending ({', '.join(row.get('primitives') or [])} need {row.get('need')} via {row.get('pattern')})")
        if status in DONE_WITH_ATTEMPT:
            attempts = row.get("attempt_ids") or []
            evidence = row.get("evidence") or []
            if not attempts and not (row.get("pattern") == "recon-fallback" and evidence):
                errors.append(f"{label}: {status} needs attempt_ids of executed attempts")
            for attempt_id in attempts:
                if attempt_id not in state["all_attempts"]:
                    errors.append(f"{label}: unknown attempt {attempt_id}")
                elif status in DONE_WITH_ATTEMPT and state["attempt_rows"][attempt_id].get("result") not in DECISIVE:
                    errors.append(
                        f"{label}: {status} needs a decisive attempt with control evidence; "
                        f"{attempt_id} is {state['attempt_rows'][attempt_id].get('result')} (use blocked/parked with a reopen trigger)")
        if status == "confirmed":
            granted = any(
                row.get("need") in (state["primitives"].get(a, {}).get("grants") or [])
                for a in row.get("attempt_ids") or []
            )
            if not granted:
                errors.append(f"{label}: confirmed bridge needs a typed primitive whose grants include {row.get('need')}")
        if status in {"blocked", "parked"} and not str(row.get("reopen_trigger") or "").strip():
            errors.append(f"{label}: {status} needs an exact reopen_trigger")
    return errors


def goal_lead_errors(state):
    """A goal-seed lead closes only by promotion to a real hypothesis or dismissal with evidence."""
    program_dir = state["program_dir"]
    facts = {r.get("id"): r for r in read_jsonl(program_dir / "enum" / "facts.jsonl")}
    hyps = {r.get("id") for r in read_jsonl(program_dir / "exploit" / "hypotheses.jsonl")}
    errors = []
    for row in read_jsonl(program_dir / "exploit" / "leads.jsonl"):
        if row.get("source") != "goal-seed" or row.get("status") == "new":
            continue
        label = f"goal lead {row.get('id')}"
        if row.get("status") == "promoted":
            if row.get("promoted_to") not in hyps:
                errors.append(f"{label}: promoted_to must name an existing hypothesis")
        elif row.get("status") == "dismissed":
            ev = row.get("dismissal_evidence") or []
            if not ev or any(e not in facts and e not in state["all_attempts"] for e in ev):
                errors.append(f"{label}: dismissal needs fact or attempt IDs showing the surface is absent or tested")
            elif any(facts.get(e, state["attempt_rows"].get(e, {})).get("asset") != row.get("asset") for e in ev):
                errors.append(f"{label}: dismissal evidence must be on the lead's asset {row.get('asset')}")
            if not str(row.get("dismissal_reason") or "").strip():
                errors.append(f"{label}: dismissal needs a reason")
        else:
            errors.append(f"{label}: status must be new, promoted, or dismissed")
    return errors


def check(state, result, attempt_id):
    errors = list(state["errors"]) + goal_lead_errors(state)
    errors += [f"confirmed attempt is not typed in exploit/primitives.jsonl: {a}" for a in state["untyped"]]
    row = state["primitives"].get(attempt_id)
    if attempt_id in state["fixed"]:
        errors.append(f"candidate is fixed by the program: {attempt_id}")
    elif not row:
        errors.append(f"candidate is not typed: {attempt_id}")
    else:
        if attempt_id not in result["fired"]:
            if row.get("capped_class"):
                errors.append(f"candidate is a capped precedent ({row['capped_class']}) until an outsider bridge reaches it")
            missing = [t for t in row["requires"] if t not in result["reached"]]
            errors.append(f"candidate is not reachable from an outsider start; missing {missing}")
        on_goal = [g for g in result["goals"] if attempt_id in g["path"]]
        goal_tokens = {g["token"] for g in state["model"].get("goals", [])}
        for step in sorted({a for g in on_goal for a in g["path"]}):
            row_a = {**state["attempt_rows"].get(step, {}),
                     "chain": {"grants": state["primitives"].get(step, {}).get("grants", [])}}
            errors += [f"{step}: {e}" for e in proofs.goal_proof_errors(state["program_dir"], row_a, goal_tokens)]
        if not on_goal:
            errors.append("candidate does not lie on a path to any chain-model goal; the chain is not relevant")
        score = row.get("calculator_score")
        for goal in on_goal:
            if not isinstance(score, (int, float)) or score < goal.get("min_score", 0):
                errors.append(
                    f"candidate calculator_score {score} is below goal {goal['token']} min_score {goal.get('min_score')}"
                )
    errors += bridge_errors(state, result)
    return errors


def summary(state, result, attempt_id=None):
    lines = ["## Chain work", ""]
    if attempt_id and attempt_id in state["primitives"]:
        for goal in result["goals"]:
            if attempt_id in goal["path"]:
                lines.append(f"- Outsider path to `{goal['token']}` ({goal['impact']}): " + " -> ".join(goal["path"]))
    if not result["goals"]:
        lines.append("- No chain-model goal is reached from an outsider start yet.")
    by_status = {}
    for row in state["bridges"]:
        by_status.setdefault(row.get("status"), []).append(row)
    lines.append(f"- Bridges: " + ", ".join(f"{k} {len(v)}" for k, v in sorted(by_status.items())) if by_status else "- Bridges: none needed")
    for status in ("confirmed", "tested", "ruled_out", "blocked", "parked", "pending"):
        for row in by_status.get(status, []):
            detail = ", ".join(row.get("attempt_ids") or []) or row.get("reopen_trigger") or ""
            note = f" - {row['note']}" if row.get("note") else ""
            lines.append(f"  - {status}: `{row['need']}` via {row['pattern']} for {', '.join(row.get('primitives') or [])} [{detail}]{note}")
    if result["irrelevant"]:
        lines.append("- Not goal-relevant (no bridge seeded; grants reach no goal): " + ", ".join(result["irrelevant"]))
    fixed = [r for r in read_jsonl(state["program_dir"] / "exploit" / "primitives.jsonl") if r.get("state") == "fixed"]
    if fixed:
        lines.append("- Fixed by the program (excluded): " + ", ".join(r["attempt_id"] for r in fixed))
    if result["goal_gaps"]:
        lines.append("- Goals no typed primitive grants yet: " + ", ".join(f"`{g}`" for g in result["goal_gaps"]))
    return "\n".join(lines)


def state_lock(program_dir):
    """One exclusive lock per program for every read-modify-write of exploit state. Released when
    the returned file is closed or the process exits."""
    import fcntl
    (program_dir / "exploit").mkdir(parents=True, exist_ok=True)
    fh = open(program_dir / "exploit" / ".lock", "a+")
    fcntl.flock(fh, fcntl.LOCK_EX)
    return fh


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run", help="solve and print reachability, goals, and bridge obligations")
    run.add_argument("--program", required=True)
    run.add_argument("--seed", action="store_true", help="append pending rows for unseeded bridges")
    chk = sub.add_parser("check", help="readiness check for one candidate")
    chk.add_argument("--program", required=True)
    chk.add_argument("--attempt", required=True)
    summ = sub.add_parser("summary", help="markdown chain-work summary for the operator's handoff")
    summ.add_argument("--program", required=True)
    summ.add_argument("--attempt")
    dis = sub.add_parser("dismiss", help="dismiss an open lead with fact or attempt evidence")
    dis.add_argument("--program", required=True)
    dis.add_argument("--lead", required=True)
    dis.add_argument("--reason", required=True)
    dis.add_argument("--evidence", action="append", required=True, help="fact or attempt ID; repeatable")
    br = sub.add_parser("bridge", help="record a bridge outcome")
    br.add_argument("--program", required=True)
    br.add_argument("--id", required=True)
    br.add_argument("--status", required=True, choices=sorted(BRIDGE_STATUSES - {"pending", "obsolete"}))
    br.add_argument("--attempt", action="append", default=[])
    br.add_argument("--evidence", action="append", default=[])
    br.add_argument("--reopen-trigger")
    br.add_argument("--note")
    args = parser.parse_args()
    try:
        program_dir = program_path(args.program)
        _lock = state_lock(program_dir)  # noqa: F841 (held until exit)
        state = load(program_dir)
        result = solve(state)
        if args.action == "run":
            if args.seed:
                existing = {row.get("id") for row in state["bridges"]}
                expected_ids = {row["id"] for row in expected_bridges(state, result)}
                retired = 0
                for row in state["bridges"]:
                    if row.get("status") == "pending" and row.get("id") not in expected_ids:
                        row["status"] = "obsolete"
                        row["note"] = "need no longer open (primitive fixed, reached, or not goal-relevant)"
                        retired += 1
                added = []
                for row in expected_bridges(state, result):
                    if row["id"] not in existing:
                        added.append({**row, "status": "pending", "seeded": datetime.date.today().isoformat()})
                if added or retired:
                    write_jsonl(program_dir / "exploit" / "bridges.jsonl", state["bridges"] + added)
                    state = load(program_dir)
                leads_path = program_dir / "exploit" / "leads.jsonl"
                lead_ids = {row.get("id") for row in read_jsonl(leads_path)}
                new_leads = [
                    {**row, "first_seen": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
                    for row in expected_goal_leads(state, result) if row["id"] not in lead_ids
                ]
                if new_leads:
                    write_jsonl(leads_path, read_jsonl(leads_path) + new_leads)
                print(f"seeded {len(added)} bridge(s), retired {retired}, {len(new_leads)} goal lead(s)")
            print(json.dumps({
                "errors": state["errors"], "untyped_confirmed": state["untyped"],
                "outsider_reachable": result["fired"], "goals_reached": result["goals"],
                "goal_gaps": result["goal_gaps"], "needs": result["needs"],
                "not_goal_relevant": result["irrelevant"],
                "pending_bridges": [r["id"] for r in state["bridges"] if r.get("status") == "pending"],
                "open_goal_leads": sum(1 for r in read_jsonl(program_dir / "exploit" / "leads.jsonl")
                                       if r.get("source") == "goal-seed" and r.get("status") == "new"),
                "digest": state["digest"],
            }, indent=2))
            return 1 if state["errors"] else 0
        if args.action == "check":
            errors = check(state, result, args.attempt)
            for error in errors:
                print(f"chain-solver: {error}", file=sys.stderr)
            if errors:
                return 1
            print(f"CHAIN READY: {args.program} {args.attempt}")
            return 0
        if args.action == "summary":
            print(summary(state, result, args.attempt))
            return 0
        if args.action == "dismiss":
            path = program_dir / "exploit" / "leads.jsonl"
            rows = read_jsonl(path)
            target = next((r for r in rows if r.get("id") == args.lead and r.get("status", "new") == "new"), None)
            if not target:
                raise ValueError(f"no open lead {args.lead}")
            target.update({"status": "dismissed", "dismissal_reason": args.reason,
                           "dismissal_evidence": args.evidence,
                           "dismissed": datetime.date.today().isoformat()})
            facts = {r.get("id"): r for r in read_jsonl(program_dir / "enum" / "facts.jsonl")}
            bad = [e for e in args.evidence if e not in facts and e not in state["all_attempts"]]
            if bad:
                print(f"chain-solver: dismissal evidence is not a fact or attempt ID: {bad}", file=sys.stderr)
                return 1
            # Goal-seed leads keep the same-asset rule (they drive goal coverage); other leads need
            # evidence but may cite the real test host behind a scope placeholder.
            off = [e for e in args.evidence if target.get("source") == "goal-seed"
                   and facts.get(e, state["attempt_rows"].get(e, {})).get("asset") != target.get("asset")]
            if off:
                print(f"chain-solver: dismissal evidence must be on {target.get('asset')}: {off}", file=sys.stderr)
                return 1
            write_jsonl(path, rows)
            print(f"dismissed {args.lead}")
            return 0
        if args.action == "bridge":
            rows = state["bridges"]
            target = next((row for row in rows if row.get("id") == args.id), None)
            if not target:
                raise ValueError(f"unknown bridge {args.id}")
            target.update({"status": args.status, "attempt_ids": args.attempt, "evidence": args.evidence})
            if args.reopen_trigger:
                target["reopen_trigger"] = args.reopen_trigger
            if args.note:
                target["note"] = args.note
            target["updated"] = datetime.date.today().isoformat()
            write_jsonl(program_dir / "exploit" / "bridges.jsonl", rows)
            errors = [e for e in bridge_errors(load(program_dir), result) if args.id in e and "pending" not in e]
            for error in errors:
                print(f"chain-solver: {error}", file=sys.stderr)
            return 1 if errors else 0
    except (ValueError, KeyError) as exc:
        print(f"chain-solver: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
