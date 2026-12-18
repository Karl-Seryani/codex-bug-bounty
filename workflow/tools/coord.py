#!/usr/bin/env python3
"""Multi-agent work board: one coordinator, several short-lived Codex workers, no duplicated work.

The coordinator plans tasks from durable state; workers claim one task at a time. A claim locks its
host and its test identity, so two workers never hit the same host at once or share one login
session. Leases expire, so a dead worker cannot hold work forever. A task is done only when the
state it promised to change has actually changed (an attempt exists, a lead or bridge is closed).

  coord.py plan      --program P               create tasks from queue, bridges, and leads
  coord.py claim     --program P --agent A --identity I [--kind K]
  coord.py heartbeat --program P --agent A --task T
  coord.py done      --program P --agent A --task T [--note N]
  coord.py release   --program P --agent A --task T --reason R
  coord.py status    --program P

State: hunt/programs/<p>/coord/board.json (current) and coord/log.jsonl (every event).
"""
import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
LEASE_MINUTES = 45
OUTSIDER = {"unauthenticated", "buyer_or_customer", "end_user", "unrelated_tenant",
            "unaffiliated_partner_or_developer"}
PRIORITY = {"hypothesis": 1, "bridge": 1, "feature_lead": 2, "js_lead": 2, "goal_lead": 3, "lead": 3,
            "second_look": 4}
OPERATOR = 0  # priority of anything the operator selected in the portal


def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def read_jsonl(path):
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def pdir(program):
    d = ROOT / "hunt/programs" / program
    if not d.is_dir() or program == "_template":
        sys.exit(f"coord: unknown program {program}")
    return d


@contextlib.contextmanager
def board(program):
    """Exclusive read-modify-write of the board."""
    d = pdir(program) / "coord"
    d.mkdir(exist_ok=True)
    path = d / "board.json"
    with open(d / ".lock", "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(path.read_text()) if path.is_file() else {"tasks": {}}
        expire(state)
        yield state
        path.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")


def log(program, event, **fields):
    with (pdir(program) / "coord" / "log.jsonl").open("a") as fh:
        fh.write(json.dumps({"at": now().isoformat(), "event": event, **fields}, sort_keys=True) + "\n")


def expire(state):
    t = now().isoformat()
    for task in state["tasks"].values():
        if task["status"] == "claimed" and task.get("lease_until", "") < t:
            task.update(status="open", agent=None, identity=None, expired_from=task.get("agent"))


def task_id(kind, ref):
    return "t-" + hashlib.sha256(f"{kind}\0{ref}".encode()).hexdigest()[:10]


def planned(d):
    """Every task the current state calls for."""
    hyps = {h["id"]: h for h in read_jsonl(d / "exploit/hypotheses.jsonl")}
    attempts = read_jsonl(d / "exploit/attempts.jsonl")
    decided = {a["hypothesis"] for a in attempts if a.get("result") in ("confirmed", "ruled_out")}
    counts = {}
    for a in attempts:
        counts[a.get("hypothesis")] = counts.get(a.get("hypothesis"), 0) + 1
    out = []
    for h in hyps.values():
        if (h.get("attacker_position") in OUTSIDER and h["id"] not in decided
                and counts.get(h["id"], 0) < 3):
            out.append(("hypothesis", h["id"], h.get("asset"), f"{h.get('procedure')} {h.get('target_operation', '')}".strip()))
    for b in read_jsonl(d / "exploit/bridges.jsonl"):
        if b.get("status") == "pending":
            out.append(("bridge", b["id"], None, f"{b.get('need')} via {b.get('pattern')}"))
    for lead in read_jsonl(d / "exploit/leads.jsonl"):
        if lead.get("status", "new") != "new":
            continue
        kind = {"feature-watch": "feature_lead", "goal-seed": "goal_lead", "js-diff": "js_lead"}.get(lead.get("source"), "lead")
        if lead.get("id"):
            out.append((kind, lead["id"], lead.get("asset"), (lead.get("observation") or "")[:120]))
    # Second look: a ruled-out goal or bridge hypothesis gets one independent re-check by another agent.
    for a in attempts:
        h = hyps.get(a.get("hypothesis"), {})
        if a.get("result") == "ruled_out" and (h.get("goal") or h.get("bridge")) and not h.get("second_look_of"):
            out.append(("second_look", a["id"], h.get("asset"), f"re-check {h.get('id')} independently"))
    return out


def attempt_count(d, hypothesis_id):
    return sum(1 for a in read_jsonl(d / "exploit/attempts.jsonl") if a.get("hypothesis") == hypothesis_id)


def done_check(d, task):
    """The promised state change must exist; a note alone never closes a task."""
    kind, ref = task["kind"], task["ref"]
    if kind == "hypothesis":
        count = attempt_count(d, ref)
        if "baseline_attempts" in task:
            ok = count > task["baseline_attempts"]
        else:  # tasks planned before baselines existed
            since = (task.get("claimed_at") or task.get("created") or "")[:19]
            ok = any(a.get("hypothesis") == ref and str(a.get("first_seen") or "")[:19] >= since
                     for a in read_jsonl(d / "exploit/attempts.jsonl"))
        return ok, "record an attempt for this hypothesis through exploit-ingest.py"
    if kind == "bridge":
        row = next((b for b in read_jsonl(d / "exploit/bridges.jsonl") if b.get("id") == ref), {})
        return row.get("status") not in (None, "pending"), "record the bridge outcome with chain-solver.py bridge"
    if kind.endswith("_lead"):
        row = next((r for r in read_jsonl(d / "exploit/leads.jsonl") if r.get("id") == ref), {})
        return row.get("status", "new") != "new", "promote the lead to a hypothesis or dismiss it with evidence"
    if kind == "second_look":
        ok = any(h.get("second_look_of") == ref for h in read_jsonl(d / "exploit/hypotheses.jsonl"))
        return ok, "ingest a hypothesis with second_look_of set to the original attempt ID"
    return False, "unknown task kind"


def operator_priorities(d):
    """Refs the operator selected in the portal: the last event per ref wins."""
    current = {}
    for ev in read_jsonl(d / "coord/priorities.jsonl"):
        if ev.get("action") == "prioritize":
            current[ev["ref"]] = ev
        elif ev.get("action") == "clear":
            current.pop(ev.get("ref"), None)
    return current


def sync(d, state):
    """Bring the board in line with durable state: add new tasks, close tasks whose record already
    changed, and lift the operator's selections to the top. Runs on every plan and every claim."""
    added = 0
    for kind, ref, asset, title in planned(d):
        tid = task_id(kind, ref)
        if tid not in state["tasks"]:
            state["tasks"][tid] = {"id": tid, "kind": kind, "ref": ref, "asset": asset, "title": title,
                                   "priority": PRIORITY[kind], "status": "open", "created": now().isoformat()}
            if kind == "hypothesis":
                state["tasks"][tid]["baseline_attempts"] = attempt_count(d, ref)
            added += 1
    for t in state["tasks"].values():
        if t["status"] == "open" and done_check(d, t)[0]:
            t.update(status="done", finished=now().isoformat(), note="closed by state change")
    picks = operator_priorities(d)
    basis = {h["id"]: set(h.get("basis") or []) for h in read_jsonl(d / "exploit/hypotheses.jsonl")}
    for t in state["tasks"].values():
        hit = picks.get(t["ref"]) or next((picks[b] for b in basis.get(t["ref"], ()) if b in picks), None)
        if hit:
            t.update(priority=OPERATOR, operator_note=hit.get("note", ""), operator_at=hit.get("at"))
        elif t["priority"] == OPERATOR:
            t.update(priority=PRIORITY[t["kind"]])
            t.pop("operator_note", None)
    return added


def cmd_plan(a):
    d = pdir(a.program)
    with board(a.program) as state:
        added = sync(d, state)
        open_n = sum(1 for t in state["tasks"].values() if t["status"] == "open")
    log(a.program, "plan", added=added)
    print(f"planned {added} new task(s); {open_n} open")
    return 0


def cmd_claim(a):
    d = pdir(a.program)
    with board(a.program) as state:
        for held in [t for t in state["tasks"].values() if t["status"] == "claimed" and t["agent"] == a.agent]:
            ok, need = done_check(d, held)
            if not ok:
                print(f"coord: {a.agent} still holds {held['id']} ({held['kind']} {held['ref']}): {need}. "
                      "Record it, or release it with the exact blocker", file=sys.stderr)
                return 1
            held.update(status="done", finished=now().isoformat(), note="closed at next claim")
        sync(d, state)
        active = [t for t in state["tasks"].values() if t["status"] == "claimed"]
        busy_hosts = {t["asset"] for t in active if t.get("asset")}
        busy_ids = {t["identity"] for t in active if t.get("identity") not in (None, "anonymous")}
        if a.identity != "anonymous" and a.identity in busy_ids:
            print(f"coord: identity {a.identity} is in use by another worker; pick another", file=sys.stderr)
            return 1
        candidates = sorted(
            (t for t in state["tasks"].values()
             if t["status"] == "open" and (not a.kind or t["kind"] == a.kind)
             and (not t.get("asset") or t["asset"] not in busy_hosts)
             and not (t["kind"] == "second_look" and a.agent in (t.get("excluded_agents") or []))),
            key=lambda t: (t["priority"], t["created"], t["id"]))
        if t := next(iter(candidates), None):
            if t["kind"] == "second_look":
                original = next((x for x in read_jsonl(d / "exploit/attempts.jsonl") if x.get("id") == t["ref"]), {})
                if original.get("agent") == a.agent:
                    t.setdefault("excluded_agents", []).append(a.agent)
                    print("coord: a second look must come from a different agent; claim again", file=sys.stderr)
                    return 1
            if t["kind"] == "hypothesis":
                t["baseline_attempts"] = attempt_count(d, t["ref"])
            t.update(status="claimed", agent=a.agent, identity=a.identity, claimed_at=now().isoformat(),
                     lease_until=(now() + dt.timedelta(minutes=LEASE_MINUTES)).isoformat())
            claimed = dict(t)
        else:
            claimed = None
    if not claimed:
        print("coord: no claimable task (all done, or hosts/identities busy)")
        return 3
    log(a.program, "claim", task=claimed["id"], agent=a.agent, identity=a.identity)
    print(json.dumps(claimed, indent=1))
    return 0


def owned(state, a):
    t = state["tasks"].get(a.task)
    if not t or t.get("status") != "claimed" or t.get("agent") != a.agent:
        raise SystemExit(f"coord: {a.task} is not claimed by {a.agent} (lease may have expired)")
    return t


def cmd_heartbeat(a):
    with board(a.program) as state:
        t = owned(state, a)
        t["lease_until"] = (now() + dt.timedelta(minutes=LEASE_MINUTES)).isoformat()
    print(f"lease extended to {t['lease_until']}")
    return 0


def cmd_done(a):
    d = pdir(a.program)
    with board(a.program) as state:
        t = owned(state, a)
        ok, need = done_check(d, t)
        if not ok:
            print(f"coord: not done: {need}", file=sys.stderr)
            return 1
        t.update(status="done", finished=now().isoformat(), note=a.note)
    log(a.program, "done", task=a.task, agent=a.agent, note=a.note)
    print(f"done {a.task}")
    return 0


def cmd_release(a):
    with board(a.program) as state:
        t = owned(state, a)
        t.update(status="open", agent=None, identity=None, released_reason=a.reason)
    log(a.program, "release", task=a.task, agent=a.agent, reason=a.reason)
    print(f"released {a.task}")
    return 0


def cmd_status(a):
    with board(a.program) as state:
        tasks = sorted(state["tasks"].values(), key=lambda t: (t["status"] != "claimed", t["priority"], t["id"]))
    by = {}
    for t in tasks:
        by[t["status"]] = by.get(t["status"], 0) + 1
    print(", ".join(f"{k} {v}" for k, v in sorted(by.items())) or "empty board")
    for t in tasks:
        if t["status"] == "claimed":
            print(f"  {t['id']} {t['kind']:12} {t.get('agent')} as {t.get('identity')} on {t.get('asset')} until {t['lease_until']}: {t['title']}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "claim", "heartbeat", "done", "release", "status"):
        s = sub.add_parser(name)
        s.add_argument("--program", required=True)
        if name in ("claim", "heartbeat", "done", "release"):
            s.add_argument("--agent", required=True)
        if name in ("heartbeat", "done", "release"):
            s.add_argument("--task", required=True)
        if name == "claim":
            s.add_argument("--identity", required=True, help="identities.json id the worker will use, or anonymous")
            s.add_argument("--kind", choices=sorted(PRIORITY))
        if name == "done":
            s.add_argument("--note", default="")
        if name == "release":
            s.add_argument("--reason", required=True)
    a = ap.parse_args()
    return {"plan": cmd_plan, "claim": cmd_claim, "heartbeat": cmd_heartbeat, "done": cmd_done,
            "release": cmd_release, "status": cmd_status}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
