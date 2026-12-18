#!/usr/bin/env python3
"""Daily feature watch: turn new first-party product changes into deduplicated outsider leads.

Passive only: it reads public changelog feeds, never a target endpoint.

  feature-watch.py fetch  --program P      pull feeds, drop seen/known/duplicate items, fill inbox
  feature-watch.py inbox  --program P      list items waiting for a decision
  feature-watch.py lead   --program P --item ID --asset A --goal TOKEN --position POS
                          --classes c1,c2 --observation TEXT --first-probe TEXT
  feature-watch.py merge  --program P --item ID --into LEAD_OR_HYPOTHESIS_ID --reason TEXT
  feature-watch.py skip   --program P --item ID --reason TEXT
  feature-watch.py digest --program P [--date YYYY-MM-DD]

Records: hunt/programs/<p>/watch/seen.jsonl (every decided item), watch/inbox.jsonl (pending),
exploit/leads.jsonl (leads, source "feature-watch"). watch/digest.md is derived and gitignored.
"""
import argparse
import datetime as dt
import email.utils
import fnmatch
import hashlib
import html
import json
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[2]
_policy_spec = importlib.util.spec_from_file_location(
    "program_policy_watch", Path(__file__).with_name("program_policy.py"))
policy = importlib.util.module_from_spec(_policy_spec)
_policy_spec.loader.exec_module(policy)
STOP = set("a an and are as at be by can for from has have in into is it its new now of on or "
           "our the this to with you your we will more all".split())
DUP_JACCARD = 0.6
LEAD_DUP_JACCARD = 0.5


def now():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def pdir(program):
    d = ROOT / "hunt/programs" / program
    if not d.is_dir():
        sys.exit(f"feature-watch: unknown program {program}")
    return d


def read_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))


def append_jsonl(path, row):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")


def norm_link(link):
    u = urllib.parse.urlsplit(link.strip())
    return urllib.parse.urlunsplit((u.scheme.lower() or "https", u.netloc.lower(),
                                    u.path.rstrip("/"), "", ""))


def tokens(text):
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP and len(w) > 2}


def jaccard(a, b):
    return len(a & b) / len(a | b) if a and b else 0.0


def strip_html(text):
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def parse_date(text):
    if not text:
        return None
    try:
        d = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError):
        try:
            d = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def parse_feed(raw, feed_name):
    root = ET.fromstring(raw)
    atom = "{http://www.w3.org/2005/Atom}"
    items = []
    for el in root.iter():
        if el.tag == "item":
            link = (el.findtext("link") or el.findtext("guid") or "").strip()
            items.append((el.findtext("title"), link, el.findtext("pubDate"),
                          el.findtext("description")))
        elif el.tag == atom + "entry":
            ln = el.find(atom + "link")
            link = ln.get("href") if ln is not None else el.findtext(atom + "id")
            items.append((el.findtext(atom + "title"), link,
                          el.findtext(atom + "published") or el.findtext(atom + "updated"),
                          el.findtext(atom + "content") or el.findtext(atom + "summary")))
    out = []
    for title, link, date, body in items:
        if not link:
            continue
        nl = norm_link(link)
        d = parse_date(date)
        out.append({
            "id": "fw-" + hashlib.sha256(nl.encode()).hexdigest()[:16],
            "feed": feed_name, "title": strip_html(title), "link": nl,
            "published": d.isoformat() if d else None,
            "text": strip_html(body)[:1500],
        })
    return out


def known_corpus(d):
    parts = []
    for rel in ("business-context.md", "business-context-detail.md", "checkpoint.md",
                "archive/checkpoint-2026-12-09.md", "exploit/leads.jsonl",
                "exploit/hypotheses.jsonl", "enum/facts.jsonl"):
        p = d / rel
        if p.exists():
            parts.append(p.read_text(errors="replace"))
    return "\n".join(parts).lower()


def cmd_fetch(a):
    d = pdir(a.program)
    cfg = json.loads((d / "feature-watch.json").read_text())
    seen = read_jsonl(d / "watch/seen.jsonl")
    inbox = read_jsonl(d / "watch/inbox.jsonl")
    seen_ids = {r["id"] for r in seen} | {r["id"] for r in inbox}
    horizon = now() - dt.timedelta(days=cfg.get("history_days", 90))
    recent = [(r["id"], tokens(r.get("title", ""))) for r in seen + inbox
              if (r.get("published") or "9") >= horizon.isoformat()]
    first_run = not seen and not inbox
    cutoff = now() - dt.timedelta(days=cfg.get("first_run_days" if first_run else "max_age_days", 21))
    corpus = known_corpus(d)
    raw_dir = d / "watch/raw" / now().date().isoformat()
    raw_dir.mkdir(parents=True, exist_ok=True)
    counts = {"new": 0, "seen": 0, "old": 0, "known": 0, "duplicate": 0}
    failures = []
    for feed in cfg["feeds"]:
        try:
            req = urllib.request.Request(feed["url"], headers={"User-Agent": "feature-watch/1"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
        except Exception as exc:  # recorded, never fatal for the other feeds
            failures.append(f"{feed['name']}: {exc}")
            continue
        (raw_dir / f"{feed['name']}.xml").write_bytes(raw)
        try:
            items = parse_feed(raw, feed["name"])
        except ET.ParseError as exc:
            failures.append(f"{feed['name']}: parse error {exc}")
            continue
        for it in items:
            if it["id"] in seen_ids:
                counts["seen"] += 1
                continue
            seen_ids.add(it["id"])
            pub = parse_date(it["published"]) if it["published"] else None
            if pub and pub < cutoff:
                counts["old"] += 1
                continue
            it["raw"] = str((raw_dir / f"{feed['name']}.xml").relative_to(ROOT))
            it["fetched_at"] = now().isoformat()
            title_l = it["title"].lower()
            if it["link"].lower() in corpus or (len(title_l) > 25 and title_l in corpus):
                append_jsonl(d / "watch/seen.jsonl", {**it, "disposition": "known",
                             "reason": "link or title already in program records",
                             "decided_at": now().isoformat()})
                counts["known"] += 1
                continue
            tk = tokens(it["title"])
            dup = next((rid for rid, rt in recent if jaccard(tk, rt) >= DUP_JACCARD), None)
            if dup:
                append_jsonl(d / "watch/seen.jsonl", {**it, "disposition": "duplicate",
                             "duplicate_of": dup, "reason": "same feature from another feed",
                             "decided_at": now().isoformat()})
                counts["duplicate"] += 1
                continue
            recent.append((it["id"], tk))
            inbox.append(it)
            counts["new"] += 1
    write_jsonl(d / "watch/inbox.jsonl", inbox)
    print("fetch " + " ".join(f"{k}={v}" for k, v in counts.items()) + f" pending={len(inbox)}")
    for f in failures:
        print(f"FEED FAILED {f}")
    return 1 if failures and len(failures) == len(cfg["feeds"]) else 0


def cmd_inbox(a):
    for it in read_jsonl(pdir(a.program) / "watch/inbox.jsonl"):
        print(json.dumps({k: it[k] for k in ("id", "feed", "published", "title", "link", "text")}))


def pop_inbox(d, item_id):
    inbox = read_jsonl(d / "watch/inbox.jsonl")
    hit = next((r for r in inbox if r["id"] == item_id), None)
    if not hit:
        sys.exit(f"feature-watch: {item_id} is not pending in the inbox")
    write_jsonl(d / "watch/inbox.jsonl", [r for r in inbox if r["id"] != item_id])
    return hit


def scope_rows(d):
    rows = []
    for line in (d / "scope.md").read_text().splitlines():
        m = re.match(r"\|\s*`([^`]+)`\s*\|\s*(In Scope|Out of Scope)\s*\|", line)
        if m:
            rows.append((m.group(1).lower(), m.group(2) == "In Scope"))
    return rows


def in_scope(d, asset):
    asset = asset.lower()
    rows = scope_rows(d)
    for pat, ok in rows:  # an exact listing decides first
        if pat == asset:
            return ok
    hits = [ok for pat, ok in rows if fnmatch.fnmatch(asset, pat)]
    return bool(hits) and all(hits)


def cmd_lead(a):
    d = pdir(a.program)
    errors = []
    try:
        allowed = policy.load(d)["allowed"]
    except ValueError as exc:
        allowed = []
        errors.append(str(exc))
    if a.position not in allowed:
        errors.append(f"position must be one payout-model.md allows: {allowed}")
    goals = {g["token"] for g in json.loads((d / "chain-model.json").read_text())["goals"]}
    if a.goal not in goals:
        errors.append(f"goal must be a chain-model goal: {sorted(goals)}")
    if not in_scope(d, a.asset):
        errors.append(f"asset {a.asset} is not an in-scope row in scope.md")
    procs = {f.stem for f in (ROOT / "hunt/procedures").glob("x-*.md")}
    bad = [c for c in a.classes.split(",") if c.strip() and procs and c.strip() not in procs]
    if bad:
        errors.append(f"classes must be hunt/procedures x-* names, not {bad}")
    leads = read_jsonl(d / "exploit/leads.jsonl")
    hyps = read_jsonl(d / "exploit/hypotheses.jsonl")
    obs_t = tokens(a.observation)
    for r in leads:
        if r.get("feature_key") == a.item:
            errors.append(f"duplicate: lead {r['id']} already covers {a.item}")
    for r in leads + hyps:
        text = r.get("observation") or r.get("rationale") or ""
        if (r.get("asset") == a.asset and r.get("status", "new") == "new"
                and jaccard(obs_t, tokens(text)) >= LEAD_DUP_JACCARD):
            errors.append(f"duplicate: {r['id']} already describes this on {a.asset}; use merge")
    if errors:
        print("\n".join("ERROR " + e for e in errors))
        return 1
    it = pop_inbox(d, a.item)
    lead_id = "l-" + hashlib.sha256(f"{a.item}\0{a.asset}\0{a.goal}".encode()).hexdigest()[:16]
    append_jsonl(d / "exploit/leads.jsonl", {
        "id": lead_id, "asset": a.asset, "status": "new", "source": "feature-watch",
        "feature_key": a.item, "first_seen": now().isoformat(),
        "evidence": f"{it['link']} (feed snapshot {it['raw']})",
        "observation": a.observation, "goal": a.goal, "attacker_position": a.position,
        "vuln_classes": [c.strip() for c in a.classes.split(",") if c.strip()],
        "first_probe": a.first_probe,
    })
    append_jsonl(d / "watch/seen.jsonl", {**it, "disposition": "lead", "lead_id": lead_id,
                 "reason": a.observation, "decided_at": now().isoformat()})
    print(f"lead {lead_id}")
    return 0


def cmd_merge(a):
    d = pdir(a.program)
    ids = {r["id"] for r in read_jsonl(d / "exploit/leads.jsonl") + read_jsonl(d / "exploit/hypotheses.jsonl")}
    if a.into not in ids:
        sys.exit(f"feature-watch: {a.into} is not an existing lead or hypothesis")
    it = pop_inbox(d, a.item)
    append_jsonl(d / "watch/seen.jsonl", {**it, "disposition": "merged", "duplicate_of": a.into,
                 "reason": a.reason, "decided_at": now().isoformat()})
    print(f"merged {a.item} into {a.into}")


def cmd_skip(a):
    d = pdir(a.program)
    it = pop_inbox(d, a.item)
    append_jsonl(d / "watch/seen.jsonl", {**it, "disposition": "skip", "reason": a.reason,
                 "decided_at": now().isoformat()})
    print(f"skipped {a.item}")


def cmd_digest(a):
    d = pdir(a.program)
    day = a.date or dt.datetime.now().date().isoformat()
    def local_day(ts):
        try:
            return dt.datetime.fromisoformat(ts).astimezone().date().isoformat()
        except (TypeError, ValueError):
            return None
    rows = [r for r in read_jsonl(d / "watch/seen.jsonl")
            if day in (local_day(r.get("decided_at")), local_day(r.get("fetched_at")))]
    leads = {r["id"]: r for r in read_jsonl(d / "exploit/leads.jsonl")}
    pending = read_jsonl(d / "watch/inbox.jsonl")
    by = {}
    for r in rows:
        by.setdefault(r["disposition"], []).append(r)
    out = [f"# Feature watch {a.program} {day}", ""]
    out.append(", ".join(f"{k} {len(v)}" for k, v in sorted(by.items())) + f", pending {len(pending)}")
    out.append("")
    if by.get("lead"):
        out.append("## New leads")
        for r in by["lead"]:
            l = leads.get(r["lead_id"], {})
            out.append(f"- `{r['lead_id']}` {l.get('asset')} -> `{l.get('goal')}` "
                       f"({', '.join(l.get('vuln_classes', []))}, {l.get('attacker_position')}): "
                       f"{l.get('observation')} First probe: {l.get('first_probe')} Source: {r['link']}")
        out.append("")
    if by.get("merged"):
        out.append("## Merged into existing work")
        out += [f"- {r['title']} -> `{r['duplicate_of']}`: {r['reason']}" for r in by["merged"]]
        out.append("")
    if by.get("skip"):
        out.append("## Skipped")
        out += [f"- {r['title']}: {r['reason']}" for r in by["skip"]]
    text = "\n".join(out).rstrip() + "\n"
    (d / "watch").mkdir(exist_ok=True)
    (d / "watch/digest.md").write_text(text)
    print(text, end="")
    return 1 if pending else 0


def state_lock(program_dir):
    """One exclusive lock per program for every read-modify-write of exploit state. Released when
    the returned file is closed or the process exits."""
    import fcntl
    (program_dir / "exploit").mkdir(parents=True, exist_ok=True)
    fh = open(program_dir / "exploit" / ".lock", "a+")
    fcntl.flock(fh, fcntl.LOCK_EX)
    return fh


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("fetch", "inbox", "lead", "merge", "skip", "digest"):
        s = sub.add_parser(name)
        s.add_argument("--program", required=True)
        if name in ("lead", "merge", "skip"):
            s.add_argument("--item", required=True)
        if name == "lead":
            for f in ("asset", "goal", "position", "classes", "observation", "first-probe"):
                s.add_argument("--" + f, required=True)
        if name in ("merge", "skip"):
            s.add_argument("--reason", required=True)
        if name == "merge":
            s.add_argument("--into", required=True)
        if name == "digest":
            s.add_argument("--date")
    a = ap.parse_args()
    if a.cmd in ("lead", "merge", "skip"):
        _lock = state_lock(pdir(a.program))  # noqa: F841
    return {"fetch": cmd_fetch, "inbox": cmd_inbox, "lead": cmd_lead, "merge": cmd_merge,
            "skip": cmd_skip, "digest": cmd_digest}[a.cmd](a) or 0


if __name__ == "__main__":
    sys.exit(main())
