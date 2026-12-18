#!/usr/bin/env python3
"""Local portal for the hunt state.

  python3 workflow/portal/portal.py [--port 8765]      then open http://127.0.0.1:8765

Binds to 127.0.0.1 only and rejects foreign Host headers. Pages read the JSONL records fresh on
every request and reload themselves when the records change. The one write is the operator's priority
selection: POST /prioritize appends to coord/priorities.jsonl (same-origin and per-run token
required), and coord.py lifts those items to the top at the agents' next claim.
"""
import argparse
import datetime
import html
import http.server
import json
import pathlib
import re
import secrets
import sqlite3
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROGRAMS = ROOT / "hunt" / "programs"
DB = ROOT / "hunt" / "state" / "state.db"
PAGE = 100
TOKEN = secrets.token_urlsafe(24)
NONCE = secrets.token_urlsafe(16)
WATCHED = ("exploit/hypotheses.jsonl", "exploit/attempts.jsonl", "exploit/leads.jsonl", "exploit/bridges.jsonl",
           "exploit/primitives.jsonl", "enum/facts.jsonl", "coord/board.json", "coord/priorities.jsonl",
           "coord/log.jsonl", "watch/seen.jsonl", "chain-model.json", "checkpoint.md", "identities.json")
MAX_FILE = 400_000
OUTSIDER = {"unauthenticated", "buyer_or_customer", "end_user", "unrelated_tenant",
            "unaffiliated_partner_or_developer"}

TABS = [("overview", "Overview"), ("queue", "Queue"), ("leads", "Leads"), ("chains", "Chains"),
        ("hypotheses", "Hypotheses"), ("attempts", "Attempts"), ("findings", "Findings"),
        ("board", "Board"), ("watch", "Watch"), ("cost", "Cost"), ("identities", "Identities"),
        ("checkpoint", "Checkpoint"), ("database", "Database")]

CSS = """
:root{--bg:#0a0a0a;--panel:#111;--line:#232323;--text:#e8e8e8;--dim:#8c8c8c;--faint:#5c5c5c}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--text)}
body{font:14px/1.55 -apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif}
a{color:var(--text);text-decoration:none;border-bottom:1px solid var(--faint)}
a:hover{border-bottom-color:var(--text)}
header{position:sticky;top:0;background:var(--bg);border-bottom:1px solid var(--line);z-index:2}
.bar{max-width:1440px;margin:0 auto;padding:14px 28px 0;display:flex;align-items:baseline;gap:24px}
.brand{font-weight:600;letter-spacing:.02em}.prog{color:var(--dim)}
nav{max-width:1440px;margin:0 auto;padding:10px 28px 0;display:flex;gap:22px;flex-wrap:wrap}
nav a{border:0;color:var(--dim);padding-bottom:10px;border-bottom:2px solid transparent}
nav a.on{color:var(--text);border-bottom-color:var(--text)}nav a:hover{color:var(--text)}
main{max-width:1440px;margin:0 auto;padding:28px}
h1{font-size:20px;font-weight:600;margin:0 0 6px}h2{font-size:15px;font-weight:600;margin:34px 0 10px}
.sub{color:var(--dim);margin:0 0 22px}
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));border-top:1px solid var(--line);border-left:1px solid var(--line)}
.stat{padding:14px 16px;border-right:1px solid var(--line);border-bottom:1px solid var(--line)}.stat .k{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.stat .v{font-size:22px;font-weight:600;margin-top:4px;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
th{text-align:left;font-weight:500;color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.05em;padding:8px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:9px 12px;border-bottom:1px solid #181818;vertical-align:top}
tr:hover td{background:#0f0f0f}
td.wrap{max-width:640px}td.num{text-align:right}
a.mono,span.mono{white-space:nowrap}
code,.mono{font:12.5px/1.5 "SF Mono",ui-monospace,Menlo,monospace}
.dim{color:var(--dim)}.faint{color:var(--faint)}
form.filter{display:flex;gap:10px;margin:0 0 18px;align-items:center}
input,select,textarea{background:var(--panel);color:var(--text);border:1px solid var(--line);padding:7px 10px;font:inherit}
textarea{width:100%;min-height:90px;font:12.5px/1.5 "SF Mono",ui-monospace,Menlo,monospace}
button{background:var(--text);color:var(--bg);border:0;padding:7px 14px;font:inherit;font-weight:500;cursor:pointer}
dl.kv{display:grid;grid-template-columns:220px 1fr;gap:0;border-top:1px solid var(--line)}
dl.kv dt,dl.kv dd{margin:0;padding:9px 0;border-bottom:1px solid #181818}
dl.kv dt{color:var(--dim)}dl.kv dd{white-space:pre-wrap;word-break:break-word}
.pick{width:28px}.pick input{margin:0}.operator{color:var(--text);font-size:12px;letter-spacing:.04em;text-transform:uppercase}
.actions{display:flex;gap:10px;align-items:center;margin:0 0 14px}.live{color:var(--faint);font-size:12px;margin-left:auto}
button.ghost{background:transparent;color:var(--dim);border:1px solid var(--line);padding:3px 10px}
pre{background:var(--panel);border:1px solid var(--line);padding:16px;overflow:auto;white-space:pre-wrap;word-break:break-word}
.pager{margin:16px 0;color:var(--dim);display:flex;gap:18px}
.md h1,.md h2,.md h3{margin:26px 0 8px}.md p,.md li{max-width:900px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:32px}@media(max-width:1000px){.two{grid-template-columns:1fr}}
"""


# ---------- data ----------

def programs():
    return sorted(d.name for d in PROGRAMS.iterdir() if d.is_dir() and d.name != "_template")


def rows(program, rel):
    path = PROGRAMS / program / rel
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(errors="replace").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def jfile(program, rel, default=None):
    path = PROGRAMS / program / rel
    return json.loads(path.read_text()) if path.is_file() else default


def state(program):
    hyps = rows(program, "exploit/hypotheses.jsonl")
    atts = rows(program, "exploit/attempts.jsonl")
    by_h = {}
    for a in atts:
        by_h.setdefault(a.get("hypothesis"), []).append(a)
    return hyps, atts, by_h


def picks(program):
    current = {}
    for ev in rows(program, "coord/priorities.jsonl"):
        if ev.get("action") == "prioritize":
            current[ev["ref"]] = ev
        elif ev.get("action") == "clear":
            current.pop(ev.get("ref"), None)
    return current


def version(program):
    parts = []
    for rel in WATCHED:
        f = PROGRAMS / program / rel
        if f.is_file():
            st = f.stat()
            parts.append(f"{rel}:{st.st_mtime_ns}:{st.st_size}")
    return str(hash("|".join(parts)))


# ---------- html helpers ----------

def e(v):
    return html.escape("" if v is None else str(v))


def link(program, kind, rid, label=None):
    if not rid:
        return ""
    return f'<a class="mono" href="/r/{e(kind)}/{urllib.parse.quote(str(rid))}?p={e(program)}">{e(label or rid)}</a>'


def short(text, n=180):
    text = "" if text is None else str(text)
    return e(text if len(text) <= n else text[:n].rstrip() + "...")


def table(headers, body_rows, numeric=()):
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    trs = []
    for r in body_rows:
        cells = []
        for i, c in enumerate(r):
            cls = "num" if i in numeric else ("wrap" if i == len(r) - 1 else "")
            cells.append(f'<td class="{cls}">{c}</td>')
        trs.append("<tr>" + "".join(cells) + "</tr>")
    if not trs:
        return '<p class="dim">Nothing here.</p>'
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(trs)}</tbody></table>"


def pick_form(program, inner, back):
    return (f'<form method="post" action="/prioritize"><input type="hidden" name="p" value="{e(program)}">'
            f'<input type="hidden" name="token" value="{TOKEN}"><input type="hidden" name="back" value="{e(back)}">'
            f'<div class="actions"><button name="action" value="prioritize">Prioritize selected</button>'
            f'<input name="note" placeholder="Note for the agent (optional)" size="50"></div>{inner}</form>')


def pick_box(ref, chosen):
    mark = '<span class="operator">priority</span>' if ref in chosen else f'<input type="checkbox" name="ref" value="{e(ref)}">'
    return mark


def stats(items):
    return '<div class="stats">' + "".join(
        f'<div class="stat"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>' for k, v in items) + "</div>"


def filtered(items, q, fields):
    if not q:
        return items
    q = q.lower()
    return [x for x in items if any(q in str(x.get(f, "")).lower() for f in fields)]


def paged(items, page):
    start = page * PAGE
    return items[start:start + PAGE], len(items)


def pager(program, tab, page, total, extra=""):
    pages = max(1, (total + PAGE - 1) // PAGE)
    parts = [f"<span>{total} rows</span>"]
    if page > 0:
        parts.append(f'<a href="/{tab}?p={e(program)}&page={page - 1}{extra}">Previous</a>')
    if page + 1 < pages:
        parts.append(f'<a href="/{tab}?p={e(program)}&page={page + 1}{extra}">Next</a>')
    parts.append(f"<span>page {page + 1} of {pages}</span>")
    return '<div class="pager">' + "".join(parts) + "</div>"


def filter_form(program, tab, q, selects=()):
    sel = ""
    for name, options, current in selects:
        opts = "".join(f'<option value="{e(o)}"{" selected" if o == current else ""}>{e(o or "all")}</option>' for o in [""] + options)
        sel += f'<select name="{e(name)}">{opts}</select>'
    return (f'<form class="filter" method="get" action="/{tab}"><input type="hidden" name="p" value="{e(program)}">'
            f'<input name="q" value="{e(q)}" placeholder="Search" size="40">{sel}<button>Filter</button></form>')


def md(text):
    """Minimal Markdown: headings, lists, paragraphs, inline code. Everything is escaped first."""
    out, para, in_list = [], [], False

    def inline(s):
        s = e(s)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)

    def flush():
        nonlocal para
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para = []

    for line in text.splitlines():
        m = re.match(r"^(#{1,3})\s+(.*)", line)
        li = re.match(r"^\s*(?:[-*]|\d+\.)\s+(.*)", line)
        if m:
            flush()
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h{len(m.group(1))}>{inline(m.group(2))}</h{len(m.group(1))}>")
        elif li:
            flush()
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append("<li>" + inline(li.group(1)) + "</li>")
        elif not line.strip():
            flush()
            if in_list:
                out.append("</ul>")
                in_list = False
        elif in_list and line.startswith("  "):
            out[-1] = out[-1][:-5] + " " + inline(line.strip()) + "</li>"
        else:
            para.append(line.strip())
    flush()
    if in_list:
        out.append("</ul>")
    return '<div class="md">' + "\n".join(out) + "</div>"


# ---------- pages ----------

def page_overview(p, qs):
    hyps, atts, by_h = state(p)
    results = {}
    for a in atts:
        results[a.get("result")] = results.get(a.get("result"), 0) + 1
    leads = rows(p, "exploit/leads.jsonl")
    open_leads = [l for l in leads if l.get("status", "new") == "new"]
    bridges = rows(p, "exploit/bridges.jsonl")
    decided = {a["hypothesis"] for a in atts if a.get("result") in ("confirmed", "ruled_out")}
    queue = [h for h in hyps if h.get("attacker_position") in OUTSIDER and h["id"] not in decided
             and len(by_h.get(h["id"], [])) < 3]
    board = jfile(p, "coord/board.json", {"tasks": {}})["tasks"]
    claimed = [t for t in board.values() if t["status"] == "claimed"]
    cost = [json.loads(l) for l in (ROOT / "hunt/cost-log.jsonl").read_text().splitlines() if l.strip()] \
        if (ROOT / "hunt/cost-log.jsonl").is_file() else []
    by_source = {}
    for l in open_leads:
        by_source[l.get("source", "-")] = by_source.get(l.get("source", "-"), 0) + 1
    body = f"<h1>Overview</h1><p class='sub'>{e(p)}: current state from the JSONL records.</p>"
    body += stats([
        ("Open queue", len(queue)), ("Open leads", len(open_leads)),
        ("Pending bridges", sum(1 for b in bridges if b.get("status") == "pending")),
        ("Attempts", len(atts)), ("Confirmed", results.get("confirmed", 0)),
        ("Ruled out", results.get("ruled_out", 0)), ("Blocked", results.get("blocked", 0)),
        ("Workers active", len(claimed)),
        ("Tokens, all sessions", f"{sum(r.get('total_tokens', 0) for r in cost) / 1e6:,.0f}M"),
    ])
    body += "<div class='two'><div><h2>Open leads by source</h2>" + table(
        ["Source", "Open"], [[e(k), str(v)] for k, v in sorted(by_source.items())], numeric=(1,)) + "</div>"
    body += "<div><h2>Active workers</h2>" + table(
        ["Task", "Agent", "Identity", "Host", "Until"],
        [[e(t["id"]), e(t.get("agent")), e(t.get("identity")), e(t.get("asset")), e(t.get("lease_until", "")[:16])] for t in claimed]) + "</div></div>"
    recent = sorted(atts, key=lambda a: a.get("first_seen") or "", reverse=True)[:12]
    body += "<h2>Recent attempts</h2>" + table(
        ["Attempt", "Result", "Host", "Observation"],
        [[link(p, "attempt", a.get("id")), e(a.get("result")), e(a.get("asset")), short(a.get("observation"), 220)] for a in recent])
    return "Overview", body


def page_queue(p, qs):
    hyps, atts, by_h = state(p)
    decided = {a["hypothesis"] for a in atts if a.get("result") in ("confirmed", "ruled_out")}
    open_h = [h for h in hyps if h["id"] not in decided]
    out_q = [h for h in open_h if h.get("attacker_position") in OUTSIDER and len(by_h.get(h["id"], [])) < 3]
    parked = [h for h in open_h if h.get("attacker_position") in OUTSIDER and len(by_h.get(h["id"], [])) >= 3]
    hidden = [h for h in open_h if h.get("attacker_position") not in OUTSIDER]
    bridges = [b for b in rows(p, "exploit/bridges.jsonl") if b.get("status") == "pending"]
    chosen = picks(p)
    tasks = jfile(p, "coord/board.json", {"tasks": {}})["tasks"].values()
    body = "<h1>Queue</h1><p class='sub'>What the hunt works next, in priority order. Agents take your priorities at their next claim.</p>"
    prow = []
    for ref, ev in sorted(chosen.items(), key=lambda kv: kv[1].get("at", "")):
        t = next((t for t in tasks if t["ref"] == ref), None)
        state_txt = f"{t['status']}" + (f" by {t['agent']}" if t and t.get("agent") else "") if t else "waiting for next plan"
        clear = (f'<form method="post" action="/prioritize"><input type="hidden" name="p" value="{e(p)}">'
                 f'<input type="hidden" name="token" value="{TOKEN}"><input type="hidden" name="back" value="/queue">'
                 f'<input type="hidden" name="ref" value="{e(ref)}"><button class="ghost" name="action" value="clear">Clear</button></form>')
        prow.append([f"<span class='mono'>{e(ref)}</span>", e(state_txt), e((ev.get("at") or "")[:16]), short(ev.get("note"), 160), clear])
    body += "<h2>Your priorities</h2>" + table(["Item", "Board state", "Selected", "Note", ""], prow)
    bridge_rows = [[pick_box(b["id"], chosen), link(p, "bridge", b["id"]), f"<code>{e(b.get('need'))}</code>", e(b.get("pattern")),
                    e(b.get("procedure_hint")), " ".join(link(p, "attempt", x) for x in b.get("primitives") or [])] for b in bridges]
    body += "<h2>Pending bridges</h2>" + pick_form(p, table(["", "Bridge", "Need", "Pattern", "Procedure", "For"], bridge_rows), "/queue")
    hrow = lambda h: [pick_box(h["id"], chosen), link(p, "hypothesis", h["id"]), e(h.get("asset")), e(h.get("procedure")),
                      e(h.get("attacker_position")), str(len(by_h.get(h["id"], []))), short(h.get("rationale"), 200)]
    heads = ["", "Hypothesis", "Host", "Procedure", "Position", "Attempts", "Rationale"]
    body += "<h2>Outsider hypotheses</h2>" + pick_form(p, table(heads, [hrow(h) for h in out_q], numeric=(5,)), "/queue")
    body += "<h2>Parked after three attempts</h2>" + table(heads[1:], [hrow(h)[1:] for h in parked], numeric=(4,))
    body += f"<h2>Hidden insider hypotheses</h2><p class='dim'>{len(hidden)} open rows whose attacker holds a role in the victim scope. Chain inputs only.</p>"
    return "Queue", body


def page_leads(p, qs):
    q, src, st = qs.get("q", ""), qs.get("source", ""), qs.get("status", "")
    page = int(qs.get("page", 0) or 0)
    leads = rows(p, "exploit/leads.jsonl")
    sources = sorted({l.get("source", "") for l in leads})
    statuses = sorted({l.get("status", "new") for l in leads})
    items = [l for l in leads if (not src or l.get("source") == src) and (not st or l.get("status", "new") == st)]
    items = filtered(items, q, ("id", "asset", "observation", "goal"))
    items = sorted(items, key=lambda l: (l.get("status", "new") != "new", l.get("source", ""), l.get("first_seen") or ""))
    view, total = paged(items, page)
    body = "<h1>Leads</h1><p class='sub'>Feature watch, JS diff, goal seeds, and observed leads. Leads are not evidence.</p>"
    body += filter_form(p, "leads", q, [("source", sources, src), ("status", statuses, st)])
    chosen = picks(p)
    body += pick_form(p, table(["", "Lead", "Source", "Status", "Host", "Goal", "Observation"],
                  [[pick_box(l.get("id"), chosen) if l.get("status", "new") == "new" else "", link(p, "lead", l.get("id")),
                    e(l.get("source")), e(l.get("status", "new")), e(l.get("asset")),
                    f"<code>{e(l.get('goal') or '')}</code>", short(l.get("observation"), 260)] for l in view]), "/leads")
    body += pager(p, "leads", page, total, f"&q={e(q)}&source={e(src)}&status={e(st)}")
    return "Leads", body


def page_chains(p, qs):
    model = jfile(p, "chain-model.json", {"goals": []})
    prims = rows(p, "exploit/primitives.jsonl")
    bridges = rows(p, "exploit/bridges.jsonl")
    leads = rows(p, "exploit/leads.jsonl")
    hyps, atts, by_h = state(p)
    reached = set()
    for pr in prims:
        if pr.get("state") != "fixed" and all(t.startswith("position:") for t in pr.get("requires", [])):
            reached |= set(pr.get("grants", []))
    goal_rows = []
    for g in model.get("goals", []):
        t = g.get("token")
        open_g = sum(1 for l in leads if l.get("goal") == t and l.get("source") == "goal-seed" and l.get("status", "new") == "new")
        decisive = sum(1 for a in atts if a.get("result") in ("confirmed", "ruled_out")
                       and (next((h for h in hyps if h["id"] == a.get("hypothesis")), {}) or {}).get("goal") == t)
        goal_rows.append([f"<code>{e(t)}</code>", e(g.get("impact")), e(g.get("min_score")),
                          ", ".join(e(x.get("asset")) for x in g.get("assets", [])),
                          str(open_g), str(decisive), "reached" if t in reached else "not reached"])
    body = "<h1>Chains</h1><p class='sub'>Goals the program pays for, typed primitives, and bridge work between them.</p>"
    body += "<h2>Goals</h2>" + table(["Goal", "Impact", "Min score", "Assets", "Open seeds", "Decisive attempts", "State"],
                                     goal_rows, numeric=(4, 5))
    body += "<h2>Primitives</h2>" + table(
        ["Attempt", "State", "Requires", "Grants", "Score", "Capped class"],
        [[link(p, "attempt", r.get("attempt_id")), e(r.get("state", "live")),
          "<br>".join(f"<code>{e(t)}</code>" for t in r.get("requires", [])),
          "<br>".join(f"<code>{e(t)}</code>" for t in r.get("grants", [])),
          e(r.get("calculator_score")), e(r.get("capped_class") or "")] for r in prims])
    body += "<h2>Bridges</h2>" + table(
        ["Bridge", "Status", "Need", "Pattern", "Attempts or trigger"],
        [[link(p, "bridge", b.get("id")), e(b.get("status")), f"<code>{e(b.get('need'))}</code>", e(b.get("pattern")),
          " ".join(link(p, "attempt", x) for x in b.get("attempt_ids") or []) or short(b.get("reopen_trigger"), 160)]
         for b in sorted(bridges, key=lambda b: (b.get("status") != "pending", b.get("status") or ""))])
    return "Chains", body


def page_hypotheses(p, qs):
    q, pos, proc = qs.get("q", ""), qs.get("position", ""), qs.get("procedure", "")
    page = int(qs.get("page", 0) or 0)
    hyps, atts, by_h = state(p)
    items = [h for h in hyps if (not pos or h.get("attacker_position") == pos) and (not proc or h.get("procedure") == proc)]
    items = filtered(items, q, ("id", "asset", "rationale", "target_operation", "goal"))
    view, total = paged(sorted(items, key=lambda h: h.get("first_seen") or "", reverse=True), page)
    body = "<h1>Hypotheses</h1><p class='sub'>Every director-approved test idea and its outcome.</p>"
    body += filter_form(p, "hypotheses", q, [
        ("position", sorted({h.get("attacker_position", "") for h in hyps}), pos),
        ("procedure", sorted({h.get("procedure", "") for h in hyps}), proc)])
    body += table(["Hypothesis", "Host", "Procedure", "Position", "Outcome", "Rationale"],
                  [[link(p, "hypothesis", h["id"]), e(h.get("asset")), e(h.get("procedure")), e(h.get("attacker_position")),
                    e(", ".join(a.get("result", "") for a in by_h.get(h["id"], [])) or "open"),
                    short(h.get("rationale"), 220)] for h in view])
    body += pager(p, "hypotheses", page, total, f"&q={e(q)}&position={e(pos)}&procedure={e(proc)}")
    return "Hypotheses", body


def page_attempts(p, qs):
    q, res = qs.get("q", ""), qs.get("result", "")
    page = int(qs.get("page", 0) or 0)
    atts = rows(p, "exploit/attempts.jsonl")
    items = filtered([a for a in atts if not res or a.get("result") == res], q, ("id", "asset", "observation", "hypothesis", "blocker"))
    view, total = paged(sorted(items, key=lambda a: a.get("first_seen") or "", reverse=True), page)
    body = "<h1>Attempts</h1><p class='sub'>Executed tests with probe and control evidence.</p>"
    body += filter_form(p, "attempts", q, [("result", sorted({a.get("result", "") for a in atts}), res)])
    body += table(["Attempt", "Result", "Host", "Procedure", "Hypothesis", "Observation"],
                  [[link(p, "attempt", a.get("id")), e(a.get("result")), e(a.get("asset")), e(a.get("procedure")),
                    link(p, "hypothesis", a.get("hypothesis")), short(a.get("observation"), 220)] for a in view])
    body += pager(p, "attempts", page, total, f"&q={e(q)}&result={e(res)}")
    return "Attempts", body


def page_findings(p, qs):
    fdir = PROGRAMS / p / "findings"
    files = sorted(fdir.rglob("*.md")) if fdir.is_dir() else []
    gates = sorted((PROGRAMS / p / "validation").glob("*.json")) if (PROGRAMS / p / "validation").is_dir() else []
    body = "<h1>Findings</h1><p class='sub'>Finding records, reports, validation gates, and kill reviews.</p>"
    body += "<h2>Documents</h2>" + table(["File", "Size"], [[f'<a href="/file?p={e(p)}&path={urllib.parse.quote(str(f.relative_to(PROGRAMS / p)))}">{e(f.relative_to(PROGRAMS / p))}</a>', f"{f.stat().st_size:,}"] for f in files], numeric=(1,))
    body += "<h2>Validation</h2>" + table(["File", "Size"], [[f'<a href="/file?p={e(p)}&path={urllib.parse.quote(str(f.relative_to(PROGRAMS / p)))}">{e(f.name)}</a>', f"{f.stat().st_size:,}"] for f in gates], numeric=(1,))
    return "Findings", body


def page_board(p, qs):
    board = jfile(p, "coord/board.json", {"tasks": {}})["tasks"]
    tasks = sorted(board.values(), key=lambda t: ({"claimed": 0, "open": 1, "done": 2}.get(t["status"], 3), t["priority"], t["id"]))
    events = rows(p, "coord/log.jsonl")[-40:][::-1]
    body = "<h1>Board</h1><p class='sub'>Multi-agent work: one task per worker, one worker per host and identity.</p>"
    counts = {}
    for t in tasks:
        counts[t["status"]] = counts.get(t["status"], 0) + 1
    body += stats([(k.capitalize(), v) for k, v in sorted(counts.items())] or [("Tasks", 0)])
    body += "<h2>Tasks</h2>" + table(["Task", "Status", "Kind", "Priority", "Agent", "Identity", "Host", "Ref", "Title"],
                                     [[e(t["id"]), e(t["status"]), e(t["kind"]), str(t["priority"]), e(t.get("agent") or ""),
                                       e(t.get("identity") or ""), e(t.get("asset") or ""), e(t["ref"]), short(t.get("title"), 160)] for t in tasks])
    body += "<h2>Recent events</h2>" + table(["When", "Event", "Detail"],
                                             [[e(ev.get("at", "")[:19]), e(ev.get("event")), short(json.dumps({k: v for k, v in ev.items() if k not in ("at", "event")}), 200)] for ev in events])
    return "Board", body


def page_watch(p, qs):
    seen = rows(p, "watch/seen.jsonl")
    snaps = sorted((PROGRAMS / p / "watch/js/snapshots").glob("*.json")) if (PROGRAMS / p / "watch/js/snapshots").is_dir() else []
    body = "<h1>Watch</h1><p class='sub'>Feature-watch decisions and JS snapshots.</p>"
    disp = {}
    for r in seen:
        disp[r.get("disposition")] = disp.get(r.get("disposition"), 0) + 1
    body += stats([(k or "-", v) for k, v in sorted(disp.items())] or [("Decided items", 0)])
    recent = sorted(seen, key=lambda r: r.get("decided_at") or "", reverse=True)[:150]
    body += "<h2>Changelog items</h2>" + table(["Decided", "Disposition", "Feed", "Title", "Reason"],
                                               [[e((r.get("decided_at") or "")[:10]), e(r.get("disposition")), e(r.get("feed")),
                                                 f'<a href="{e(r.get("link"))}" rel="noreferrer">{short(r.get("title"), 90)}</a>', short(r.get("reason"), 200)] for r in recent])
    body += "<h2>JS snapshots</h2>" + table(["Snapshot", "Assets"], [[e(s.name), e(", ".join(sorted(json.loads(s.read_text()))))] for s in snaps])
    return "Watch", body


def page_cost(p, qs):
    path = ROOT / "hunt/cost-log.jsonl"
    data = [json.loads(l) for l in path.read_text().splitlines() if l.strip()] if path.is_file() else []
    by_day = {}
    for r in data:
        d = (r.get("started") or "")[:10]
        t = by_day.setdefault(d, [0, 0, 0])
        t[0] += 1
        t[1] += r.get("total_tokens", 0)
        t[2] += r.get("output_tokens", 0) + r.get("reasoning_output_tokens", 0)
    body = "<h1>Cost</h1><p class='sub'>Token use from Codex session records (run cost-log.py sync to refresh).</p>"
    body += stats([("Sessions", len(data)), ("Total tokens", f"{sum(r.get('total_tokens', 0) for r in data):,}"),
                   ("Output and reasoning", f"{sum(r.get('output_tokens', 0) + r.get('reasoning_output_tokens', 0) for r in data):,}"),
                   ("Peak rate limit", f"{max([r.get('peak_rate_limit_percent', 0) for r in data] or [0]):.0f}%")])
    body += "<h2>By day</h2>" + table(["Day", "Sessions", "Total tokens", "Output and reasoning"],
                                      [[e(d), str(n), f"{t:,}", f"{o:,}"] for d, (n, t, o) in sorted(by_day.items(), reverse=True)], numeric=(1, 2, 3))
    body += "<h2>Sessions</h2>" + table(["Started", "Source", "Program", "Models", "Total tokens", "Session"],
                                        [[e((r.get("started") or "")[:16]), e(r.get("thread_source") or ""), e(r.get("program") or ""),
                                          e(", ".join(r.get("models") or [])), f"{r.get('total_tokens', 0):,}", f"<code>{e(r.get('session_id'))}</code>"]
                                         for r in sorted(data, key=lambda r: r.get("started") or "", reverse=True)], numeric=(4,))
    return "Cost", body


def page_identities(p, qs):
    data = jfile(p, "identities.json", {"identities": [], "stores": {}})
    body = "<h1>Identities</h1><p class='sub'>Test accounts, the principals that identify them, and every role they hold.</p>"
    body += table(["Identity", "Email", "Principals", "Memberships"],
                  [[e(i["id"]), e(i.get("email", "")), "<br>".join(f"<code>{e(x)}</code>" for x in i.get("principals", [])),
                    "<br>".join(e(f"{'org ' + m['org'] if m.get('org') else 'store ' + m.get('store', '')}: {m.get('role')}") for m in i.get("memberships", []))]
                   for i in data["identities"]])
    body += "<h2>Stores</h2>" + table(["Store", "Owning organization"], [[f"<code>{e(k)}</code>", f"<code>{e(v)}</code>"] for k, v in sorted(data.get("stores", {}).items())])
    return "Identities", body


def page_checkpoint(p, qs):
    path = PROGRAMS / p / "checkpoint.md"
    text = path.read_text() if path.is_file() else "No checkpoint."
    ctx = PROGRAMS / p / "business-context.md"
    body = "<h1>Checkpoint</h1><p class='sub'>Current state and the business-context summary.</p><div class='two'><div>" + md(text) + "</div><div>" + (md(ctx.read_text()) if ctx.is_file() else "") + "</div></div>"
    return "Checkpoint", body


def page_database(p, qs):
    if not DB.is_file():
        return "Database", "<h1>Database</h1><p class='dim'>No index. Run reindex.py build.</p>"
    cx = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    cx.set_progress_handler(lambda: None, 1000)
    tables = [r[0] for r in cx.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    sql, tab = qs.get("sql", "").strip(), qs.get("table", "")
    body = "<h1>Database</h1><p class='sub'>Read-only view of the derived index (hunt/state/state.db).</p>"
    body += table(["Table", "Rows"], [[f'<a href="/database?p={e(p)}&table={e(t)}">{e(t)}</a>',
                                      str(cx.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0])] for t in tables], numeric=(1,))
    if tab in tables and not sql:
        sql = f'SELECT * FROM "{tab}" LIMIT 200'
    body += (f'<h2>Query</h2><form method="get" action="/database"><input type="hidden" name="p" value="{e(p)}">'
             f'<textarea name="sql" placeholder="SELECT ...">{e(sql)}</textarea><p><button>Run</button></p></form>')
    if sql:
        if not re.match(r"(?is)^\s*(select|with)\b", sql):
            body += "<p class='dim'>Only SELECT queries are allowed.</p>"
        else:
            try:
                steps = [0]

                def guard():
                    steps[0] += 1
                    return 1 if steps[0] > 20000 else 0
                cx.set_progress_handler(guard, 1000)
                cur = cx.execute(sql)
                cols = [d[0] for d in cur.description or []]
                data = cur.fetchmany(500)
                body += table(cols, [[short(v, 300) for v in r] for r in data])
            except sqlite3.Error as exc:
                body += f"<pre>{e(exc)}</pre>"
    cx.close()
    return "Database", body


def page_record(p, kind, rid):
    sources = {"hypothesis": "exploit/hypotheses.jsonl", "attempt": "exploit/attempts.jsonl",
               "lead": "exploit/leads.jsonl", "bridge": "exploit/bridges.jsonl", "fact": "enum/facts.jsonl"}
    if kind not in sources:
        return None
    rec = next((r for r in rows(p, sources[kind]) if str(r.get("id")) == rid), None)
    if rec is None:
        return f"{kind} {rid}", f"<h1>{e(kind)} {e(rid)}</h1><p class='dim'>Not found.</p>"
    body = f"<h1 class='mono'>{e(rid)}</h1><p class='sub'>{e(kind)}</p><dl class='kv'>"
    for k in sorted(rec):
        v = rec[k]
        if isinstance(v, str) and v.startswith("exploit/raw/") or k in ("evidence", "control_evidence", "principal_evidence"):
            refs = v if isinstance(v, list) else [v]
            val = "<br>".join(f'<a href="/file?p={e(p)}&path={urllib.parse.quote(str(x))}">{e(x)}</a>' if isinstance(x, str) and x.startswith(("exploit/", "enum/", "recon/")) else e(x) for x in refs)
        elif isinstance(v, (dict, list)):
            val = f"<code>{e(json.dumps(v, indent=1))}</code>"
        else:
            val = e(v)
        body += f"<dt>{e(k)}</dt><dd>{val}</dd>"
    body += "</dl>"
    if kind == "hypothesis":
        atts = [a for a in rows(p, "exploit/attempts.jsonl") if a.get("hypothesis") == rid]
        body += "<h2>Attempts</h2>" + table(["Attempt", "Result", "Observation"],
                                            [[link(p, "attempt", a["id"]), e(a.get("result")), short(a.get("observation"), 260)] for a in atts])
        basis = rec.get("basis") or []
        body += "<h2>Basis</h2><p>" + " ".join(link(p, "lead" if str(b).startswith("l") else "fact", b) for b in basis) + "</p>"
    if kind == "attempt" and rec.get("hypothesis"):
        body += "<h2>Hypothesis</h2><p>" + link(p, "hypothesis", rec["hypothesis"]) + "</p>"
    return f"{kind} {rid}", body


def page_file(p, qs):
    rel = qs.get("path", "")
    base = (PROGRAMS / p).resolve()
    path = (base / rel).resolve()
    if not path.is_relative_to(base) or not path.is_file():
        return "File", "<h1>File</h1><p class='dim'>Not found or outside the program directory.</p>"
    data = path.read_bytes()[:MAX_FILE].decode("utf-8", errors="replace")
    note = f" (first {MAX_FILE:,} bytes)" if path.stat().st_size > MAX_FILE else ""
    return path.name, f"<h1 class='mono'>{e(rel)}</h1><p class='sub'>{path.stat().st_size:,} bytes{note}</p><pre>{e(data)}</pre>"


PAGES = {"overview": page_overview, "queue": page_queue, "leads": page_leads, "chains": page_chains,
         "hypotheses": page_hypotheses, "attempts": page_attempts, "findings": page_findings,
         "board": page_board, "watch": page_watch, "cost": page_cost, "identities": page_identities,
         "checkpoint": page_checkpoint, "database": page_database}


LIVE_JS = """
(function(){var v=null,p=document.body.dataset.p;
function busy(){var a=document.activeElement;return document.querySelector('input[type=checkbox]:checked')||
 (a&&(a.tagName==='INPUT'||a.tagName==='TEXTAREA'||a.tagName==='SELECT'));}
function tick(){fetch('/api/version?p='+encodeURIComponent(p),{cache:'no-store'}).then(function(r){return r.text()})
 .then(function(t){if(v===null){v=t;return}if(t!==v){if(busy()){document.getElementById('live').textContent='updates waiting';}
 else{location.reload();}}}).catch(function(){document.getElementById('live').textContent='portal offline';});}
setInterval(tick,4000);tick();})();
"""


def layout(p, active, title, body):
    nav = "".join(f'<a class="{"on" if k == active else ""}" href="/{k}?p={e(p)}">{e(v)}</a>' for k, v in TABS)
    others = " ".join(f'<a href="/{active or "overview"}?p={e(x)}">{e(x)}</a>' for x in programs() if x != p)
    return (f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{e(title)} | codex-bb</title>"
            f"<meta name='viewport' content='width=device-width,initial-scale=1'><style>{CSS}</style></head><body>"
            f"<header><div class='bar'><span class='brand'>codex-bb</span><span class='prog'>{e(p)}</span>"
            f"<span class='dim'>{others}</span><span class='live' id='live'>live</span></div><nav>{nav}</nav></header>"
            f"<main>{body}</main><script nonce='{NONCE}'>{LIVE_JS}</script></body></html>").replace("<body>", f"<body data-p='{e(p)}'>", 1)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "codex-bb-portal"

    def send(self, code, text, ctype="text/html; charset=utf-8"):
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{NONCE}'; connect-src 'self'; form-action 'self'")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def local(self):
        return (self.headers.get("Host") or "").split(":")[0] in ("127.0.0.1", "localhost")

    def do_POST(self):
        if not self.local():
            return self.send(403, "forbidden host")
        origin = self.headers.get("Origin") or ""
        if urllib.parse.urlsplit(origin).hostname not in ("127.0.0.1", "localhost") or \
                urllib.parse.urlsplit(origin).port != self.server.server_address[1]:
            return self.send(403, "cross-origin request refused")
        if urllib.parse.urlsplit(self.path).path != "/prioritize":
            return self.send(404, "not found")
        length = min(int(self.headers.get("Content-Length") or 0), 65536)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if not secrets.compare_digest((form.get("token") or [""])[0], TOKEN):
            return self.send(403, "stale form; reload the page")
        p = (form.get("p") or [""])[0]
        action = (form.get("action") or [""])[0]
        refs = [r for r in form.get("ref", []) if re.fullmatch(r"[A-Za-z0-9_.:\-]{1,120}", r)]
        if p not in programs() or action not in ("prioritize", "clear") or not refs:
            return self.redirect((form.get("back") or ["/"])[0], p)
        note = (form.get("note") or [""])[0][:500]
        out = PROGRAMS / p / "coord" / "priorities.jsonl"
        out.parent.mkdir(exist_ok=True)
        with out.open("a", encoding="utf-8") as fh:
            stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
            for ref in refs:
                fh.write(json.dumps({"at": stamp, "by": "operator", "action": action, "ref": ref, "note": note}, sort_keys=True) + "\n")
        return self.redirect((form.get("back") or ["/"])[0], p)

    def redirect(self, back, p):
        path = back if re.fullmatch(r"/[a-z]*", back or "") else "/"
        self.send_response(303)
        self.send_header("Location", f"{path}?p={urllib.parse.quote(p or '')}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if not self.local():
            return self.send(403, "forbidden host")
        url = urllib.parse.urlsplit(self.path)
        qs = {k: v[-1] for k, v in urllib.parse.parse_qs(url.query).items()}
        progs = programs()
        p = qs.get("p") if qs.get("p") in progs else (progs[0] if progs else None)
        if not p:
            return self.send(200, "No programs.")
        parts = [x for x in url.path.split("/") if x]
        if parts == ["api", "version"]:
            return self.send(200, version(p), "text/plain; charset=utf-8")
        try:
            if not parts:
                title, body = page_overview(p, qs)
                return self.send(200, layout(p, "overview", title, body))
            if parts[0] == "r" and len(parts) == 3:
                res = page_record(p, parts[1], urllib.parse.unquote(parts[2]))
                if res:
                    return self.send(200, layout(p, "", *res))
            if parts[0] == "file":
                return self.send(200, layout(p, "", *page_file(p, qs)))
            if parts[0] in PAGES:
                title, body = PAGES[parts[0]](p, qs)
                return self.send(200, layout(p, parts[0], title, body))
            return self.send(404, layout(p, "", "Not found", "<h1>Not found</h1>"))
        except Exception as exc:  # show the failure instead of a blank page
            return self.send(500, layout(p, "", "Error", f"<h1>Error</h1><pre>{e(repr(exc))}</pre>"))

    def log_message(self, *_):
        pass


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print(f"codex-bb portal on http://127.0.0.1:{a.port}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
