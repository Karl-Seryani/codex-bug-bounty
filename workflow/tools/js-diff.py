#!/usr/bin/env python3
"""Spot quiet deploys: diff GraphQL operations and API paths in first-party JS between snapshots.

  js-diff.py fetch --program P            fetch entry pages from watch/js-watch.json and their
                                          non-banned bundles through Caido, then snapshot them
  js-diff.py scan  --program P --asset A --dir DIR
                                          snapshot already-saved bundles (for example JS exported
                                          from an authenticated Caido session)
  js-diff.py diff  --program P            compare the two latest snapshots; new items become
                                          leads (source js-diff); the first snapshot is a baseline

Every fetch runs recon-ingest.py --mode visit --check-target first (ban list) and goes through Caido. Redirects
are followed hop by hop, and each hop must pass the same check. Snapshots: watch/js/snapshots/<date>.json. Bundles: watch/js/raw/ (ignored).
"""
import argparse
import datetime as dt
import hashlib
import html.parser
import json
import pathlib
import re
import subprocess
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[2]
OP_RE = [
    re.compile(r"\b(?:query|mutation|subscription)\s+([A-Z][A-Za-z0-9_]{2,})\s*[({]"),
    re.compile(r"operationName[\"']?\s*[:=]\s*[\"']([A-Z][A-Za-z0-9_]{2,})[\"']"),
    # compiled GraphQL documents: {kind:"OperationDefinition",operation:"query",name:{kind:"Name",value:"X"}
    # (quotes may be ", ' or ` after minification)
    re.compile(r"OperationDefinition[\"'`]?\s*,\s*[\"'`]?operation[\"'`]?\s*:\s*[\"'`](?:query|mutation|subscription)[\"'`]"
               r"\s*,\s*[\"'`]?name[\"'`]?\s*:\s*\{\s*[\"'`]?kind[\"'`]?\s*:\s*[\"'`]Name[\"'`]\s*,\s*[\"'`]?value[\"'`]?\s*:\s*[\"'`]([A-Za-z][A-Za-z0-9_]{2,})"),
]
PATH_RE = re.compile(
    r"[\"'`](/(?:api|admin|graphql|services|apps|web|agents|account|accounts|internal|identity|v\d+)"
    r"/[A-Za-z0-9_\-/{}.:]{1,110})[\"'`]")
MAX_LEADS_PER_RUN = 30
MIN_INTERVAL = 2.0  # seconds between requests to one host (scope.md director limit)
_last_hit = {}


def pdir(program):
    d = ROOT / "hunt/programs" / program
    if not d.is_dir():
        sys.exit(f"js-diff: unknown program {program}")
    return d


def extract(text):
    ops = {m.group(1) for r in OP_RE for m in r.finditer(text)}
    paths = {m.group(1).rstrip("/") for m in PATH_RE.finditer(text)}
    return ops, paths


def today():
    return dt.date.today().isoformat()


def save_snapshot(d, asset, ops, paths, sources):
    snap_dir = d / "watch/js/snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    path = snap_dir / f"{today()}.json"
    snap = json.loads(path.read_text()) if path.is_file() else {}
    entry = snap.setdefault(asset, {"graphql_ops": [], "paths": [], "sources": []})
    entry["graphql_ops"] = sorted(set(entry["graphql_ops"]) | ops)
    entry["paths"] = sorted(set(entry["paths"]) | paths)
    entry["sources"] = sorted(set(entry["sources"]) | set(sources))
    path.write_text(json.dumps(snap, indent=1, sort_keys=True) + "\n")
    return path


class Scripts(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.src = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script" and a.get("src"):
            self.src.append(a["src"])
        elif tag == "link" and a.get("href") and (
                a.get("rel") == "modulepreload" or (a.get("rel") == "preload" and a.get("as") == "script")):
            self.src.append(a["href"])


def preflight(program, url):
    r = subprocess.run([sys.executable, str(ROOT / "workflow/tools/recon-ingest.py"), "--program", program,
                        "--mode", "visit", "--check-target", url],
                       capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip()[-300:]


def pace(url):
    import time
    h = urllib.parse.urlsplit(url).hostname
    wait = _last_hit.get(h, 0) + MIN_INTERVAL - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _last_hit[h] = time.monotonic()


def fetch(url, out, program=None, hops=5):
    """GET through Caido. Redirects are followed one hop at a time, and each new URL passes the
    scope preflight before it is requested. Returns (status, error, final_url)."""
    out.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(hops + 1):
        pace(url)
        r = subprocess.run(["curl", "--proxy", "http://127.0.0.1:8080", "--insecure", "--max-time", "25",
                            "--silent", "--show-error", "--output", str(out),
                            "--write-out", "%{http_code} %{redirect_url}", url], capture_output=True, text=True)
        status, _, nxt = r.stdout.strip().partition(" ")
        if not (status.startswith("3") and nxt and program):
            return status, r.stderr.strip(), url
        ok, why = preflight(program, nxt)
        if not ok:
            return status, f"redirect to {nxt} refused by preflight: {why.splitlines()[-1] if why else ''}", url
        url = nxt
    return status, "too many redirects", url


def cmd_fetch(a):
    d = pdir(a.program)
    cfg = json.loads((d / "watch/js-watch.json").read_text())
    raw = d / "watch/js/raw" / today()
    failures = 0
    for entry in cfg["entries"]:
        ok, why = preflight(a.program, entry["url"])
        if not ok:
            print(f"SKIP {entry['url']}: preflight failed: {why}")
            failures += 1
            continue
        page = raw / (hashlib.sha256(entry["url"].encode()).hexdigest()[:16] + ".html")
        status, err, final = fetch(entry["url"], page, a.program)
        if status != "200":
            print(f"SKIP {entry['url']}: HTTP {status} {err}")
            failures += 1
            continue
        parser = Scripts()
        parser.feed(page.read_text(errors="replace"))
        ops, paths = extract(page.read_text(errors="replace"))  # inline scripts
        sources = []
        for src in dict.fromkeys(parser.src):
            url = urllib.parse.urljoin(final, src)
            ok, why = preflight(a.program, url)
            if not ok:
                print(f"  skip bundle {url}: {why.splitlines()[-1] if why else 'preflight failed'}")
                continue
            body = d / "watch/js/raw/cache" / (hashlib.sha256(url.encode()).hexdigest()[:16] + ".js")
            if body.is_file() and body.stat().st_size:
                status, err = "200", ""  # content-hashed bundle already fetched
            else:
                status, err, _ = fetch(url, body, a.program)
            if status != "200":
                body.unlink(missing_ok=True)
                print(f"  skip bundle {url}: HTTP {status} {err}")
                continue
            o, p = extract(body.read_text(errors="replace"))
            ops |= o
            paths |= p
            sources.append(url)
        if not sources:
            print(f"{entry['asset']}: no in-scope bundle fetched; no snapshot written")
            continue
        snap = save_snapshot(d, entry["asset"], ops, paths, sources)
        print(f"{entry['asset']}: {len(sources)} bundle(s), {len(ops)} ops, {len(paths)} paths -> {snap.relative_to(ROOT)}")
    return 1 if failures and failures == len(cfg["entries"]) else 0


def cmd_scan(a):
    d = pdir(a.program)
    ops, paths, sources = set(), set(), []
    for f in sorted(pathlib.Path(a.dir).rglob("*")):
        if f.is_file():
            o, p = extract(f.read_text(errors="replace"))
            ops |= o
            paths |= p
            sources.append(f.name)
    snap = save_snapshot(d, a.asset, ops, paths, sources)
    print(f"{a.asset}: {len(sources)} file(s), {len(ops)} ops, {len(paths)} paths -> {snap.relative_to(ROOT)}")
    return 0


def known_text(d):
    parts = []
    for rel in ("enum/facts.jsonl", "exploit/hypotheses.jsonl", "exploit/leads.jsonl"):
        p = d / rel
        if p.is_file():
            parts.append(p.read_text(errors="replace"))
    return "\n".join(parts)


def cmd_diff(a):
    d = pdir(a.program)
    _lock = state_lock(d)  # noqa: F841
    snaps = sorted((d / "watch/js/snapshots").glob("*.json"))
    if len(snaps) < 2:
        print("baseline only; the next snapshot will be compared with it")
        return 0
    old, new = json.loads(snaps[-2].read_text()), json.loads(snaps[-1].read_text())
    leads_path = d / "exploit/leads.jsonl"
    leads = [json.loads(l) for l in leads_path.read_text().splitlines() if l.strip()] if leads_path.is_file() else []
    have = {l.get("feature_key") for l in leads}
    known = known_text(d)
    added, overflow = [], []
    for asset, entry in sorted(new.items()):
        if asset not in old or not old[asset].get("sources"):
            continue  # first real snapshot of this asset is the baseline
        for kind, key in (("graphql_ops", "GraphQL operation"), ("paths", "API path")):
            for item in sorted(set(entry[kind]) - set(old[asset].get(kind, []))):
                fk = f"js:{asset}:{item}"
                if fk in have or item in known:
                    continue
                lead = {
                    "id": "l-js-" + hashlib.sha256(fk.encode()).hexdigest()[:12], "asset": asset,
                    "status": "new", "source": "js-diff", "feature_key": fk,
                    "first_seen": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                    "evidence": f"{snaps[-1].relative_to(d)} vs {snaps[-2].relative_to(d)}",
                    "observation": f"New {key} `{item}` appeared in first-party JS for {asset} between "
                                   f"{snaps[-2].stem} and {snaps[-1].stem}. Map its inputs and who can call it.",
                }
                (added if len(added) < MAX_LEADS_PER_RUN else overflow).append(lead)
                have.add(fk)
    if added:
        with leads_path.open("a") as fh:
            for lead in added:
                fh.write(json.dumps(lead, sort_keys=True) + "\n")
    print(f"{len(added)} new lead(s)" + (f"; {len(overflow)} more new items not turned into leads this run: "
          + ", ".join(l["feature_key"] for l in overflow[:20]) if overflow else ""))
    return 0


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
    for name in ("fetch", "scan", "diff"):
        s = sub.add_parser(name)
        s.add_argument("--program", required=True)
        if name == "scan":
            s.add_argument("--asset", required=True)
            s.add_argument("--dir", required=True)
    a = ap.parse_args()
    return {"fetch": cmd_fetch, "scan": cmd_scan, "diff": cmd_diff}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
