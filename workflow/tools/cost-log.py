#!/usr/bin/env python3
"""Token cost log built from Codex's own session records; nothing is self-reported by the agent.

  cost-log.py sync     read ~/.codex/sessions rollouts whose cwd is this repo into hunt/cost-log.jsonl
  cost-log.py report   totals by day, program, and model

Each row: session_id, started, model(s), program (most-mentioned program name), input, cached,
output, reasoning, total tokens, and the highest Codex rate-limit usage seen in the session.
"""
import argparse
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
LOG = ROOT / "hunt" / "cost-log.jsonl"
SESSIONS = pathlib.Path(os.environ.get("CODEX_HOME", pathlib.Path.home() / ".codex")) / "sessions"


def lines(path):
    data = path.read_bytes()
    if path.suffix == ".zst":
        from compression import zstd
        data = zstd.decompress(data)
    for raw in data.decode("utf-8", errors="replace").splitlines():
        if raw.strip():
            try:
                yield json.loads(raw)
            except json.JSONDecodeError:
                continue


def programs():
    base = ROOT / "hunt" / "programs"
    return [d.name for d in base.iterdir() if d.is_dir() and d.name != "_template"] if base.is_dir() else []


def summarize(path, names):
    meta, usage, models, peak, mentions = None, None, set(), 0.0, {n: 0 for n in names}
    for rec in lines(path):
        payload = rec.get("payload") or {}
        rtype = rec.get("type")
        if rtype == "session_meta":
            if meta is None:  # later session_meta lines describe the parent this thread forked from
                meta = payload
                if not str(payload.get("cwd", "")).startswith(str(ROOT)):
                    return None
            continue
        if rtype == "turn_context" and payload.get("model"):
            models.add(payload["model"])
        elif payload.get("type") == "token_count":
            info = payload.get("info") or {}
            if info.get("total_token_usage"):
                usage = info["total_token_usage"]
            primary = ((payload.get("rate_limits") or {}).get("primary") or {}).get("used_percent")
            if isinstance(primary, (int, float)):
                peak = max(peak, float(primary))
        elif payload.get("type") == "message":
            text = json.dumps(payload.get("content"))
            for n in names:
                mentions[n] += text.count(n)
    if not meta or not usage:
        return None
    program = max(mentions, key=mentions.get) if any(mentions.values()) else None
    return {
        "session_id": meta.get("id") or meta.get("session_id"), "started": meta.get("timestamp"),
        "models": sorted(models), "program": program,
        "input_tokens": usage.get("input_tokens", 0), "cached_input_tokens": usage.get("cached_input_tokens", 0),
        "output_tokens": usage.get("output_tokens", 0), "reasoning_output_tokens": usage.get("reasoning_output_tokens", 0),
        "total_tokens": usage.get("total_tokens", 0), "peak_rate_limit_percent": peak,
        "rollout": path.name, "thread_source": meta.get("thread_source"),
        "parent_thread_id": meta.get("parent_thread_id"),
    }


def cmd_sync(_):
    names = programs()
    rows = {}
    if LOG.is_file():
        for raw in LOG.read_text().splitlines():
            if raw.strip():
                row = json.loads(raw)
                rows[row["session_id"]] = row
    seen = 0
    for path in sorted(SESSIONS.rglob("rollout-*.jsonl*")):
        row = summarize(path, names)
        if row:
            rows[row["session_id"]] = row
            seen += 1
    for _ in range(3):  # subagents inherit their parent's program
        for r in rows.values():
            parent = rows.get(r.get("parent_thread_id") or "")
            if not r.get("program") and parent and parent.get("program"):
                r["program"] = parent["program"]
    ordered = sorted(rows.values(), key=lambda r: r.get("started") or "")
    LOG.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in ordered))
    print(f"synced {seen} session(s) for this repo; {len(ordered)} in {LOG.relative_to(ROOT)}")
    return 0


def cmd_report(_):
    if not LOG.is_file():
        print("no cost log; run cost-log.py sync")
        return 1
    rows = [json.loads(r) for r in LOG.read_text().splitlines() if r.strip()]
    for key in ("day", "program", "model"):
        totals = {}
        for r in rows:
            k = {"day": (r.get("started") or "")[:10], "program": r.get("program") or "-",
                 "model": ",".join(r.get("models") or ["-"])}[key]
            t = totals.setdefault(k, [0, 0, 0])
            t[0] += 1
            t[1] += r.get("total_tokens", 0)
            t[2] += r.get("output_tokens", 0) + r.get("reasoning_output_tokens", 0)
        print(f"\nBy {key}")
        for k, (n, total, out) in sorted(totals.items()):
            print(f"  {k:24} sessions {n:4}  total {total:>12,}  output+reasoning {out:>10,}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("sync", "report"))
    a = ap.parse_args()
    return {"sync": cmd_sync, "report": cmd_report}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
