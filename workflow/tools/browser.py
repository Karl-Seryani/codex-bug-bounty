#!/usr/bin/env python3
"""Deterministic browser work with Playwright, one isolated profile per test identity.

Codex in Chrome explores; this tool repeats. It drives the installed Google Chrome headless with
the same per-identity profile and scope PAC as chrome-profile.py, so every request goes through
Caido and excluded hosts are blocked inside the browser.

  browser.py setup                                   create workflow/.venv with Playwright
  browser.py check  --program P --identity I --url URL
        load URL as that identity, save the response under exploit/raw/, and require that it
        names exactly that identity's principal (the session check before decisive requests)
  browser.py replay --program P --identity I --script S --expect CANARY --attempt A [--runs 2]
        run S (a Python file defining run(page)) and record screenshots, a HAR of every request,
        and whether the canary appeared, in validation/<A>.browser-run.json

A profile that Chrome (or Codex in Chrome) has open is refused: close that window first.
"""
import argparse
import base64
import datetime as dt
import hashlib
import importlib.util
import json
import os
import pathlib
import runpy
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
VENV_PY = ROOT / "workflow/.venv/bin/python"
TOOLS = pathlib.Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, TOOLS / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CP = load("chrome_profile", "chrome-profile.py")


def ensure_playwright():
    try:
        import playwright  # noqa: F401
        return
    except ImportError:
        pass
    if VENV_PY.exists() and pathlib.Path(sys.prefix).resolve() != VENV_PY.parent.parent.resolve():
        os.execv(str(VENV_PY), [str(VENV_PY), __file__, *sys.argv[1:]])
    sys.exit("browser: Playwright is missing; run `python3 workflow/tools/browser.py setup`")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stamp():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def preflight(program, url):
    r = subprocess.run([sys.executable, str(TOOLS / "recon-ingest.py"), "--program", program, "--mode", "visit",
                        "--check-target", url],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"browser: target check failed for {url}: {(r.stdout + r.stderr).strip()[-300:]}")


def open_context(pw, program, identity, har=None):
    d = CP.pdir(program)
    ids = {i["id"] for i in json.loads((d / "identities.json").read_text())["identities"]} | {"anonymous"}
    if identity not in ids:
        sys.exit(f"browser: {identity} is not in identities.json")
    profile = CP.PROFILES / f"{program}-{identity}"
    profile.mkdir(parents=True, exist_ok=True)
    if (profile / "SingletonLock").is_symlink():
        sys.exit(f"browser: profile {profile.name} is open in Chrome; close that window first")
    pac = CP.build_pac(d)
    pac_url = "data:application/x-ns-proxy-autoconfig;base64," + base64.b64encode(pac.encode()).decode()
    kwargs = dict(channel="chrome", headless=True, ignore_https_errors=True,
                  args=[f"--proxy-pac-url={pac_url}", "--disable-background-networking", "--disable-sync",
                        "--disable-component-update"])
    if har:
        kwargs.update(record_har_path=str(har), record_har_content="embed")
    return pw.chromium.launch_persistent_context(str(profile), **kwargs)


def cmd_setup(_):
    if not VENV_PY.exists():
        subprocess.run([sys.executable, "-m", "venv", str(VENV_PY.parent.parent)], check=True)
    subprocess.run([str(VENV_PY), "-m", "pip", "install", "-q", "playwright"], check=True)
    print("browser: Playwright ready (uses the installed Google Chrome; no browser download)")
    return 0


def cmd_check(a):
    ensure_playwright()
    from playwright.sync_api import sync_playwright
    preflight(a.program, a.url)
    d = CP.pdir(a.program)
    raw = d / "exploit/raw" / f"browser-check-{a.identity}-{stamp()}.txt"
    raw.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        ctx = open_context(pw, a.program, a.identity)
        try:
            page = ctx.new_page()
            resp = page.goto(a.url, wait_until="networkidle", timeout=45000)
            headers = resp.all_headers() if resp else {}
            body = page.content()
            raw.write_text(f"GET {a.url}\nHTTP {resp.status if resp else '-'}\n"
                           + "".join(f"{k}: {v}\n" for k, v in sorted(headers.items())) + "\n" + body)
        finally:
            ctx.close()
    r = subprocess.run([sys.executable, str(TOOLS / "chrome-profile.py"), "whoami", "--program", a.program,
                        "--file", str(raw.relative_to(d))], capture_output=True, text=True)
    seen = json.loads(r.stdout or "{}").get("identities_seen", [])
    expected = [] if a.identity == "anonymous" else [a.identity]
    ok = seen == expected
    print(json.dumps({"identity": a.identity, "identities_seen": seen, "evidence": str(raw.relative_to(d)), "ok": ok}))
    return 0 if ok else 1


def cmd_replay(a):
    ensure_playwright()
    from playwright.sync_api import sync_playwright
    d = CP.pdir(a.program)
    script = (d / a.script).resolve()
    if not script.is_file() or not script.is_relative_to(d.resolve()):
        sys.exit(f"browser: no script at {a.script}")
    if len(a.expect) < 12:
        sys.exit("browser: --expect must be a unique canary of at least 12 characters")
    out = d / "validation" / "browser" / a.attempt
    out.mkdir(parents=True, exist_ok=True)
    when = stamp()
    runs = []
    for i in range(1, a.runs + 1):
        har = out / f"{when}-{i}.har"
        shot = out / f"{when}-{i}.png"
        with sync_playwright() as pw:
            ctx = open_context(pw, a.program, a.identity, har=har)
            seen_text, error, seen_text_parts = "", None, []
            try:
                page = ctx.new_page()
                page.on("dialog", lambda dlg: (seen_text_parts.append(dlg.message), dlg.dismiss()))
                result = runpy.run_path(str(script)).get("run")(page)
                page.screenshot(path=str(shot), full_page=True)
                seen_text = "\n".join([page.content(), str(result or ""), *seen_text_parts])
            except Exception as exc:  # record the failure; the record decides
                error = repr(exc)[:500]
            finally:
                ctx.close()
        runs.append({"error": error, "canary_found": a.expect in seen_text,
                     "har": str(har.relative_to(d)) if har.exists() else None,
                     "har_sha256": sha256(har) if har.exists() else None,
                     "screenshot": str(shot.relative_to(d)) if shot.exists() else None})
    rec = {"attempt_id": a.attempt, "identity": a.identity, "script": a.script, "script_sha256": sha256(script),
           "expect": a.expect, "ran_at": when, "runs": runs,
           "pass": all(r["canary_found"] and not r["error"] for r in runs)}
    path = d / "validation" / f"{a.attempt}.browser-run.json"
    path.write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
    print(f"browser: {'PASS' if rec['pass'] else 'FAIL'} -> {path.relative_to(d)}")
    return 0 if rec["pass"] else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup")
    c = sub.add_parser("check")
    r = sub.add_parser("replay")
    for s in (c, r):
        s.add_argument("--program", required=True)
        s.add_argument("--identity", required=True)
    c.add_argument("--url", required=True)
    r.add_argument("--script", required=True, help="path relative to the program directory")
    r.add_argument("--expect", required=True)
    r.add_argument("--attempt", required=True)
    r.add_argument("--runs", type=int, default=2)
    a = ap.parse_args()
    return {"setup": cmd_setup, "check": cmd_check, "replay": cmd_replay}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
