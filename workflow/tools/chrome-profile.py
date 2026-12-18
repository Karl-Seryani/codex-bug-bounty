#!/usr/bin/env python3
"""One isolated Chrome profile per test identity, routed through Caido with a ban-list PAC.

Each identity gets its own user-data-dir, so cookies, CSRF tokens, and logins never mix between
accounts. The PAC blackholes every host on the program's ban list (explicitly out of scope) and
sends everything else through Caido (127.0.0.1:8080). That is the subresource guard: a banned CDN
or third-party host fails inside the browser instead of being contacted. Hosts that are neither
banned nor in scope load normally; they are visited, never tested.

  chrome-profile.py launch --program P --identity I [--dry-run]
  chrome-profile.py pac    --program P
  chrome-profile.py whoami --program P --file exploit/raw/<response>   (session check)

Install the Codex Chrome extension once in each profile if Codex should drive it.
"""
import argparse
import base64
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
PROFILES = pathlib.Path.home() / ".codex-bb-chrome"
CAIDO = "PROXY 127.0.0.1:8080"
BLACKHOLE = "PROXY 127.0.0.1:9"


def policy(program_dir):
    """Ban list only: host and domain rows of exclusions.md."""
    text = (program_dir / "exclusions.md").read_text()
    block = re.search(r"```jsonl\n(.*?)```", text, re.S)
    hosts, domains = [], []
    for line in (block.group(1).splitlines() if block else []):
        if line.strip():
            rule = json.loads(line)
            if rule.get("visit") is True:
                continue  # visit-only: loads normally, never tested
            if rule.get("type") == "host":
                hosts.append(rule["value"])
            elif rule.get("type") == "domain":
                domains.append(rule["value"])
    return sorted(set(hosts)), sorted(set(domains))


def build_pac(program_dir):
    hosts, domains = policy(program_dir)
    j = json.dumps
    return f"""function FindProxyForURL(url, host) {{
  host = host.toLowerCase();
  var banHosts = {j(hosts)}, banDomains = {j(domains)};
  for (var i = 0; i < banHosts.length; i++) if (host === banHosts[i]) return "{BLACKHOLE}";
  for (var i = 0; i < banDomains.length; i++)
    if (host === banDomains[i] || dnsDomainIs(host, "." + banDomains[i])) return "{BLACKHOLE}";
  return "{CAIDO}";
}}
"""


def pdir(program):
    d = ROOT / "hunt/programs" / program
    if not d.is_dir():
        sys.exit(f"chrome-profile: unknown program {program}")
    return d


def cmd_pac(a):
    print(build_pac(pdir(a.program)), end="")
    return 0


def cmd_launch(a):
    d = pdir(a.program)
    ids = {i["id"] for i in json.loads((d / "identities.json").read_text())["identities"]} | {"anonymous"}
    if a.identity not in ids:
        sys.exit(f"chrome-profile: {a.identity} is not in identities.json")
    profile = PROFILES / f"{a.program}-{a.identity}"
    profile.mkdir(parents=True, exist_ok=True)
    pac = build_pac(d)
    (profile / "proxy.pac").write_text(pac)
    data_url = "data:application/x-ns-proxy-autoconfig;base64," + base64.b64encode(pac.encode()).decode()
    cmd = [CHROME, f"--user-data-dir={profile}", f"--proxy-pac-url={data_url}", "--no-first-run",
           "--no-default-browser-check", "--disable-background-networking", "--disable-sync",
           "--disable-component-update", "--metrics-recording-only", "about:blank"]
    if a.dry_run:
        print(json.dumps({"profile": str(profile), "command": cmd[:2] + ["--proxy-pac-url=<pac>"] + cmd[3:]}, indent=1))
        return 0
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    print(f"launched {a.identity} in {profile}; verify one Caido row and the expected principal (whoami) before testing")
    return 0


def cmd_whoami(a):
    d = pdir(a.program)
    path = (d / a.file).resolve()
    if not path.is_file():
        sys.exit(f"chrome-profile: no such file {a.file}")
    text = path.read_text(errors="replace")
    hits = [i["id"] for i in json.loads((d / "identities.json").read_text())["identities"]
            if any(str(p) in text for p in i.get("principals", []))]
    stats = re.findall(r"(?im)^x-stats-userid:\s*(\S+)", text)
    print(json.dumps({"identities_seen": hits, "x_stats_userid": stats}))
    return 0 if len(hits) == 1 else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("launch", "pac", "whoami"):
        s = sub.add_parser(name)
        s.add_argument("--program", required=True)
        if name == "launch":
            s.add_argument("--identity", required=True)
            s.add_argument("--dry-run", action="store_true")
        if name == "whoami":
            s.add_argument("--file", required=True)
    a = ap.parse_args()
    return {"launch": cmd_launch, "pac": cmd_pac, "whoami": cmd_whoami}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
