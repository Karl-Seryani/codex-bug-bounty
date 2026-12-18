#!/usr/bin/env python3
"""Run the attached PoC for real and record the result; submission-gate.py trusts only this record.

  poc-run.py --program P --attempt A --poc findings/<id>/poc.sh --expect CANARY
             [--env-file PATH] [--deps "curl jq"] [--runner docker|local] [--image ubuntu:24.04]
             [--proxy http://127.0.0.1:8080] [--timeout 300]

The PoC must work without a proxy for triagers and accept `--proxy URL` as an option. This tool
always passes `--proxy` pointing at Caido so our own runs are captured. Checks:

  - `poc.sh --help` exits 0 and documents --proxy; the script hard-codes no proxy address.
  - Two full runs (the rerun test), stdin closed, inputs from --env-file or the environment.
    Both must exit 0 and print the expected canary.
  - The run happens on Ubuntu LTS: inside docker (default, image ubuntu:24.04) or, with
    --runner local, on a machine whose /etc/os-release says Ubuntu LTS (for example Codex cloud).

Output: validation/<attempt>.poc-run.json plus one log per run. The env file stays out of the
record; keep it under exploit/secrets/ (gitignored) or pass inputs through the environment.
"""
import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import shlex
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
HARDCODED_PROXY = re.compile(
    r"(?im)^(?!\s*#)(?!.*\$\{?\w*proxy).*?(?:--proxy|\s-x|(?:https?|all)_proxy=)\s*['\"]?(?:https?://)?(?:127\.0\.0\.1|localhost)")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_os_release(text):
    return dict(re.findall(r'(?m)^([A-Z_]+)="?([^"\n]*)"?', text))


def is_ubuntu_lts(info):
    return info.get("ID") == "ubuntu" and "LTS" in info.get("VERSION", "")


def record_path(program_dir, attempt_id):
    return program_dir / "validation" / f"{attempt_id}.poc-run.json"


def record_errors(program_dir, attempt_id, poc_path):
    """What submission-gate.py calls: the recorded run must match the current script and pass."""
    path = record_path(program_dir, attempt_id)
    if not path.is_file():
        return [f"poc: no run record; run workflow/tools/poc-run.py (expected {path.relative_to(program_dir)})"]
    rec = json.loads(path.read_text())
    errors = []
    if rec.get("poc_sha256") != sha256(poc_path):
        errors.append("poc: the script changed after its recorded run; run poc-run.py again")
    if not rec.get("help_documents_proxy"):
        errors.append("poc: --help must document an optional --proxy flag")
    if rec.get("hardcoded_proxy_lines"):
        errors.append("poc: the script hard-codes a proxy; triagers must be able to run it without one")
    runs = rec.get("runs") or []
    if len(runs) < 2:
        errors.append("poc: the record needs two full runs (rerun test)")
    for i, run in enumerate(runs, 1):
        if run.get("exit") != 0:
            errors.append(f"poc: run {i} exited {run.get('exit')}")
        if not run.get("canary_found"):
            errors.append(f"poc: run {i} did not print the expected canary")
        log = program_dir / str(run.get("log", ""))
        if not log.is_file() or sha256(log) != run.get("log_sha256"):
            errors.append(f"poc: run {i} log is missing or was edited")
        elif rec.get("expect") and rec["expect"] not in log.read_text(errors="replace"):
            errors.append(f"poc: run {i} log does not contain the canary")
    if not is_ubuntu_lts(rec.get("os_release") or {}):
        errors.append("poc: the recorded run was not on Ubuntu LTS")
    if not rec.get("proxied"):
        errors.append("poc: our recorded run must go through Caido (--proxy)")
    return errors


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--program", required=True)
    ap.add_argument("--attempt", required=True)
    ap.add_argument("--poc", required=True, help="path relative to the program directory")
    ap.add_argument("--expect", required=True, help="canary the PoC must print on success")
    ap.add_argument("--env-file")
    ap.add_argument("--deps", default="curl")
    ap.add_argument("--runner", choices=("docker", "local"), default="docker")
    ap.add_argument("--image", default="ubuntu:24.04")
    ap.add_argument("--proxy", default="http://127.0.0.1:8080")
    ap.add_argument("--timeout", type=int, default=300)
    a = ap.parse_args()
    if len(a.expect) < 12:
        sys.exit("poc-run: --expect must be a unique canary of at least 12 characters")
    program_dir = ROOT / "hunt/programs" / a.program
    poc = (program_dir / a.poc).resolve()
    if not poc.is_file() or not poc.is_relative_to(program_dir.resolve()):
        sys.exit(f"poc-run: no PoC at {a.poc}")
    script = poc.read_text(errors="replace")
    hardcoded = [l.strip() for l in script.splitlines() if HARDCODED_PROXY.search(l)]

    if a.runner == "docker":
        if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
            sys.exit("poc-run: Docker is not running; start Docker Desktop, or use --runner local on an Ubuntu LTS host")
        proxy = re.sub(r"//(127\.0\.0\.1|localhost)", "//host.docker.internal", a.proxy)
        prep = f"apt-get -qq update >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y {shlex.quote(a.deps)} >/dev/null"
        base = ["docker", "run", "--rm", "-i", "-v", f"{poc.parent}:/poc:ro", "-w", "/poc"]
        if a.env_file:
            base += ["--env-file", str(pathlib.Path(a.env_file).resolve())]

        def run(cmd):
            inner = f"{prep} && {cmd}"
            return subprocess.run(base + [a.image, "bash", "-c", inner], stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=a.timeout + 300)
        os_text = run("cat /etc/os-release; bash --version | head -1; curl --version | head -1").stdout
        target = f"/poc/{poc.name}"
    else:
        proxy = a.proxy
        env_prefix = f"set -a; . {shlex.quote(str(pathlib.Path(a.env_file).resolve()))}; set +a; " if a.env_file else ""

        def run(cmd):
            return subprocess.run(["bash", "-c", env_prefix + cmd], stdin=subprocess.DEVNULL, cwd=poc.parent,
                                  capture_output=True, text=True, timeout=a.timeout)
        os_text = run("cat /etc/os-release 2>/dev/null; bash --version | head -1; curl --version | head -1").stdout
        target = str(poc)
    os_info = parse_os_release(os_text)
    if not is_ubuntu_lts(os_info):
        sys.exit(f"poc-run: runner is not Ubuntu LTS ({os_info.get('PRETTY_NAME', 'unknown')}); "
                 "use --runner docker with Docker running, or run on an Ubuntu LTS host")

    help_out = run(f"bash {shlex.quote(target)} --help")
    help_ok = help_out.returncode == 0 and "--proxy" in (help_out.stdout + help_out.stderr)
    out_dir = program_dir / "validation"
    out_dir.mkdir(exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    runs = []
    for i in (1, 2):
        res = run(f"bash {shlex.quote(target)} --proxy {shlex.quote(proxy)}")
        log = out_dir / f"{a.attempt}.poc-run-{stamp}-{i}.log"
        log.write_text(f"$ poc.sh --proxy {proxy}\n--- stdout\n{res.stdout}\n--- stderr\n{res.stderr}\n--- exit {res.returncode}\n")
        runs.append({"exit": res.returncode, "canary_found": a.expect in res.stdout,
                     "log": str(log.relative_to(program_dir)), "log_sha256": sha256(log)})
    rec = {
        "attempt_id": a.attempt, "poc": a.poc, "poc_sha256": sha256(poc), "expect": a.expect,
        "ran_at": stamp, "runner": a.runner, "image": a.image if a.runner == "docker" else None,
        "os_release": {k: os_info.get(k) for k in ("ID", "VERSION", "PRETTY_NAME")},
        "tool_versions": [l for l in os_text.splitlines() if l.startswith(("GNU bash", "curl "))],
        "proxied": True, "proxy": proxy, "help_documents_proxy": help_ok,
        "hardcoded_proxy_lines": hardcoded, "runs": runs,
    }
    record_path(program_dir, a.attempt).write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
    errors = record_errors(program_dir, a.attempt, poc)
    print("poc-run: PASS" if not errors else "poc-run: FAIL\n  " + "\n  ".join(errors))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
