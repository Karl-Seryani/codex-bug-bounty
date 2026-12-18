#!/usr/bin/env python3
"""Rebuild the hunt state index from JSONL records and finding markdown.

The filesystem is the source of truth. This database is a disposable projection.

The query that matters is `queue`: director-approved hypotheses without a decisive attempt.

Usage:
  reindex.py build                 rebuild hunt/state/state.db from the records
  reindex.py queue [--program P]   open director-approved hypotheses
  reindex.py blocked [--program P] blocked attempts awaiting a fixed blocker
  reindex.py leads [--program P]   leads not yet promoted or dismissed
  reindex.py recon [--program P]   missing recon evidence and last-pass state
  reindex.py enum [--program P]    missing enumeration evidence and passes
  reindex.py status [--program P]  coverage summary per program
  reindex.py summary [--program P] status plus open queue, blockers, and leads
  reindex.py all [--program P]     rebuild and print the complete resume snapshot
  reindex.py seen TERM [--program P] every hypothesis, attempt, fact, and lead mentioning TERM
"""

import argparse
import importlib.util
import json
import os
import pathlib
import re
import sqlite3
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
HUNT = ROOT / "hunt"
DB = HUNT / "state" / "state.db"

gate_spec = importlib.util.spec_from_file_location(
    "finding_gate_shared", pathlib.Path(__file__).with_name("finding-gate.py")
)
finding_gate = importlib.util.module_from_spec(gate_spec)
gate_spec.loader.exec_module(finding_gate)

DDL = """
PRAGMA foreign_keys = ON;

CREATE TABLE program (name TEXT PRIMARY KEY);

CREATE TABLE discovery_apex (
  program TEXT NOT NULL, apex TEXT NOT NULL, evidence TEXT NOT NULL,
  PRIMARY KEY (program, apex));

CREATE TABLE asset (
  program TEXT NOT NULL, kind TEXT NOT NULL, identifier TEXT NOT NULL,
  surface TEXT, source TEXT, first_seen TEXT, path TEXT,
  PRIMARY KEY (program, kind, identifier, surface));

CREATE TABLE port (
  program TEXT, asset TEXT, port INTEGER, protocol TEXT, service TEXT,
  version TEXT, source TEXT, first_seen TEXT, evidence TEXT, path TEXT);

CREATE TABLE http (
  program TEXT, url TEXT, asset TEXT, surface TEXT, status INTEGER, title TEXT, tech TEXT,
  favicon TEXT, sha256 TEXT, body_sha256 TEXT, response_path TEXT, source TEXT,
  first_seen TEXT, path TEXT);

CREATE TABLE surface_fact (
  id TEXT, program TEXT, asset TEXT, surface TEXT, area TEXT, key TEXT,
  value TEXT, none_found INTEGER DEFAULT 0, evidence TEXT, source TEXT,
  first_seen TEXT, path TEXT, PRIMARY KEY (program, id));

CREATE TABLE recon_pass (
  id TEXT, program TEXT, procedure TEXT, target TEXT,
  status TEXT, new_assets INTEGER, blocker TEXT, source TEXT, first_seen TEXT, path TEXT,
  PRIMARY KEY (program, id));

CREATE TABLE enum_pass (
  id TEXT, program TEXT, procedure TEXT, target TEXT, surface TEXT,
  status TEXT, blocker TEXT, evidence TEXT, source TEXT, first_seen TEXT, path TEXT,
  PRIMARY KEY (program, id));

CREATE TABLE applicability (
  program TEXT, surface TEXT, present TEXT, note TEXT,
  PRIMARY KEY (program, surface));

CREATE TABLE procedure_ (
  name TEXT PRIMARY KEY, phase TEXT, surface TEXT, vuln_class TEXT,
  variant TEXT, path TEXT);

CREATE TABLE hypothesis (
  id TEXT, program TEXT, asset TEXT, surface TEXT, vuln_class TEXT,
  procedure TEXT, rank INTEGER, rationale TEXT, basis TEXT, from_lead TEXT,
  created_by TEXT, created TEXT, attacker_position TEXT, source TEXT, first_seen TEXT, path TEXT,
  PRIMARY KEY (program, id));

CREATE TABLE attempt (
  id TEXT, program TEXT, hypothesis TEXT, procedure TEXT, asset TEXT, surface TEXT,
  result TEXT, blocker TEXT, evidence TEXT, control_evidence TEXT, observation TEXT, model TEXT,
  started TEXT, ended TEXT, source TEXT, first_seen TEXT, path TEXT,
  PRIMARY KEY (program, id));

CREATE TABLE lead (
  id TEXT, program TEXT, observed_in TEXT, asset TEXT,
  observation TEXT, status TEXT, promoted_to TEXT, source TEXT,
  first_seen TEXT, path TEXT,
  PRIMARY KEY (program, id));

CREATE TABLE finding (
  id TEXT, program TEXT, title TEXT, vrt_id TEXT, severity TEXT,
  status TEXT, chain TEXT, submitted TEXT, path TEXT,
  PRIMARY KEY (program, id));

CREATE TABLE chain (
  id TEXT, program TEXT, title TEXT, impact TEXT, source TEXT, first_seen TEXT, path TEXT,
  PRIMARY KEY (program, id));

CREATE INDEX ix_asset_prog ON asset(program, surface);
CREATE INDEX ix_port_asset ON port(program, asset);
CREATE INDEX ix_http_asset ON http(program, asset);
CREATE INDEX ix_fact_asset_area ON surface_fact(program, asset, area);
CREATE INDEX ix_enum_pass_target ON enum_pass(program, target, surface, procedure);
CREATE INDEX ix_hyp_asset ON hypothesis(asset, procedure);
CREATE INDEX ix_att_hyp ON attempt(hypothesis, result);
"""

# Only approved hypotheses enter the queue. A blocker or inconclusive test keeps it open.
Q_QUEUE = """
SELECT h.program, h.id, h.asset, h.surface, h.procedure, h.vuln_class, h.rank
FROM hypothesis h
JOIN procedure_ p ON p.name=h.procedure AND p.phase='exploit'
  AND p.vuln_class=h.vuln_class
WHERE (:prog IS NULL OR h.program = :prog)
  AND COALESCE(h.attacker_position, '') != ''
  AND EXISTS (SELECT 1 FROM asset a WHERE a.program=h.program
              AND a.identifier=h.asset AND a.surface=h.surface)
  AND instr(',' || p.surface || ',', ',' || h.surface || ',') > 0
  AND NOT EXISTS (
    SELECT 1 FROM attempt t WHERE t.program=h.program AND t.hypothesis=h.id
      AND t.result IN ('confirmed','ruled_out'))
  AND (SELECT COUNT(*) FROM attempt t WHERE t.program=h.program AND t.hypothesis=h.id) < 3
ORDER BY h.program, h.rank, h.id
"""

Q_BLOCKED = """
SELECT t.program, t.id, t.asset, t.procedure, t.blocker
FROM attempt t
WHERE t.result = 'blocked'
  AND (:prog IS NULL OR t.program = :prog)
  AND NOT EXISTS (
    SELECT 1 FROM attempt t2
    WHERE t2.hypothesis = t.hypothesis AND t2.program = t.program
      AND (t2.result IN ('confirmed','ruled_out') OR t2.rowid>t.rowid))
ORDER BY t.program, t.id
"""

Q_LEADS = """
SELECT program, id, asset, observation FROM lead
WHERE status = 'new' AND (:prog IS NULL OR program = :prog)
ORDER BY program, id
"""

Q_RECON = """
SELECT a.program, a.identifier, a.surface, 'ownership' AS missing
FROM asset a
WHERE (:prog IS NULL OR a.program = :prog)
  AND NOT EXISTS (SELECT 1 FROM surface_fact f WHERE f.program=a.program AND f.asset=a.identifier
                  AND f.area='ownership' AND f.key='verified' AND f.value='1'
                  AND f.evidence IS NOT NULL AND f.evidence!='')
UNION ALL
SELECT a.program, a.identifier, a.surface, 'ports' AS missing
FROM asset a
WHERE a.kind IN ('host','ip') AND (:prog IS NULL OR a.program = :prog)
  AND NOT EXISTS (SELECT 1 FROM port p WHERE p.program=a.program AND p.asset=a.identifier)
  AND NOT EXISTS (SELECT 1 FROM surface_fact f WHERE f.program=a.program AND f.asset=a.identifier
                  AND f.area='ports' AND f.none_found=1)
UNION ALL
SELECT a.program, a.identifier, a.surface, 'http' AS missing
FROM asset a
WHERE a.surface IN ('web','api') AND (:prog IS NULL OR a.program = :prog)
  AND NOT EXISTS (SELECT 1 FROM http h WHERE h.program=a.program AND h.surface=a.surface
                  AND (h.asset=a.identifier OR h.url=a.identifier))
  AND NOT EXISTS (SELECT 1 FROM surface_fact f WHERE f.program=a.program AND f.asset=a.identifier
                  AND f.area='http' AND f.none_found=1)
UNION ALL
SELECT a.program, a.identifier, a.surface, 'js' AS missing
FROM asset a
WHERE a.surface IN ('web','api') AND (:prog IS NULL OR a.program = :prog)
  AND EXISTS (SELECT 1 FROM http h WHERE h.program=a.program AND h.surface=a.surface
              AND (h.asset=a.identifier OR h.url=a.identifier))
  AND NOT EXISTS (SELECT 1 FROM surface_fact f WHERE f.program=a.program AND f.asset=a.identifier
                  AND f.surface=a.surface AND f.area='js')
UNION ALL
SELECT d.program, d.apex AS identifier, 'discovery' AS surface, 'r1-pass' AS missing
FROM discovery_apex d
WHERE (:prog IS NULL OR d.program = :prog)
  AND NOT EXISTS (SELECT 1 FROM recon_pass p WHERE p.program=d.program
                  AND p.procedure='r1-subdomain-enum' AND p.target=d.apex
                  AND p.status='complete' AND p.new_assets=0
                  AND p.rowid=(SELECT MAX(p2.rowid) FROM recon_pass p2
                               WHERE p2.program=p.program AND p2.procedure=p.procedure
                                 AND p2.target=p.target))
ORDER BY 1,2,3,4
"""


def parse_frontmatter(text):
    """Minimal YAML frontmatter parser. Uses PyYAML when available."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    block = text[3:end].lstrip("\n")
    try:
        import yaml
        got = yaml.safe_load(block)
        return got if isinstance(got, dict) else {}
    except Exception:
        pass
    out, key, buf = {}, None, []
    for raw in block.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[:1] not in " \t" and ":" in raw:
            if key and buf:
                out[key] = " ".join(buf).strip()
                buf = []
            k, _, v = raw.partition(":")
            key, v = k.strip(), v.strip()
            if v in (">", "|", ">-", "|-"):
                out[key] = ""
            elif v.startswith("[") and v.endswith("]"):
                out[key] = [i.strip() for i in v[1:-1].split(",") if i.strip()]
                key = None
            else:
                out[key] = {"null": None, "~": None, "": None,
                            "true": True, "false": False}.get(v.lower(), v.strip('"\''))
                key = None
        elif key is not None:
            buf.append(raw.strip())
    if key and buf:
        out[key] = " ".join(buf).strip()
    return out


def listed_wildcard_apexes(scope_path):
    """Discovery inputs from wildcard targets, not active authority for the apex itself."""
    if not scope_path.is_file():
        return []
    found = {}
    for line_no, line in enumerate(scope_path.read_text(errors="replace").splitlines(), 1):
        if not line.startswith("|"):
            continue
        target = line.split("|", 2)[1].strip().strip("`")
        match = re.fullmatch(r"(?:https?://)?\*\.([a-zA-Z0-9.-]+)/?", target)
        if match and ".." not in match[1] and not match[1].startswith("."):
            found.setdefault(match[1].lower(), f"scope.md#L{line_no}")
    return sorted(found.items())


def records(directory, program):
    """Yield finding frontmatter and path; bulk records are JSONL."""
    if not directory.is_dir():
        return
    for f in sorted(directory.rglob("*.md")):
        if f.name in ("MANIFEST.md", "README.md") or f.name.startswith("_"):
            continue
        fm = parse_frontmatter(f.read_text(errors="replace"))
        if fm.get("id"):
            fm.setdefault("program", program)
            yield fm, f


def validate_ready_finding(program_dir, frontmatter, finding_path):
    """Reject a ready record unless its current structured readiness gate passes."""
    if frontmatter.get("status") != "ready":
        return
    attempt_id = frontmatter.get("attempt")
    label = finding_path.relative_to(ROOT) if finding_path.is_relative_to(ROOT) else finding_path
    if not attempt_id:
        raise ValueError(f"{label}: ready finding needs an attempt ID")
    gate_path = program_dir / "validation" / f"{attempt_id}.gate.json"
    try:
        readiness = finding_gate.load_gate(gate_path)
    except ValueError as exc:
        raise ValueError(f"{label}: {exc}") from exc
    errors = finding_gate.validate_gate(program_dir, str(attempt_id), readiness)
    if errors:
        raise ValueError(f"{label}: readiness gate failed: {'; '.join(errors)}")


def s(v):
    """Scalar for sqlite."""
    if isinstance(v, (list, tuple)):
        return ",".join(str(x) for x in v)
    if isinstance(v, bool):
        return int(v)
    return v if v is None or isinstance(v, (int, float, str)) else str(v)


def jsonl_records(path, program):
    if not path.is_file():
        return
    with path.open(errors="replace") as fh:
        for line_no, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_no}: expected a JSON object")
            if row.get("program") not in (None, program):
                raise ValueError(f"{path}:{line_no}: program does not match directory")
            row["program"] = program
            yield row, f"{path.relative_to(ROOT)}:{line_no}"


JSONL_SPEC = (
    ("asset", "recon/assets.jsonl", ("program", "kind", "identifier", "surface", "source", "first_seen", "path")),
    ("port", "recon/ports.jsonl", ("program", "asset", "port", "protocol", "service", "version", "source", "first_seen", "evidence", "path")),
    ("http", "recon/http.jsonl", ("program", "url", "asset", "surface", "status", "title", "tech", "favicon", "sha256", "body_sha256", "response_path", "source", "first_seen", "path")),
    ("surface_fact", "enum/facts.jsonl", ("id", "program", "asset", "surface", "area", "key", "value", "none_found", "evidence", "source", "first_seen", "path")),
    ("recon_pass", "recon/passes.jsonl", ("id", "program", "procedure", "target", "status", "new_assets", "blocker", "source", "first_seen", "path")),
    ("enum_pass", "enum/passes.jsonl", ("id", "program", "procedure", "target", "surface", "status", "blocker", "evidence", "source", "first_seen", "path")),
    ("lead", "exploit/leads.jsonl", ("id", "program", "observed_in", "asset", "observation", "status", "promoted_to", "source", "first_seen", "path")),
    ("hypothesis", "exploit/hypotheses.jsonl", ("id", "program", "asset", "surface", "vuln_class", "procedure", "rank", "rationale", "basis", "from_lead", "created_by", "created", "attacker_position", "source", "first_seen", "path")),
    ("attempt", "exploit/attempts.jsonl", ("id", "program", "hypothesis", "procedure", "asset", "surface", "result", "blocker", "evidence", "control_evidence", "observation", "model", "started", "ended", "source", "first_seen", "path")),
    ("chain", "exploit/chains.jsonl", ("id", "program", "title", "impact", "source", "first_seen", "path")),
)

REQUIRED = {
    "asset": ("kind", "identifier", "surface", "source", "first_seen"),
    "port": ("asset", "port", "protocol", "source", "first_seen"),
    "http": ("url", "asset", "surface", "status", "response_path", "sha256", "body_sha256", "source", "first_seen"),
    "surface_fact": ("id", "asset", "area", "key", "source", "first_seen"),
    "recon_pass": ("id", "procedure", "target", "status", "new_assets", "source", "first_seen"),
    "enum_pass": ("id", "procedure", "target", "surface", "status", "evidence", "source", "first_seen"),
    "hypothesis": ("id", "asset", "surface", "vuln_class", "procedure", "rank", "rationale", "basis", "created_by", "source", "first_seen"),
    "attempt": ("id", "hypothesis", "procedure", "asset", "surface", "result", "evidence", "observation", "model", "source", "first_seen"),
    "lead": ("id", "asset", "observation", "status", "source", "first_seen"),
    "chain": ("id", "title", "impact", "source", "first_seen"),
}


def validate_row(table, row, location):
    missing = [key for key in REQUIRED[table] if row.get(key) is None or row.get(key) == ""]
    if missing:
        raise ValueError(f"{location}: missing {', '.join(missing)}")
    if table == "surface_fact" and not row.get("none_found") and row.get("value") is None:
        raise ValueError(f"{location}: fact needs value or none_found=true")
    if table == "surface_fact" and row.get("area") == "ownership" and row.get("key") == "verified":
        if row.get("value") is not True or not row.get("evidence"):
            raise ValueError(f"{location}: verified ownership needs value=true and evidence")
    if table == "recon_pass" and row.get("status") == "blocked" and not row.get("blocker"):
        raise ValueError(f"{location}: blocked pass needs blocker")
    if table == "enum_pass" and row.get("status") == "blocked" and not row.get("blocker"):
        raise ValueError(f"{location}: blocked enum pass needs blocker")
    if table == "hypothesis":
        if row.get("created_by") != "director" or not isinstance(row.get("basis"), list) or not row["basis"]:
            raise ValueError(f"{location}: hypothesis needs director approval and basis IDs")
        if isinstance(row.get("rank"), bool) or not isinstance(row.get("rank"), int) or row["rank"] < 1:
            raise ValueError(f"{location}: hypothesis rank must be a positive integer")
    if table == "attempt":
        if row.get("result") not in ("confirmed", "ruled_out", "blocked", "inconclusive"):
            raise ValueError(f"{location}: invalid attempt result")
        if row["result"] in ("confirmed", "ruled_out") and (not row.get("control_evidence") or row["control_evidence"] == row["evidence"]):
            raise ValueError(f"{location}: decisive attempt needs separate control evidence")
        if row["result"] == "blocked" and not row.get("blocker"):
            raise ValueError(f"{location}: blocked attempt needs blocker")


SURFACES = ("web", "api", "mobile-android", "mobile-ios", "desktop", "firmware", "on-prem", "source")
ENUM_AREAS = {
    "web": ("endpoints", "inputs", "auth", "objects"),
    "api": ("endpoints", "inputs", "auth", "objects"),
    "mobile-android": ("entrypoints", "inputs", "auth", "objects"),
    "mobile-ios": ("entrypoints", "inputs", "auth", "objects"),
    "desktop": ("entrypoints", "inputs", "auth", "objects"),
    "firmware": ("entrypoints", "inputs", "auth", "objects"),
    "on-prem": ("entrypoints", "inputs", "auth", "objects"),
    "source": ("entrypoints", "inputs", "auth", "objects"),
}
ENUM_PROCEDURE = {
    "endpoints": "e1-endpoint-inventory",
    "entrypoints": "e5-artifact-entrypoints",
    "inputs": "e2-input-schema",
    "auth": "e3-auth-roles",
    "roles": "e3-auth-roles",
    "objects": "e4-object-identifiers",
}


def applicability_rows(path):
    if not path.is_file():
        return []
    result = []
    for line in path.read_text(errors="replace").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[0] not in SURFACES:
            continue
        present = cells[1].lower()
        if present not in ("yes", "no", "?"):
            raise ValueError(f"{path}: {cells[0]} presence must be yes, no, or ?")
        result.append((cells[0], present, cells[2]))
    return result


def enum_evidence_exists(program, reference):
    if not reference:
        return False
    relative = pathlib.Path(str(reference).split("#", 1)[0])
    if relative.is_absolute() or not relative.parts:
        return False
    base = (HUNT / "programs" / program).resolve()
    path = (base / relative).resolve()
    return path.is_relative_to(base) and path.is_file()


def exploit_evidence_exists(program, reference):
    if not isinstance(reference, str) or not reference:
        return False
    relative = pathlib.Path(reference.split("#", 1)[0])
    if relative.is_absolute() or relative.parts[:2] != ("exploit", "raw"):
        return False
    base = (HUNT / "programs" / program / "exploit" / "raw").resolve()
    path = (HUNT / "programs" / program / relative).resolve()
    return path.is_relative_to(base) and path.is_file()


def build():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(prefix="state-", suffix=".db", dir=DB.parent, delete=False) as tmp:
        temp_db = pathlib.Path(tmp.name)
    counts = {}
    progs = [d for d in sorted((HUNT / "programs").glob("*")) if d.is_dir() and d.name != "_template"]
    try:
        cx = sqlite3.connect(temp_db)
        cx.executescript(DDL)
        for sk in sorted((HUNT / "procedures").glob("*.md")):
            fm = parse_frontmatter(sk.read_text(errors="replace"))
            phase = fm.get("phase") or ("exploit" if fm.get("vuln_class") else None)
            if phase not in ("recon", "enum", "exploit", "report"):
                continue
            vals = (fm.get("name") or sk.stem, phase, s(fm.get("surface")),
                    s(fm.get("vuln_class")), s(fm.get("variant")), str(sk.relative_to(ROOT)))
            cx.execute("INSERT OR REPLACE INTO procedure_ VALUES (?,?,?,?,?,?)", vals)
            counts["procedure_"] = counts.get("procedure_", 0) + 1
        for pd in progs:
            prog = pd.name
            cx.execute("INSERT INTO program VALUES (?)", (prog,))
            for apex, evidence in listed_wildcard_apexes(pd / "scope.md"):
                cx.execute("INSERT INTO discovery_apex VALUES (?,?,?)", (prog, apex, evidence))
            for surface, present, note in applicability_rows(pd / "applicability.md"):
                cx.execute("INSERT INTO applicability VALUES (?,?,?,?)", (prog, surface, present, note))
            for table, relpath, cols in JSONL_SPEC:
                for row, location in jsonl_records(pd / relpath, prog):
                    validate_row(table, row, location)
                    if table == "hypothesis":
                        asset = cx.execute("SELECT 1 FROM asset WHERE program=? AND identifier=? AND surface=?",
                                           (prog, row["asset"], row["surface"])).fetchone()
                        proc = cx.execute("SELECT surface,vuln_class FROM procedure_ WHERE name=? AND phase='exploit'",
                                          (row["procedure"],)).fetchone()
                        if not asset or not proc or row["surface"] not in proc[0].split(",") or row["vuln_class"] != proc[1]:
                            raise ValueError(f"{location}: hypothesis asset or procedure is not applicable")
                        for basis_id in row["basis"]:
                            found = cx.execute("SELECT asset,surface FROM surface_fact WHERE program=? AND id=? UNION SELECT asset,NULL FROM lead WHERE program=? AND id=?",
                                               (prog, basis_id, prog, basis_id)).fetchone()
                            if not found or found[0] != row["asset"] or found[1] not in (None, row["surface"]):
                                raise ValueError(f"{location}: missing or unrelated basis {basis_id}")
                    if table == "attempt":
                        parent = cx.execute("SELECT asset,surface,procedure FROM hypothesis WHERE program=? AND id=?",
                                            (prog, row["hypothesis"])).fetchone()
                        if not parent or (row["asset"], row["surface"], row["procedure"]) != parent:
                            raise ValueError(f"{location}: attempt does not match an indexed hypothesis")
                        for key in ("evidence", "control_evidence"):
                            if row.get(key) and not exploit_evidence_exists(prog, row[key]):
                                raise ValueError(f"{location}: {key} file is missing or outside exploit/raw")
                    row["path"] = location
                    vals = [s(row.get(c)) for c in cols]
                    if table == "asset":
                        cx.execute("INSERT OR IGNORE INTO asset VALUES (?,?,?,?,?,?,?)", vals)
                    elif table == "lead":
                        cx.execute("INSERT OR REPLACE INTO lead VALUES (?,?,?,?,?,?,?,?,?,?)", vals)
                    else:
                        cx.execute(f"INSERT INTO {table} VALUES ({','.join('?' * len(vals))})", vals)
                    counts[table] = counts.get(table, 0) + 1
            cols = ("id", "program", "title", "vrt_id", "severity", "status", "chain", "submitted")
            for fm, f in records(pd / "findings", prog):
                validate_ready_finding(pd, fm, f)
                vals = [s(fm.get(c)) for c in cols] + [str(f.relative_to(ROOT))]
                cx.execute("INSERT OR REPLACE INTO finding VALUES (?,?,?,?,?,?,?,?,?)", vals)
                counts["finding"] = counts.get("finding", 0) + 1
        for table in ("procedure_", "asset", "port", "http", "surface_fact", "recon_pass", "enum_pass", "applicability",
                      "hypothesis", "attempt", "lead", "chain", "finding"):
            counts[table] = cx.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        cx.commit()
        cx.close()
        os.replace(temp_db, DB)
    except Exception:
        try:
            cx.close()
        except UnboundLocalError:
            pass
        temp_db.unlink(missing_ok=True)
        raise
    print(f"built {DB.relative_to(ROOT)} from {len(progs)} program(s)")
    if not progs:
        print("  no programs yet - copy hunt/programs/_template to start one")
    for k in ("procedure_","asset","port","http","surface_fact","recon_pass","enum_pass","applicability","hypothesis","attempt","lead","chain","finding"):
        print(f"  {k.rstrip('_'):14} {counts.get(k,0)}")
    cx.close()
    return 0


def rows(sql, prog):
    if not DB.exists():
        print("No state.db. Run: reindex.py build", file=sys.stderr)
        return None
    cx = sqlite3.connect(DB)
    cx.row_factory = sqlite3.Row
    out = cx.execute(sql, {"prog": prog}).fetchall()
    cx.close()
    return out


def show(title, sql, prog, cols, empty):
    r = rows(sql, prog)
    if r is None:
        return 1
    print(f"# {title}  ({len(r)})\n")
    if not r:
        print(f"  {empty}")
        return 0
    w = [max(len(c), max((len(str(x[c] or "")) for x in r), default=0)) for c in cols]
    print("  " + "  ".join(c.ljust(w[i]) for i, c in enumerate(cols)))
    print("  " + "  ".join("-" * w[i] for i in range(len(cols))))
    for x in r:
        print("  " + "  ".join(str(x[c] or "").ljust(w[i]) for i, c in enumerate(cols)))
    return 0


def status(prog=None):
    if not DB.exists():
        print("No state.db. Run: reindex.py build", file=sys.stderr)
        return 1
    cx = sqlite3.connect(DB)
    progs = [r[0] for r in cx.execute(
        "SELECT name FROM program WHERE (? IS NULL OR name=?) ORDER BY name", (prog, prog)).fetchall()]
    if not progs:
        cx.close()
        print(f"No indexed program named {prog}." if prog else
              "No programs. Copy hunt/programs/_template to start one.")
        return 1 if prog else 0
    for p in progs:
        q = lambda sql, *a: cx.execute(sql, a).fetchone()[0]
        print(f"# {p}")
        print(f"  assets           {q('SELECT COUNT(*) FROM asset WHERE program=?', p)}")
        print(f"  port observations {q('SELECT COUNT(*) FROM port WHERE program=?', p)}")
        print(f"  http observations {q('SELECT COUNT(*) FROM http WHERE program=?', p)}")
        print(f"  facts            {q('SELECT COUNT(*) FROM surface_fact WHERE program=?', p)}")
        print(f"  recon passes     {q('SELECT COUNT(*) FROM recon_pass WHERE program=?', p)}")
        print(f"  enum passes      {q('SELECT COUNT(*) FROM enum_pass WHERE program=?', p)}")
        print(f"  hypotheses       {q('SELECT COUNT(*) FROM hypothesis WHERE program=?', p)}")
        for res in ("confirmed", "ruled_out", "blocked", "inconclusive"):
            print(f"  attempts {res:13} {q('SELECT COUNT(*) FROM attempt WHERE program=? AND result=?', p, res)}")
        open_leads = q("SELECT COUNT(*) FROM lead WHERE program=? AND status='new'", p)
        print(f"  leads open       {open_leads}")
        print(f"  findings         {q('SELECT COUNT(*) FROM finding WHERE program=?', p)}")
        for finding_status, count in cx.execute(
                "SELECT COALESCE(status,'unspecified'),COUNT(*) FROM finding WHERE program=? GROUP BY status ORDER BY status",
                (p,)).fetchall():
            print(f"  findings {finding_status:15} {count}")
        print(f"  QUEUE OUTSTANDING {len(cx.execute(Q_QUEUE, {'prog': p}).fetchall())}\n")
    cx.close()
    return 0


def capped_hidden(prog=None):
    cx = sqlite3.connect(DB)
    try:
        open_all = len(cx.execute(Q_QUEUE.replace(
            "  AND COALESCE(h.attacker_position, '') != ''\n", ""),
            {"prog": prog}).fetchall())
        return open_all - len(cx.execute(Q_QUEUE, {"prog": prog}).fetchall())
    finally:
        cx.close()


def summary(prog=None):
    """Print the compact state needed to choose the next hunt action."""
    result = status(prog)
    if result:
        return result
    checks = [
        show("Open director-approved hypotheses", Q_QUEUE, prog,
             ["program", "id", "asset", "surface", "procedure", "vuln_class", "rank"],
             "No open hypotheses. This is not a claim that all vulnerability classes were tested."),
        show("Blocked attempts awaiting a fixed blocker", Q_BLOCKED, prog,
             ["program", "id", "asset", "procedure", "blocker"], "No blocked attempts."),
        show("Leads not yet promoted or dismissed", Q_LEADS, prog,
             ["program", "id", "asset", "observation"], "No open leads."),
    ]
    return 1 if any(checks) else 0


def recon(prog):
    if not DB.exists():
        print("No state.db. Run: reindex.py build", file=sys.stderr)
        return 1
    with sqlite3.connect(DB) as check:
        programs = [r[0] for r in check.execute(
            "SELECT name FROM program WHERE (? IS NULL OR name=?) ORDER BY name", (prog, prog))]
    if not programs:
        if prog:
            print(f"No indexed program named {prog}.")
            return 1
        print("No programs indexed. Copy hunt/programs/_template to start one.")
        return 0
    missing = rows(Q_RECON, prog)
    result = show("Recon evidence missing", Q_RECON, prog,
                  ["program", "identifier", "surface", "missing"],
                  "No missing asset evidence in the index; check pass records before advancing.")
    if result:
        return result
    cx = sqlite3.connect(DB)
    q = """SELECT p.program,p.procedure,p.target,p.status,p.new_assets,p.first_seen
           FROM recon_pass p
           WHERE (? IS NULL OR p.program=?)
           ORDER BY p.program,p.first_seen DESC,p.rowid DESC"""
    passes = cx.execute(q, (prog, prog)).fetchall()
    reasons = []
    for name in programs:
        if not cx.execute("SELECT 1 FROM asset WHERE program=? LIMIT 1", (name,)).fetchone():
            reasons.append(f"{name}: no assets indexed")
        r0 = cx.execute("""SELECT 1 FROM recon_pass WHERE program=? AND
                        procedure='r0-scope-and-ownership' AND target=? AND status='complete'
                        LIMIT 1""", (name, name)).fetchone()
        if not r0:
            reasons.append(f"{name}: R0 has no completed pass")
        last = cx.execute("""SELECT procedure,target,status,new_assets FROM recon_pass
                             WHERE program=? AND procedure IN
                             ('r1-subdomain-enum','r2-cert-san-harvest','r5-js-harvest')
                             ORDER BY first_seen DESC,rowid DESC LIMIT 1""", (name,)).fetchone()
        if last is None:
            reasons.append(f"{name}: no discovery pass recorded")
        elif last[2] != "complete" or last[3] != 0:
            reasons.append(f"{name}: latest discovery pass {last[0]} on {last[1]} is {last[2]} with {last[3]} new assets")
        blocked = cx.execute("""SELECT b.procedure,b.target,b.blocker FROM recon_pass b
                                WHERE b.program=? AND b.status='blocked'
                                  AND NOT EXISTS (SELECT 1 FROM recon_pass c
                                    WHERE c.program=b.program AND c.procedure=b.procedure
                                      AND c.target=b.target
                                      AND c.rowid>b.rowid)""", (name,)).fetchall()
        for procedure, target, blocker in blocked:
            reasons.append(f"{name}: {procedure} on {target} blocked: {blocker}")
    cx.close()
    print(f"\n# Recorded recon passes ({len(passes)})")
    for row in passes[:30]:
        print("  " + " | ".join(str(x) for x in row))
    if not passes:
        print("  No completed or blocked passes recorded.")
    print("\n# Advance gate")
    for reason in reasons:
        print(f"  {reason}")
    print(f"ADVANCE READY: {'yes' if not missing and not reasons else 'no'}")
    return 0


def enumeration(prog):
    if not DB.exists():
        print("No state.db. Run: reindex.py build", file=sys.stderr)
        return 1
    cx = sqlite3.connect(DB)
    cx.row_factory = sqlite3.Row
    programs = [r[0] for r in cx.execute(
        "SELECT name FROM program WHERE (? IS NULL OR name=?) ORDER BY name", (prog, prog))]
    if not programs:
        cx.close()
        print(f"No indexed program named {prog}." if prog else "No programs indexed.")
        return 1 if prog else 0
    reasons = []
    for name in programs:
        assets = cx.execute("SELECT kind,identifier,surface FROM asset WHERE program=?", (name,)).fetchall()
        applicability = {r["surface"]: r["present"] for r in cx.execute(
            "SELECT surface,present FROM applicability WHERE program=?", (name,))}
        if not assets:
            reasons.append(f"{name}: no assets indexed")
        for surface in SURFACES:
            if surface not in applicability:
                reasons.append(f"{name}: applicability.md has no {surface} row")
        for surface, present in applicability.items():
            if present == "?":
                reasons.append(f"{name}: applicability for {surface} is undecided")
            elif present == "yes" and not any(a["surface"] == surface for a in assets):
                reasons.append(f"{name}: {surface} is declared present but has no asset")
        procedures = {r[0] for r in cx.execute("SELECT name FROM procedure_ WHERE phase='enum'")}
        for asset in assets:
            identifier, surface = asset["identifier"], asset["surface"]
            label = f"{name}: {identifier} [{surface}]"
            if surface not in ENUM_AREAS:
                reasons.append(f"{label}: no enumeration contract for this surface")
                continue
            if surface not in applicability:
                reasons.append(f"{label}: surface is absent from applicability.md")
            elif applicability[surface] == "no":
                reasons.append(f"{label}: asset conflicts with applicability.md=no")
            facts = cx.execute("""SELECT area,key,value,none_found,evidence,first_seen FROM surface_fact
                                  WHERE program=? AND asset=? AND surface=?""",
                               (name, identifier, surface)).fetchall()
            passes = cx.execute("""SELECT procedure,status,blocker,evidence,first_seen FROM enum_pass
                                   WHERE program=? AND target=? AND surface=? ORDER BY rowid""",
                                (name, identifier, surface)).fetchall()
            latest = {p["procedure"]: p for p in passes}
            required_areas = list(ENUM_AREAS[surface])
            auth_facts = [f for f in facts if f["area"] == "auth" and
                          enum_evidence_exists(name, f["evidence"])]
            if any(not f["none_found"] and f["value"] is not None for f in auth_facts):
                required_areas.append("roles")
            discovery_area = "endpoints" if surface in ("web", "api") else "entrypoints"
            for entry in (f for f in facts if f["area"] == discovery_area and not f["none_found"]):
                if not any(f["area"] == "inputs" and f["key"] == entry["key"] and
                           enum_evidence_exists(name, f["evidence"]) for f in facts):
                    reasons.append(f"{label}: inputs have no fact for {discovery_area} {entry['key']}")
            latest_discovery = max((f["first_seen"] for f in facts
                                    if f["area"] == discovery_area and
                                    enum_evidence_exists(name, f["evidence"])), default=None)
            for area in required_areas:
                proc = ENUM_PROCEDURE[area]
                if proc not in procedures:
                    reasons.append(f"{label}: procedure {proc} is not installed")
                if not any(f["area"] == area and enum_evidence_exists(name, f["evidence"]) and
                           (not f["none_found"] and f["value"] is not None if area == "roles"
                            else f["none_found"] or f["value"] is not None) for f in facts):
                    reasons.append(f"{label}: {area} has no evidence-backed fact or explicit negative")
                completed = latest.get(proc)
                if completed is None:
                    reasons.append(f"{label}: {proc} has no pass")
                elif completed["status"] == "blocked":
                    reasons.append(f"{label}: {proc} blocked: {completed['blocker']}")
                elif completed["status"] != "complete":
                    reasons.append(f"{label}: {proc} has invalid status {completed['status']}")
                elif not enum_evidence_exists(name, completed["evidence"]):
                    reasons.append(f"{label}: {proc} evidence file is missing")
                elif area in ("endpoints", "entrypoints", "inputs", "auth", "objects", "roles") and latest_discovery and \
                        latest_discovery > completed["first_seen"]:
                    reasons.append(f"{label}: {proc} predates a newly recorded {discovery_area} fact")
        blocked = cx.execute("""SELECT procedure,target,surface,blocker FROM enum_pass p
                                WHERE program=? AND status='blocked' AND NOT EXISTS (
                                  SELECT 1 FROM enum_pass p2 WHERE p2.program=p.program
                                    AND p2.procedure=p.procedure AND p2.target=p.target
                                    AND p2.surface=p.surface AND p2.rowid>p.rowid)""", (name,)).fetchall()
        for p in blocked:
            reason = f"{name}: {p['procedure']} on {p['target']} [{p['surface']}] blocked: {p['blocker']}"
            if reason not in reasons:
                reasons.append(reason)
    cx.close()
    print(f"# Enumeration outstanding ({len(reasons)})")
    for reason in reasons:
        print("  " + reason)
    print(f"ADVANCE READY: {'yes' if not reasons else 'no'}")
    return 0


def seen(term, prog=None):
    """Prior-work lookup straight from JSONL, so it works before a rebuild."""
    if not term or len(term) < 3:
        print("seen: give a search term of 3+ characters", file=sys.stderr)
        return 2
    needle = term.lower()
    programs = [HUNT / "programs" / prog] if prog else sorted(
        d for d in (HUNT / "programs").iterdir() if d.is_dir() and d.name != "_template")

    def rows(path):
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    hits = 0
    for pdir in programs:
        attempts = rows(pdir / "exploit/attempts.jsonl")
        by_hyp = {}
        for att in attempts:
            by_hyp.setdefault(att.get("hypothesis"), []).append(f"{att.get('id')}={att.get('result')}")
        sources = (
            ("hypothesis", "exploit/hypotheses.jsonl", ("target_operation", "rationale")),
            ("attempt", "exploit/attempts.jsonl", ("observation", "blocker")),
            ("fact", "enum/facts.jsonl", ("key", "value")),
            ("lead", "exploit/leads.jsonl", ("observation",)),
        )
        for kind, rel, fields in sources:
            for row in rows(pdir / rel):
                text = " ".join(str(row.get(f) or "") for f in fields)
                at = text.lower().find(needle)
                if at < 0:
                    continue
                hits += 1
                extra = ""
                if kind == "hypothesis":
                    extra = f" [{row.get('procedure')}; attempts: {', '.join(by_hyp.get(row.get('id'), [])) or 'none'}]"
                elif kind == "attempt":
                    extra = f" [{row.get('result')}; hypothesis {row.get('hypothesis')}]"
                elif kind == "lead":
                    extra = f" [{row.get('status')}]"
                snippet = text[max(0, at - 60):at + 100].replace("\n", " ")
                print(f"{pdir.name} {kind} {row.get('id')}{extra}: ...{snippet}...")
    print(f"{hits} match(es) for {term!r}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Hunt state index.")
    ap.add_argument("action", choices=[
        "build", "queue", "blocked", "leads", "recon", "enum", "status", "summary", "all", "seen"
    ])
    ap.add_argument("term", nargs="?", help="search text for seen")
    ap.add_argument("--program", default=None)
    a = ap.parse_args()
    if a.action == "seen":
        return seen(a.term, a.program)
    if a.action == "build":
        return build()
    if a.action == "status":
        return status(a.program)
    if a.action == "summary":
        return summary(a.program)
    if a.action == "all":
        if build():
            return 1
        results = (summary(a.program), recon(a.program), enumeration(a.program))
        return 1 if any(results) else 0
    if a.action == "recon":
        return recon(a.program)
    if a.action == "enum":
        return enumeration(a.program)
    if a.action == "queue":
        code = show("Open director-approved hypotheses", Q_QUEUE, a.program,
                    ["program","id","asset","surface","procedure","vuln_class","rank"],
                    "No open hypotheses. This is not a claim that all vulnerability classes were tested.")
        hidden = capped_hidden(a.program)
        if hidden:
            print(f"\nHidden: {hidden} open hypotheses with no attacker_position "
                  "(exploit-ingest now enforces each program's payout-model.md positions).")
        return code
    if a.action == "blocked":
        return show("Blocked attempts awaiting a fixed blocker", Q_BLOCKED, a.program,
                    ["program","id","asset","procedure","blocker"], "No blocked attempts.")
    if a.action == "leads":
        return show("Leads not yet promoted or dismissed", Q_LEADS, a.program,
                    ["program","id","asset","observation"], "No open leads.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
