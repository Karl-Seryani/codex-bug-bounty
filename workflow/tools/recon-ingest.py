#!/usr/bin/env python3
"""Stream normalized recon records into a program's JSONL files.

Plain input is supported for assets; other kinds take one JSON object per line.
All input is validated before any row is appended. Existing natural keys and
explicit exclusions are checked while holding an exclusive file lock.
"""

import argparse
import datetime as dt
import fcntl
import hashlib
import html.parser
import ipaddress
import json
import pathlib
import re
import socket
import sys
import urllib.parse
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROGRAMS = ROOT / "hunt" / "programs"
DEST = {
    "asset": "recon/assets.jsonl",
    "port": "recon/ports.jsonl",
    "http": "recon/http.jsonl",
    "fact": "enum/facts.jsonl",
    "lead": "exploit/leads.jsonl",
    "pass": "recon/passes.jsonl",
    "enum_pass": "enum/passes.jsonl",
}
ENUM_AREAS = {"endpoints", "entrypoints", "inputs", "auth", "roles", "objects"}
NAME = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
DATE = re.compile(r"^Read:\s*\d{4}-\d{2}-\d{2}\s*$", re.M)
EXCLUSION_BLOCK = re.compile(r"```jsonl\s*\n(.*?)\n```", re.S)
MOBILE_SURFACES = {"mobile-android", "mobile-ios"}


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def host(value):
    value = str(value).strip().rstrip(".").lower()
    if not value or any(c.isspace() for c in value) or "/" in value or "@" in value:
        raise ValueError(f"invalid hostname: {value!r}")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid hostname: {value!r}") from exc
    if len(value) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                               for x in value.split(".")):
        raise ValueError(f"invalid hostname: {value!r}")
    return value


def url(value):
    parts = urllib.parse.urlsplit(str(value).strip())
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ValueError(f"invalid HTTP URL: {value!r}")
    hostname = host(parts.hostname)
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid HTTP port: {value!r}") from exc
    netloc = f"[{hostname}]" if ":" in hostname else hostname
    if port and port != {"http": 80, "https": 443}[parts.scheme.lower()]:
        netloc += f":{port}"
    return urllib.parse.urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))


def listed_wildcard_apexes(scope_path):
    """Parents of exact wildcard target rows; only R1 pass records use these."""
    if not scope_path.is_file():
        return set()
    found = set()
    for line in scope_path.read_text(errors="replace").splitlines():
        if not line.startswith("|"):
            continue
        target = line.split("|", 2)[1].strip().strip("`")
        match = re.fullmatch(r"(?:https?://)?\*\.([a-zA-Z0-9.-]+)/?", target)
        if match and ".." not in match[1] and not match[1].startswith("."):
            found.add(match[1].lower())
    return found


def listed_mobile_stores(scope_path):
    """Exact developer or app listings named by the program, keyed by mobile surface."""
    found = {}
    if not scope_path.is_file():
        return found
    for line in scope_path.read_text(errors="replace").splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.split("|")[1:-1]]
        if len(cells) < 2:
            continue
        surface = {"Android developer apps": "mobile-android",
                   "Android app": "mobile-android",
                   "iOS developer apps": "mobile-ios",
                   "iOS app": "mobile-ios"}.get(cells[1])
        if not surface:
            continue
        try:
            listing = url(cells[0])
        except ValueError:
            continue
        parts = urllib.parse.urlsplit(listing)
        if ((surface == "mobile-android" and parts.hostname == "play.google.com"
             and (parts.path == "/store/apps/developer" or
                  (parts.path == "/store/apps/details" and
                   bool(urllib.parse.parse_qs(parts.query).get("id"))))) or
            (surface == "mobile-ios" and parts.hostname == "apps.apple.com"
             and (re.fullmatch(r"/[a-z]{2}/developer/[^/]+/id\d+", parts.path) or
                  re.fullmatch(r"/[a-z]{2}/app/.+/id\d+", parts.path)))):
            found.setdefault(surface, set()).add(listing)
    return found


class StoreLinks(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.hrefs.extend(value for key, value in attrs if key == "href" and value)


def store_raw(program_dir, reference):
    relative = pathlib.Path(str(reference))
    if (relative.is_absolute() or relative.suffix != ".raw" or
            relative.parts[:2] != ("recon", "raw")):
        raise ValueError("mobile store evidence must be a .raw file under recon/raw/")
    path = (program_dir / relative).resolve()
    if not path.is_relative_to((program_dir / "recon" / "raw").resolve()) or not path.is_file():
        raise ValueError(f"mobile store evidence does not exist: {reference}")
    return path.read_bytes()


def validate_mobile_app(row, program_dir):
    """Admit an app ID only when an exact listed developer page contains its link."""
    if row["kind"] != "app" or row["surface"] not in MOBILE_SURFACES:
        raise ValueError("mobile assets need kind=app and a mobile surface")
    required(row, "identifier", "store_url", "request_evidence", "evidence")
    identifier = str(row["identifier"]).strip()
    surface = row["surface"]
    if surface == "mobile-android":
        valid_id = re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+", identifier)
    else:
        valid_id = re.fullmatch(r"\d{5,20}", identifier)
    if not valid_id:
        raise ValueError(f"invalid {surface} app identifier: {identifier!r}")
    listing = url(row["store_url"])
    if listing not in listed_mobile_stores(program_dir / "scope.md").get(surface, set()):
        raise ValueError("mobile store URL is not an exact listed developer page")
    parts = urllib.parse.urlsplit(listing)
    request = store_raw(program_dir, row["request_evidence"])
    request_head, separator, _ = request.partition(b"\r\n\r\n")
    if not separator:
        raise ValueError("mobile store request evidence has no HTTP headers")
    lines = request_head.decode("iso-8859-1").split("\r\n")
    expected_path = parts.path + ("?" + parts.query if parts.query else "")
    if (not re.fullmatch(r"GET " + re.escape(expected_path) + r" HTTP/\d(?:\.\d)?", lines[0]) or
            not any(line.lower() == "host: " + parts.hostname for line in lines[1:])):
        raise ValueError("mobile store request does not match the listed developer page")
    response = store_raw(program_dir, row["evidence"])
    response_head, separator, body = response.partition(b"\r\n\r\n")
    if (not separator or not re.match(rb"HTTP/\d(?:\.\d)? 200(?: |\r\n)", response_head) or
            b"content-type: text/html" not in response_head.lower()):
        raise ValueError("mobile store response is not a successful HTML page")
    links = StoreLinks()
    links.feed(body.decode("utf-8", "replace"))
    found = False
    for href in links.hrefs:
        linked = urllib.parse.urlsplit(urllib.parse.urljoin(listing, href))
        if surface == "mobile-android":
            found = (linked.hostname == "play.google.com" and
                     linked.path == "/store/apps/details" and
                     identifier in urllib.parse.parse_qs(linked.query).get("id", []))
        else:
            found = (linked.hostname == "apps.apple.com" and
                     bool(re.fullmatch(r"/[a-z]{2}/app/.+/id" + re.escape(identifier), linked.path)))
        if found:
            break
    if not found:
        raise ValueError("app ID is absent from the listed developer page evidence")
    row["identifier"] = identifier
    row["store_url"] = listing


def load_mobile_apps(program_dir, rules):
    path = program_dir / "recon" / "assets.jsonl"
    if not path.is_file():
        return set()
    apps = set()
    for line in path.read_text(errors="replace").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("kind") == "app" and row.get("surface") in MOBILE_SURFACES:
            try:
                validate_mobile_app(row, program_dir)
            except (ValueError, KeyError, TypeError):
                continue
            if (excluded(row["identifier"], rules, apply_policy=False) or
                    excluded(row["store_url"], rules, apply_policy=False)):
                continue
            apps.add((row["identifier"], row["surface"]))
    return apps


def load_exclusions(program_dir, visit=False):
    """visit=True relaxes rows marked \"visit\": true (the operator's visit-only exceptions); every
    other caller gets them as plain bans."""
    path = program_dir / "exclusions.md"
    if not path.is_file():
        raise ValueError(f"missing {path}; R0 must record the program policy first")
    content = path.read_text()
    if not DATE.search(content):
        raise ValueError(f"{path} needs a 'Read: YYYY-MM-DD' policy date")
    blocks = EXCLUSION_BLOCK.findall(content)
    if len(blocks) != 1:
        raise ValueError(f"{path} needs exactly one jsonl exclusion block (empty if none)")
    rules = []
    for n, line in enumerate(blocks[0].splitlines(), 1):
        if not line.strip():
            continue
        try:
            rule = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path} exclusion line {n}: {exc}") from exc
        if not isinstance(rule, dict) or not all(rule.get(k) for k in ("type", "value", "quote")):
            raise ValueError(f"{path} exclusion line {n}: type, value, and exact policy quote required")
        typ = rule["type"]
        val = rule["value"]
        if typ in ("host", "domain"):
            val = host(val)
        elif typ == "url_prefix":
            val = url(val)
        elif typ == "cidr":
            val = str(ipaddress.ip_network(val, strict=False))
        elif typ == "url_path_prefix":
            if (not isinstance(val, str) or not val.startswith("/") or
                    not val.endswith("/") or "//" in val or "?" in val or "#" in val):
                raise ValueError(f"{path} exclusion line {n}: invalid URL path prefix")
        elif typ == "policy_allowlist":
            allowed_keys = {"hosts", "wildcards", "networks"}
            if "identifiers" in val:
                allowed_keys.add("identifiers")
            if (not isinstance(val, dict) or set(val) != allowed_keys or
                    not all(isinstance(val[k], list) for k in val) or
                    not any(val.values())):
                raise ValueError(f"{path} exclusion line {n}: invalid policy allowlist")
            val = {"hosts": tuple(host(x) for x in val["hosts"]),
                   "wildcards": tuple(host(x) for x in val["wildcards"]),
                   "networks": tuple(ipaddress.ip_network(x, strict=False)
                                     for x in val["networks"]),
                   "identifiers": tuple(val.get("identifiers", ()))}
        elif typ == "policy_target_set":
            if (not isinstance(val, dict) or set(val) != {"hosts", "repo_roots", "owned_service_domain"}
                    or not isinstance(val["hosts"], list) or not isinstance(val["repo_roots"], list)
                    or not val["hosts"] or not val["repo_roots"]):
                raise ValueError(f"{path} exclusion line {n}: invalid policy target set")
            val = {"hosts": tuple(host(x) for x in val["hosts"]),
                   "repo_roots": tuple(url(x) for x in val["repo_roots"]),
                   "owned_service_domain": host(val["owned_service_domain"])}
            if any(urllib.parse.urlsplit(x).hostname != "github.com" for x in val["repo_roots"]):
                raise ValueError(f"{path} exclusion line {n}: repository roots must be github.com URLs")
        elif typ != "identifier":
            raise ValueError(f"{path} exclusion line {n}: unsupported type {typ!r}")
        if rule.get("visit") is True:
            if typ not in ("host", "domain"):
                raise ValueError(f"{path} exclusion line {n}: visit applies only to host or domain rows")
            if visit:
                continue
        rules.append((typ, val))
    return rules


def excluded(identifier, rules, apply_policy=True):
    try:
        parts = urllib.parse.urlsplit(identifier)
        target_host = host(parts.hostname) if parts.scheme and parts.hostname else host(identifier)
    except ValueError:
        target_host = None
    for typ, val in rules:
        if typ == "policy_allowlist":
            if not apply_policy:
                continue
            allowed = identifier in val["identifiers"] or target_host in val["hosts"] or bool(
                target_host and any(target_host.endswith("." + x) for x in val["wildcards"]))
            if target_host:
                try:
                    address = ipaddress.ip_address(target_host)
                    allowed |= any(address in network for network in val["networks"])
                except ValueError:
                    pass
            if not allowed:
                return True
        if typ == "url_path_prefix" and parts.scheme in ("http", "https") and parts.path.startswith(val):
            return True
        if typ == "policy_target_set":
            if not apply_policy:
                continue
            allowed = target_host in val["hosts"] or bool(
                target_host and target_host.endswith("." + val["owned_service_domain"]))
            if parts.scheme and target_host == "github.com":
                for root in val["repo_roots"]:
                    root_parts = urllib.parse.urlsplit(root)
                    path = root_parts.path.rstrip("/")
                    if (parts.scheme.lower() == root_parts.scheme and
                            (parts.path.rstrip("/") == path or parts.path.startswith(path + "/"))):
                        allowed = True
                        break
            if not allowed:
                return True
        if typ == "identifier" and identifier == val:
            return True
        if typ == "url_prefix" and identifier.startswith(val):
            return True
        if typ == "host" and target_host == val:
            return True
        if typ == "domain" and target_host and (target_host == val or target_host.endswith("." + val)):
            return True
        if typ == "cidr" and target_host:
            try:
                if ipaddress.ip_address(target_host) in ipaddress.ip_network(val):
                    return True
            except ValueError:
                pass
    return False


def listed_policy_target(identifier, rules):
    """Listed web/network targets need no fact; callers check all exclusions first."""
    policy = [(typ, val) for typ, val in rules if typ == "policy_allowlist"]
    return bool(policy) and not excluded(identifier, policy)


def requires_created_asset(identifier, rules):
    parts = urllib.parse.urlsplit(identifier)
    try:
        target_host = host(parts.hostname) if parts.scheme and parts.hostname else host(identifier)
    except ValueError:
        return False
    return any(typ == "policy_target_set" and target_host not in val["hosts"] and
               target_host.endswith("." + val["owned_service_domain"]) for typ, val in rules)


def required(row, *keys):
    missing = [k for k in keys if row.get(k) is None or row.get(k) == ""]
    if missing:
        raise ValueError("missing " + ", ".join(missing))


def enum_evidence(program_dir, reference):
    relative = pathlib.Path(str(reference).split("#", 1)[0])
    if relative.is_absolute() or not relative.parts:
        raise ValueError("enum evidence must be a program-relative file path")
    path = (program_dir / relative).resolve()
    if not path.is_relative_to(program_dir.resolve()) or not path.is_file():
        raise ValueError(f"enum evidence file does not exist under the program: {reference}")


def load_ownership_assets(program_dir, key):
    path = program_dir / "enum" / "facts.jsonl"
    if not path.is_file():
        return set()
    assets = set()
    for line_no, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_no}: {exc}") from exc
        if (row.get("area") == "ownership" and
                row.get("key") == key and row.get("value") is True and row.get("evidence")):
            enum_evidence(program_dir, row["evidence"])
            assets.add(row.get("asset"))
    return assets


def load_created_assets(program_dir):
    """Hosts recorded as created by us. Requires evidence: a self-written
    source line is an assertion, and an assertion is not provenance."""
    path = program_dir / "recon" / "assets.jsonl"
    if not path.is_file():
        return set()
    created = set()
    for line_no, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_no}: {exc}") from exc
        if row.get("source") == "created-by-us":
            if not row.get("evidence"):
                raise ValueError(f"{path}:{line_no}: created-by-us asset needs evidence")
            enum_evidence(program_dir, row["evidence"])
            identifier = str(row.get("identifier", ""))
            parts = urllib.parse.urlsplit(identifier)
            created.add(host(parts.hostname) if parts.scheme and parts.hostname else host(identifier))
    return created


def normalize(kind, value, args, program_dir):
    if kind == "asset" and isinstance(value, str):
        value = {"identifier": value, "kind": args.kind, "surface": args.surface}
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    row = dict(value)
    row.setdefault("source", args.source)
    row.setdefault("first_seen", now())
    if kind == "asset":
        required(row, "identifier", "kind", "surface", "source")
        if row["kind"] in ("host", "ip"):
            row["identifier"] = host(row["identifier"])
        elif row["kind"] == "url":
            row["identifier"] = url(row["identifier"])
        elif row["kind"] == "app":
            validate_mobile_app(row, program_dir)
            if excluded(row["store_url"], args.exclusions, apply_policy=False):
                return None, None
        else:
            row["identifier"] = str(row["identifier"]).strip()
        key = (row["kind"], row["identifier"], row["surface"])
        target = row["identifier"]
    elif kind == "port":
        required(row, "asset", "port", "protocol", "source")
        row["asset"] = host(row["asset"])
        row["port"] = int(row["port"])
        if not 1 <= row["port"] <= 65535 or row["protocol"] not in ("tcp", "udp"):
            raise ValueError("invalid port or protocol")
        key = (row["asset"], row["port"], row["protocol"], row.get("service"), row.get("version"))
        target = row["asset"]
        if excluded(target, args.exclusions):
            return None, None
        if target not in args.verified and not listed_policy_target(target, args.exclusions):
            raise ValueError(f"ownership of {target} is not verified in enum/facts.jsonl")
    elif kind == "http":
        row.setdefault("surface", args.surface)
        required(row, "url", "surface", "status", "response_path", "source")
        row["url"] = url(row["url"])
        row["status"] = int(row["status"])
        if not 100 <= row["status"] <= 599:
            raise ValueError("invalid HTTP status")
        response = (program_dir / row["response_path"]).resolve()
        raw_dir = (program_dir / "recon" / "raw").resolve()
        if not response.is_relative_to(raw_dir) or not response.is_file():
            raise ValueError("response_path must name an existing file under recon/raw/")
        raw = response.read_bytes()
        parts = raw.split(b"\r\n\r\n", 2)
        if len(parts) != 3 or not parts[1].startswith(b"HTTP/"):
            raise ValueError("response_path does not have observed httpx request/response framing")
        row["sha256"] = hashlib.sha256(raw).hexdigest()
        row["body_sha256"] = hashlib.sha256(parts[2]).hexdigest()
        row["asset"] = host(urllib.parse.urlsplit(row["url"]).hostname)
        key = (row["url"], row["surface"], row["status"], row["body_sha256"])
        target = row["url"]
        if excluded(target, args.exclusions):
            return None, None
        if (row["asset"] not in args.verified and
                not listed_policy_target(target, args.exclusions)):
            raise ValueError(f"ownership of {row['asset']} is not verified in enum/facts.jsonl")
        snapshot_dir = raw_dir / "http"
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        snapshot = snapshot_dir / (row["sha256"] + ".txt")
        if snapshot.exists():
            if hashlib.sha256(snapshot.read_bytes()).hexdigest() != row["sha256"]:
                raise ValueError(f"stored response snapshot has wrong SHA-256: {snapshot}")
        else:
            snapshot.write_bytes(raw)
        row["response_path"] = str(snapshot.relative_to(program_dir.resolve()))
    elif kind == "fact":
        required(row, "asset", "area", "key", "source")
        row.setdefault("surface", args.surface)
        row["asset"] = str(row["asset"]).strip()
        mobile_app = (row["asset"], row["surface"]) in args.mobile_apps
        if excluded(row["asset"], args.exclusions, apply_policy=not mobile_app):
            return None, None
        if row["area"] in ENUM_AREAS | {"js"} and not row["surface"]:
            raise ValueError(f"{row['area']} fact needs surface")
        if row["area"] in ENUM_AREAS and not row.get("evidence"):
            raise ValueError(f"{row['area']} fact needs evidence")
        if row["area"] in ENUM_AREAS:
            enum_evidence(program_dir, row["evidence"])
        if row["area"] == "roles" and row.get("none_found"):
            raise ValueError("roles cannot be none_found when authentication exists")
        if row["area"] in ENUM_AREAS and row.get("value") is False:
            raise ValueError("use none_found=true for an explicit negative enum fact")
        if not isinstance(row.get("none_found", False), bool):
            raise ValueError("none_found must be a boolean")
        if row.get("none_found") and row.get("value") is not None:
            raise ValueError("none_found fact cannot also have a value")
        if not row.get("none_found") and row.get("value") is None:
            raise ValueError("fact needs value or none_found=true")
        if row["area"] == "ownership" and row["key"] == "verified":
            if row.get("value") is not True or not row.get("evidence"):
                raise ValueError("verified ownership needs value=true and evidence")
            enum_evidence(program_dir, row["evidence"])
        digest = json.dumps([args.program, row["asset"], row.get("surface"), row["area"], row["key"], row.get("value")], sort_keys=True)
        row.setdefault("id", "f-" + hashlib.sha256(digest.encode()).hexdigest()[:16])
        key = (row["id"],)
        target = row["asset"]
    elif kind == "lead":
        required(row, "asset", "observation", "status", "source")
        digest = json.dumps([args.program, row["asset"], row["observation"]], sort_keys=True)
        row.setdefault("id", "l-" + hashlib.sha256(digest.encode()).hexdigest()[:16])
        if row["status"] not in ("new", "promoted", "dismissed"):
            raise ValueError("invalid lead status")
        if row["status"] == "promoted" and not row.get("promoted_to"):
            raise ValueError("promoted lead needs promoted_to")
        key = (row["id"], row["status"], row.get("promoted_to"))
        target = row["asset"]
    elif kind == "enum_pass":
        required(row, "procedure", "target", "surface", "status", "evidence", "source")
        mobile_app = (str(row["target"]), row["surface"]) in args.mobile_apps
        if excluded(str(row["target"]), args.exclusions, apply_policy=not mobile_app):
            return None, None
        enum_evidence(program_dir, row["evidence"])
        row.setdefault("id", "ep-" + uuid.uuid4().hex)
        if row["status"] not in ("complete", "blocked"):
            raise ValueError("invalid enum pass status")
        if row["status"] == "blocked" and not row.get("blocker"):
            raise ValueError("blocked enum pass needs the exact blocker")
        key = (row["id"],)
        target = row["target"]
    else:  # pass
        required(row, "procedure", "target", "status", "new_assets", "source")
        row.setdefault("id", "rp-" + uuid.uuid4().hex)
        row["new_assets"] = int(row["new_assets"])
        if row["new_assets"] < 0 or row["status"] not in ("complete", "blocked"):
            raise ValueError("invalid pass status or new_assets")
        if row["status"] == "blocked" and not row.get("blocker"):
            raise ValueError("blocked pass needs the exact blocker")
        key = (row["id"],)
        target = row["target"]
    # A lead is an observation, not a target: an out-of-scope discovery must be
    # recordable. R0's pass target is the program slug, not a host.
    program_pass = kind == "pass" and row["procedure"] == "r0-scope-and-ownership" and target == args.program
    # R1 names the parent of a listed wildcard. The parent is a passive discovery
    # input, not an active target; the wildcard may authorize only its children.
    discovery_pass = (kind == "pass" and row["procedure"] == "r1-subdomain-enum"
                      and str(target).lower() in listed_wildcard_apexes(program_dir / "scope.md"))
    mobile_app = ((kind == "asset" and row["kind"] == "app" and
                   row["surface"] in MOBILE_SURFACES) or
                  (kind in ("fact", "enum_pass") and
                   (str(target), row["surface"]) in args.mobile_apps))
    if (not (program_pass or discovery_pass) and kind != "lead" and
            excluded(str(target), args.exclusions, apply_policy=not mobile_app)):
        return None, None
    if (not (program_pass or discovery_pass or mobile_app) and kind != "lead" and
            requires_created_asset(str(target), args.exclusions)):
        if kind == "asset":
            if row["source"] != "created-by-us":
                raise ValueError(f"customer service {target} needs source created-by-us")
            if not row.get("evidence"):
                raise ValueError(f"customer service {target} needs evidence of creation")
            enum_evidence(program_dir, row["evidence"])
        else:
            parts = urllib.parse.urlsplit(str(target))
            target_host = host(parts.hostname) if parts.scheme and parts.hostname else host(str(target))
            if target_host not in args.created:
                raise ValueError(f"customer service {target_host} is not recorded as created-by-us")
    return row, key


def existing_key(kind, row):
    if kind == "asset":
        return (row["kind"], row["identifier"], row["surface"])
    if kind == "port":
        return (row["asset"], row["port"], row["protocol"], row.get("service"), row.get("version"))
    if kind == "http":
        return (row["url"], row["surface"], row["status"], row["body_sha256"])
    if kind == "lead":
        return (row["id"], row["status"], row.get("promoted_to"))
    return (row["id"],)


def run(args, lines=None):
    if not NAME.fullmatch(args.program) or args.program == "_template":
        raise ValueError("invalid program name")
    program_dir = PROGRAMS / args.program
    if not program_dir.is_dir():
        raise ValueError(f"program directory does not exist: {program_dir}")
    args.exclusions = load_exclusions(program_dir)
    args.verified = load_ownership_assets(program_dir, "verified")
    args.created = load_created_assets(program_dir)
    args.mobile_apps = load_mobile_apps(program_dir, args.exclusions)
    pending = {}
    skipped = 0
    for line_no, line in enumerate(sys.stdin if lines is None else lines, 1):
        line = line.strip()
        if not line:
            continue
        try:
            value = line if args.type == "asset" and args.format == "plain" else json.loads(line)
            row, key = normalize(args.type, value, args, program_dir)
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"input line {line_no}: {exc}") from exc
        if row is None:
            skipped += 1
        else:
            pending.setdefault(key, row)
    path = program_dir / DEST[args.type]
    path.parent.mkdir(parents=True, exist_ok=True)
    added = 0
    with path.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        seen = set()
        for line_no, line in enumerate(fh, 1):
            if line.strip():
                try:
                    seen.add(existing_key(args.type, json.loads(line)))
                except (ValueError, KeyError, TypeError) as exc:
                    raise ValueError(f"{path} line {line_no}: {exc}") from exc
        fh.seek(0, 2)
        for key, row in pending.items():
            if key in seen:
                skipped += 1
                continue
            fh.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
            added += 1
        fh.flush()
        fcntl.flock(fh, fcntl.LOCK_UN)
    print(f"{args.type}: added {added}, skipped {skipped}, input unique {len(pending)}")
    return 0


def check_target(args):
    if not NAME.fullmatch(args.program) or args.program == "_template":
        raise ValueError("invalid program name")
    program_dir = PROGRAMS / args.program
    mode = getattr(args, "mode", None) or "test"
    rules = load_exclusions(program_dir, visit=(mode == "visit"))
    verified = load_ownership_assets(program_dir, "verified")
    created = load_created_assets(program_dir)
    target = args.check_target
    parsed = urllib.parse.urlsplit(target)
    target_host = host(parsed.hostname) if parsed.scheme and parsed.hostname else host(target)
    # The bare host is checked for host/domain/cidr bans, but NOT against the policy
    # target set: that rule is URL-aware, and a bare host can never match a path-scoped
    # repo root, so applying it here excluded every github.com target unconditionally.
    if excluded(target, rules, apply_policy=False) or excluded(target_host, rules, apply_policy=False):
        raise ValueError(f"target is explicitly out of scope{' (ban list)' if mode == 'visit' else ''}: {target}")
    if mode == "visit":
        pass  # ordinary use of a non-banned host; it is not a test target
    elif excluded(target, rules):
        raise ValueError(f"not an in-scope test target: {target} is not on the program's scope list "
                         "(not banned: --mode visit allows ordinary use, never testing)")
    if mode == "test" and requires_created_asset(target, rules) and target_host not in created:
        raise ValueError(f"customer service {target_host} is not recorded as created-by-us")
    if mode == "test" and target_host not in verified and not listed_policy_target(target, rules):
        raise ValueError(f"ownership of {target_host} is not verified in enum/facts.jsonl")
    try:
        ips = sorted({x[4][0] for x in socket.getaddrinfo(target_host, None)})
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {target_host}: {exc}") from exc
    if not ips:
        raise ValueError(f"DNS returned no address for {target_host}")
    rejected = [ip for ip in ips if excluded(ip, rules, apply_policy=False)]
    if rejected:
        raise ValueError(f"resolved address is explicitly out of scope (ban list): {', '.join(rejected)}")
    print(json.dumps({"target": target, "mode": mode, "resolved_ips": ips, "eligible": True}, sort_keys=True))
    return 0



SCHEMA_TABLE = {"asset": "asset", "port": "port", "http": "http", "fact": "surface_fact",
                "lead": "lead", "pass": "recon_pass", "enum_pass": "enum_pass"}

SCHEMA_RULES = {
    "asset": ["kind=app with a mobile surface needs store_url plus request_evidence and evidence .raw files from the exact listed developer page"],
    "fact": ["value is required unless none_found is true",
             "area=ownership key=verified needs value=true and an evidence path"],
    "pass": ["status=blocked needs blocker"],
    "enum_pass": ["status=blocked needs blocker"],
}


def print_schema():
    """Required fields per --type, so a worker never reads this file to learn them."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "reindex_schema", pathlib.Path(__file__).with_name("reindex.py"))
    ix = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ix)
    print("recon-ingest --type <t> --format jsonl   (one JSON object per line on stdin)\n")
    for t, dest in DEST.items():
        req = ix.REQUIRED.get(SCHEMA_TABLE[t], ())
        print(f"  --type {t}")
        print(f"      file     {dest}")
        print(f"      required {', '.join(req)}")
        for rule in SCHEMA_RULES.get(t, []):
            print(f"      rule     {rule}")
        print()
    print("  Fields filled for you: source, first_seen, and id where the record has one.")
    print("  enum areas: " + ", ".join(sorted(ENUM_AREAS)))
    print("  Other actions: --check-target URL | --pass-procedure NAME | --enum-pass-procedure NAME")
    return 0


def main():
    if "--schema" in sys.argv[1:]:
        return print_schema()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--program", required=True)
    ap.add_argument("--schema", action="store_true",
                    help="print required fields per --type and exit; needs no other argument")
    action = ap.add_mutually_exclusive_group(required=True)
    action.add_argument("--type", choices=tuple(DEST))
    action.add_argument("--check-target", help="check the ban list, then (mode test) the scope list and ownership, and current DNS")
    ap.add_argument("--mode", choices=("test", "visit"), default="test",
                    help="test (default): an in-scope target we may hack; visit: ordinary use of any host not on the ban list")
    action.add_argument("--pass-procedure", help="record one completed or blocked recon pass")
    action.add_argument("--enum-pass-procedure", help="record one completed or blocked enumeration pass")
    ap.add_argument("--format", choices=("plain", "jsonl"), default="jsonl")
    ap.add_argument("--kind", help="asset kind when --format plain")
    ap.add_argument("--surface", help="surface when --format plain")
    ap.add_argument("--source")
    ap.add_argument("--target", help="pass target")
    ap.add_argument("--status", choices=("complete", "blocked"), help="pass status")
    ap.add_argument("--new-assets", type=int, help="assets added by this pass")
    ap.add_argument("--blocker", help="exact obstacle for a blocked pass")
    ap.add_argument("--evidence", help="evidence path for an enumeration pass")
    args = ap.parse_args()
    try:
        if args.check_target:
            return check_target(args)
        if args.pass_procedure:
            args.type = "pass"
            args.format = "jsonl"
            args.source = args.source or args.pass_procedure
            row = {"procedure": args.pass_procedure, "target": args.target,
                   "status": args.status, "new_assets": args.new_assets,
                   "blocker": args.blocker}
            return run(args, [json.dumps(row)])
        if args.enum_pass_procedure:
            args.type = "enum_pass"
            args.format = "jsonl"
            args.source = args.source or args.enum_pass_procedure
            row = {"procedure": args.enum_pass_procedure, "target": args.target,
                   "surface": args.surface, "status": args.status,
                   "blocker": args.blocker, "evidence": args.evidence}
            return run(args, [json.dumps(row)])
        if not args.source:
            raise ValueError("--source is required for ingestion")
        return run(args)
    except ValueError as exc:
        print(f"ingest: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
