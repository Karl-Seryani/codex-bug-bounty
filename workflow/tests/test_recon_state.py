"""Controlled, offline checks for recon ingestion and the derived index."""

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, TOOLS / file)
    got = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(got)
    return got


class ReconStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.ingest = module("ingest", "recon-ingest.py")
        self.ingest.PROGRAMS = self.root / "hunt" / "programs"
        self.reindex = module("reindex", "reindex.py")
        self.reindex.ROOT = self.root
        self.reindex.HUNT = self.root / "hunt"
        self.reindex.DB = self.reindex.HUNT / "state" / "state.db"
        self.program = self.ingest.PROGRAMS / "demo"
        self.program.mkdir(parents=True)
        self.program.joinpath("exclusions.md").write_text(
            '# Exclusions\nRead: 2026-11-02\n```jsonl\n'
            + json.dumps({"type": "domain", "value": "excluded.test",
                          "quote": "Do not test excluded.test"}) + '\n```\n')
        self.program.joinpath("scope.md").write_text("fixture ownership observation\n")
        evidence = self.program / "enum/raw"
        evidence.mkdir(parents=True)
        evidence.joinpath("observed.txt").write_text("fixture observation\n")
        evidence.joinpath("artifact.txt").write_text("fixture artifact inspection\n")

    def write(self, kind, lines, fmt="jsonl", source="fixture", asset_kind=None, surface=None):
        args = argparse.Namespace(program="demo", type=kind, format=fmt, source=source,
                                  kind=asset_kind, surface=surface)
        with patch("sys.stdin", io.StringIO(lines)), contextlib.redirect_stdout(io.StringIO()):
            return self.ingest.run(args)

    def rows(self, rel):
        path = self.program / rel
        return [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.exists() else []

    def test_exclusions_deduplication_and_atomic_validation(self):
        self.write("asset", "A.Example.Test\na.example.test\nx.excluded.test\n",
                   "plain", asset_kind="host", surface="web")
        self.write("asset", "a.example.test\n", "plain", source="second",
                   asset_kind="host", surface="web")
        self.assertEqual([r["identifier"] for r in self.rows("recon/assets.jsonl")],
                         ["a.example.test"])
        with self.assertRaisesRegex(ValueError, "input line 2"):
            self.write("asset", "valid.test\nbad host\n", "plain",
                       asset_kind="host", surface="web")
        self.assertEqual(len(self.rows("recon/assets.jsonl")), 1)
        self.write("fact", json.dumps({"asset": "x.excluded.test", "surface": "web",
                                       "area": "endpoints", "key": "GET /",
                                       "value": "http://x.excluded.test/",
                                       "evidence": "enum/raw/missing.txt"}) + "\n")
        self.assertEqual(self.rows("enum/facts.jsonl"), [])

    def test_ownership_and_response_evidence(self):
        self.write("asset", "a.example.test\n", "plain", asset_kind="host", surface="web")
        raw = self.program / "recon/raw"
        raw.mkdir(parents=True)
        (raw / "response.txt").write_bytes(
            b"GET / HTTP/1.1\r\nHost: a.example.test\r\n\r\n"
            b"HTTP/1.1 403 Forbidden\r\nDate: today\r\n\r\nDenied")
        http = json.dumps({"url": "http://a.example.test", "status": 403,
                           "response_path": str(raw / "response.txt")}) + "\n"
        with self.assertRaisesRegex(ValueError, "ownership"):
            self.write("http", http, surface="web")
        self.write("fact", json.dumps({"asset": "a.example.test", "area": "ownership",
                                       "key": "verified", "value": True,
                                       "evidence": "scope.md#L1"}) + "\n")
        self.write("http", http, surface="web")
        row = self.rows("recon/http.jsonl")[0]
        self.assertEqual(row["status"], 403)
        snapshot = self.program / row["response_path"]
        self.assertEqual(snapshot.parent, raw / "http")
        self.assertEqual(hashlib.sha256(snapshot.read_bytes()).hexdigest(), row["sha256"])
        self.assertEqual(len(row["sha256"]), 64)
        self.assertEqual(len(row["body_sha256"]), 64)
        (raw / "response.txt").write_bytes(
            b"GET / HTTP/1.1\r\nHost: a.example.test\r\n\r\n"
            b"HTTP/1.1 403 Forbidden\r\nDate: tomorrow\r\n\r\nDenied")
        self.write("http", http, surface="web")
        self.assertEqual(len(self.rows("recon/http.jsonl")), 1)
        self.assertEqual(hashlib.sha256(snapshot.read_bytes()).hexdigest(), row["sha256"])

    def test_index_isolation_and_failed_rebuild_keeps_old_index(self):
        for name in ("one", "two"):
            d = self.ingest.PROGRAMS / name
            d.mkdir()
            path = d / "recon/assets.jsonl"
            path.parent.mkdir()
            path.write_text(json.dumps({"kind": "host", "identifier": name + ".test",
                                        "surface": "web", "source": "fixture",
                                        "first_seen": "2026-11-02T00:00:00Z"}) + "\n")
            facts = d / "enum/facts.jsonl"
            facts.parent.mkdir()
            facts.write_text(json.dumps({"id": "f-1", "asset": name + ".test",
                                         "area": "ports", "key": "scan", "none_found": True,
                                         "source": "fixture", "first_seen": "2026-11-02T00:00:00Z"}) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.reindex.build()
        with sqlite3.connect(self.reindex.DB) as cx:
            self.assertEqual(cx.execute("SELECT COUNT(*) FROM asset").fetchone()[0], 2)
            self.assertEqual(cx.execute("SELECT COUNT(*) FROM surface_fact").fetchone()[0], 2)
        bad = self.ingest.PROGRAMS / "one/recon/assets.jsonl"
        bad.write_text("{bad}\n")
        with self.assertRaisesRegex(ValueError, "assets.jsonl:1"):
            self.reindex.build()
        with sqlite3.connect(self.reindex.DB) as cx:
            self.assertEqual(cx.execute("SELECT COUNT(*) FROM asset").fetchone()[0], 2)

    def test_js_links_use_stored_response_and_hash(self):
        links = module("js_links", "recon-js-links.py")
        body = (b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n"
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                b"<script src='/app.js'></script><script src='https://cdn.test/lib.js'></script>")
        path = self.root / "response.txt"
        path.write_bytes(body)
        digest = hashlib.sha256(body).hexdigest()
        self.assertEqual(links.extract(path, "https://app.test/page", digest),
                         ["https://app.test/app.js", "https://cdn.test/lib.js"])
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            links.extract(path, "https://app.test/page", "0" * 64)

    def test_preflight_checks_resolved_cidr_exclusions(self):
        self.write("fact", json.dumps({"asset": "localhost", "area": "ownership",
                                       "key": "verified", "value": True,
                                       "evidence": "scope.md#L1"}) + "\n")
        args = argparse.Namespace(program="demo", check_target="localhost")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.ingest.check_target(args)
        self.assertTrue(json.loads(output.getvalue())["eligible"])
        path = self.program / "exclusions.md"
        path.write_text(path.read_text().replace(
            "\n```\n", '\n' + json.dumps({"type": "cidr", "value": "127.0.0.0/8",
                                              "quote": "No loopback testing"}) + '\n```\n'))
        with self.assertRaisesRegex(ValueError, "resolved address is explicitly out of scope"):
            self.ingest.check_target(args)

    def test_allowlisted_targets_and_cross_host_path_exclusions(self):
        self.program.joinpath("exclusions.md").write_text(
            '# Exclusions\nRead: 2026-11-03\n```jsonl\n'
            + json.dumps({"type": "policy_allowlist", "value": {
                "hosts": ["mein.example.org"],
                "wildcards": ["example.org"],
                "networks": ["198.18.0.0/16"]},
                "quote": "Only listed targets are authorized"}) + "\n"
            + json.dumps({"type": "url_path_prefix", "value": "/arcgis/",
                          "quote": "https://*/arcgis/*"}) + "\n"
            + json.dumps({"type": "host", "value": "blocked.example.org",
                          "quote": "Do not test blocked.example.org"}) + "\n"
            + json.dumps({"type": "cidr", "value": "198.18.188.0/22",
                          "quote": "Public Network excluded"}) + '\n```\n')
        rules = self.ingest.load_exclusions(self.program)
        for target in ("mein.example.org", "https://new.example.org/ok",
                       "198.18.1.10", "https://new.example.org/arcgiss/"):
            self.assertFalse(self.ingest.excluded(target, rules), target)
        for target in ("example.org", "other.test", "https://other.test/",
                       "https://blocked.example.org/",
                       "https://new.example.org/arcgis/items",
                       "https://mein.example.org/arcgis/items", "198.18.188.5",
                       "203.0.113.1"):
            self.assertTrue(self.ingest.excluded(target, rules), target)
        self.write("asset", "new.example.org\nother.test\n", "plain",
                   asset_kind="host", surface="web")
        self.assertEqual([r["identifier"] for r in self.rows("recon/assets.jsonl")],
                         ["new.example.org"])
        self.assertEqual(self.ingest.load_ownership_assets(self.program, "verified"), set())
        with patch.object(self.ingest.socket, "getaddrinfo",
                          return_value=[(None, None, None, None, ("198.18.1.10", 0))]):
            with contextlib.redirect_stdout(io.StringIO()):
                self.ingest.check_target(argparse.Namespace(
                    program="demo", check_target="https://new.example.org/ok"))
                self.ingest.check_target(argparse.Namespace(
                    program="demo", check_target="https://mein.example.org/ok"))
            with self.assertRaisesRegex(ValueError, "explicitly out of scope"):
                self.ingest.check_target(argparse.Namespace(
                    program="demo", check_target="https://new.example.org/arcgis/items"))
            with self.assertRaisesRegex(ValueError, "not an in-scope test target"):
                self.ingest.check_target(argparse.Namespace(
                    program="demo", check_target="https://other.test/"))
            # a host on neither list may be visited, never tested
            self.assertEqual(self.ingest.check_target(argparse.Namespace(
                program="demo", check_target="https://other.test/", mode="visit")), 0)
            with self.assertRaisesRegex(ValueError, "explicitly out of scope"):
                self.ingest.check_target(argparse.Namespace(
                    program="demo", check_target="https://new.example.org/arcgis/items", mode="visit"))
            with self.assertRaisesRegex(ValueError, "explicitly out of scope"):
                self.ingest.check_target(argparse.Namespace(
                    program="demo", check_target="https://blocked.example.org/"))
        with patch.object(self.ingest.socket, "getaddrinfo",
                          return_value=[(None, None, None, None, ("198.18.188.5", 0))]):
            with self.assertRaisesRegex(ValueError, "resolved address is explicitly out of scope"):
                self.ingest.check_target(argparse.Namespace(
                    program="demo", check_target="https://new.example.org/ok"))

        self.write("port", json.dumps({"asset": "new.example.org", "port": 443,
                                        "protocol": "tcp"}) + "\n")
        self.assertEqual(len(self.rows("recon/ports.jsonl")), 1)
        raw = self.program / "recon/raw"
        raw.mkdir(exist_ok=True)
        (raw / "listed-response.txt").write_bytes(
            b"GET /ok HTTP/1.1\r\nHost: new.example.org\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        self.write("http", json.dumps({"url": "https://new.example.org/ok", "status": 200,
                                        "response_path": "recon/raw/listed-response.txt"}) + "\n",
                   surface="web")
        self.assertEqual(len(self.rows("recon/http.jsonl")), 1)

    def test_mobile_app_ids_need_exact_listed_store_page_evidence(self):
        android = "https://play.google.com/store/apps/developer?id=Example+Dev&hl=de_AT"
        ios = "https://apps.apple.com/at/developer/example-dev/id100000001"
        self.program.joinpath("scope.md").write_text(
            "| Target | Category | Payout |\n|---|---|---|\n"
            f"| `{android}` | Android developer apps | same |\n"
            f"| `{ios}` | iOS developer apps | same |\n")
        self.program.joinpath("exclusions.md").write_text(
            '# Exclusions\nRead: 2026-11-03\n```jsonl\n'
            + json.dumps({"type": "policy_allowlist", "value": {
                "hosts": ["www.example.org"], "wildcards": ["example.org"],
                "networks": []}, "quote": "Only listed web targets"}) + '\n```\n')
        raw = self.program / "recon/raw"
        raw.mkdir(parents=True)
        (raw / "android-request.raw").write_bytes(
            b"GET /store/apps/developer?id=Example+Dev&hl=de_AT HTTP/1.1\r\n"
            b"Host: play.google.com\r\n\r\n")
        (raw / "android-response.raw").write_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
            b'<a href="/store/apps/details?id=org.example.app">Example Dev</a>')
        (raw / "ios-request.raw").write_bytes(
            b"GET /at/developer/example-dev/id100000001 HTTP/1.1\r\n"
            b"Host: apps.apple.com\r\n\r\n")
        (raw / "ios-response.raw").write_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
            b'<a href="https://apps.apple.com/at/app/example-dev/id1000000002">Example Dev</a>')

        def app(identifier, surface, store, prefix):
            return {"kind": "app", "identifier": identifier, "surface": surface,
                    "store_url": store, "request_evidence": f"recon/raw/{prefix}-request.raw",
                    "evidence": f"recon/raw/{prefix}-response.raw"}

        android_app = app("org.example.app", "mobile-android", android, "android")
        ios_app = app("1000000002", "mobile-ios", ios, "ios")
        self.write("asset", json.dumps(android_app) + "\n", source="official-store")
        self.write("asset", json.dumps(ios_app) + "\n", source="official-store")
        self.assertEqual({(r["identifier"], r["surface"]) for r in self.rows("recon/assets.jsonl")},
                         {("org.example.app", "mobile-android"), ("1000000002", "mobile-ios")})
        self.assertTrue(self.ingest.excluded("https://play.google.com/", self.ingest.load_exclusions(self.program)))
        self.write("asset", "play.google.com\n", "plain", asset_kind="host", surface="web")
        self.assertEqual(len(self.rows("recon/assets.jsonl")), 2)

        self.write("fact", json.dumps({"asset": "org.example.app", "surface": "mobile-android",
                                        "area": "ownership", "key": "verified", "value": True,
                                        "evidence": "scope.md#L3"}) + "\n")
        self.write("fact", json.dumps({"asset": "org.example.app", "surface": "mobile-android",
                                        "area": "entrypoints", "key": "deeplink", "value": "example://open",
                                        "evidence": "enum/raw/artifact.txt"}) + "\n")
        self.write("enum_pass", json.dumps({"procedure": "e5-artifact-entrypoints",
                                             "target": "org.example.app", "surface": "mobile-android",
                                             "status": "complete", "evidence": "enum/raw/artifact.txt"}) + "\n")
        self.assertEqual(len(self.rows("enum/facts.jsonl")), 2)
        self.assertEqual(len(self.rows("enum/passes.jsonl")), 1)
        self.write("fact", json.dumps({"asset": "unlisted.app", "surface": "mobile-android",
                                        "area": "ownership", "key": "verified", "value": True,
                                        "evidence": "scope.md#L3"}) + "\n")
        self.assertEqual(len(self.rows("enum/facts.jsonl")), 2)

        for bad in (app("unlisted.app", "mobile-android", android, "android"),
                    app("org.example.app", "mobile-ios", ios, "ios"),
                    app("org.example.app", "mobile-android", "https://play.google.com/store/apps/developer?id=Other", "android")):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "input line 1"):
                self.write("asset", json.dumps(bad) + "\n", source="official-store")
        (raw / "wrong-request.raw").write_bytes(
            b"GET /store/apps/developer?id=Other HTTP/1.1\r\nHost: play.google.com\r\n\r\n")
        (raw / "wrong-response.raw").write_bytes(
            b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\n"
            b'<a href="/store/apps/details?id=org.example.app">Example Dev</a>')
        for field, evidence in (("request_evidence", "recon/raw/wrong-request.raw"),
                                ("evidence", "recon/raw/wrong-response.raw")):
            bad = dict(android_app, **{field: evidence})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "input line 1"):
                self.write("asset", json.dumps(bad) + "\n", source="official-store")
        self.assertEqual(len(self.rows("recon/assets.jsonl")), 2)
        exclusions = self.program / "exclusions.md"
        exclusions.write_text(exclusions.read_text().replace(
            "\n```\n", "\n" + json.dumps({"type": "identifier", "value": "org.example.app",
                                          "quote": "Do not test this app"}) + "\n```\n"))
        self.write("fact", json.dumps({"asset": "org.example.app", "surface": "mobile-android",
                                        "area": "inputs", "key": "form", "value": "name",
                                        "evidence": "enum/raw/artifact.txt"}) + "\n")
        self.assertEqual(len(self.rows("enum/facts.jsonl")), 2)

    def test_mobile_app_id_accepts_exact_direct_store_page(self):
        ios = "https://apps.apple.com/us/app/example/id1000000002"
        self.program.joinpath("scope.md").write_text(
            "| Target | Category | Authority |\n|---|---|---|\n"
            f"| `{ios}` | iOS app | structured scope |\n")
        self.program.joinpath("exclusions.md").write_text(
            '# Exclusions\nRead: 2026-11-03\n```jsonl\n'
            + json.dumps({"type": "policy_allowlist", "value": {
                "hosts": [], "wildcards": ["example.test"], "networks": []},
                "quote": "Only listed targets"}) + '\n```\n')
        raw = self.program / "recon/raw"
        raw.mkdir(parents=True)
        (raw / "ios-direct-request.raw").write_bytes(
            b"GET /us/app/example/id1000000002 HTTP/1.1\r\n"
            b"Host: apps.apple.com\r\n\r\n")
        (raw / "ios-direct-response.raw").write_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
            b'<a href="https://apps.apple.com/us/app/example/id1000000002">Example</a>')
        row = {"kind": "app", "identifier": "1000000002", "surface": "mobile-ios",
               "store_url": ios, "request_evidence": "recon/raw/ios-direct-request.raw",
               "evidence": "recon/raw/ios-direct-response.raw"}
        self.write("asset", json.dumps(row) + "\n", source="official-store")
        self.assertEqual(self.rows("recon/assets.jsonl")[0]["identifier"], "1000000002")

    def test_created_service_needs_observed_creation_and_ownership(self):
        self.program.joinpath("exclusions.md").write_text(
            '# Exclusions\nRead: 2026-11-02\n```jsonl\n'
            + json.dumps({"type": "policy_target_set", "value": {
                "hosts": ["regatta.example.test"],
                "repo_roots": ["https://github.com/ExampleOrg"],
                "owned_service_domain": "examplecloud.test"},
                "quote": "Only listed hosts and customer-created services are authorized"})
            + '\n```\n')
        target = "mine.examplecloud.test"
        asset = {"kind": "host", "identifier": target, "surface": "api"}
        with self.assertRaisesRegex(ValueError, "needs source created-by-us"):
            self.write("asset", json.dumps(asset) + "\n")
        with self.assertRaisesRegex(ValueError, "needs evidence of creation"):
            self.write("asset", json.dumps(asset) + "\n", source="created-by-us")
        asset["evidence"] = "enum/raw/observed.txt"
        self.write("asset", json.dumps(asset) + "\n", source="created-by-us")
        self.assertEqual(self.ingest.load_created_assets(self.program), {target})
        args = argparse.Namespace(program="demo", check_target=target)
        with self.assertRaisesRegex(ValueError, "ownership"):
            self.ingest.check_target(args)
        with self.assertRaisesRegex(ValueError, "evidence file does not exist"):
            self.write("fact", json.dumps({"asset": target, "area": "ownership",
                                           "key": "verified", "value": True,
                                           "evidence": "enum/raw/missing.txt"}) + "\n")
        self.write("fact", json.dumps({"asset": target, "area": "ownership",
                                       "key": "verified", "value": True,
                                       "evidence": "enum/raw/observed.txt"}) + "\n")
        with patch.object(self.ingest.socket, "getaddrinfo",
                          return_value=[(None, None, None, None, ("127.0.0.1", 0))]):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.ingest.check_target(args)
            with contextlib.redirect_stdout(io.StringIO()) as url_output:
                self.ingest.check_target(argparse.Namespace(program="demo",
                                                           check_target=f"https://{target}/api"))
        self.assertTrue(json.loads(output.getvalue())["eligible"])
        self.assertTrue(json.loads(url_output.getvalue())["eligible"])
        with self.assertRaisesRegex(ValueError, "not recorded as created-by-us"):
            self.ingest.check_target(argparse.Namespace(program="demo",
                                                        check_target="other.examplecloud.test"))
        rules = self.ingest.load_exclusions(self.program)
        self.assertFalse(self.ingest.excluded("https://github.com/ExampleOrg/example", rules))
        self.assertTrue(self.ingest.excluded("https://github.com/ExampleOrg-Labs/example", rules))
        self.assertTrue(self.ingest.excluded("unlisted.example.test", rules))
        self.write("lead", json.dumps({"asset": "unlisted.example.test",
                                       "observation": "outside the policy target set",
                                       "status": "new"}) + "\n")
        self.assertEqual(len(self.rows("exploit/leads.jsonl")), 1)

    def test_recon_cannot_advance_with_no_assets_or_blocked_r0(self):
        for procedure, target in (("r0-scope-and-ownership", "demo"),
                                  ("r1-subdomain-enum", "example.test")):
            self.write("pass", json.dumps({"procedure": procedure, "target": target,
                                           "status": "complete", "new_assets": 0}) + "\n")

        def recon_status():
            with contextlib.redirect_stdout(io.StringIO()):
                self.reindex.build()
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.reindex.recon("demo")
            return output.getvalue()

        self.assertIn("no assets indexed", recon_status())
        self.assertIn("ADVANCE READY: no", recon_status())
        self.write("pass", json.dumps({"procedure": "r0-scope-and-ownership",
                                       "target": "demo", "status": "blocked", "new_assets": 0,
                                       "blocker": "test account login failed"}) + "\n")
        self.assertIn("test account login failed", recon_status())
        self.write("pass", json.dumps({"procedure": "r0-scope-and-ownership",
                                       "target": "demo", "status": "blocked", "new_assets": 0,
                                       "blocker": "account works; no service exists"}) + "\n")
        self.assertIn("account works; no service exists", recon_status())
        self.assertNotIn("test account login failed", recon_status())

    def test_pass_and_lead_state_transition(self):
        args = argparse.Namespace(program="demo", type="pass", format="jsonl", source="fixture",
                                  kind=None, surface=None)
        row = {"procedure": "r0-scope-and-ownership", "target": "demo",
               "status": "complete", "new_assets": 0}
        with contextlib.redirect_stdout(io.StringIO()):
            self.ingest.run(args, [json.dumps(row)])
        self.assertEqual(len(self.rows("recon/passes.jsonl")), 1)
        lead = {"asset": "a.example.test", "observation": "candidate endpoint", "status": "new"}
        self.write("lead", json.dumps(lead) + "\n")
        lead_id = self.rows("exploit/leads.jsonl")[0]["id"]
        lead.update(id=lead_id, status="promoted", promoted_to="h-1")
        self.write("lead", json.dumps(lead) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.reindex.build()
        with sqlite3.connect(self.reindex.DB) as cx:
            self.assertEqual(cx.execute("SELECT status FROM lead").fetchone()[0], "promoted")

    def test_nmap_xml_converter(self):
        converter = module("nmap_jsonl", "nmap-to-jsonl.py")
        path = self.root / "nmap.xml"
        path.write_text('<nmaprun><host><ports><port protocol="tcp" portid="8080">'
                        '<state state="open"/><service name="http" version="1.2"/>'
                        '</port></ports></host><runstats><finished exit="success"/>'
                        '</runstats></nmaprun>')
        rows = list(converter.rows(path, "localhost"))
        self.assertEqual((rows[0]["port"], rows[0]["service"], rows[0]["version"]),
                         (8080, "http", "1.2"))

    def test_recon_gate_reopens_on_block_and_closes_after_resolution(self):
        self.write("asset", "localhost\n", "plain", asset_kind="host", surface="web")
        for fact in (
            {"asset": "localhost", "area": "ownership", "key": "verified",
             "value": True, "evidence": "scope.md#L1"},
            {"asset": "localhost", "area": "ports", "key": "scan", "none_found": True},
            {"asset": "localhost", "area": "http", "key": "probe", "none_found": True},
        ):
            self.write("fact", json.dumps(fact) + "\n")
        for proc, target in (("r0-scope-and-ownership", "demo"),
                             ("r1-subdomain-enum", "localhost")):
            self.write("pass", json.dumps({"procedure": proc, "target": target,
                                            "status": "complete", "new_assets": 0}) + "\n")
        def ready():
            with contextlib.redirect_stdout(io.StringIO()):
                self.reindex.build()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.reindex.recon("demo")
            return out.getvalue()
        self.assertIn("ADVANCE READY: yes", ready())
        self.write("pass", json.dumps({"procedure": "r2-cert-san-harvest", "target": "localhost",
                                       "status": "blocked", "new_assets": 0,
                                       "blocker": "TLS handshake failed"}) + "\n")
        self.assertIn("ADVANCE READY: no", ready())
        self.write("pass", json.dumps({"procedure": "r2-cert-san-harvest", "target": "localhost",
                                       "status": "complete", "new_assets": 0}) + "\n")
        self.assertIn("ADVANCE READY: yes", ready())

    def test_r1_gap_uses_listed_wildcard_apex_not_each_exact_host(self):
        self.program.joinpath("scope.md").write_text(
            "| Target | Category |\n|---|---|\n"
            "| `https://*.example.test` | website |\n"
            "| `https://www.example.test` | website |\n"
            "\nAn excluded wildcard mentioned in prose: *.unlisted.test.\n")
        self.program.joinpath("exclusions.md").write_text(
            "# Exclusions\nRead: 2026-11-03\n```jsonl\n"
            + json.dumps({"type": "policy_allowlist", "value": {
                "hosts": ["www.example.test"], "wildcards": ["example.test"],
                "networks": []}, "quote": "Only listed targets"}) + "\n```\n")
        rules = self.ingest.load_exclusions(self.program)
        self.assertTrue(self.ingest.excluded("example.test", rules))
        self.assertFalse(self.ingest.excluded("www.example.test", rules))
        self.write("asset", "www.example.test\n", "plain", asset_kind="host", surface="web")
        self.write("fact", json.dumps({"asset": "www.example.test", "area": "ownership",
                                       "key": "verified", "value": True,
                                       "evidence": "scope.md#L4"}) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.reindex.build()
        with sqlite3.connect(self.reindex.DB) as cx:
            gaps = cx.execute(self.reindex.Q_RECON, {"prog": "demo"}).fetchall()
            self.assertEqual([(r[1], r[2]) for r in gaps if r[3] == "r1-pass"],
                             [("example.test", "discovery")])
            self.assertEqual(cx.execute("SELECT evidence FROM discovery_apex").fetchone()[0],
                             "scope.md#L3")
        self.write("pass", json.dumps({"procedure": "r1-subdomain-enum",
                                       "target": "example.test", "status": "complete",
                                       "new_assets": 0}) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.reindex.build()
        with sqlite3.connect(self.reindex.DB) as cx:
            gaps = cx.execute(self.reindex.Q_RECON, {"prog": "demo"}).fetchall()
            self.assertFalse([r for r in gaps if r[3] == "r1-pass"])

    def test_enum_gate_requires_facts_passes_and_reopens_for_new_endpoint(self):
        self.program.joinpath("applicability.md").write_text(
            "| Surface | Present | Note |\n|---|---|---|\n"
            "| web | yes | observed host |\n"
            + "".join(f"| {s} | no | absent |\n" for s in
                      ("api", "mobile-android", "mobile-ios", "desktop", "firmware",
                       "on-prem", "source")))
        skills = self.root / "hunt/procedures"
        for proc in ("e1-endpoint-inventory", "e2-input-schema", "e3-auth-roles",
                     "e4-object-identifiers", "e5-artifact-entrypoints"):
            skills.mkdir(parents=True, exist_ok=True)
            (skills / f"{proc}.md").write_text(f"---\nname: {proc}\nphase: enum\n---\n")
        self.write("asset", "a.example.test\n", "plain", asset_kind="host", surface="web")

        def fact(area, key, value=None, none_found=False):
            self.write("fact", json.dumps({"asset": "a.example.test", "surface": "web",
                                           "area": area, "key": key, "value": value,
                                           "none_found": none_found,
                                           "evidence": "enum/raw/observed.txt"}) + "\n")

        def passed(proc, status="complete", blocker=None):
            self.write("enum_pass", json.dumps({"procedure": proc, "target": "a.example.test",
                                                "surface": "web", "status": status,
                                                "blocker": blocker,
                                                "evidence": "enum/raw/observed.txt"}) + "\n")

        def gate():
            with contextlib.redirect_stdout(io.StringIO()):
                self.reindex.build()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.reindex.enumeration("demo")
            return out.getvalue()

        self.assertIn("ADVANCE READY: no", gate())
        fact("endpoints", "GET /items", "http://a.example.test/items")
        fact("inputs", "GET /items", {"query": ["page"]})
        fact("auth", "scheme", none_found=True)
        fact("objects", "id-format", none_found=True)
        for proc in ("e1-endpoint-inventory", "e2-input-schema", "e3-auth-roles",
                     "e4-object-identifiers"):
            passed(proc)
        self.assertIn("ADVANCE READY: yes", gate())
        (self.program / "enum/raw/observed.txt").unlink()
        self.assertIn("evidence-backed fact", gate())
        (self.program / "enum/raw/observed.txt").write_text("fixture observation restored\n")
        fact("auth", "scheme", "test session")
        self.assertIn("roles has no evidence-backed fact", gate())
        with self.assertRaisesRegex(ValueError, "roles cannot be none_found"):
            fact("roles", "matrix", none_found=True)
        fact("roles", "matrix", "auth.md#role-matrix")
        self.assertIn("ADVANCE READY: yes", gate())
        passed("e2-input-schema", "blocked", "fixture parser failed")
        self.assertIn("fixture parser failed", gate())
        passed("e2-input-schema")
        self.assertIn("ADVANCE READY: yes", gate())
        fact("endpoints", "GET /profile", "http://a.example.test/profile")
        self.assertIn("predates a newly recorded endpoints fact", gate())
        self.assertIn("inputs have no fact for endpoints GET /profile", gate())
        fact("inputs", "GET /profile", none_found=True)
        for proc in ("e1-endpoint-inventory", "e2-input-schema", "e3-auth-roles",
                     "e4-object-identifiers"):
            passed(proc)
        self.assertIn("ADVANCE READY: yes", gate())

    def test_enum_artifact_surface_needs_entrypoints(self):
        self.program.joinpath("applicability.md").write_text(
            "| Surface | Present | Note |\n|---|---|---|\n"
            + "".join(f"| {s} | {'yes' if s == 'source' else 'no'} | fixture |\n" for s in
                      ("web", "api", "mobile-android", "mobile-ios", "desktop", "firmware",
                       "on-prem", "source")))
        skills = self.root / "hunt/procedures"
        for proc in ("e2-input-schema", "e3-auth-roles", "e4-object-identifiers",
                     "e5-artifact-entrypoints"):
            skills.mkdir(parents=True, exist_ok=True)
            (skills / f"{proc}.md").write_text(f"---\nname: {proc}\nphase: enum\n---\n")
        self.write("asset", "example.test\n", "plain", asset_kind="host", surface="source")
        for area in ("entrypoints", "inputs", "auth", "objects"):
            self.write("fact", json.dumps({"asset": "example.test", "surface": "source",
                                           "area": area, "key": "inspection", "none_found": True,
                                           "evidence": "enum/raw/artifact.txt"}) + "\n")
        for proc in ("e5-artifact-entrypoints", "e2-input-schema", "e3-auth-roles",
                     "e4-object-identifiers"):
            self.write("enum_pass", json.dumps({"procedure": proc, "target": "example.test",
                                                "surface": "source", "status": "complete",
                                                "evidence": "enum/raw/artifact.txt"}) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.reindex.build()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.reindex.enumeration("demo")
        self.assertIn("ADVANCE READY: yes", out.getvalue())

    def test_enum_pass_cli_uses_program_relative_evidence(self):
        argv = ["recon-ingest.py", "--program", "demo", "--enum-pass-procedure",
                "e1-endpoint-inventory", "--target", "a.example.test", "--surface", "web",
                "--status", "complete", "--evidence", "enum/raw/observed.txt"]
        with patch("sys.argv", argv), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.ingest.main(), 0)
        self.assertIn("added 1", out.getvalue())
        self.assertEqual(self.rows("enum/passes.jsonl")[0]["procedure"],
                         "e1-endpoint-inventory")
        argv[-1] = "enum/raw/missing.txt"
        with patch("sys.argv", argv), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.ingest.main(), 1)
        self.assertIn("evidence file does not exist", err.getvalue())


if __name__ == "__main__":
    unittest.main()
