import importlib.util
import json
import pathlib
import shutil
import sqlite3
import tempfile
import threading
import unittest
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PortalTest(unittest.TestCase):
    def test_every_tab_renders_and_foreign_host_is_refused(self):
        portal = load("portal", "workflow/portal/portal.py")
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(portal.PROGRAMS / "_template", tmp / "example")
        portal.PROGRAMS = tmp
        portal.DB = tmp / "state.db"
        sqlite3.connect(portal.DB).close()
        srv = portal.http.server.ThreadingHTTPServer(("127.0.0.1", 0), portal.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            for tab, _ in portal.TABS:
                body = urllib.request.urlopen(f"{base}/{tab}").read().decode()
                self.assertNotIn("<h1>Error</h1>", body, tab)
            req = urllib.request.Request(base + "/", headers={"Host": "evil.example"})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 403)
            body = urllib.request.urlopen(f"{base}/file?p=example&path=../../../AGENTS.md").read().decode()
            self.assertIn("outside the program directory", body)
            body = urllib.request.urlopen(f"{base}/database?sql=DELETE+FROM+hypothesis").read().decode()
            self.assertIn("Only SELECT", body)
        finally:
            srv.shutdown()

    def test_markdown_escapes_html(self):
        portal = load("portal", "workflow/portal/portal.py")
        self.assertNotIn("<script>", portal.md("# t\n<script>alert(1)</script>"))


class JsDiffTest(unittest.TestCase):
    def test_extracts_operations_and_paths(self):
        js = load("jsdiff", "workflow/tools/js-diff.py")
        ops, paths = js.extract('mutation OrgUserUpdate($i:ID!){x} {operationName:"ShopLookup"} fetch("/api/v1/x/{id}")')
        self.assertEqual(ops, {"OrgUserUpdate", "ShopLookup"})
        self.assertEqual(paths, {"/api/v1/x/{id}"})
        ops, _ = js.extract("{kind:`OperationDefinition`,operation:`mutation`,name:{kind:`Name`,value:`StagedUploadsCreate`}")
        self.assertEqual(ops, {"StagedUploadsCreate"})


class ChromeProfileTest(unittest.TestCase):
    def test_pac_blocks_only_the_ban_list(self):
        cp = load("chromeprofile", "workflow/tools/chrome-profile.py")
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        rules = [{"type": "policy_allowlist", "value": {"hosts": ["a.example.com"], "wildcards": []}, "quote": "q"},
                 {"type": "host", "value": "cdn.example.org", "quote": "q"},
                 {"type": "domain", "value": "third.example", "quote": "q"}]
        (tmp / "exclusions.md").write_text("```jsonl\n" + "\n".join(json.dumps(r) for r in rules) + "\n```\n")
        pac = cp.build_pac(tmp)
        self.assertIn('"cdn.example.org"', pac)
        self.assertIn('"third.example"', pac)
        self.assertNotIn("a.example.com", pac)
        self.assertTrue(pac.rstrip().endswith('return "PROXY 127.0.0.1:8080";\n}'))


class CoordTest(unittest.TestCase):
    def setUp(self):
        self.coord = load("coord", "workflow/tools/coord.py")
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.coord.ROOT = self.tmp
        d = self.tmp / "hunt/programs/p/exploit"
        d.mkdir(parents=True)
        hyps = [{"id": f"h-{i}", "asset": host, "attacker_position": "unauthenticated", "procedure": "x-csrf",
                 "rationale": "r"} for i, host in enumerate(["a.example", "a.example", "b.example"])]
        hyps.append({"id": "h-in", "asset": "c.example", "attacker_position": "victim_org_staff", "procedure": "x-csrf"})
        (d / "hypotheses.jsonl").write_text("".join(json.dumps(h) + "\n" for h in hyps))
        (d / "attempts.jsonl").write_text("")

    def run_cmd(self, *argv):
        import sys
        old = sys.argv
        sys.argv = ["coord.py", *argv]
        try:
            return self.coord.main()
        except SystemExit as exc:
            return exc.code
        finally:
            sys.argv = old

    def test_claims_lock_host_and_identity_and_done_needs_a_record(self):
        self.assertEqual(self.run_cmd("plan", "--program", "p"), 0)
        tasks = json.loads((self.tmp / "hunt/programs/p/coord/board.json").read_text())["tasks"]
        self.assertEqual(len(tasks), 3)  # insider hypothesis is not planned
        self.assertEqual(self.run_cmd("claim", "--program", "p", "--agent", "w1", "--identity", "owner"), 0)
        self.assertEqual(self.run_cmd("claim", "--program", "p", "--agent", "w2", "--identity", "owner"), 1)
        self.assertEqual(self.run_cmd("claim", "--program", "p", "--agent", "w2", "--identity", "tenantb"), 0)
        self.assertEqual(self.run_cmd("claim", "--program", "p", "--agent", "w3", "--identity", "storea"), 3)
        state = json.loads((self.tmp / "hunt/programs/p/coord/board.json").read_text())["tasks"]
        held = {t["agent"]: t for t in state.values() if t["status"] == "claimed"}
        self.assertNotEqual(held["w1"]["asset"], held["w2"]["asset"])
        tid = held["w1"]["id"]
        self.assertEqual(self.run_cmd("done", "--program", "p", "--agent", "w1", "--task", tid), 1)
        with (self.tmp / "hunt/programs/p/exploit/attempts.jsonl").open("a") as fh:
            fh.write(json.dumps({"id": "a-1", "hypothesis": held["w1"]["ref"], "result": "ruled_out"}) + "\n")
        self.assertEqual(self.run_cmd("done", "--program", "p", "--agent", "w1", "--task", tid), 0)
        self.assertEqual(self.run_cmd("done", "--program", "p", "--agent", "w2", "--task", tid), "coord: %s is not claimed by w2 (lease may have expired)" % tid)

    def test_expired_lease_returns_task(self):
        self.run_cmd("plan", "--program", "p")
        self.run_cmd("claim", "--program", "p", "--agent", "w1", "--identity", "owner")
        path = self.tmp / "hunt/programs/p/coord/board.json"
        state = json.loads(path.read_text())
        for t in state["tasks"].values():
            if t["status"] == "claimed":
                t["lease_until"] = "2000-01-01T00:00:00+00:00"
        path.write_text(json.dumps(state))
        self.assertEqual(self.run_cmd("claim", "--program", "p", "--agent", "w2", "--identity", "owner"), 0)


class PriorityTest(CoordTest):
    def test_operator_priority_wins_and_claim_closes_finished_work(self):
        self.run_cmd("plan", "--program", "p")
        (self.tmp / "hunt/programs/p/coord").mkdir(exist_ok=True)
        (self.tmp / "hunt/programs/p/coord/priorities.jsonl").write_text(
            json.dumps({"action": "prioritize", "ref": "h-2", "note": "look here", "at": "x"}) + "\n")
        self.assertEqual(self.run_cmd("claim", "--program", "p", "--agent", "main", "--identity", "anonymous"), 0)
        tasks = json.loads((self.tmp / "hunt/programs/p/coord/board.json").read_text())["tasks"]
        held = next(t for t in tasks.values() if t["status"] == "claimed")
        self.assertEqual((held["ref"], held["priority"], held["operator_note"]), ("h-2", 0, "look here"))
        # unfinished work blocks the next claim; a recorded attempt lets the claim close it
        self.assertEqual(self.run_cmd("claim", "--program", "p", "--agent", "main", "--identity", "anonymous"), 1)
        with (self.tmp / "hunt/programs/p/exploit/attempts.jsonl").open("a") as fh:
            fh.write(json.dumps({"id": "a-9", "hypothesis": "h-2", "result": "ruled_out"}) + "\n")
        self.assertEqual(self.run_cmd("claim", "--program", "p", "--agent", "main", "--identity", "anonymous"), 0)
        tasks = json.loads((self.tmp / "hunt/programs/p/coord/board.json").read_text())["tasks"]
        self.assertEqual(next(t for t in tasks.values() if t["ref"] == "h-2")["status"], "done")


class BrowserToolTest(unittest.TestCase):
    def test_refuses_a_profile_open_in_chrome(self):
        br = load("browser", "workflow/tools/browser.py")
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        br.CP.PROFILES = tmp
        root = tmp / "root"
        shutil.copytree(br.CP.ROOT / "hunt/programs/_template", root / "hunt/programs/example")
        br.CP.ROOT = root
        (tmp / "example-anonymous").mkdir()
        (tmp / "example-anonymous" / "SingletonLock").symlink_to("host-123")
        with self.assertRaisesRegex(SystemExit, "is open in Chrome"):
            br.open_context(None, "example", "anonymous")
        with self.assertRaisesRegex(SystemExit, "not in identities.json"):
            br.open_context(None, "example", "nobody")


class VisitOnlyTest(unittest.TestCase):
    def test_visit_only_row_is_banned_for_testing_and_allowed_for_visits(self):
        recon = load("recon_ingest", "workflow/tools/recon-ingest.py")
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "exclusions.md").write_text("Read: 2026-12-10\n```jsonl\n" + json.dumps(
            {"type": "host", "value": "cdn.example.com", "quote": "q", "visit": True}) + "\n```\n")
        self.assertTrue(recon.excluded("https://cdn.example.com/a.js", recon.load_exclusions(tmp), apply_policy=False))
        self.assertFalse(recon.excluded("https://cdn.example.com/a.js", recon.load_exclusions(tmp, visit=True), apply_policy=False))
