"""Offline tests for the deterministic chain solver and the report phrase linter."""

import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def load_module(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CS = load_module("chain_solver", "workflow/tools/chain-solver.py")
LINT = load_module("report_lint", "workflow/tools/report-lint.py")

GOAL = "read:partner_financials@victim_org"


class ChainSolverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.p = pathlib.Path(self.tmp.name) / "demo"
        (self.p / "exploit").mkdir(parents=True)
        (self.p / "chain-model.json").write_text(json.dumps({
            "outsider_starts": ["position:unauthenticated"],
            "goals": [{"token": GOAL, "impact": "partner money", "min_score": 6.0,
                       "assets": [{"asset": "partners.example.com", "surface": "web"}]}],
            "bridges": [],
        }))
        self.attempts = []
        self.primitives = []
        self.bridges = []

    def tearDown(self):
        self.tmp.cleanup()

    def prim(self, attempt_id, requires, grants, score=7.0, **extra):
        raw = self.p / "exploit" / "raw"
        raw.mkdir(exist_ok=True)
        canary = f"CANARY{attempt_id}x9f2b7c41d0"
        (raw / f"{attempt_id}-planted.txt").write_text(canary)
        (raw / f"{attempt_id}-observed.txt").write_text(canary)
        (self.p / "identities.json").write_text(json.dumps({"identities": [
            {"id": "attacker", "principals": ["p-a"], "memberships": []},
            {"id": "victim", "principals": ["p-v"], "memberships": [{"org": "org-v", "role": "owner"}]}]}))
        self.attempts.append({
            "id": attempt_id, "result": "confirmed",
            "acting": {"identity": "attacker"}, "victim": {"identity": "victim"},
            "goal_proof": [{"goal": GOAL, "kind": "read", "canary": canary, "planted_by": "victim",
                            "planted_evidence": f"exploit/raw/{attempt_id}-planted.txt",
                            "observed_evidence": f"exploit/raw/{attempt_id}-observed.txt"}]})
        self.primitives.append({"attempt_id": attempt_id, "requires": requires, "grants": grants,
                                "calculator_score": score, **extra})

    def state(self):
        for name, rows in (("attempts", self.attempts), ("primitives", self.primitives),
                           ("bridges", self.bridges)):
            (self.p / "exploit" / f"{name}.jsonl").write_text(
                "".join(json.dumps(r) + "\n" for r in rows))
        state = CS.load(self.p)
        return state, CS.solve(state)

    def test_outsider_primitive_on_goal_passes(self):
        self.prim("a-1", ["position:unauthenticated"], [GOAL])
        state, result = self.state()
        self.assertEqual(CS.check(state, result, "a-1"), [])
        self.assertEqual(result["goals"][0]["path"], ["a-1"])

    def test_insider_primitive_is_unreachable_and_seeds_bridges(self):
        self.prim("a-1", ["role:victim_org_staff@victim_org"], [GOAL],
                  capped_class="permissions_staff")
        state, result = self.state()
        errors = CS.check(state, result, "a-1")
        self.assertTrue(any("capped precedent" in e for e in errors), errors)
        self.assertTrue(any("not reachable" in e for e in errors), errors)
        self.assertTrue(CS.expected_bridges(state, result))
        self.assertTrue(any("bridge not seeded" in e for e in errors), errors)

    def test_bridge_primitive_unlocks_insider_primitive(self):
        self.prim("a-1", ["role:victim_org_staff@victim_org"], [GOAL])
        self.prim("a-2", ["position:unauthenticated"], ["role:victim_org_staff@victim_org"])
        state, result = self.state()
        self.assertEqual(result["fired"], ["a-2", "a-1"])
        self.assertEqual(CS.check(state, result, "a-1"), [])

    def test_irrelevant_primitive_gets_no_bridges(self):
        self.prim("a-1", ["role:victim_org_staff@victim_org"], ["read:public_schema@example"])
        state, result = self.state()
        self.assertEqual(result["irrelevant"], ["a-1"])
        self.assertEqual(CS.expected_bridges(state, result), [])
        self.assertTrue(any("not lie on a path" in e for e in CS.check(state, result, "a-1")))

    def test_fixed_primitive_and_low_score_are_rejected(self):
        self.prim("a-1", ["position:unauthenticated"], [GOAL], state="fixed")
        self.prim("a-2", ["position:unauthenticated"], [GOAL], score=4.0)
        state, result = self.state()
        self.assertIn("candidate is fixed by the program: a-1", CS.check(state, result, "a-1"))
        self.assertTrue(any("below goal" in e for e in CS.check(state, result, "a-2")))

    def test_unreached_goal_seeds_backward_leads(self):
        self.prim("a-1", ["position:unauthenticated"], ["read:public_schema@example"])
        state, result = self.state()
        leads = CS.expected_goal_leads(state, result)
        self.assertTrue(leads)
        self.assertTrue(all(l["goal"] == GOAL and l["asset"] == "partners.example.com" for l in leads))
        self.assertFalse(any(l["procedure_hint"] in ("chain", "recon") for l in leads))
        self.prim("a-2", ["position:unauthenticated"], [GOAL])
        state, result = self.state()
        self.assertEqual(CS.expected_goal_leads(state, result), [])

    def test_goal_without_assets_is_an_error(self):
        model = json.loads((self.p / "chain-model.json").read_text())
        del model["goals"][0]["assets"]
        (self.p / "chain-model.json").write_text(json.dumps(model))
        state, _ = self.state()
        self.assertTrue(any("assets must list" in e for e in state["errors"]))

    def test_goal_grant_without_canary_is_rejected(self):
        self.prim("a-1", ["position:unauthenticated"], [GOAL])
        self.attempts[0]["goal_proof"][0]["canary"] = "short"
        state, result = self.state()
        self.assertTrue(any("canary" in e for e in CS.check(state, result, "a-1")))

    def test_ruled_out_bridge_needs_decisive_attempt(self):
        self.prim("a-1", ["position:unauthenticated"], ["read:public_schema@example"])
        self.attempts.append({"id": "a-blocked", "result": "blocked"})
        self.bridges.append({"id": "b-x", "status": "ruled_out", "need": "n", "pattern": "p",
                             "primitives": ["a-1"], "attempt_ids": ["a-blocked"]})
        state, result = self.state()
        self.assertTrue(any("decisive attempt" in e for e in CS.check(state, result, "a-1")))

    def test_dismissed_goal_lead_needs_evidence(self):
        self.prim("a-1", ["position:unauthenticated"], ["read:public_schema@example"])
        (self.p / "exploit" / "leads.jsonl").write_text(json.dumps({
            "id": "l-goal-1", "source": "goal-seed", "status": "dismissed",
            "dismissal_reason": "not here", "dismissal_evidence": ["f-missing"]}) + "\n")
        state, result = self.state()
        self.assertTrue(any("dismissal needs fact or attempt IDs" in e for e in CS.check(state, result, "a-1")))

    def test_invalid_token_and_blocked_bridge_without_trigger(self):
        self.prim("a-1", ["position:unauthenticated"], ["badtoken"])
        self.bridges.append({"id": "b-x", "status": "blocked", "need": "n", "pattern": "p",
                             "primitives": ["a-1"]})
        state, result = self.state()
        errors = CS.check(state, result, "a-1")
        self.assertTrue(any("invalid token" in e for e in errors), errors)
        self.assertTrue(any("reopen_trigger" in e for e in errors), errors)


class ReportLintTests(unittest.TestCase):
    def rules_hit(self, text):
        return {h["rule"] for h in LINT.lint_text(text)}

    def test_disclaimer_and_em_dash_are_flagged(self):
        self.assertTrue(self.rules_hit("This report does not claim payment impact."))
        self.assertTrue(self.rules_hit("The proxy forwards the call — without a check."))

    def test_code_is_ignored(self):
        text = "Run the request.\n\n```\n# this does not claim anything — x\n```\n\nUse `to be clear` flag.\n"
        self.assertEqual(LINT.lint_text(text), [])

    def test_plain_fact_passes(self):
        self.assertEqual(LINT.lint_text("The attacker reads the victim's payout balance."), [])


if __name__ == "__main__":
    unittest.main()
