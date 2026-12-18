import importlib.util
import json
import pathlib
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECK = load("program_check_test", "workflow/tools/program-check.py")
POLICY = load("program_policy_test", "workflow/tools/program_policy.py")

PAYOUT = """# Payout model

Read: 2026-12-18 from https://example.com/acme/policy and https://example.com/acme/rewards

## Scoring

Severity uses CVSS 3.1 for core assets.

> Rewards are based on CVSS 3.1 severity for core assets.

## Attacker positions

```json
{POSITIONS}
```

## Capped classes

```jsonl
{"id":"self_xss","payout":"informative","quote":"Self-XSS is not eligible.","test":"Does the payload only run in the attacker's own session?"}
```

## Hunt focus

Acme pays full CVSS for cross-tenant data access and account takeover by outsiders, and nothing for self-XSS.
"""


class ProgramCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.program = self.tmp / "acme"
        shutil.copytree(ROOT / "hunt/programs/_template", self.program)

    def fill(self, positions=None, starts=("position:unauthenticated",)):
        positions = positions or {"allowed": ["unauthenticated", "unrelated_tenant"], "insider_capped": True,
                                  "quote": "Testing must target organizations you created.",
                                  "source": "https://example.com/acme/policy"}
        (self.program / "payout-model.md").write_text(PAYOUT.replace("{POSITIONS}", json.dumps(positions)))
        (self.program / "applicability.md").write_text("# Applicability\n\nscope_model: allowlist\n")
        (self.program / "exclusions.md").write_text("# Exclusions\n\nRead: 2026-12-18\n\n```jsonl\n\n```\n")
        (self.program / "identities.json").write_text(json.dumps({"stores": {}, "identities": [
            {"id": "attacker", "email": "a@example.com", "principals": ["u-1"], "memberships": []}]}))
        (self.program / "chain-model.json").write_text(json.dumps({
            "outsider_starts": list(starts),
            "goals": [{"token": "read:tenant_data@victim", "impact": "cross-tenant read", "min_score": 7.0,
                       "assets": [{"asset": "app.example.com", "surface": "web"}]}],
            "bridges": []}))

    def test_unfilled_template_is_not_ready(self):
        errors = "\n".join(CHECK.check(self.program))
        self.assertIn("unfilled placeholder", errors)
        self.assertIn("attacker positions", errors)

    def test_filled_program_is_ready(self):
        self.fill()
        self.assertEqual(CHECK.check(self.program), [])

    def test_start_outside_allowed_positions_is_rejected(self):
        self.fill(starts=("position:victim_org_staff",))
        self.assertIn("is not a position payout-model.md allows", "\n".join(CHECK.check(self.program)))

    def test_capped_class_needs_question_test(self):
        self.fill()
        path = self.program / "payout-model.md"
        path.write_text(path.read_text().replace("own session?", "own session"))
        self.assertIn("test must be a yes/no question", "\n".join(CHECK.check(self.program)))

    def test_policy_defaults_to_outsiders_when_undeclared(self):
        (self.program / "payout-model.md").write_text("# Payout model\n")
        loaded = POLICY.load(self.program)
        self.assertTrue(loaded["insider_capped"])
        self.assertNotIn("victim_org_staff", loaded["allowed"])
        self.assertFalse(loaded["declared"])

    def test_policy_allows_insiders_when_program_pays_for_them(self):
        self.fill(positions={"allowed": ["unauthenticated", "victim_org_staff"], "insider_capped": False,
                             "quote": "Privilege escalation within your own organization is in scope.",
                             "source": "https://example.com/acme/policy"},
                  starts=("position:unauthenticated", "position:victim_org_staff"))
        self.assertEqual(CHECK.check(self.program), [])
        self.assertIn("victim_org_staff", POLICY.load(self.program)["allowed"])


if __name__ == "__main__":
    unittest.main()
