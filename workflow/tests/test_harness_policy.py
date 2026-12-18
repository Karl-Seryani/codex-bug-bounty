"""Regression checks for the hunt's standing-authorization contract."""

import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
NORMATIVE = [
    ROOT / "AGENTS.md",
    ROOT / ".agents/skills/hunt/SKILL.md",
    ROOT / "hunt/credentials.md",
    ROOT / "hunt/phase-contract.md",
    ROOT / "hunt/procedures/test-accounts.md",
    ROOT / "hunt/programs/_template/auth.md",
    ROOT / "workflow/docs/browser-caido.md",
]


class HarnessPolicyTests(unittest.TestCase):
    def test_startup_files_stay_within_budget(self):
        for program in (ROOT / "hunt/programs").iterdir():
            if not program.is_dir() or program.name == "_template":
                continue
            checkpoint = program / "checkpoint.md"
            if checkpoint.exists():
                text = checkpoint.read_text()
                self.assertLessEqual(len(text.splitlines()), 150, f"{checkpoint}: archive history")
                self.assertLessEqual(len(text.encode()), 16_000, f"{checkpoint}: archive history")
                self.assertLessEqual(max(map(len, text.splitlines() or [""])), 1000, f"{checkpoint}: line too long")
            context = program / "business-context.md"
            if context.exists():
                self.assertLessEqual(len(context.read_text().splitlines()), 60,
                                     f"{context}: move detail to business-context-detail.md")


    def test_standing_authorization_is_persistent_and_concrete(self):
        agents = (ROOT / "AGENTS.md").read_text()
        for phrase in (
            "standing authorization persists",
            "self-signup",
            "email OTPs",
            "invitations between operator-owned identities",
            "app installs",
            "MFA/passkeys/recovery methods",
            "Do not ask again",
        ):
            self.assertIn(phrase, agents)

    def test_captcha_uses_normal_browser_without_bypass(self):
        combined = "\n".join(path.read_text() for path in NORMATIVE)
        self.assertIn("normal Cloud or Chrome", combined)
        self.assertIn("Do not bypass", combined)
        self.assertIn("Never add or use a credit card", combined)
        for stale in (
            "The operator handles any CAPTCHA",
            "The operator handles CAPTCHA",
            "Request the operator only when the next required step is a CAPTCHA",
            "Hand control to the operator only for CAPTCHA",
            "A consequential action still requires the operator's exact approval before dispatch",
        ):
            self.assertNotIn(stale, combined)

    def test_setup_gate_is_path_local(self):
        skill = (ROOT / ".agents/skills/hunt/SKILL.md").read_text()
        accounts = (ROOT / "hunt/procedures/test-accounts.md").read_text()
        self.assertIn("blocks only that path", skill)
        self.assertIn("blocks only the dependent", accounts)
        self.assertIn("do not ask again", accounts)
        self.assertIn("not a reason to ask the operator or mark the hunt goal blocked", skill)
        self.assertIn("Do not ask the operator to confirm", accounts)

    def test_final_submission_gate_is_normative(self):
        agents = (ROOT / "AGENTS.md").read_text()
        report_skill = (ROOT / ".agents/skills/report-finding/SKILL.md").read_text()
        phase_contract = (ROOT / "hunt/phase-contract.md").read_text()
        for text in (agents, report_skill, phase_contract):
            self.assertIn("submission-gate.py check", text)
        self.assertIn("The operator, not the agent", report_skill)

    def test_reachability_is_not_reportable_impact(self):
        agents = (ROOT / "AGENTS.md").read_text()
        validation = (ROOT / ".agents/skills/validate-finding/SKILL.md").read_text()
        self.assertIn("Resolver or business-logic reachability is not", agents)
        self.assertIn("proves reachability, not a successful integrity", validation)

    def test_report_artifact_safety_contract_is_normative(self):
        agents = (ROOT / "AGENTS.md").read_text()
        report_skill = (ROOT / ".agents/skills/report-finding/SKILL.md").read_text()
        for phrase in (
            "Set-Cookie",
            "CSRF",
            "explicit proxy",
            "restore mutable state",
            "one canonical hash",
        ):
            self.assertIn(phrase, agents)
        self.assertIn("trap", report_skill)
        self.assertIn("live program submission form", report_skill)

    def test_operator_default_report_profile_is_discoverable(self):
        agents = (ROOT / "AGENTS.md").read_text()
        report_skill = (ROOT / ".agents/skills/report-finding/SKILL.md").read_text()
        profile_path = (
            ROOT / ".agents/skills/report-finding/references/default-report-profile.md"
        )
        profile = profile_path.read_text()
        self.assertIn("default-report-profile.md", agents)
        self.assertIn("references/default-report-profile.md", report_skill)
        for phrase in (
            "gold-standard example",
            "poc.sh",
            "Bash and curl",
            "exact manual curl commands",
            "submission-review.json",
            "Ubuntu is a required release target",
        ):
            self.assertIn(phrase, profile)
        self.assertIn("default to one attached Bash-and-curl", agents)
        self.assertIn("Do not default to Python, a hosted Gist", agents)
        self.assertIn("currently supported Ubuntu LTS environment", agents)

    def test_program_auth_does_not_restore_old_handoff_rule(self):
        auth_files = sorted((ROOT / "hunt/programs").glob("*/auth.md"))
        combined = "\n".join(path.read_text() for path in auth_files)
        for stale in (
            "CAPTCHA or SMS is a the operator handoff",
            "CAPTCHA require the operator's step",
            "Request the operator only for CAPTCHA",
        ):
            self.assertNotIn(stale, combined)


if __name__ == "__main__":
    unittest.main()
