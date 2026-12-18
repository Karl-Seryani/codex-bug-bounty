"""Behavioral tests for the final report and submission-package gate."""

import copy
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "submission_gate", ROOT / "workflow" / "tools" / "submission-gate.py"
)
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


class SubmissionGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.program = pathlib.Path(self.tmp.name) / "demo"
        (self.program / "findings" / "a-current").mkdir(parents=True)
        (self.program / "findings" / "evidence" / "a-current").mkdir(parents=True)
        (self.program / "validation").mkdir()
        self.write("findings/a-current/report.md", "# Finding\n\n{{F100}}\n")
        self.write(
            "findings/a-current/submission-guide.md",
            "HackerOne CVSS 3.0: 8.1\nProgram calculator: 8.0 High\n",
        )
        self.write("findings/evidence/a-current/index.md", "# Evidence\n")
        self.write("findings/evidence/a-current/proof.txt", "executed proof\n")
        self.write("findings/evidence/a-current/preview.txt", "final preview reviewed\n")
        self.write("findings/evidence/a-current/screenshot.png", "redacted screenshot\n")
        self.write(
            "findings/a-current/poc.sh",
            "#!/bin/sh\ncleanup() { :; }\ntrap cleanup EXIT INT TERM\nPROXY=${PROXY:-}\n",
        )
        self.write_poc_run()
        (self.program / "validation" / "a-current.gate.json").write_text(json.dumps({
            "schema_version": 2,
            "impact_claims": [{
                "id": "write-proof",
                "status": "demonstrated",
                "used_for": ["summary", "severity", "impact"],
            }],
        }))

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, relative, text):
        path = self.program / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def write_poc_run(self, **overrides):
        canary = "canary7f3a9c21d4"
        runs = []
        for i in (1, 2):
            rel = f"validation/a-current.poc-run-{i}.log"
            self.write(rel, f"--- stdout\n{canary}\n--- exit 0\n")
            runs.append({"exit": 0, "canary_found": True, "log": rel, "log_sha256": self.digest(rel)})
        record = {"poc_sha256": self.digest("findings/a-current/poc.sh"), "expect": canary, "runs": runs,
                  "os_release": {"ID": "ubuntu", "VERSION": "24.04.1 LTS (Noble Numbat)"}, "proxied": True,
                  "help_documents_proxy": True, "hardcoded_proxy_lines": []}
        record.update(overrides)
        (self.program / "validation" / "a-current.poc-run.json").write_text(json.dumps(record))

    def digest(self, relative):
        return hashlib.sha256((self.program / relative).read_bytes()).hexdigest()

    def valid_review(self):
        proof = ["findings/evidence/a-current/proof.txt"]
        return {
            "schema_version": 1,
            "attempt_id": "a-current",
            "decision": "ready_to_file",
            "report": "findings/a-current/report.md",
            "submission_guide": "findings/a-current/submission-guide.md",
            "evidence_index": "findings/evidence/a-current/index.md",
            "impact_claim_ids": ["write-proof"],
            "scores": [
                {
                    "label": "HackerOne base score",
                    "version": "CVSS:3.0",
                    "vector": "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                    "score": "8.1",
                    "surface": "HackerOne severity form",
                    "rendered_as": "HackerOne CVSS 3.0: 8.1",
                    "evidence": proof,
                },
                {
                    "label": "Program calculator",
                    "version": "program_custom",
                    "vector": "AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H",
                    "score": "8.0 High",
                    "surface": "Program calculator",
                    "rendered_as": "Program calculator: 8.0 High",
                    "evidence": proof,
                },
            ],
            "weakness": {
                "platform": "HackerOne",
                "label": "CWE-284: Improper Access Control - Generic",
                "verified_in_live_form": True,
                "evidence": proof,
            },
            "poc": {
                "mode": "attached_script",
                "path": "findings/a-current/poc.sh",
                "sha256": self.digest("findings/a-current/poc.sh"),
                "fail_safe_restoration": True,
                "manual_parity_tested": True,
                "environment_inputs": "prompt_or_env",
                "session_secrets_embedded": False,
                "externally_hosted": False,
                "test_evidence": proof,
            },
            "attachments": [{
                "kind": "screenshot",
                "file": "findings/evidence/a-current/screenshot.png",
                "sha256": self.digest("findings/evidence/a-current/screenshot.png"),
                "disposition": "embed",
                "uploaded_id": "F100",
                "preview_rendered": True,
                "redaction_review": {
                    "request_cookie": "redacted",
                    "response_set_cookie": "absent",
                    "csrf_token": "redacted",
                    "authorization": "absent",
                    "api_token": "absent",
                    "one_time_code": "absent",
                    "personal_data": "test-owned-and-required",
                },
                "review_evidence": proof,
            }, {
                "kind": "script",
                "file": "findings/a-current/poc.sh",
                "sha256": self.digest("findings/a-current/poc.sh"),
                "disposition": "attach",
                "uploaded_id": "F101",
                "preview_rendered": True,
            }],
            "draft_review": {
                "description_matches_report": True,
                "impact_is_separate_and_nonduplicative": True,
                "final_preview_reviewed": True,
                "all_uploaded_artifacts_render": True,
                "stale_attachment_ids": [],
                "unresolved_markers": [],
                "canonical_poc_uploaded_id": "F101",
                "evidence": ["findings/evidence/a-current/preview.txt"],
            },
            "operator_files": True,
        }

    def test_complete_submission_package_passes(self):
        self.assertEqual(GATE.validate_submission(self.program, "a-current", self.valid_review()), [])

    def test_unresolved_screenshot_marker_fails(self):
        self.write("findings/a-current/report.md", "# Finding\n\n{{Screenshot 1}}\n")
        errors = GATE.validate_submission(self.program, "a-current", self.valid_review())
        self.assertTrue(any("unresolved attachment markers" in error for error in errors))

    def test_inferred_impact_cannot_enter_submission(self):
        gate_path = self.program / "validation" / "a-current.gate.json"
        gate = json.loads(gate_path.read_text())
        gate["impact_claims"][0]["status"] = "inferred"
        gate_path.write_text(json.dumps(gate))
        errors = GATE.validate_submission(self.program, "a-current", self.valid_review())
        self.assertTrue(any("non-demonstrated impact claim" in error for error in errors))

    def test_all_report_driving_claims_must_be_named(self):
        gate_path = self.program / "validation" / "a-current.gate.json"
        gate = json.loads(gate_path.read_text())
        gate["impact_claims"].append({
            "id": "second-proof",
            "status": "demonstrated",
            "used_for": ["title"],
        })
        gate_path.write_text(json.dumps(gate))
        errors = GATE.validate_submission(self.program, "a-current", self.valid_review())
        self.assertTrue(any("exactly match demonstrated" in error for error in errors))

    def test_screenshot_session_material_must_be_absent_or_redacted(self):
        review = copy.deepcopy(self.valid_review())
        review["attachments"][0]["redaction_review"]["csrf_token"] = "test-owned-and-required"
        errors = GATE.validate_submission(self.program, "a-current", review)
        self.assertTrue(any("csrf_token must be absent or redacted" in error for error in errors))

    def test_external_hosting_needs_explicit_request(self):
        review = copy.deepcopy(self.valid_review())
        review["poc"]["externally_hosted"] = True
        errors = GATE.validate_submission(self.program, "a-current", review)
        self.assertTrue(any("explicit request" in error for error in errors))

    def test_attached_poc_requires_a_real_passing_run(self):
        review = copy.deepcopy(self.valid_review())
        (self.program / "validation" / "a-current.poc-run.json").unlink()
        self.assertIn("no run record", "\n".join(GATE.validate_submission(self.program, "a-current", review)))
        self.write_poc_run(os_release={"ID": "macos", "VERSION": "15"}, hardcoded_proxy_lines=["curl -x http://127.0.0.1:8080"])
        rendered = "\n".join(GATE.validate_submission(self.program, "a-current", review))
        self.assertIn("not on Ubuntu LTS", rendered)
        self.assertIn("hard-codes a proxy", rendered)
        self.write_poc_run()
        self.write("findings/a-current/poc.sh", "#!/bin/sh\necho changed\n")
        review["poc"]["sha256"] = self.digest("findings/a-current/poc.sh")
        self.assertIn("changed after its recorded run", "\n".join(GATE.validate_submission(self.program, "a-current", review)))

    def test_poc_run_flags_hardcoded_proxy(self):
        spec = importlib.util.spec_from_file_location("poc_run", ROOT / "workflow/tools/poc-run.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(mod.HARDCODED_PROXY.search('curl --proxy http://127.0.0.1:8080 "$URL"'))
        self.assertFalse(mod.HARDCODED_PROXY.search('curl ${PROXY:+--proxy "$PROXY"} "$URL"'))
        self.assertFalse(mod.HARDCODED_PROXY.search('#   --proxy http://127.0.0.1:8080   route through Caido'))

    def test_canonical_poc_id_must_name_the_uploaded_script(self):
        review = copy.deepcopy(self.valid_review())
        review["draft_review"]["canonical_poc_uploaded_id"] = "F100"
        errors = GATE.validate_submission(self.program, "a-current", review)
        self.assertTrue(any("identify the uploaded canonical PoC" in error for error in errors))

    def test_cli_requires_check_action(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "workflow/tools/submission-gate.py"), "--help"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("{check}", result.stdout)


if __name__ == "__main__":
    unittest.main()
