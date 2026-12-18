"""Behavioral tests for the real-world impact and chain-readiness gate."""

import copy
import importlib.util
import json
import pathlib
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "finding_gate", ROOT / "workflow" / "tools" / "finding-gate.py"
)
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
REINDEX_SPEC = importlib.util.spec_from_file_location(
    "reindex_gate_test", ROOT / "workflow" / "tools" / "reindex.py"
)
REINDEX = importlib.util.module_from_spec(REINDEX_SPEC)
REINDEX_SPEC.loader.exec_module(REINDEX)


class FindingGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.program = pathlib.Path(self.tmp.name) / "demo"
        (self.program / "exploit" / "raw").mkdir(parents=True)
        (self.program / "validation").mkdir()
        (self.program / "exploit" / "raw" / "proof.txt").write_text("executed proof\n")
        raw = self.program / "exploit" / "raw"
        (raw / "principal.txt").write_text("HTTP/1.1 200 OK\nx-stats-userid: attacker-principal-1\n")
        (raw / "planted.txt").write_text("victim wrote note CANARY7f3a91c2d4e8b6aa\n")
        (raw / "observed.txt").write_text("attacker read note CANARY7f3a91c2d4e8b6aa\n")
        (self.program / "identities.json").write_text(json.dumps({
            "stores": {"store-v": "org-v"},
            "identities": [
                {"id": "attacker", "principals": ["attacker-principal-1"],
                 "memberships": [{"org": "org-a", "role": "owner"}]},
                {"id": "victim", "principals": ["victim-principal-1"],
                 "memberships": [{"org": "org-v", "role": "owner"}, {"store": "store-v", "role": "owner"}]},
            ]}))
        self.attempt_row = {
            "id": "a-current", "result": "confirmed",
            "acting": {"identity": "attacker", "principal_evidence": "exploit/raw/principal.txt"},
            "victim": {"identity": "victim"},
            "goal_proof": [{"goal": "read:protected_object@victim", "kind": "read",
                            "canary": "CANARY7f3a91c2d4e8b6aa", "planted_by": "victim",
                            "planted_evidence": "exploit/raw/planted.txt",
                            "observed_evidence": "exploit/raw/observed.txt"}],
        }
        (self.program / "exploit" / "attempts.jsonl").write_text(json.dumps(self.attempt_row) + "\n")
        questions = {q: {"verdict": "pass", "reason": "checked"} for q in (
            "insider_or_role", "attacker_owned_object", "second_browser_not_second_principal",
            "test_mode_or_fixture_artifact", "demonstrated_vs_claimed_impact", "capped_class",
            "duplicate_or_known_issue", "reproducible_from_poc")}
        self.kill_review = {
            "attempt_id": "a-current", "main_thread_id": "main-1",
            "inputs": ["exploit/raw/principal.txt", "exploit/raw/observed.txt"],
            "reviewers": [{"thread_id": f"review-{n}", "model": "gpt-6-luna",
                           "questions": dict(questions), "verdict": "survives"} for n in (1, 2, 3)],
            "verdict": "survives",
        }
        (self.program / "validation" / "a-current.kill-review.json").write_text(json.dumps(self.kill_review))
        (self.program / "exploit" / "leads.jsonl").write_text(json.dumps({
            "id": "l-adjacent",
            "status": "new",
        }) + "\n")
        (self.program / "exploit" / "chains.jsonl").write_text("")
        (self.program / "payout-model.md").write_text(
            "# Payout model\n\n```jsonl\n"
            '{"id":"permissions_staff","payout":"$500","quote":"q","test":"t"}\n'
            "```\n"
        )
        (self.program / "chain-model.json").write_text(json.dumps({
            "outsider_starts": ["position:unauthenticated"],
            "goals": [{"token": "read:protected_object@victim", "impact": "read", "min_score": 7.0,
                       "assets": [{"asset": "app.example.com", "surface": "web"}]}],
            "bridges": [],
        }))
        (self.program / "exploit" / "primitives.jsonl").write_text(json.dumps({
            "attempt_id": "a-current",
            "requires": ["position:unauthenticated"],
            "grants": ["read:protected_object@victim"],
            "calculator_score": 7.5,
            "capped_class": None,
            "state": "live",
        }) + "\n")

    def tearDown(self):
        self.tmp.cleanup()

    def valid_gate(self):
        proof = ["exploit/raw/proof.txt"]
        escalations = []
        for dimension in sorted(GATE.REQUIRED_ESCALATION_DIMENSIONS):
            escalations.append({
                "dimension": dimension,
                "candidate": f"stronger {dimension} consequence",
                "status": "ruled_out",
                "rationale": "A bounded executed control distinguished this path.",
                "evidence": proof,
            })
        snapshot = GATE.state_snapshot(self.program)
        return {
            "schema_version": 2,
            "attempt_id": "a-current",
            "decision": "ready",
            "payout_model": {
                "scoring_model": "calculator",
                "attacker_position": "unauthenticated",
                "attacker_holds_victim_org_authority": False,
                "outsider_rationale": "The attacker holds no role in the victim organization.",
                "capped_classes": [{
                    "id": "permissions_staff",
                    "applies": False,
                    "rationale": "The attacker is not victim staff.",
                }],
            },
            "attacker_path": {
                "starting_principal": "legitimate restricted collaborator",
                "starting_authority": "read one test object",
                "target_principal": "separate test owner",
                "target_resource": "owner-created protected object",
                "resource_provenance": "victim_owned",
                "capability_provenance": "captured",
                "entry_kind": "legitimate_low_privilege_role",
                "entry_mechanism": "the product intentionally provisions this role",
                "entry_evidence": proof,
                "victim_action": "none",
                "delivery_control": "none",
                "delivery_surface": "none",
                "delivery_evidence": proof,
                "boundary_from": "restricted collaborator",
                "boundary_to": "owner-only object",
                "boundary_evidence": proof,
                "baseline_authority": "read the collaborator's own object",
                "gained_authority": "read the owner's protected object",
                "counterfactual_without_bug": "the same request is denied on the clean owner object control",
                "privilege_delta_evidence": proof,
                "principal_separation_evidence": proof,
            },
            "impact_claims": [{
                "id": "owner-object-read",
                "kind": "confidentiality",
                "claim": "The restricted collaborator reads the owner's protected object.",
                "status": "demonstrated",
                "used_for": ["summary", "severity", "impact"],
                "control_evidence": proof,
                "exploit_evidence": proof,
                "postcondition_evidence": proof,
            }],
            "escalations": escalations,
            "chain_search": {
                "inventory": [
                    {
                        "id": "a-current",
                        "kind": "confirmed_attempt",
                        "compatibility": "self",
                        "produces": "read access to one protected object",
                        "candidate_consumes": "the current validation consumes this primitive",
                        "reason": "This is the primitive under validation.",
                    },
                    {
                        "id": "l-adjacent",
                        "kind": "open_lead",
                        "compatibility": "incompatible",
                        "produces": "a possible token consumer",
                        "candidate_consumes": "a token not produced by the current primitive",
                        "reason": "The lead consumes a token this primitive does not produce.",
                    },
                ],
                "candidate_edges": [
                    {
                        "id": "edge-adjacent",
                        "inputs": ["a-current", "l-adjacent"],
                        "output": "no handoff",
                        "status": "not_applicable",
                        "rationale": "Output and input types do not match in the same deployment.",
                    },
                ],
                "rounds": [{
                    "round": 1,
                    "new_hypotheses": [],
                    "new_capabilities": [],
                    "satisfied_reopen_triggers": [],
                }],
                "fixed_point": {
                    "state_digest": snapshot["state_digest"],
                    "new_capabilities_last_round": [],
                    "satisfied_reopen_triggers_last_round": [],
                    "unresolved_feasible_high_impact_edges": [],
                },
            },
        }

    def test_valid_realistic_gate_passes(self):
        self.assertEqual(GATE.validate_gate(self.program, "a-current", self.valid_gate()), [])

    def test_computed_insider_identity_is_rejected(self):
        row = dict(self.attempt_row, victim={"org": "org-a"})
        (self.program / "exploit" / "attempts.jsonl").write_text(json.dumps(row) + "\n")
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("holds a role in the victim scope", errors)

    def test_principal_evidence_must_name_acting_identity(self):
        (self.program / "exploit" / "raw" / "principal.txt").write_text("x-stats-userid: victim-principal-1\n")
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("does not name any principal", errors)

    def test_refuted_or_missing_kill_review_blocks(self):
        review = json.loads(json.dumps(self.kill_review))
        review["reviewers"][1]["questions"]["attacker_owned_object"] = {
            "verdict": "fail", "reason": "the object was created by the attacker"}
        review["reviewers"][1]["verdict"] = "killed"
        path = self.program / "validation" / "a-current.kill-review.json"
        path.write_text(json.dumps(review))
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("reviewers[1] refuted the finding on attacker_owned_object", errors)
        path.unlink()
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("kill-review.json is missing", errors)

    def test_kill_review_needs_three_separate_reviewers(self):
        path = self.program / "validation" / "a-current.kill-review.json"
        review = json.loads(json.dumps(self.kill_review))
        review["reviewers"] = review["reviewers"][:2]
        path.write_text(json.dumps(review))
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("needs 3 independent reviewers, found 2", errors)
        review = json.loads(json.dumps(self.kill_review))
        review["reviewers"][2]["thread_id"] = "review-1"
        path.write_text(json.dumps(review))
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("each reviewer must run in its own thread", errors)
        review["reviewers"][2]["thread_id"] = "main-1"
        path.write_text(json.dumps(review))
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("reviewers[2]: thread_id must name a separate fresh-context thread", errors)

    def test_insider_payout_class_is_rejected(self):
        gate = self.valid_gate()
        gate["payout_model"]["attacker_position"] = "org_staff"
        gate["payout_model"]["capped_classes"][0]["applies"] = True
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", gate))
        self.assertIn("payout-model.md allows", errors)
        self.assertIn("applies: false", errors)

    def write_positions(self, allowed, insider_capped):
        (self.program / "payout-model.md").write_text(
            "# Payout model\n\n## Attacker positions\n\n```json\n"
            + json.dumps({"allowed": allowed, "insider_capped": insider_capped,
                          "quote": "Privilege escalation within an organization is in scope.",
                          "source": "https://example.com/policy"})
            + "\n```\n\n## Capped classes\n\n```jsonl\n"
            '{"id":"permissions_staff","payout":"$500","quote":"q","test":"t"}\n'
            "```\n"
        )

    def test_insider_position_allowed_when_program_pays_for_it(self):
        self.write_positions(["unauthenticated", "victim_org_staff"], False)
        gate = self.valid_gate()
        gate["payout_model"].update({"attacker_position": "victim_org_staff",
                                     "attacker_holds_victim_org_authority": True,
                                     "position_rationale": "The program pays full severity for in-org escalation."})
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", gate))
        self.assertNotIn("attacker_position must be", errors)
        self.assertNotIn("attacker_holds_victim_org_authority", errors)

    def test_insider_position_rejected_when_program_caps_it(self):
        self.write_positions(["unauthenticated"], True)
        gate = self.valid_gate()
        gate["payout_model"].update({"attacker_position": "victim_org_staff",
                                     "attacker_holds_victim_org_authority": True})
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", gate))
        self.assertIn("payout-model.md allows", errors)
        self.assertIn("attacker_holds_victim_org_authority must be false", errors)

    def test_contradictory_position_block_is_an_error(self):
        self.write_positions(["victim_org_staff"], True)
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("insider_capped is true but allowed lists insider positions", errors)

    def test_pending_bridge_blocks_readiness(self):
        (self.program / "exploit" / "primitives.jsonl").write_text(json.dumps({
            "attempt_id": "a-current",
            "requires": ["role:victim_org_staff"],
            "grants": ["read:protected_object@victim"],
            "calculator_score": 7.5,
            "capped_class": "permissions_staff",
            "state": "live",
        }) + "\n")
        errors = "\n".join(GATE.validate_gate(self.program, "a-current", self.valid_gate()))
        self.assertIn("not reachable from an outsider start", errors)
        self.assertIn("bridge not seeded", errors)

    def test_attacker_created_flow_is_not_ready(self):
        gate = self.valid_gate()
        gate["attacker_path"].update({
            "resource_provenance": "attacker_created",
            "capability_provenance": "issued_to_attacker",
            "entry_kind": "attacker_operated_service",
            "entry_mechanism": "the attacker hosts a shopping assistant",
            "victim_action": "open the attacker's checkout link",
            "delivery_control": "attacker",
            "delivery_surface": "external_service",
            "cross_principal_consequence_evidence": ["exploit/raw/proof.txt"],
        })
        errors = GATE.validate_gate(self.program, "a-current", gate)
        rendered = "\n".join(errors)
        self.assertIn("not an attacker-operated or speculative service", rendered)
        self.assertIn("external attacker-operated service is not a ready path", rendered)
        self.assertIn("independent product or platform path", rendered)

    def test_new_lead_makes_completed_chain_search_stale(self):
        gate = self.valid_gate()
        with (self.program / "exploit" / "leads.jsonl").open("a") as handle:
            handle.write(json.dumps({"id": "l-new", "status": "new"}) + "\n")
        errors = GATE.validate_gate(self.program, "a-current", gate)
        rendered = "\n".join(errors)
        self.assertIn("chain_search is stale", rendered)
        self.assertIn("l-new", rendered)

    def test_new_capability_in_last_round_requires_another_round(self):
        gate = copy.deepcopy(self.valid_gate())
        gate["chain_search"]["rounds"][-1]["new_capabilities"] = ["checkout key"]
        errors = GATE.validate_gate(self.program, "a-current", gate)
        self.assertTrue(any("another round is required" in error for error in errors))

    def test_inferred_impact_cannot_drive_severity(self):
        gate = self.valid_gate()
        gate["impact_claims"][0].update({
            "status": "inferred",
            "used_for": ["summary", "severity", "impact"],
            "limitation": "The request reached business logic but no protected row was returned.",
        })
        errors = GATE.validate_gate(self.program, "a-current", gate)
        rendered = "\n".join(errors)
        self.assertIn("cannot drive title, summary, severity, impact", rendered)
        self.assertIn("must support the report severity", rendered)

    def test_demonstrated_impact_needs_postcondition_evidence(self):
        gate = self.valid_gate()
        gate["impact_claims"][0]["postcondition_evidence"] = []
        errors = GATE.validate_gate(self.program, "a-current", gate)
        self.assertTrue(any("postcondition_evidence" in error for error in errors))

    def test_reindex_rejects_ready_record_without_gate(self):
        finding = self.program / "findings" / "candidate.record.md"
        finding.parent.mkdir()
        finding.write_text("---\nid: f-1\nstatus: ready\nattempt: a-current\n---\n")
        with self.assertRaisesRegex(ValueError, "readiness gate is missing"):
            REINDEX.validate_ready_finding(
                self.program,
                {"id": "f-1", "status": "ready", "attempt": "a-current"},
                finding,
            )


if __name__ == "__main__":
    unittest.main()
