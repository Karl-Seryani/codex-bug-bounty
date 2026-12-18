#!/usr/bin/env python3
"""Check final bug-bounty report, PoC, attachment, and live-form submission readiness."""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import sys


ROOT = pathlib.Path(__file__).resolve().parents[2]
PROGRAMS = ROOT / "hunt" / "programs"
_spec = importlib.util.spec_from_file_location("poc_run", pathlib.Path(__file__).with_name("poc-run.py"))
POC_RUN = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(POC_RUN)
POC_MODES = {"manual", "inline", "attached_script", "none"}
ATTACHMENT_DISPOSITIONS = {"attach", "embed", "hold-for-request", "internal-only"}
SECRET_REVIEW_VALUES = {"absent", "redacted"}
PERSONAL_DATA_REVIEW_VALUES = {"absent", "redacted", "test-owned-and-required"}
SECRET_REVIEW_FIELDS = {
    "request_cookie",
    "response_set_cookie",
    "csrf_token",
    "authorization",
    "api_token",
    "one_time_code",
}
lint_spec = importlib.util.spec_from_file_location(
    "report_lint_shared", pathlib.Path(__file__).with_name("report-lint.py")
)
report_lint = importlib.util.module_from_spec(lint_spec)
lint_spec.loader.exec_module(report_lint)
ALLOWED_SCORE_VERSIONS = {"CVSS:3.0", "CVSS:3.1", "CVSS:4.0", "program_custom"}


def load_json(path):
    try:
        value = json.loads(path.read_text())
    except FileNotFoundError as exc:
        raise ValueError(f"submission review is missing: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected object")
    return value


def program_path(name):
    path = PROGRAMS / name
    if not path.is_dir() or name == "_template":
        raise ValueError(f"invalid program: {name}")
    return path


def resolve_program_file(program_dir, reference, label, errors):
    if not isinstance(reference, str) or not reference.strip():
        errors.append(f"{label} needs a program-relative file")
        return None
    relative = pathlib.Path(reference)
    base = program_dir.resolve()
    path = (base / relative).resolve()
    if relative.is_absolute() or not path.is_relative_to(base) or not path.is_file():
        errors.append(f"{label} is missing or outside the program: {reference}")
        return None
    return path


def evidence_errors(program_dir, references, label):
    errors = []
    if not isinstance(references, list) or not references:
        return [f"{label} needs at least one program-relative evidence file"]
    for index, reference in enumerate(references):
        resolve_program_file(program_dir, reference, f"{label}[{index}]", errors)
    return errors


def require_text(mapping, fields, prefix, errors):
    for field in fields:
        if not isinstance(mapping.get(field), str) or not mapping[field].strip():
            errors.append(f"{prefix}.{field} needs concrete text")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_submission(program_dir, attempt_id, review):
    errors = []
    if review.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if review.get("attempt_id") != attempt_id:
        errors.append("attempt_id does not match the submission review")
    if review.get("decision") != "ready_to_file":
        errors.append("decision must be ready_to_file")

    report_path = resolve_program_file(program_dir, review.get("report"), "report", errors)
    guide_path = resolve_program_file(
        program_dir, review.get("submission_guide"), "submission_guide", errors
    )
    resolve_program_file(program_dir, review.get("evidence_index"), "evidence_index", errors)
    report_text = report_path.read_text(errors="replace") if report_path else ""
    guide_text = guide_path.read_text(errors="replace") if guide_path else ""

    for hit in report_lint.lint_text(report_text):
        errors.append("report " + report_lint.format_hit(review.get("report"), hit))

    markers = re.findall(r"\{\{([^{}]+)\}\}", report_text)
    unresolved = [marker for marker in markers if not re.fullmatch(r"F\d+", marker)]
    if unresolved:
        errors.append("report has unresolved attachment markers: " + ", ".join(sorted(set(unresolved))))

    finding_gate_path = program_dir / "validation" / f"{attempt_id}.gate.json"
    finding_gate = load_json(finding_gate_path)
    claims = {
        row.get("id"): row
        for row in finding_gate.get("impact_claims", [])
        if isinstance(row, dict) and row.get("id")
    }
    impact_ids = review.get("impact_claim_ids")
    if not isinstance(impact_ids, list) or not impact_ids:
        errors.append("impact_claim_ids must name the demonstrated claims carried into the report")
        impact_ids = []
    for claim_id in impact_ids:
        claim = claims.get(claim_id)
        if not claim:
            errors.append(f"impact claim is absent from the finding gate: {claim_id}")
        elif claim.get("status") != "demonstrated":
            errors.append(f"submission cannot rely on non-demonstrated impact claim: {claim_id}")
    expected_impact_ids = {
        claim_id for claim_id, claim in claims.items()
        if claim.get("status") == "demonstrated" and claim.get("used_for")
    }
    if set(impact_ids) != expected_impact_ids:
        errors.append(
            "impact_claim_ids must exactly match demonstrated finding-gate claims used by the report; "
            f"review={sorted(set(impact_ids))} gate={sorted(expected_impact_ids)}"
        )

    scores = review.get("scores")
    if not isinstance(scores, list) or not scores:
        errors.append("scores must contain every score shown in the report, guide, or platform form")
        scores = []
    score_labels = set()
    for index, score in enumerate(scores):
        label = f"scores[{index}]"
        if not isinstance(score, dict):
            errors.append(f"{label} must be an object")
            continue
        require_text(score, ("label", "version", "vector", "score", "surface", "rendered_as"), label, errors)
        if score.get("version") not in ALLOWED_SCORE_VERSIONS:
            errors.append(f"{label}.version is invalid")
        score_label = score.get("label")
        if score_label in score_labels:
            errors.append(f"{label}.label is duplicated")
        score_labels.add(score_label)
        rendered_as = score.get("rendered_as")
        if isinstance(rendered_as, str) and rendered_as not in report_text and rendered_as not in guide_text:
            errors.append(f"{label}.rendered_as does not appear in the report or submission guide")
        errors.extend(evidence_errors(program_dir, score.get("evidence"), f"{label}.evidence"))

    weakness = review.get("weakness")
    if not isinstance(weakness, dict):
        errors.append("weakness must be an object")
        weakness = {}
    require_text(weakness, ("platform", "label"), "weakness", errors)
    if weakness.get("verified_in_live_form") is not True:
        errors.append("weakness.verified_in_live_form must be true; do not guess from a global CWE list")
    errors.extend(evidence_errors(program_dir, weakness.get("evidence"), "weakness.evidence"))

    poc = review.get("poc")
    if not isinstance(poc, dict):
        errors.append("poc must be an object")
        poc = {}
    mode = poc.get("mode")
    if mode not in POC_MODES:
        errors.append("poc.mode is invalid")
    if mode == "attached_script":
        poc_path = resolve_program_file(program_dir, poc.get("path"), "poc.path", errors)
        if poc_path and poc.get("sha256") != sha256(poc_path):
            errors.append("poc.sha256 does not match the attached script")
        for field in ("fail_safe_restoration", "manual_parity_tested"):
            if poc.get(field) is not True:
                errors.append(f"poc.{field} must be true for an attached script")
        if poc_path:
            # Proxy option, rerun, Ubuntu LTS, and canary output are computed from a real run.
            errors.extend(POC_RUN.record_errors(program_dir, attempt_id, poc_path))
        if poc.get("environment_inputs") != "prompt_or_env":
            errors.append("poc.environment_inputs must be prompt_or_env")
        if poc.get("session_secrets_embedded") is not False:
            errors.append("poc.session_secrets_embedded must be false")
        if poc.get("externally_hosted") is True and poc.get("external_hosting_explicitly_requested") is not True:
            errors.append("externally hosted PoCs require the operator's explicit request")
        errors.extend(evidence_errors(program_dir, poc.get("test_evidence"), "poc.test_evidence"))
        if poc_path:
            script = poc_path.read_text(errors="replace")
            literal_secret = re.search(
                r"(?im)^\s*(?:cookie|x-csrf-token|authorization)\s*[:=]\s*['\"]?[A-Za-z0-9_+./=-]{24,}",
                script,
            )
            if literal_secret:
                errors.append("poc appears to contain a literal session or authorization secret")

    attachments = review.get("attachments")
    if not isinstance(attachments, list):
        errors.append("attachments must be a list")
        attachments = []
    uploaded_ids = set()
    embedded_ids = set()
    uploaded_poc_ids = set()
    for index, attachment in enumerate(attachments):
        label = f"attachments[{index}]"
        if not isinstance(attachment, dict):
            errors.append(f"{label} must be an object")
            continue
        require_text(attachment, ("kind", "file", "sha256", "disposition"), label, errors)
        path = resolve_program_file(program_dir, attachment.get("file"), f"{label}.file", errors)
        if path and attachment.get("sha256") != sha256(path):
            errors.append(f"{label}.sha256 does not match the local source artifact")
        disposition = attachment.get("disposition")
        if disposition not in ATTACHMENT_DISPOSITIONS:
            errors.append(f"{label}.disposition is invalid")
        if disposition in {"attach", "embed"}:
            uploaded_id = attachment.get("uploaded_id")
            if not isinstance(uploaded_id, str) or not re.fullmatch(r"F\d+", uploaded_id):
                errors.append(f"{label}.uploaded_id must be the live platform F identifier")
            else:
                uploaded_ids.add(uploaded_id)
                if disposition == "embed":
                    embedded_ids.add(uploaded_id)
            if attachment.get("preview_rendered") is not True:
                errors.append(f"{label}.preview_rendered must be true")
            if (
                mode == "attached_script"
                and path
                and poc_path
                and path == poc_path
                and attachment.get("kind") == "script"
                and isinstance(uploaded_id, str)
                and re.fullmatch(r"F\d+", uploaded_id)
            ):
                uploaded_poc_ids.add(uploaded_id)
        if attachment.get("kind") == "screenshot" and disposition in {"attach", "embed"}:
            redaction = attachment.get("redaction_review")
            if not isinstance(redaction, dict):
                errors.append(f"{label}.redaction_review must be an object")
                redaction = {}
            for field in sorted(SECRET_REVIEW_FIELDS):
                if redaction.get(field) not in SECRET_REVIEW_VALUES:
                    errors.append(f"{label}.redaction_review.{field} must be absent or redacted")
            if redaction.get("personal_data") not in PERSONAL_DATA_REVIEW_VALUES:
                errors.append(f"{label}.redaction_review.personal_data is invalid")
            errors.extend(evidence_errors(
                program_dir, attachment.get("review_evidence"), f"{label}.review_evidence"
            ))

    marker_ids = set(markers)
    if marker_ids != embedded_ids:
        errors.append(
            "report F markers must exactly match attachments classified as embed; "
            f"report={sorted(marker_ids)} manifest={sorted(embedded_ids)}"
        )

    draft = review.get("draft_review")
    if not isinstance(draft, dict):
        errors.append("draft_review must be an object")
        draft = {}
    for field in (
        "description_matches_report",
        "impact_is_separate_and_nonduplicative",
        "final_preview_reviewed",
        "all_uploaded_artifacts_render",
    ):
        if draft.get(field) is not True:
            errors.append(f"draft_review.{field} must be true")
    if draft.get("stale_attachment_ids") != []:
        errors.append("draft_review.stale_attachment_ids must be empty")
    if draft.get("unresolved_markers") != []:
        errors.append("draft_review.unresolved_markers must be empty")
    errors.extend(evidence_errors(program_dir, draft.get("evidence"), "draft_review.evidence"))

    canonical_id = draft.get("canonical_poc_uploaded_id")
    if mode == "attached_script":
        if len(uploaded_poc_ids) != 1:
            errors.append("attachments must contain exactly one uploaded canonical PoC source")
        if canonical_id not in uploaded_poc_ids:
            errors.append("draft_review.canonical_poc_uploaded_id must identify the uploaded canonical PoC")
    if review.get("operator_files") is not True:
        errors.append("operator_files must be true; the agent must not submit the report")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check",))
    parser.add_argument("--program", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--file")
    args = parser.parse_args()
    try:
        directory = program_path(args.program)
        review_path = pathlib.Path(args.file) if args.file else (
            directory / "findings" / args.attempt / "submission-review.json"
        )
        if not review_path.is_absolute():
            review_path = ROOT / review_path
        errors = validate_submission(directory, args.attempt, load_json(review_path))
        if errors:
            for error in errors:
                print(f"submission-gate: {error}", file=sys.stderr)
            return 1
        print(f"READY TO FILE: {args.program} {args.attempt}")
        return 0
    except ValueError as exc:
        print(f"submission-gate: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
