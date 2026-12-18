#!/usr/bin/env python3
"""Check that a program scaffold is complete before any hypothesis is promoted.

The scaffold-program skill fills hunt/programs/<p>/ from the program's own policy pages. This
tool decides whether that work is done: no template placeholders left, a dated and sourced payout
model, a declared attacker-position policy, every capped class quoted with a deciding test, and a
chain model whose starts match the positions the program pays for.

    python3 workflow/tools/program-check.py <program>
"""
import argparse
import importlib.util
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROGRAMS = ROOT / "hunt/programs"
REQUIRED = ("scope.md", "exclusions.md", "applicability.md", "payout-model.md", "auth.md",
            "business-context.md", "identities.json", "chain-model.json")
PLACEHOLDER_CHECKED = ("scope.md", "exclusions.md", "applicability.md", "payout-model.md", "auth.md",
                       "business-context.md", "identities.json", "chain-model.json")
PLACEHOLDER = re.compile(r"<[A-Za-z][^<>\n]{0,120}>|YYYY-MM-DD")
READ_LINE = re.compile(r"^Read: (\d{4}-\d{2}-\d{2}) from .*https?://", re.M)

_spec = importlib.util.spec_from_file_location("program_policy_check", pathlib.Path(__file__).with_name("program_policy.py"))
policy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(policy)


def section(text, title):
    """Return the body of a '## title' section, up to the next '## ' heading."""
    match = re.search(rf"^## {re.escape(title)}\s*$(.*?)(?=^## |\Z)", text, re.M | re.S)
    return match.group(1) if match else None


def capped_rows(text):
    rows, inside, errors = [], False, []
    for line_no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            inside = stripped == "```jsonl"
            continue
        if inside and stripped:
            try:
                rows.append((line_no, json.loads(stripped)))
            except json.JSONDecodeError as exc:
                errors.append(f"payout-model.md:{line_no}: capped class is not valid JSON: {exc}")
    return rows, errors


def check(program_dir):
    errors = []
    if not program_dir.is_dir():
        return [f"{program_dir} does not exist; run the scaffold-program skill"]
    for name in REQUIRED:
        if not (program_dir / name).is_file():
            errors.append(f"{name} is missing; copy it from hunt/programs/_template/")
    for name in PLACEHOLDER_CHECKED:
        path = program_dir / name
        if path.is_file():
            for line_no, line in enumerate(path.read_text().splitlines(), 1):
                found = PLACEHOLDER.findall(line)
                if found:
                    errors.append(f"{name}:{line_no}: unfilled placeholder {found[0]}")

    payout = program_dir / "payout-model.md"
    allowed = []
    if payout.is_file():
        text = payout.read_text()
        if not READ_LINE.search(text):
            errors.append("payout-model.md: needs 'Read: YYYY-MM-DD from <source with URL>' naming the pages read")
        scoring = section(text, "Scoring")
        if not scoring or not re.search(r"^> \S", scoring, re.M):
            errors.append("payout-model.md: Scoring needs at least one exact quote ('> ...') from the program")
        focus = section(text, "Hunt focus")
        if not focus or len(focus.strip()) < 40:
            errors.append("payout-model.md: Hunt focus needs a plain summary of what this program pays well for")
        try:
            declared = policy.json_block(text)
        except (ValueError, json.JSONDecodeError) as exc:
            declared, errors = None, errors + [f"payout-model.md: attacker positions block: {exc}"]
        if declared is None:
            errors.append("payout-model.md: declare the attacker positions block (```json) from the program's own policy")
        else:
            errors += [f"payout-model.md: {e}" for e in policy.validate(declared)]
            allowed = declared.get("allowed") or []
        rows, row_errors = capped_rows(text)
        errors += row_errors
        seen = set()
        for line_no, row in rows:
            label = f"payout-model.md:{line_no}"
            if not isinstance(row, dict):
                errors.append(f"{label}: capped class must be an object")
                continue
            for field in ("id", "payout", "quote", "test"):
                value = row.get(field)
                if not isinstance(value, str) or not value.strip():
                    errors.append(f"{label}: capped class needs {field}")
            if not re.fullmatch(r"[a-z0-9_]+", str(row.get("id", ""))):
                errors.append(f"{label}: capped class id must be snake_case")
            if row.get("id") in seen:
                errors.append(f"{label}: duplicate capped class id {row.get('id')}")
            seen.add(row.get("id"))
            if not str(row.get("test", "")).rstrip().endswith("?"):
                errors.append(f"{label}: test must be a yes/no question")
        if not rows and "none" not in (section(text, "Capped classes") or "").lower():
            errors.append("payout-model.md: no capped classes listed; if the program truly has none, say 'none' in that section")

    model_path = program_dir / "chain-model.json"
    if model_path.is_file():
        try:
            model = json.loads(model_path.read_text())
        except json.JSONDecodeError as exc:
            errors.append(f"chain-model.json: {exc}")
            model = {}
        starts = model.get("outsider_starts") or []
        if not starts:
            errors.append("chain-model.json: outsider_starts needs at least one position:* token")
        for token in starts:
            position = str(token).removeprefix("position:")
            if not str(token).startswith("position:") or (allowed and position not in allowed):
                errors.append(f"chain-model.json: start {token} is not a position payout-model.md allows {sorted(allowed)}")
        goals = model.get("goals") or []
        if not goals:
            errors.append("chain-model.json: needs at least one calculator-scored goal")
        for index, goal in enumerate(goals):
            if not isinstance(goal.get("min_score"), (int, float)):
                errors.append(f"chain-model.json: goals[{index}].min_score must be a number")
            if not goal.get("assets"):
                errors.append(f"chain-model.json: goals[{index}] needs in-scope assets")

    identities = program_dir / "identities.json"
    if identities.is_file():
        try:
            json.loads(identities.read_text())
        except json.JSONDecodeError as exc:
            errors.append(f"identities.json: {exc}")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program")
    args = parser.parse_args(argv)
    errors = check(PROGRAMS / args.program)
    for error in errors:
        print(f"ERROR {error}")
    if errors:
        print(f"program-check: {args.program} is not ready ({len(errors)} problems)")
        return 1
    print(f"program-check: {args.program} ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
