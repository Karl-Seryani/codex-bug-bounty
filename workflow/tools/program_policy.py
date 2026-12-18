#!/usr/bin/env python3
"""Per-program attacker-position policy, read from hunt/programs/<p>/payout-model.md.

Programs differ on who may be the attacker. Some pay full severity only when the attacker starts
outside the victim organization and cap anything done with a role, seat, installed app, or API
client inside it. Others pay full severity for privilege escalation by a member of the victim
organization. The program's own policy decides; the gates read that decision from here instead of
hardcoding it.

payout-model.md declares it in one fenced ```json block under "## Attacker positions":

    {"allowed": ["unauthenticated", "end_user"], "insider_capped": true,
     "quote": "<exact program text>", "source": "<url read>"}

A program without the block gets the conservative default: outsider positions only, insiders
capped.
"""
import json
import pathlib

OUTSIDER_POSITIONS = frozenset({
    "unauthenticated", "buyer_or_customer", "end_user", "unrelated_tenant",
    "unaffiliated_partner_or_developer",
})
INSIDER_POSITIONS = frozenset({"victim_org_staff", "installed_app_or_api_client", "collaborator"})
KNOWN_POSITIONS = OUTSIDER_POSITIONS | INSIDER_POSITIONS
DEFAULT = {"allowed": sorted(OUTSIDER_POSITIONS), "insider_capped": True, "declared": False}


def json_block(text, lang="json"):
    """Return the parsed body of the first fenced block tagged exactly `lang`, or None."""
    lines, inside, body = text.splitlines(), False, []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            if inside:
                return json.loads("\n".join(body))
            inside = stripped == "```" + lang
            continue
        if inside:
            body.append(line)
    if inside:
        raise ValueError(f"unterminated ```{lang} block")
    return None


def validate(policy):
    """Return a list of errors for a declared attacker-position policy."""
    errors = []
    if not isinstance(policy, dict):
        return ["attacker positions block must be a JSON object"]
    allowed = policy.get("allowed")
    if not isinstance(allowed, list) or not allowed:
        errors.append("attacker positions: allowed must be a non-empty list")
        allowed = []
    unknown = sorted(set(allowed) - KNOWN_POSITIONS)
    if unknown:
        errors.append(f"attacker positions: unknown {unknown}; use {sorted(KNOWN_POSITIONS)}")
    if not isinstance(policy.get("insider_capped"), bool):
        errors.append("attacker positions: insider_capped must be true or false")
    elif policy["insider_capped"] and set(allowed) & INSIDER_POSITIONS:
        errors.append("attacker positions: insider_capped is true but allowed lists insider positions")
    for field in ("quote", "source"):
        value = policy.get(field)
        if not isinstance(value, str) or not value.strip() or "<" in value:
            errors.append(f"attacker positions: {field} needs the exact program text and where it was read")
    return errors


def load(program_dir):
    """Return {allowed, insider_capped, declared} for a program; raise ValueError if malformed."""
    path = pathlib.Path(program_dir) / "payout-model.md"
    if not path.is_file():
        return dict(DEFAULT)
    try:
        policy = json_block(path.read_text())
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{path}: attacker positions block: {exc}") from exc
    if policy is None:
        return dict(DEFAULT)
    errors = validate(policy)
    if errors:
        raise ValueError(f"{path}: " + "; ".join(errors))
    return {"allowed": sorted(policy["allowed"]), "insider_capped": policy["insider_capped"], "declared": True}
