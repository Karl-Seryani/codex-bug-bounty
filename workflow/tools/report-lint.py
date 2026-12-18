#!/usr/bin/env python3
"""Reject banned AI and disclaimer phrases in reviewer-facing report text and program comments."""

import argparse
import json
import pathlib
import re
import sys


ROOT = pathlib.Path(__file__).resolve().parents[2]
RULES_PATH = ROOT / "hunt" / "report-banned-phrases.json"


def load_rules(path=RULES_PATH):
    data = json.loads(path.read_text())
    return [
        {**rule, "regex": re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)}
        for rule in data["rules"]
    ]


def prose_lines(text):
    """Yield (line_no, line) for prose, blanking fenced code blocks and inline code."""
    in_fence = False
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence or line.startswith("    "):
            continue
        yield line_no, re.sub(r"`[^`]*`", "``", line)


def lint_text(text, rules=None):
    rules = rules if rules is not None else load_rules()
    hits = []
    for line_no, line in prose_lines(text):
        for rule in rules:
            for match in rule["regex"].finditer(line):
                hits.append({
                    "line": line_no,
                    "rule": rule["id"],
                    "category": rule["category"],
                    "match": match.group(0),
                    "why": rule["why"],
                    "fix": rule["fix"],
                })
    return hits


def format_hit(label, hit):
    return f"{label}:{hit['line']}: [{hit['rule']}] \"{hit['match']}\" - {hit['why']} Fix: {hit['fix']}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", help="report, guide field, or comment files; '-' or none reads stdin")
    args = parser.parse_args()
    rules = load_rules()
    total = 0
    for name in args.files or ["-"]:
        text = sys.stdin.read() if name == "-" else pathlib.Path(name).read_text(errors="replace")
        for hit in lint_text(text, rules):
            print(format_hit(name, hit))
            total += 1
    if total:
        print(f"report-lint: {total} banned phrase(s); rewrite before filing or posting", file=sys.stderr)
        return 1
    print("report-lint: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
