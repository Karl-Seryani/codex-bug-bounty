---
name: scaffold-program
description: Set up a new bug bounty program from its own policy pages, recording scope, exclusions, how it scores and pays, which attacker positions it pays for, and every capped or excluded bug class, so the hunt only chases bugs this program pays well for. Use before the first hunt on a program, when program-check.py fails, or when the program's policy changes.
---

# Scaffold a program

Every program limits what it pays for differently. One caps any bug where the attacker is a member of the victim's organization; another pays full severity for exactly that. One pays a flat amount for leaked credentials; another excludes them. This skill reads the program's own pages and writes those rules down, with exact quotes, so the hunt's gates enforce this program's rules and not a previous program's.

This skill sends no traffic to targets. It reads only the bug bounty platform's program pages and the company's public policy, documentation, and changelog pages.

## Inputs

The operator gives a program name and, ideally, the program URL on its platform. Choose a lowercase slug (`acme`, `acme-cloud`). If `hunt/programs/<slug>/` already exists, update it in place instead of starting over.

## Steps

1. **Collect the sources.** Read and save the URL and read date of each page that exists:
   - the program policy and rules of engagement;
   - the scope table or asset export (in-scope and out-of-scope assets);
   - the rewards table and the severity calculator, CVSS version, or taxonomy it uses;
   - any precedents, known-issues, fixed-payout, bonus, or "non-qualifying vulnerabilities" lists;
   - the program's FAQ and recent policy updates;
   - recently disclosed reports, when the platform shows them, as evidence of what the program actually pays for.

   If a page needs the operator's sign-in, use the operator's browser session. If a page cannot be read, record the exact failure and say which decisions it leaves open.

2. **Copy the template.** Copy `hunt/programs/_template/` to `hunt/programs/<slug>/` if it does not exist. Then follow `hunt/procedures/r0-scope-and-ownership.md` for `scope.md`, `exclusions.md`, and `applicability.md`, quoting the policy exactly.

3. **Fill `payout-model.md`.** Work through the sections in order:
   - **Read line:** the date and every URL from step 1.
   - **Scoring:** how severity is set and what each severity pays on the assets you will test, with the deciding lines quoted (`> ...`).
   - **Attacker positions:** decide who the program pays at full severity as the attacker. Look for the program's own words on privilege escalation inside an organization, users or apps exceeding their permissions, attacks that need an installed app or API client, invitations and collaborator access, and multi-tenant isolation. Set `insider_capped: true` only when the program caps, excludes, or fixed-pays findings where the attacker already holds a role, seat, installed app, or API client in the victim organization. Set it to `false` when the program pays full severity for in-organization escalation, and add the insider positions it accepts to `allowed`. Put the deciding sentence in `quote`. If the program is silent, keep `insider_capped: true` with outsider positions only, quote the closest relevant text, and flag the question to the operator in your summary.
   - **Capped classes:** go through every exclusion, non-qualifying item, fixed or capped payout, precedent, bonus-only rule, and informative-only rule the program lists. Write one `jsonl` row per class: a snake_case `id`, the `payout` (amount, cap, `informative`, or `excluded`), the exact `quote`, and a `test` phrased as a yes/no question that decides whether a finding fits the class. List only what this program says; never carry a class over from another program. If the program lists none, write "none" in that section.
   - **Hunt focus:** two or three plain sentences on which bugs this program pays well for and which tempting ones to skip.

4. **Fill `business-context.md`.** Briefly: what the company sells, who uses it, the central workflows, the data or authority they protect, and where tenants, organizations, roles, and money meet. Separate sourced facts from inference.

5. **Fill `chain-model.json`.** Set `outsider_starts` to `position:<p>` tokens for the positions `payout-model.md` allows (the key keeps its historical name; it lists every allowed start). Write goals for the end states the scoring path rewards at the severity you are hunting, such as cross-tenant reads, account takeover, or payment integrity, each with a `min_score` taken from the program's own thresholds and the in-scope assets where it can happen.

6. **Plan identities.** Fill `auth.md` and `identities.json` with the test identities the allowed positions need: for example an unrelated tenant for cross-tenant tests, or a low-privilege member and an owner in the same organization when insiders are allowed. Follow `hunt/procedures/test-accounts.md`. Record memberships accurately; `proof-checks.py` uses them to compute who the attacker really was.

7. **Check.** Run `python3 workflow/tools/program-check.py <slug>` and fix every error until it prints `ready`. Then run the R0 ingest command from `hunt/procedures/r0-scope-and-ownership.md` to validate `exclusions.md`.

## Summary for the operator

End with a short summary: what the program pays well for, the attacker-position decision and its quote, how many capped classes were recorded, and every open question (silent policy, unreadable page, conflicting sources). Do not start active testing in this skill; the `hunt` skill does that once `program-check.py` passes.

## Rules

- Quote exactly. Never paraphrase policy text into a quote field.
- When the policy is ambiguous, record the conservative reading and flag it. Never widen scope or allowed positions on a guess.
- Re-run this skill when the program's policy or rewards page changes. The `hunt` skill rechecks the rewards page at each session start and calls this skill when anything differs from the recorded Read line.
