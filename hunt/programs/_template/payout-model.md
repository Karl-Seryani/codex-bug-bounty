# Payout model

Read: <YYYY-MM-DD> from <official policy, rewards table, severity calculator, and precedents or known-issues pages, with URLs>

Fill this file with the `scaffold-program` skill. Every quote is copied exactly from the program's own pages; nothing here is inferred from another program.

## Scoring

How the program sets severity and pays: <severity calculator / CVSS version / VRT / custom table>, with the reward range per severity for the assets this hunt targets. Quote the lines that matter:

> <exact program text>

Hunt only for bugs the program pays through this main scoring path. A class listed under "Capped classes" below is out of hunt scope even when its technical effect is severe.

## Attacker positions

Who the program pays at full severity as the attacker. `allowed` uses these positions: `unauthenticated`, `buyer_or_customer`, `end_user`, `unrelated_tenant`, `unaffiliated_partner_or_developer` (outsiders), and `victim_org_staff`, `installed_app_or_api_client`, `collaborator` (insiders: they hold a role, seat, installed app, API client, or invitation in the victim organization). Set `insider_capped` to `true` when the program caps, excludes, or pays a fixed amount for findings where the attacker already holds such authority; then `allowed` lists outsider positions only. Set it to `false` when the program pays full severity for privilege escalation inside an organization, and list the insider positions it accepts.

```json
{"allowed": ["<position>"], "insider_capped": true, "quote": "<exact program text that decides this>", "source": "<URL read>"}
```

## Capped classes

Every class of finding that the program caps, pays a fixed amount for, scores outside the main calculator, rewards only as a bonus, marks informative, or excludes outright. Each readiness gate must disposition every `id` below in `payout_model.capped_classes` with `applies: false` and a rationale. If the program has none, keep the block empty and say so here.

```jsonl
{"id":"<class_id>","payout":"<fixed amount, cap, 'informative', or 'excluded'>","quote":"<exact program text>","test":"<yes/no question that decides whether a finding fits this class>"}
```

## Hunt focus

Two or three sentences in plain words: given the scoring, positions, and capped classes above, which kinds of bugs this program actually pays well for, and which tempting ones to skip.
