# Business context and hunt map

This is a working hypothesis map, not scope authorization or exploit evidence. Keep it short and
revise it when the application or a tested result contradicts it. Keep this file under 60 lines;
put sources and per-surface detail in `business-context-detail.md`.

## Sources and customer purpose

Record dated links to the current program brief and first-party product, architecture, and
security documentation. State what the company sells, who uses it, which customer workflows are
central, and which data or authority the product is trusted to protect. Mark any inference.

## High-value boundaries

| Customer workflow and why it matters | Trust boundary and plausible attacker position | In-scope surface or lead | Safe test and clean control | Evidence or missing prerequisite |
|---|---|---|---|---|

Use the program's named bug types as clues. Rank concrete boundary failures by plausible reach,
customer and business consequence, and test readiness. Do not rank an RCE, SQL injection, or
authentication flaw highly from its name alone. Do not assume a feature is widely deployed
without evidence. Recheck this map after a new role, surface, product fact, or confirmed attempt.
