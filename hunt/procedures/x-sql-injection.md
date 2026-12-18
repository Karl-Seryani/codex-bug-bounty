---
name: x-sql-injection
description: SQL query boundary with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: sql_injection
---

# SQL query boundary

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/sql-injection.

1. **Gate:** Observed data filter against test-owned rows. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Run one safe true/false predicate pair in the nominated parameter, preserving all other request fields; compare returned test-owned row IDs and status. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** A valid literal query and an impossible filter establish the expected result range. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the paired predicates produce a reproducible database-controlled difference not explained by ordinary filtering. Do not dump tables or use time/resource-heavy payloads. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
