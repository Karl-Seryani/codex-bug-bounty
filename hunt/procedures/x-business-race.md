---
name: x-business-race
description: Business logic race with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: business_race
---

# Business logic race

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/race-conditions.

1. **Gate:** Test-owned reversible state, bounded pair of requests, and before-state snapshot. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Run the operation once, then a coordinated pair using the same test-owned state; compare the before and after states. Do not exceed two concurrent requests without a new director hypothesis. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Two sequential requests must show the normal one-time or limit behavior. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if the pair produces a state impossible in the sequential control, with no harm beyond the test account. Restore state if the normal flow allows. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
