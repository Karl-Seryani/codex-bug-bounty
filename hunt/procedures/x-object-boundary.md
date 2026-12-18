---
name: x-object-boundary
description: Object and role authorization with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api, mobile-android, mobile-ios]
vuln_class: object_boundary
---

# Object and role authorization

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/access-control.

1. **Gate:** Two test-owned accounts or roles, two test-owned objects, and an observed operation. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** Run the exact read or benign update as owner A, then change only the test-owned object ID or role context to B. For function access, use the same test action from a lower role. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Owner or permitted role succeeds; a known nonexistent object and unauthorized test role must fail. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm if the unauthorized test session receives or changes the other test-owned object, or performs the restricted test action. Stop before more records are read. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
