---
name: x-cors
description: Cross-origin response disclosure with one evidence-backed hypothesis and a paired clean control.
phase: exploit
surface: [web, api]
vuln_class: cors
---

# Cross-origin response disclosure

Read `hunt/exploit-procedure-contract.md` first. The director's hypothesis names the exact operation and asset. Source: https://portswigger.net/web-security/cors.

1. **Gate:** Two test origins and a private response owned by a test account. If any prerequisite is missing, record `blocked` with the exact missing item. Check ownership and exclusions before an active request.
2. **Baseline and probe:** From the nominated other origin, fetch the test-owned private response with browser credentials and record what script can read. Save the exact request or command and observed response under `exploit/raw/$HYPOTHESIS/`.
3. **Clean control:** Same-origin fetch succeeds; a disallowed origin or no-credential request cannot read the private response. Save its request and response separately. If it fails, record `blocked` or `inconclusive`, not a negative.
4. **Decision:** Confirm only if script at the other origin reads the private test-owned response. A permissive header alone is inconclusive. Record one attempt through `exploit-ingest.py` with the probe and control evidence paths and the precise observation. Stop at the first sufficient safe proof.
